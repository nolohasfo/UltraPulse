pub mod client;
pub mod error;
pub mod guardrails;
pub mod inspector;
pub mod protocol;

pub use client::{run_tunnel_client, TunnelProfile};
pub use error::TunnelError;
pub use guardrails::{
    resolve_client_ip, BasicAuthRule, CidrBlock, IpAllowlist, TokenBucketRateLimiter,
};
pub use inspector::{
    parse_http_exchange, HttpCapture, TrafficInspector, DEFAULT_INSPECTOR_CAPACITY,
};
pub use protocol::{
    constant_time_eq, AuthHelloPayload, Frame, ReconnectBackoff, TunnelMode,
    DEFAULT_STREAM_CHANNEL_CAP, MAX_FRAME_SIZE,
};

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD as B64, Engine};
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};
    use ultrapulse_core::REDACTED_PLACEHOLDER;

    #[tokio::test]
    async fn frame_codec_roundtrip_and_size_limit_enforcement() {
        let hello = Frame::AuthHello(AuthHelloPayload {
            token: "relay-secret-99".into(),
            tunnel_id: "mc-home".into(),
            mode: TunnelMode::RawTcp,
        });

        let mut wire = Vec::new();
        hello.write_to(&mut wire).await.expect("write");

        let mut cursor = std::io::Cursor::new(wire);
        let decoded = Frame::read_from(&mut cursor).await.expect("read");
        assert_eq!(decoded, hello);

        // Oversized payload must be rejected by MAX_FRAME_SIZE
        let oversized = Frame::Data {
            stream_id: 1,
            payload: vec![0u8; MAX_FRAME_SIZE + 1],
        };
        let err = oversized.encode().expect_err("must reject oversized frame");
        assert!(matches!(err, TunnelError::FrameTooLarge { .. }));

        assert!(constant_time_eq(b"tok_abc", b"tok_abc"));
        assert!(!constant_time_eq(b"tok_abc", b"tok_abd"));
    }

    #[test]
    fn ring_buffer_inspector_evicts_oldest_and_redacts_sensitive_headers() {
        let mut inspector = TrafficInspector::new(2);

        let raw_req = b"POST /webhook HTTP/1.1\r\nHost: demo.local\r\nAuthorization: Bearer top_secret_jwt\r\nCookie: session=xyz\r\nX-Api-Key: k_123\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}";
        let raw_resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=secret\r\nContent-Type: application/json\r\n\r\n{\"ack\":1}";

        let c1 = parse_http_exchange("1.2.3.4".into(), raw_req, raw_resp, 12);
        assert_eq!(c1.method, "POST");
        assert_eq!(c1.path, "/webhook");
        assert_eq!(c1.status, 200);
        assert_eq!(
            c1.request_headers_redacted.get("Authorization").map(String::as_str),
            Some(REDACTED_PLACEHOLDER)
        );
        assert_eq!(
            c1.request_headers_redacted.get("Cookie").map(String::as_str),
            Some(REDACTED_PLACEHOLDER)
        );
        assert_eq!(
            c1.request_headers_redacted.get("X-Api-Key").map(String::as_str),
            Some(REDACTED_PLACEHOLDER)
        );
        assert_eq!(
            c1.response_headers_redacted.get("Set-Cookie").map(String::as_str),
            Some(REDACTED_PLACEHOLDER)
        );
        assert_eq!(
            c1.request_headers_redacted.get("Content-Type").map(String::as_str),
            Some("application/json")
        );

        let id1 = c1.id.clone();
        inspector.record(c1);
        inspector.record(parse_http_exchange("1.2.3.4".into(), raw_req, raw_resp, 10));
        inspector.record(parse_http_exchange("1.2.3.4".into(), raw_req, raw_resp, 8));

        // Capacity is 2, so first entry must be evicted
        assert_eq!(inspector.entries().len(), 2);
        assert!(inspector.find(&id1).is_none());
    }

    #[test]
    fn cidr_allowlist_trusted_proxy_basic_auth_and_rate_limiter() {
        let trusted = vec![CidrBlock::parse("10.0.0.0/8").expect("cidr")];
        let allowlist =
            IpAllowlist::from_cidrs(&["192.168.1.0/24".into(), "203.0.113.7/32".into()])
                .expect("allowlist");

        // Untrusted peer attempting to spoof X-Forwarded-For must be ignored
        let attacker_peer = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
        let resolved_spoof = resolve_client_ip(attacker_peer, Some("192.168.1.50"), &trusted);
        assert_eq!(resolved_spoof, attacker_peer);
        assert!(allowlist.check(resolved_spoof).is_err());

        // Trusted proxy forwarding real client IP is honored
        let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let resolved_real = resolve_client_ip(proxy_peer, Some("203.0.113.7, 10.0.0.1"), &trusted);
        assert_eq!(resolved_real, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
        assert!(allowlist.check(resolved_real).is_ok());

        // Basic auth check
        let auth = BasicAuthRule {
            username: "admin".into(),
            password: "secret".into(),
        };
        let good_hdr = format!("Basic {}", B64.encode("admin:secret"));
        assert!(auth.verify_header(Some(&good_hdr)).is_ok());
        assert!(auth.verify_header(Some("Basic d3Jvbmc=")).is_err());
        assert!(auth.verify_header(None).is_err());

        // Per-IP token bucket rate limiter
        let mut limiter = TokenBucketRateLimiter::new(2.0, 1.0);
        let t0 = Instant::now();
        assert!(limiter.allow(resolved_real, t0).is_ok());
        assert!(limiter.allow(resolved_real, t0).is_ok());
        assert!(matches!(
            limiter.allow(resolved_real, t0),
            Err(TunnelError::RateLimited(_))
        ));
        // After 1.1 seconds, 1 token refilled
        assert!(limiter
            .allow(resolved_real, t0 + Duration::from_millis(1100))
            .is_ok());
    }

    #[test]
    fn reconnect_backoff_grows_exponentially_caps_and_resets() {
        let mut bo = ReconnectBackoff::new(500, 3_000);
        assert_eq!(bo.next_delay(), Duration::from_millis(500));
        assert_eq!(bo.next_delay(), Duration::from_millis(1_000));
        assert_eq!(bo.next_delay(), Duration::from_millis(2_000));
        assert_eq!(bo.next_delay(), Duration::from_millis(3_000));
        assert_eq!(bo.next_delay(), Duration::from_millis(3_000));

        bo.reset();
        assert_eq!(bo.attempt(), 0);
        assert_eq!(bo.next_delay(), Duration::from_millis(500));
    }
}
