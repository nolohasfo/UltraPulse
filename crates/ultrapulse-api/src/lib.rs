pub mod client;
pub mod collection;
pub mod error;
pub mod histogram;
pub mod loadtest;

pub use client::{ApiInspectorClient, ApiResponse, WsEvent, WsSession};
pub use collection::{ApiCollection, ApiRequestSpec, Environment, HttpMethod, RequestBody};
pub use error::ApiError;
pub use histogram::{BoundedLatencyHistogram, LatencyPercentiles};
pub use loadtest::{LoadTestConfig, LoadTestEngine, LoadTestSnapshot, MAX_CONCURRENCY_CAP};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tempfile::TempDir;
    use ultrapulse_core::{LocalVault, REDACTED_PLACEHOLDER};

    #[test]
    fn bounded_histogram_percentiles_and_merge() {
        let mut h1 = BoundedLatencyHistogram::new();
        let mut h2 = BoundedLatencyHistogram::new();

        // Record 1..=100 ms split across two workers
        for ms in 1..=50 {
            h1.record_ms(ms);
        }
        for ms in 51..=100 {
            h2.record_ms(ms);
        }

        h1.merge(&h2);
        let s = h1.summary();
        assert_eq!(s.count, 100);
        assert_eq!(s.min_ms, 1.0);
        assert_eq!(s.max_ms, 100.0);
        assert!((s.p50_ms - 51.0).abs() <= 2.0, "p50 was {}", s.p50_ms);
        assert!((s.p95_ms - 96.0).abs() <= 2.0, "p95 was {}", s.p95_ms);
        assert!((s.p99_ms - 100.0).abs() <= 2.0, "p99 was {}", s.p99_ms);

        // Overflow value > 66s must not panic and remains bounded
        h1.record_ms(120_000);
        assert_eq!(h1.summary().count, 101);
        assert_eq!(h1.summary().max_ms, 120_000.0);
    }

    #[test]
    fn env_interpolation_nested_secrets_and_cycle_detection() {
        let dir = TempDir::new().expect("tempdir");
        let mut vault = LocalVault::new(dir.path().join(".vault.json"));
        vault.unlock("master-123").expect("unlock");
        vault
            .set("api.bearer", "sk_live_super_secret_token")
            .expect("set");

        let mut env = Environment {
            name: "prod".into(),
            variables: BTreeMap::new(),
        };
        env.variables.insert("host".into(), "api.example.com".into());
        env.variables
            .insert("base_url".into(), "https://{{host}}/v1".into());
        env.variables
            .insert("auth_header".into(), "Bearer {{secret://api.bearer}}".into());

        // Nested + secret resolution works
        assert_eq!(
            env.interpolate("{{base_url}}/users", Some(&vault))
                .expect("ok"),
            "https://api.example.com/v1/users"
        );
        assert_eq!(
            env.interpolate("{{auth_header}}", Some(&vault))
                .expect("ok"),
            "Bearer sk_live_super_secret_token"
        );

        // Indirect cycle: a -> {{b}}, b -> {{c}}, c -> {{a}}
        env.variables.insert("a".into(), "{{b}}".into());
        env.variables.insert("b".into(), "{{c}}".into());
        env.variables.insert("c".into(), "{{a}}".into());

        let err = env
            .interpolate("prefix-{{a}}", Some(&vault))
            .expect_err("cycle must fail");
        assert!(
            matches!(err, ApiError::InterpolationCycle { .. }),
            "expected InterpolationCycle, got {:?}",
            err
        );

        // Direct self-cycle: self_var -> {{self_var}}
        env.variables
            .insert("self_var".into(), "x/{{self_var}}".into());
        let self_err = env
            .interpolate("{{self_var}}", None)
            .expect_err("self cycle must fail");
        assert!(matches!(self_err, ApiError::InterpolationCycle { .. }));
    }

    #[test]
    fn redacted_collection_export_hides_sensitive_headers_and_secrets() {
        let dir = TempDir::new().expect("tempdir");
        let mut vault = LocalVault::new(dir.path().join(".vault.json"));
        vault.unlock("master-xyz").expect("unlock");
        vault.set("stripe.key", "sk_live_987654321").expect("set");

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".into(), "Bearer sk_live_987654321".into());
        headers.insert("X-Api-Key".into(), "secret://stripe.key".into());
        headers.insert("Accept".into(), "application/json".into());

        let collection = ApiCollection {
            name: "Payments".into(),
            description: "Payment endpoints".into(),
            requests: vec![ApiRequestSpec {
                id: "req-1".into(),
                name: "Charge".into(),
                method: HttpMethod::Post,
                url: "https://api.payments.io/charge?key=secret://stripe.key".into(),
                headers,
                body: RequestBody::Raw {
                    content_type: "application/json".into(),
                    content: r#"{"token":"sk_live_987654321","amount":100}"#.into(),
                },
                timeout_ms: 5000,
            }],
        };

        let yaml = collection
            .export_redacted_yaml(Some(&vault))
            .expect("export yaml");

        assert!(!yaml.contains("sk_live_987654321"));
        assert!(!yaml.contains("stripe.key"));
        assert!(yaml.contains(REDACTED_PLACEHOLDER));
        assert!(yaml.contains("application/json"));
        assert!(yaml.contains("amount"));
    }

    #[test]
    fn load_test_config_enforces_concurrency_cap() {
        let cfg = LoadTestConfig {
            concurrency: 50_000,
            duration_secs: 10,
            max_requests: None,
        };
        let validated = cfg.validated().expect("clamped");
        assert_eq!(validated.concurrency, MAX_CONCURRENCY_CAP);

        let invalid = LoadTestConfig {
            concurrency: 0,
            duration_secs: 5,
            max_requests: None,
        };
        assert!(invalid.validated().is_err());
    }
}
