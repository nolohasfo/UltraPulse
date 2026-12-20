use crate::error::VaultError;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SECRET_REF_PREFIX: &str = "secret://";
pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

/// A Git-safe reference pointing to a secret stored in the encrypted local vault.
/// Format: `secret://<key>` (e.g. `secret://db.prod.password`).
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretRef(String);

impl SecretRef {
    /// Creates a validated `SecretRef`. Accepts either `"db.prod.pass"` or `"secret://db.prod.pass"`.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, VaultError> {
        let s = raw.as_ref().trim();
        let key = s.strip_prefix(SECRET_REF_PREFIX).unwrap_or(s);
        if key.is_empty()
            || key.chars().any(|c| c.is_whitespace() || c == '\0')
            || key.contains("..")
        {
            return Err(VaultError::InvalidSecretRef(s.to_string()));
        }
        Ok(Self(format!("{}{}", SECRET_REF_PREFIX, key)))
    }

    /// Returns the vault key without the `secret://` prefix.
    pub fn key(&self) -> &str {
        self.0
            .strip_prefix(SECRET_REF_PREFIX)
            .unwrap_or(self.0.as_str())
    }

    /// Returns the full Git-safe URI string (`secret://<key>`).
    pub fn as_uri(&self) -> &str {
        &self.0
    }

    /// Returns a redacted representation safe for logs and UI tooltips.
    pub fn redacted_display(&self) -> String {
        format!("secret://{}", REDACTED_PLACEHOLDER)
    }
}

/// Never prints the actual key name in debug logs to prevent leaking key metadata in crash dumps.
impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretRef({})", self.redacted_display())
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.redacted_display())
    }
}

/// In-memory secret value that zeroizes on drop and ALWAYS redacts in `Debug` & `Display`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RedactedSecret(String);

impl RedactedSecret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// Explicitly exposes the plaintext secret only at the exact point of use (e.g. auth handshake).
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

impl fmt::Display for RedactedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED_PLACEHOLDER)
    }
}

/// Redacts both `secret://<key>` references and any known plaintext secret values from arbitrary log text.
pub fn redact_text<'a, I>(input: &str, known_secrets: I) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    let mut out = input.to_string();

    // 1. Redact explicit secret://<key> tokens
    while let Some(start) = out.find(SECRET_REF_PREFIX) {
        let rest = &out[start + SECRET_REF_PREFIX.len()..];
        let end_rel = rest
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ')' | ']' | '}'))
            .unwrap_or(rest.len());
        let token_end = start + SECRET_REF_PREFIX.len() + end_rel;
        out.replace_range(start..token_end, REDACTED_PLACEHOLDER);
    }

    // 2. Redact any known resolved plaintext secret values (longest first to avoid partial overlap)
    let mut values: Vec<&str> = known_secrets
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect();
    values.sort_by(|a, b| b.len().cmp(&a.len()));
    for secret in values {
        if out.contains(secret) {
            out = out.replace(secret, REDACTED_PLACEHOLDER);
        }
    }

    out
}
