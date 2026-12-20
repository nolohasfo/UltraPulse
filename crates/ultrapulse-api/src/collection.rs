use crate::error::ApiError;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;
use ultrapulse_core::{redact_text, LocalVault, SecretRef, WorkspaceStore, REDACTED_PLACEHOLDER};

const MAX_INTERPOLATION_DEPTH: usize = 16;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Head,
    Options,
}

impl HttpMethod {
    pub fn to_reqwest(&self) -> reqwest::Method {
        match self {
            Self::Get => reqwest::Method::GET,
            Self::Post => reqwest::Method::POST,
            Self::Put => reqwest::Method::PUT,
            Self::Patch => reqwest::Method::PATCH,
            Self::Delete => reqwest::Method::DELETE,
            Self::Head => reqwest::Method::HEAD,
            Self::Options => reqwest::Method::OPTIONS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RequestBody {
    None,
    Raw {
        content_type: String,
        content: String,
    },
    GraphQl {
        query: String,
        variables_json: Option<String>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiRequestSpec {
    pub id: String,
    pub name: String,
    pub method: HttpMethod,
    pub url: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default = "default_body")]
    pub body: RequestBody,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
}

fn default_body() -> RequestBody {
    RequestBody::None
}

fn default_timeout_ms() -> u64 {
    15_000
}

/// Git-friendly YAML collection file (`collections/<name>.yaml`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiCollection {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub requests: Vec<ApiRequestSpec>,
}

/// Git-friendly environment file (`environments/<name>.yaml`).
/// Plain variables go in `variables`; sensitive values should be referenced via `secret://<key>`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Environment {
    pub name: String,
    #[serde(default)]
    pub variables: BTreeMap<String, String>,
}

impl Environment {
    /// Recursively interpolates `{{var}}` and `{{secret://key}}` tokens with cycle detection
    /// and depth guarding so `a -> {{b}} -> {{a}}` never loops or overflows the stack.
    pub fn interpolate(
        &self,
        template: &str,
        vault: Option<&LocalVault>,
    ) -> Result<String, ApiError> {
        let mut active = HashSet::new();
        let mut chain = Vec::new();
        self.interpolate_inner(template, vault, &mut active, &mut chain, 0)
    }

    fn interpolate_inner(
        &self,
        input: &str,
        vault: Option<&LocalVault>,
        active: &mut HashSet<String>,
        chain: &mut Vec<String>,
        depth: usize,
    ) -> Result<String, ApiError> {
        if depth > MAX_INTERPOLATION_DEPTH {
            return Err(ApiError::InterpolationMaxDepth {
                max_depth: MAX_INTERPOLATION_DEPTH,
            });
        }

        let mut output = String::with_capacity(input.len());
        let mut cursor = 0usize;

        while let Some(rel_start) = input[cursor..].find("{{") {
            let start = cursor + rel_start;
            output.push_str(&input[cursor..start]);

            let after_open = start + 2;
            let Some(rel_end) = input[after_open..].find("}}") else {
                // Unclosed `{{` — treat literally
                output.push_str(&input[start..]);
                return Ok(output);
            };

            let end = after_open + rel_end;
            let raw_expr = input[after_open..end].trim();

            if raw_expr.starts_with("secret://") {
                let sref = SecretRef::new(raw_expr)?;
                let v = vault.ok_or(ultrapulse_core::VaultError::Locked)?;
                let resolved = v.resolve(&sref)?;
                output.push_str(resolved.expose());
            } else {
                if active.contains(raw_expr) {
                    let mut cycle_chain = chain.clone();
                    cycle_chain.push(raw_expr.to_string());
                    return Err(ApiError::InterpolationCycle {
                        chain: cycle_chain.join(" -> "),
                    });
                }

                let val = self
                    .variables
                    .get(raw_expr)
                    .ok_or_else(|| ApiError::UndefinedVariable(raw_expr.to_string()))?;

                active.insert(raw_expr.to_string());
                chain.push(raw_expr.to_string());

                let resolved = self.interpolate_inner(val, vault, active, chain, depth + 1)?;

                chain.pop();
                active.remove(raw_expr);

                output.push_str(&resolved);
            }

            cursor = end + 2;
        }

        output.push_str(&input[cursor..]);
        Ok(output)
    }

    /// Resolves all templates in an `ApiRequestSpec` into a concrete executable spec.
    pub fn resolve_request(
        &self,
        spec: &ApiRequestSpec,
        vault: Option<&LocalVault>,
    ) -> Result<ApiRequestSpec, ApiError> {
        let url = self.interpolate(&spec.url, vault)?;
        let mut headers = BTreeMap::new();
        for (k, v) in &spec.headers {
            headers.insert(k.clone(), self.interpolate(v, vault)?);
        }
        let body = match &spec.body {
            RequestBody::None => RequestBody::None,
            RequestBody::Raw {
                content_type,
                content,
            } => RequestBody::Raw {
                content_type: self.interpolate(content_type, vault)?,
                content: self.interpolate(content, vault)?,
            },
            RequestBody::GraphQl {
                query,
                variables_json,
            } => RequestBody::GraphQl {
                query: self.interpolate(query, vault)?,
                variables_json: match variables_json {
                    Some(v) => Some(self.interpolate(v, vault)?),
                    None => None,
                },
            },
        };

        Ok(ApiRequestSpec {
            id: spec.id.clone(),
            name: spec.name.clone(),
            method: spec.method.clone(),
            url,
            headers,
            body,
            timeout_ms: spec.timeout_ms,
        })
    }
}

impl ApiCollection {
    pub fn save_to_workspace(&self, store: &WorkspaceStore) -> Result<(), ApiError> {
        let safe_name: String = self
            .name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c } else { '_' })
            .collect();
        let path = store.collections_dir().join(format!("{}.yaml", safe_name));
        store.save_yaml(&path, self)?;
        Ok(())
    }

    pub fn load_from_path(store: &WorkspaceStore, path: &Path) -> Result<Self, ApiError> {
        Ok(store.load_yaml(path)?)
    }

    /// Exports the collection as shareable YAML with sensitive headers (`Authorization`,
    /// `X-Api-Key`, `Cookie`, `Proxy-Authorization`) and any `secret://...` or known
    /// vault plaintext values redacted.
    pub fn export_redacted_yaml(&self, vault: Option<&LocalVault>) -> Result<String, ApiError> {
        let known_secrets: Vec<&str> = vault
            .map(|v| v.values_for_redaction())
            .unwrap_or_default();

        let mut sanitized = self.clone();
        for req in &mut sanitized.requests {
            req.url = redact_text(&req.url, known_secrets.iter().copied());
            for (k, v) in &mut req.headers {
                if is_sensitive_header(k) {
                    *v = REDACTED_PLACEHOLDER.to_string();
                } else {
                    *v = redact_text(v, known_secrets.iter().copied());
                }
            }
            match &mut req.body {
                RequestBody::None => {}
                RequestBody::Raw { content, .. } => {
                    *content = redact_text(content, known_secrets.iter().copied());
                }
                RequestBody::GraphQl {
                    query,
                    variables_json,
                } => {
                    *query = redact_text(query, known_secrets.iter().copied());
                    if let Some(vars) = variables_json {
                        *vars = redact_text(vars, known_secrets.iter().copied());
                    }
                }
            }
        }

        serde_yaml::to_string(&sanitized).map_err(|source| {
            ApiError::Config(ultrapulse_core::ConfigError::YamlSerialize {
                path: "<redacted-export>".into(),
                source,
            })
        })
    }
}

fn is_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "authorization" | "proxy-authorization" | "x-api-key" | "api-key" | "cookie" | "set-cookie"
    ) || lower.contains("token")
        || lower.contains("secret")
}
