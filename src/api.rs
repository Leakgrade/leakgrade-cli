//! The two Leakgrade API calls: upload a capture, read the scan. Also the HTTP
//! client every command uses.

use std::sync::Arc;
use std::time::Duration;

use ureq::tls::{RootCerts, TlsConfig, TlsProvider};

pub const DEFAULT_API: &str = "https://leakgrade.com";
const USER_AGENT: &str = concat!("leakgrade-cli/", env!("CARGO_PKG_VERSION"));
const MAX_ANSWER_BYTES: u64 = 4 * 1024 * 1024;

/// `ring` lacks post-quantum key exchange, which is why rustls marks it
/// deprecated; it keeps the build free of a large C toolchain.
#[allow(deprecated)]
fn crypto() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub struct Api {
    agent: ureq::Agent,
    base: String,
    token: String,
}

/// The API's base address: leakgrade.com, or LEAKGRADE_API_URL for a test
/// server. Plain http is allowed only for this machine.
pub fn base_url(env: Option<String>) -> Result<String, String> {
    let base = env.unwrap_or_else(|| DEFAULT_API.to_string());
    let base = base.trim_end_matches('/').to_string();
    let host = base
        .strip_prefix("http://")
        .map(|rest| rest.split(['/', ':']).next().unwrap_or_default());
    let local = matches!(host, Some("localhost" | "127.0.0.1"));
    if base.starts_with("https://") || local {
        Ok(base)
    } else {
        Err("LEAKGRADE_API_URL must start with https://".into())
    }
}

/// An HTTP client for `base`: HTTPS only unless `base` is this machine, and no
/// redirect is followed, so a token only goes where it was meant to.
pub fn agent(base: &str, timeout: Duration) -> ureq::Agent {
    let tls = TlsConfig::builder()
        .provider(TlsProvider::Rustls)
        .root_certs(RootCerts::WebPki)
        .unversioned_rustls_crypto_provider(crypto())
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .https_only(base.starts_with("https://"))
        .max_redirects(0)
        .timeout_global(Some(timeout))
        .user_agent(USER_AGENT)
        .http_status_as_error(false)
        .build()
        .into()
}

impl Api {
    pub fn new(base: String, token: String) -> Api {
        let agent = agent(&base, Duration::from_secs(300));
        Api { agent, base, token }
    }

    fn answer(mut resp: ureq::http::Response<ureq::Body>) -> Result<serde_json::Value, String> {
        let status = resp.status().as_u16();
        let text = resp
            .body_mut()
            .with_config()
            .limit(MAX_ANSWER_BYTES)
            .read_to_string()
            .map_err(|_| format!("Leakgrade answered {status} with an unreadable body."))?;
        let json: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| format!("Leakgrade answered {status} with something other than JSON."))?;
        if (200..300).contains(&status) {
            return Ok(json);
        }
        let msg = json
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("no detail");
        Err(format!("Leakgrade refused the request ({status}): {msg}"))
    }

    /// POST the capture(s). Returns the scan id and the report link.
    pub fn upload(&self, query: &str, body: &[u8]) -> Result<(String, String), String> {
        let resp = self
            .agent
            .post(&format!("{}/api/v1/captures?{query}", self.base))
            .header("Authorization", &format!("Bearer {}", self.token))
            .header("Content-Type", "application/octet-stream")
            .send(body)
            .map_err(|e| format!("Leakgrade could not be reached: {e}"))?;
        let json = Self::answer(resp)?;
        let id = json["id"]
            .as_str()
            .ok_or("Leakgrade's answer had no scan id.")?;
        let report = json["report"].as_str().unwrap_or_default();
        Ok((id.to_string(), report.to_string()))
    }

    pub fn scan(&self, id: &str) -> Result<serde_json::Value, String> {
        let resp = self
            .agent
            .get(&format!("{}/api/v1/scans/{id}", self.base))
            .header("Authorization", &format!("Bearer {}", self.token))
            .config()
            .timeout_global(Some(Duration::from_secs(30)))
            .build()
            .call()
            .map_err(|e| format!("Leakgrade could not be reached: {e}"))?;
        Self::answer(resp)
    }
}

/// `application/x-www-form-urlencoded` for one value.
pub fn encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_is_https_or_this_machine() {
        assert_eq!(base_url(None).unwrap(), "https://leakgrade.com");
        assert_eq!(
            base_url(Some("http://localhost:3000/".into())).unwrap(),
            "http://localhost:3000"
        );
        assert!(base_url(Some("http://leakgrade.com".into())).is_err());
        assert!(base_url(Some("http://localhost.evil.test".into())).is_err());
        assert!(base_url(Some("http://127.0.0.1.evil.test/".into())).is_err());
        assert!(base_url(Some("http://127.0.0.1:3000".into())).is_ok());
    }

    #[test]
    fn encodes_query_values() {
        assert_eq!(encode("Alice B"), "Alice%20B");
        assert_eq!(encode("a&b=c"), "a%26b%3Dc");
        assert_eq!(encode("app.example.com"), "app.example.com");
    }
}
