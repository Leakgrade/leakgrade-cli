//! Reading JSON from a bug bounty platform with the researcher's token.

use std::time::Duration;

use serde_json::Value;

const MAX_ANSWER_BYTES: u64 = 16 * 1024 * 1024;

pub struct Platform {
    agent: ureq::Agent,
    name: &'static str,
    base: String,
    authorization: String,
}

impl Platform {
    pub fn new(name: &'static str, base: &str, authorization: String) -> Platform {
        Platform {
            agent: crate::api::agent(base, Duration::from_secs(30)),
            name,
            base: base.to_string(),
            authorization,
        }
    }

    /// The answer to a GET. An error never holds the token or the answer: the
    /// answer can name a private program.
    pub fn get(&self, path: &str) -> Result<Value, String> {
        let name = self.name;
        let mut resp = self
            .agent
            .get(&format!("{}{path}", self.base))
            .header("Authorization", &self.authorization)
            .header("Accept", "application/json")
            .call()
            .map_err(|_| format!("{name} could not be reached."))?;
        match resp.status().as_u16() {
            200 => {}
            401 => return Err(format!("{name} refused the token.")),
            403 | 404 => {
                return Err(format!(
                    "{name} does not show this program to your account."
                ))
            }
            429 => {
                return Err(format!(
                    "{name} got too many requests. Try again in a minute."
                ))
            }
            status => return Err(format!("{name} answered {status}.")),
        }
        resp.body_mut()
            .with_config()
            .limit(MAX_ANSWER_BYTES)
            .read_to_string()
            .ok()
            .and_then(|text| serde_json::from_str(&text).ok())
            .ok_or_else(|| self.unreadable())
    }

    pub fn unreadable(&self) -> String {
        format!(
            "{}'s answer could not be read. Nothing was written.",
            self.name
        )
    }
}
