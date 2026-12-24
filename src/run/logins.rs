//! Which logins a run has, by identity. The values stay with the engine.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Ready,
    Expired,
    Missing,
}

#[derive(Debug)]
struct Captured {
    hosts: BTreeSet<String>,
    captures: Vec<String>,
    /// In seconds since 1970, when the login says so.
    expires_at: Option<i64>,
}

#[derive(Debug, Default)]
pub struct Logins {
    /// Identities in the user's own file, which count for every host.
    given: BTreeSet<String>,
    captured: BTreeMap<String, Captured>,
}

impl Logins {
    /// The identities in the credentials file. Its values are not looked at.
    pub fn from_file(file: Option<&Path>) -> Result<Logins, String> {
        let Some(file) = file else {
            return Ok(Logins::default());
        };
        let text = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
        match serde_json::from_slice(&text) {
            Ok(Value::Object(map)) => Ok(Logins {
                given: map.keys().cloned().collect(),
                ..Logins::default()
            }),
            _ => Err(format!(
                "{}: not a JSON object with a login for each identity.",
                file.display()
            )),
        }
    }

    /// Adds the engine's list of the logins in the captures. None when it cannot
    /// be read.
    pub fn with_captured(mut self, list: &Value) -> Option<Logins> {
        for login in list["logins"].as_array()? {
            let texts = |key: &str| -> Option<Vec<String>> {
                let all = login[key].as_array()?.iter();
                all.map(|v| v.as_str().map(String::from)).collect()
            };
            let captured = Captured {
                hosts: texts("hosts")?.into_iter().collect(),
                captures: texts("captures")?,
                expires_at: login["expires_at"].as_i64(),
            };
            self.captured
                .insert(login["identity"].as_str()?.to_string(), captured);
        }
        Some(self)
    }

    /// Whether `who` can be sent to `host`. `now` is in seconds since 1970.
    pub fn state(&self, who: &str, host: &str, now: u64) -> State {
        if self.given.contains(who) {
            return State::Ready;
        }
        match self.captured.get(who) {
            Some(login) if login.hosts.contains(host) => match login.expires_at {
                Some(end) if u64::try_from(end).unwrap_or(0) <= now => State::Expired,
                _ => State::Ready,
            },
            _ => State::Missing,
        }
    }

    /// The captures that a login comes from, so that the user knows the account.
    pub fn source(&self, who: &str) -> Option<String> {
        if self.given.contains(who) {
            return None;
        }
        let names = self.captured.get(who)?.captures.iter().map(|path| {
            let name = Path::new(path).file_name();
            name.map_or(path.clone(), |n| n.to_string_lossy().into_owned())
        });
        Some(names.collect::<Vec<_>>().join(", "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn logins(expires_at: Value) -> Option<Logins> {
        Logins::default().with_captured(&json!({ "logins": [{
            "identity": "alice", "hosts": ["app.example.com"],
            "captures": ["/tmp/x/alice.har"], "expires_at": expires_at,
        }]}))
    }

    #[test]
    fn a_login_is_for_its_own_host_until_it_ends() {
        let open = logins(Value::Null).unwrap();
        assert_eq!(open.state("alice", "app.example.com", 9), State::Ready);
        assert_eq!(open.state("alice", "api.example.com", 9), State::Missing);
        assert_eq!(open.state("bob", "app.example.com", 9), State::Missing);
        assert_eq!(open.source("alice").as_deref(), Some("alice.har"));
        let ends = logins(json!(10)).unwrap();
        assert_eq!(ends.state("alice", "app.example.com", 9), State::Ready);
        assert_eq!(ends.state("alice", "app.example.com", 10), State::Expired);
        assert_eq!(
            logins(json!(-1))
                .unwrap()
                .state("alice", "app.example.com", 0),
            State::Expired
        );
    }

    #[test]
    fn a_list_that_cannot_be_read_is_none() {
        for bad in [
            json!({}),
            json!({ "logins": [{}] }),
            json!({ "logins": [{ "identity": "a", "hosts": [1], "captures": [] }] }),
        ] {
            assert!(Logins::default().with_captured(&bad).is_none(), "{bad}");
        }
    }
}
