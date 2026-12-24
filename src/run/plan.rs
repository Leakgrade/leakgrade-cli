//! Which tests of the engine's plan a run sends.

use std::collections::BTreeSet;
use std::path::Path;

use serde_json::{json, Value};

use crate::scope::clean;

const ANONYMOUS: &str = "anonymous";

#[derive(Debug, Clone)]
pub struct Test {
    pub id: String,
    pub host: String,
    method: String,
    path: String,
    object: Option<String>,
    who: String,
    item: Value,
}

impl Test {
    /// None when a part is missing.
    fn from_item(item: &Value) -> Option<Test> {
        let route = &item["route"];
        let text = |v: &Value| v.as_str().map(String::from);
        Some(Test {
            id: text(&item["id"])?,
            host: text(&route["host"])?,
            method: text(&route["method"])?,
            path: text(&route["template"])?,
            object: text(&item["object"]["id"]),
            who: text(&item["identity"])?,
            item: item.clone(),
        })
    }

    pub fn line(&self) -> String {
        let object = match &self.object {
            Some(id) if self.path.contains('{') => format!(" with {id}"),
            _ => String::new(),
        };
        let who = match self.who.as_str() {
            ANONYMOUS => "without a login".to_string(),
            who => format!("as {who}"),
        };
        clean(&format!(
            "{} {}{}{object}, {who}",
            self.method, self.host, self.path
        ))
    }
}

#[derive(Debug, Default)]
pub struct Chosen {
    pub tests: Vec<Test>,
    /// Identities whose login was not given.
    no_login: BTreeSet<String>,
    no_login_tests: usize,
    writes: usize,
    by_hand: usize,
}

/// The identities in the credentials file. Its values are not looked at.
pub fn logins(file: Option<&Path>) -> Result<BTreeSet<String>, String> {
    let Some(file) = file else {
        return Ok(BTreeSet::new());
    };
    let text = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    match serde_json::from_slice(&text) {
        Ok(Value::Object(map)) => Ok(map.keys().cloned().collect()),
        _ => Err(format!(
            "{}: not a JSON object with a login for each identity.",
            file.display()
        )),
    }
}

/// Keeps what can be sent as it is: a read, by someone who can be that person.
pub fn choose(plan: &Value, logins: &BTreeSet<String>) -> Result<Chosen, String> {
    let unreadable = "The engine's test plan could not be read. Nothing was sent.";
    let mut chosen = Chosen::default();
    for item in plan["items"].as_array().ok_or(unreadable)? {
        let test = Test::from_item(item).ok_or(unreadable)?;
        // The other kinds need a changed token, a changed request or a step
        // before it.
        if !matches!(item["kind"].as_str(), Some("cross-identity" | "vertical")) {
            chosen.by_hand += 1;
        } else if item["risk"] != "read" || !matches!(test.method.as_str(), "GET" | "HEAD") {
            chosen.writes += 1;
        } else if test.who != ANONYMOUS && !logins.contains(&test.who) {
            chosen.no_login_tests += 1;
            chosen.no_login.insert(test.who);
        } else {
            chosen.tests.push(test);
        }
    }
    Ok(chosen)
}

impl Chosen {
    pub fn hosts(&self) -> BTreeSet<&str> {
        self.tests.iter().map(|t| t.host.as_str()).collect()
    }

    pub fn file(&self) -> String {
        let items: Vec<&Value> = self.tests.iter().map(|t| &t.item).collect();
        let doc = json!({ "schema_version": "test-plan.v1", "items": items });
        format!("{doc:#}\n")
    }

    /// What the run does not test, so that nobody takes it for safe.
    pub fn left_out(&self) -> String {
        let mut out = String::new();
        if self.no_login_tests > 0 {
            let who: Vec<&str> = self.no_login.iter().map(String::as_str).collect();
            out.push_str(&format!(
                "  {} need a login. Give it with --credentials, for: {}\n",
                self.no_login_tests,
                clean(&who.join(", "))
            ));
        }
        if self.writes > 0 {
            out.push_str(&format!(
                "  {} would change data. This command never sends those\n",
                self.writes
            ));
        }
        if self.by_hand > 0 {
            out.push_str(&format!("  {} have to be done by hand\n", self.by_hand));
        }
        if out.is_empty() {
            return out;
        }
        format!("\nPlanned, but not tested:\n{out}")
    }
}
