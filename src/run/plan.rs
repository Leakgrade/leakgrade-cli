//! Which tests of the engine's plan a run sends.

use std::collections::BTreeSet;

use serde_json::{json, Value};

use super::logins::{Logins, State};
use super::owner;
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
    /// The captures that the login comes from.
    source: Option<String>,
    /// The user said that its object is theirs.
    confirmed: bool,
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
            source: None,
            confirmed: false,
            item: item.clone(),
        })
    }

    pub fn signed_in(&self) -> bool {
        self.who != ANONYMOUS
    }

    pub fn line(&self) -> String {
        let object = match &self.object {
            Some(id) if self.path.contains('{') => format!(" with {id}"),
            _ => String::new(),
        };
        let who = match self.who.as_str() {
            ANONYMOUS => "without a login".to_string(),
            who => match &self.source {
                Some(source) => format!("as {who} (login from {source})"),
                None => format!("as {who}"),
            },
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
    expired: BTreeSet<String>,
    expired_tests: usize,
    /// Objects that may belong to a stranger.
    unsure: BTreeSet<String>,
    unsure_tests: usize,
    writes: usize,
    by_hand: usize,
}

/// Keeps what can be sent as it is: a read, of an object of the user's own
/// accounts, by someone who can be that person.
pub fn choose(
    plan: &Value,
    logins: &Logins,
    mine: &BTreeSet<String>,
    now: u64,
) -> Result<Chosen, String> {
    let unreadable = "The engine's test plan could not be read. Nothing was sent.";
    let mut chosen = Chosen::default();
    let mut unused = mine.clone();
    for item in plan["items"].as_array().ok_or(unreadable)? {
        let mut test = Test::from_item(item).ok_or(unreadable)?;
        if let Some(object) = owner::unknown(item) {
            unused.remove(&object);
            test.confirmed = mine.contains(&object);
        }
        // The other kinds need a changed token, a changed request or a step
        // before it.
        if !matches!(item["kind"].as_str(), Some("cross-identity" | "vertical")) {
            chosen.by_hand += 1;
        } else if item["risk"] != "read" || !matches!(test.method.as_str(), "GET" | "HEAD") {
            chosen.writes += 1;
        } else if let Some(object) = owner::unknown(item).filter(|o| !mine.contains(o)) {
            chosen.unsure_tests += 1;
            chosen.unsure.insert(object);
        } else if !test.signed_in() {
            chosen.tests.push(test);
        } else {
            match logins.state(&test.who, &test.host, now) {
                State::Ready => {
                    test.source = logins.source(&test.who);
                    chosen.tests.push(test);
                }
                State::Expired => {
                    chosen.expired_tests += 1;
                    chosen.expired.insert(test.who);
                }
                State::Missing => {
                    chosen.no_login_tests += 1;
                    chosen.no_login.insert(test.who);
                }
            }
        }
    }
    if !unused.is_empty() {
        return Err(format!(
            "No test needs this: {}. Look at the objects that a run without it names. Nothing was sent.",
            owner::options(&unused)
        ));
    }
    Ok(chosen)
}

impl Chosen {
    pub fn hosts(&self) -> BTreeSet<&str> {
        self.tests.iter().map(|t| t.host.as_str()).collect()
    }

    /// The tests whose object the user confirmed.
    pub fn confirmed(&self) -> Vec<&str> {
        let tests = self.tests.iter().filter(|t| t.confirmed);
        tests.map(|t| t.id.as_str()).collect()
    }

    pub fn file(&self) -> String {
        let items: Vec<&Value> = self.tests.iter().map(|t| &t.item).collect();
        let doc = json!({ "schema_version": "test-plan.v1", "items": items });
        format!("{doc:#}\n")
    }

    /// What the run does not test, so that nobody takes it for safe.
    pub fn left_out(&self) -> String {
        let mut out = String::new();
        let names = |who: &BTreeSet<String>| {
            clean(
                &who.iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        };
        if self.unsure_tests > 0 {
            out.push_str(&format!(
                "  {} use an object that may be a stranger's: the capture does not show your account creating it.\n    Add only what is yours: {}\n",
                self.unsure_tests,
                owner::options(&self.unsure)
            ));
        }
        if self.expired_tests > 0 {
            out.push_str(&format!(
                "  {} need a login that has ended. Make a new capture, for: {}\n",
                self.expired_tests,
                names(&self.expired)
            ));
        }
        if self.no_login_tests > 0 {
            out.push_str(&format!(
                "  {} need a login that is not in a capture for that host. Give it with --credentials, for: {}\n",
                self.no_login_tests,
                names(&self.no_login)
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
