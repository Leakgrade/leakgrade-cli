//! The scope file made from a program: what is allowed, what is denied, and
//! what the file cannot hold.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use serde_json::json;

use super::hosts;
use super::{Asset, Kind, Program};

/// Most entries in one list of a scope file.
const MAX_ENTRIES: usize = 1000;
/// Requests in one run, when automated testing is allowed.
const MAX_REQUESTS: u32 = 1000;

#[derive(Debug, Default)]
pub struct Scope {
    pub allow: BTreeSet<String>,
    pub deny: BTreeSet<String>,
    /// In scope, and not in the file. With the reason.
    pub left_out: Vec<String>,
    /// Out of scope, and the file cannot say so. With the reason.
    pub unsaid: Vec<String>,
    /// Out of scope, and no host: the user has to read these.
    pub by_hand: Vec<String>,
}

impl Scope {
    /// `denied` are entries the user adds: a host, `/path` or `host/path`.
    pub fn from_assets(assets: &[Asset], denied: &[String]) -> Result<Scope, String> {
        let mut scope = Scope::default();
        scope.deny.extend(denied.iter().cloned());
        for asset in assets {
            // Some programs list several hosts in one asset. A sentence with
            // commas is one entry: in pieces nobody can read it.
            let names: Vec<&str> = asset.name.split(',').map(str::trim).collect();
            let text = asset.kind == Kind::Other && names.iter().any(|n| hosts::place(n).is_err());
            let names = if text { vec![asset.name.trim()] } else { names };
            for name in names {
                if asset.in_scope {
                    scope.add_allowed(name, asset.kind);
                } else {
                    scope.add_denied(name, asset.kind);
                }
            }
        }
        // Out of scope wins. The file may not name one host both ways.
        for host in &scope.deny {
            if scope.allow.remove(host) {
                scope
                    .left_out
                    .push(format!("{host}: the program also lists it as out of scope"));
            }
        }
        if scope.allow.is_empty() {
            return Err("The program has no host in scope that a scope file can hold.".into());
        }
        if scope.allow.len() > MAX_ENTRIES || scope.deny.len() > MAX_ENTRIES {
            return Err(format!(
                "The program lists more than {MAX_ENTRIES} hosts, more than a scope file can hold."
            ));
        }
        Ok(scope)
    }

    fn add_allowed(&mut self, name: &str, kind: Kind) {
        let why = match (kind, hosts::place(name)) {
            (Kind::Other, _) => "not a host",
            (_, Err(why)) => why,
            // The file's allowed paths count for every host, so a path of one
            // host would open that path on the others and too much here.
            (_, Ok(p)) if p.path.is_some() => "only a path of this host is in scope",
            (_, Ok(p)) if p.port => "only one port of this host is in scope",
            (_, Ok(p)) => {
                self.allow.insert(p.host);
                return;
            }
        };
        self.left_out.push(format!("{name}: {why}"));
    }

    fn add_denied(&mut self, name: &str, kind: Kind) {
        match hosts::place(name) {
            // With a port the whole host is denied: more than the program
            // asks, never less.
            Ok(p) => {
                self.deny
                    .insert(format!("{}{}", p.host, p.path.unwrap_or_default()));
            }
            Err(_) if kind == Kind::Other => self.by_hand.push(name.to_string()),
            Err(why) => self.unsaid.push(format!("{name}: {why}")),
        }
    }
}

/// The file's text. Without a rate it allows no automated testing.
pub fn text(program: &Program, scope: &Scope, rate: Option<u32>) -> String {
    let mut doc = json!({
        "schema_version": "policy.v1",
        "engagement": program.name,
        "mode": if rate.is_some() { "replay" } else { "manual-only" },
        "scope": { "allow_hosts": scope.allow, "deny": scope.deny },
    });
    if let Some(rate) = rate {
        doc["limits"] = json!({
            "max_rps_per_host": rate,
            "max_rps_global": rate,
            "max_requests_total": MAX_REQUESTS,
        });
    }
    format!("{doc:#}\n")
}

/// Writes the file so that only the user can read it: a private program's name
/// and scope are confidential. It is replaced whole or not at all.
pub fn write(path: &Path, text: &str) -> std::io::Result<()> {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{}.tmp", std::process::id()));
    let tmp = path.with_file_name(name);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let done = options
        .open(&tmp)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .and_then(|()| std::fs::rename(&tmp, path));
    if done.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    done
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asset(name: &str, kind: Kind, in_scope: bool) -> Asset {
        Asset {
            name: name.into(),
            kind,
            in_scope,
        }
    }

    #[test]
    fn out_of_scope_wins_and_nothing_is_lost_silently() {
        let s = Scope::from_assets(
            &[
                asset("*.example.com", Kind::Host, true),
                asset("https://a.example.net, b.example.net", Kind::Host, true),
                asset("both.example.com", Kind::Host, true),
                asset("https://p.example.com/app/*", Kind::Host, true),
                asset("q.example.com:8443", Kind::Host, true),
                asset("192.0.2.0/24", Kind::Host, true),
                asset("com.example.app", Kind::Other, true),
                asset("both.example.com", Kind::Host, false),
                asset("admin.example.com:8080", Kind::Host, false),
                asset("a.example.net/pay/*", Kind::Host, false),
                asset("dev*.example.com", Kind::Host, false),
                asset("Our pages (/a/, /b/)", Kind::Other, false),
                asset("x.example.com, y.example.com", Kind::Other, false),
            ],
            &["/added/".into()],
        )
        .unwrap();
        let list = |s: &BTreeSet<String>| s.iter().cloned().collect::<Vec<_>>();
        assert_eq!(
            list(&s.allow),
            ["*.example.com", "a.example.net", "b.example.net"]
        );
        assert_eq!(
            list(&s.deny),
            [
                "/added/",
                "a.example.net/pay/",
                "admin.example.com",
                "both.example.com",
                "x.example.com",
                "y.example.com"
            ]
        );
        assert_eq!(s.left_out.len(), 5, "{:?}", s.left_out);
        assert_eq!(
            s.unsaid,
            ["dev*.example.com: a wildcard in the middle of a name"]
        );
        assert_eq!(s.by_hand, ["Our pages (/a/, /b/)"]);
    }

    #[test]
    fn a_program_without_a_usable_host_is_refused() {
        assert!(Scope::from_assets(&[], &[]).is_err());
        assert!(Scope::from_assets(
            &[
                asset("a.example.com", Kind::Host, true),
                asset("a.example.com", Kind::Host, false),
            ],
            &[]
        )
        .is_err());
    }

    #[test]
    fn automated_testing_is_off_without_a_rate() {
        let program = Program::for_test(vec![asset("a.example.com", Kind::Host, true)]);
        let scope = Scope::from_assets(&program.assets, &[]).unwrap();
        let read = |rate| -> serde_json::Value {
            serde_json::from_str(&text(&program, &scope, rate)).unwrap()
        };
        assert_eq!(read(None)["mode"], "manual-only");
        assert!(read(None).get("limits").is_none());
        assert_eq!(read(Some(3))["mode"], "replay");
        assert_eq!(read(Some(3))["limits"]["max_rps_global"], 3);
    }

    #[cfg(unix)]
    #[test]
    fn only_the_user_can_read_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("lg-scope-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("scope.json");
        std::fs::write(&file, "old").unwrap();
        write(&file, "new").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
