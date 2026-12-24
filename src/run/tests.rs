//! A run from a plan to its results, with stand-ins for the engine programs.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;

use serde_json::{json, Value};

use super::*;

/// A directory with one "capture": the plan that the stand-in answers.
struct Dir(PathBuf);

impl Dir {
    fn new(name: &str, items: Value) -> Dir {
        let dir = std::env::temp_dir().join(format!("lg-run-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let plan = json!({ "schema_version": "test-plan.v1", "items": items });
        std::fs::write(dir.join("capture"), plan.to_string()).unwrap();
        std::fs::write(
            dir.join("logins.json"),
            r#"{"alice": {"Cookie": "s3cret"}}"#,
        )
        .unwrap();
        Dir(dir)
    }

    fn run(&self) -> Run {
        Run {
            from: From::Program(scope::Request {
                source: scope::Source::Intigriti,
                handle: "acme".into(),
                out: PathBuf::new(),
                rate: Some(2),
                deny: Vec::new(),
                exclusions_read: false,
            }),
            captures: vec![self.0.join("capture")],
            headers: Vec::new(),
            user_agent: None,
            credentials: None,
            proxy: None,
            proxy_ca: None,
            out: self.0.join("out"),
            dry_run: false,
        }
    }

    fn sent(&self) -> Option<String> {
        std::fs::read_to_string(self.0.join("out/args")).ok()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn item(id: &str, kind: &str, who: &str, method: &str) -> Value {
    json!({
        "id": id, "kind": kind, "identity": who,
        "route": { "host": "app.example.com", "method": method, "template": "/orders/{id}" },
        "object": { "type": "order", "id": "42" },
        "risk": if method == "GET" { "read" } else { "write" },
    })
}

fn plan() -> Value {
    json!([
        item("T-1", "cross-identity", "anonymous", "GET"),
        item("T-2", "vertical", "alice", "GET"),
        item("T-3", "cross-identity", "bob", "GET"),
        item("T-4", "cross-identity", "anonymous", "DELETE"),
        item("T-5", "jwt-signature", "alice", "GET"),
        item("T-6", "cross-identity", "anonymous", "GET"),
    ])
}

fn engine() -> Engine {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/run/stand-in");
    Engine::from_env(|name| (name == "LEAKGRADE_ENGINE").then(|| dir.to_string()))
}

fn current() -> Current {
    Current {
        name: "intigriti:acme".into(),
        hosts: vec!["app.example.com".into(), "*.example.net".into()],
        file: "{\"the\": \"scope\"}\n".into(),
        user_agent: None,
        header: None,
    }
}

#[test]
fn a_run_sends_the_reads_and_says_what_it_left_out() {
    let dir = Dir::new("all", plan());
    let mut run = dir.run();
    run.credentials = Some(dir.0.join("logins.json"));
    run.headers = vec!["X-Researcher: me".into()];
    run.proxy = Some("127.0.0.1:8080".parse().unwrap());
    let text = go(&run, &engine(), &current()).unwrap();

    let asked = std::fs::read_to_string(dir.0.join("capture.args")).unwrap();
    assert!(asked.contains("--scope app.example.com --scope *.example.net -- "));
    let plan: Value =
        serde_json::from_str(&std::fs::read_to_string(dir.0.join("out/plan.json")).unwrap())
            .unwrap();
    let ids: Vec<&str> = plan["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|i| i["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["T-1", "T-2", "T-6"]);

    let sent = dir.sent().unwrap();
    for pair in [
        "--target\napp.example.com=https://app.example.com\n",
        "--header\nX-Researcher: me\n",
        "--upstream\n127.0.0.1:8080\n",
    ] {
        assert!(sent.contains(pair), "{sent}");
    }
    for part in [
        "Sent 2 of 3 tests.",
        "200  GET app.example.com/orders/{id} with 42, without a login",
        "403  GET app.example.com/orders/{id} with 42, as alice",
        "No answer",
        "1 need a login. Give it with --credentials, for: bob",
        "1 would change data",
        "1 have to be done by hand",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    assert!(!text.contains("s3cret"));

    let mode = |name: &str| {
        let meta = std::fs::metadata(dir.0.join(name)).unwrap();
        meta.permissions().mode() & 0o777
    };
    assert_eq!((mode("out"), mode("out/scope.json")), (0o700, 0o600));
    // A second run does not write over the first.
    assert!(go(&run, &engine(), &current()).is_err());
}

#[test]
fn a_dry_run_sends_and_writes_nothing() {
    let dir = Dir::new("dry", plan());
    let mut run = dir.run();
    run.dry_run = true;
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(text.contains("2 tests to send:") && text.contains("nothing was sent"));
    assert!(text.contains("for: alice, bob"), "{text}");
    assert!(!run.out.exists());
}

#[test]
fn a_required_header_stops_the_run_until_it_is_given() {
    let dir = Dir::new("required", plan());
    let mut current = current();
    current.header = Some("X-Researcher: {name}\u{1b}[2J".into());
    current.user_agent = Some("researcher".into());
    let mut run = dir.run();
    let err = go(&run, &engine(), &current).unwrap_err();
    assert!(err.contains("--header") && !err.contains('\u{1b}'), "{err}");
    run.headers.push("X-Researcher: me".into());
    assert!(go(&run, &engine(), &current)
        .unwrap_err()
        .contains("--user-agent"));
    assert!(dir.sent().is_none());
    run.user_agent = Some("me".into());
    assert!(go(&run, &engine(), &current).is_ok());
}

#[test]
fn nothing_in_scope_or_an_unreadable_plan_sends_nothing() {
    let dir = Dir::new("empty", json!([]));
    let text = go(&dir.run(), &engine(), &current()).unwrap();
    assert!(text.contains("Nothing to send"));
    let dir = Dir::new("broken", json!([{ "id": "T-1" }]));
    assert!(go(&dir.run(), &engine(), &current()).is_err());
    let mut run = dir.run();
    run.captures = vec![dir.0.join("missing")];
    assert!(go(&run, &engine(), &current()).is_err());
    assert!(!dir.0.join("out").exists());
}

#[test]
fn a_missing_engine_is_named() {
    let dir = Dir::new("engine", plan());
    let engine = Engine::from_env(|_| Some("/nonexistent".into()));
    let err = go(&dir.run(), &engine, &current()).unwrap_err();
    assert!(err.contains("LEAKGRADE_ENGINE"), "{err}");
}

#[test]
fn without_a_token_nothing_starts() {
    let dir = Dir::new("token", plan());
    let err = super::run(&dir.run(), |_| None).unwrap_err();
    assert!(err.contains("INTIGRITI_TOKEN"), "{err}");
    assert!(!dir.0.join("capture.args").exists());
}
