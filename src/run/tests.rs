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
            no_logins: false,
            mine: BTreeSet::new(),
            proxy: None,
            proxy_ca: None,
            out: self.0.join("out"),
            dry_run: false,
            now: 1_000,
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
        "owner_shown_by": "create",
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
        "for: bob",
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
fn the_logins_of_the_captures_are_used() {
    let dir = Dir::new("logins", plan());
    let login = |who: &str, expires_at: Value| {
        json!({
            "identity": who, "hosts": ["app.example.com"], "headers": ["Cookie"],
            "captures": [dir.0.join("capture")], "expires_at": expires_at,
        })
    };
    let list = json!({ "logins": [login("alice", Value::Null), login("bob", json!(999))] });
    std::fs::write(dir.0.join("capture.logins"), list.to_string()).unwrap();

    let mut run = dir.run();
    run.dry_run = true;
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(text.contains("3 tests to send:"), "{text}");
    assert!(text.contains("as alice (login from capture)"), "{text}");
    assert!(text.contains("1 need a login that has ended. Make a new capture, for: bob"));

    run.no_logins = true;
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(text.contains("for: alice, bob"), "{text}");

    run.dry_run = false;
    go(&run, &engine(), &current()).unwrap();
    assert!(!dir.sent().unwrap().contains("--logins-from"));

    run.no_logins = false;
    run.out = dir.0.join("out2");
    go(&run, &engine(), &current()).unwrap();
    let sent = std::fs::read_to_string(run.out.join("args")).unwrap();
    let option = format!("--logins-from\n{}\n", dir.0.join("capture").display());
    assert!(sent.contains(&option), "{sent}");
}

#[test]
fn a_401_for_a_signed_in_test_is_not_a_refusal() {
    let mut run = Dir::new("ended", json!([])).run();
    run.no_logins = true;
    let plan = json!({ "items": [
        item("T-1", "vertical", "alice", "GET"),
        item("T-2", "cross-identity", "anonymous", "GET"),
    ]});
    let logins = Logins::default()
        .with_captured(&json!({ "logins": [{
            "identity": "alice", "hosts": ["app.example.com"], "captures": ["a.har"],
        }]}))
        .unwrap();
    let tests = plan::choose(&plan, &logins, &run.mine, run.now)
        .unwrap()
        .tests;
    let answer = |id: &str| json!({ "_planItemId": id, "response": { "status": 401 } });
    let har = json!({ "log": { "entries": [answer("T-1"), answer("T-2")] } });
    let text = report::results(&tests, &Default::default(), har.to_string().as_bytes()).unwrap();
    let (refused, ended) = text.split_once("Not tested:").unwrap();
    assert!(refused.contains("without a login") && !refused.contains("alice"));
    assert!(ended.contains("as alice"), "{text}");
}

#[test]
fn the_answers_with_the_owners_data_come_first() {
    let har = |ids: &[&str]| {
        let entry = |id: &&str| json!({ "_planItemId": id, "response": { "status": 200 } });
        json!({ "log": { "entries": ids.iter().map(entry).collect::<Vec<_>>() } }).to_string()
    };
    let ids = ["T-1", "T-2", "T-3", "T-4"];
    let items = ids.map(|id| item(id, "cross-identity", "anonymous", "GET"));
    let plan = json!({ "items": items });
    let chosen = plan::choose(&plan, &Logins::default(), &BTreeSet::new(), 0).unwrap();
    let answers = answers::Answers::read(&json!({ "items": [
        { "id": "T-1", "result": "empty", "fields": [] },
        { "id": "T-2", "result": "owner_data", "fields": ["email", "a\u{1b}[2J"] },
        { "id": "T-3", "result": "same_object", "fields": [] },
        { "id": "T-4", "result": "a later word", "fields": [] },
    ]}))
    .unwrap();
    let text = report::results(&chosen.tests, &answers, har(&ids).as_bytes()).unwrap();
    let (first, rest) = text.split_once("TO CHECK. ").unwrap();
    let (check, other) = rest.split_once("Answered without").unwrap();
    let count = |part: &str| part.matches("  200  GET").count();
    assert_eq!(
        (count(first), count(check), count(other)),
        (1, 2, 1),
        "{text}"
    );
    assert!(first.contains("TO CHECK FIRST") && first.contains("fields: email"));
    assert!(check.contains("it changed since") && !text.contains('\u{1b}'));
}

#[test]
fn a_run_shows_its_answers_when_they_cannot_be_compared() {
    let dir = Dir::new("compare", plan());
    let mut run = dir.run();
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(
        text.contains("read every answer") && text.contains("TO CHECK. "),
        "{text}"
    );
    let asked = std::fs::read_to_string(dir.0.join("capture.compared")).unwrap();
    assert!(asked.contains("--scope app.example.com --scope *.example.net -- "));

    let doc = json!({ "items": [{ "id": "T-1", "result": "other_data", "fields": [] }] });
    std::fs::write(dir.0.join("capture.answers"), doc.to_string()).unwrap();
    run.out = dir.0.join("out2");
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(
        !text.contains("read every answer") && !text.contains("TO CHECK"),
        "{text}"
    );
    assert!(text.contains("Answered without the data that the owner got"));
}

#[test]
fn an_object_that_may_be_a_strangers_needs_a_word() {
    let mut followed = item("T-2", "cross-identity", "anonymous", "GET");
    followed["owner_shown_by"] = json!("write");
    followed["object"] = json!({ "type": "user", "id": "77" });
    let mut old_engine = item("T-3", "cross-identity", "anonymous", "GET");
    old_engine.as_object_mut().unwrap().remove("owner_shown_by");
    let own = item("T-1", "cross-identity", "anonymous", "GET");
    let dir = Dir::new("mine", json!([own, followed, old_engine]));

    let mut run = dir.run();
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(text.contains("Sent 1 of 1 test."), "{text}");
    assert!(text.contains("  2 use an object that may be a stranger's"));
    assert!(text.contains("yours: --mine order/42 --mine user/77\n"));
    let plan = std::fs::read_to_string(dir.0.join("out/plan.json")).unwrap();
    assert!(!plan.contains("T-2") && !plan.contains("T-3"));
    assert!(!dir.sent().unwrap().contains("--owned"));

    run.out = dir.0.join("out2");
    run.mine.insert("user/77".into());
    let text = go(&run, &engine(), &current()).unwrap();
    assert!(text.contains("Sent 2 of 2 tests."), "{text}");
    let sent = std::fs::read_to_string(run.out.join("args")).unwrap();
    assert!(
        sent.contains("--owned\nT-2\n") && !sent.contains("T-1"),
        "{sent}"
    );

    run.out = dir.0.join("out3");
    run.mine.insert("user/78".into());
    let err = go(&run, &engine(), &current()).unwrap_err();
    assert!(
        err.contains("--mine user/78") && !err.contains("77"),
        "{err}"
    );
    assert!(!run.out.exists());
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
