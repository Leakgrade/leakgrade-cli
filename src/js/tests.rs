//! `leakgrade js` with a stand-in for the engine, which prints the "capture".

use serde_json::json;

use super::*;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str, answer: &Value) -> Dir {
        let dir = std::env::temp_dir().join(format!("lg-js-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("capture"), answer.to_string()).unwrap();
        Dir(dir)
    }

    fn js(&self) -> Js {
        Js {
            captures: vec![self.0.join("capture")],
            hosts: Vec::new(),
            scope: None,
            json: false,
        }
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env(name: &str) -> Option<String> {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/run/stand-in");
    (name == "LEAKGRADE_ENGINE").then(|| dir.to_string())
}

fn answer() -> Value {
    let call = |method: Value, host: Value, path: &str, confidence: &str| {
        json!({
            "method": method, "host": host, "path": path, "query": ["page", "q"],
            "body_keys": ["name"], "confidence": confidence, "scripts": ["https://app.example.com/a.js"],
        })
    };
    json!({
        "scripts": ["https://app.example.com/a.js", "https://app.example.com/b.js"],
        "calls": [
            call(json!("DELETE"), json!("app.example.com"), "/api/orders/{}", "exact"),
            call(Value::Null, json!("{}"), "/api/x", "likely"),
            call(Value::Null, Value::Null, "/api/named\u{1b}[2J", "string"),
        ],
        "more": 3,
        "supabase": { "projects": [], "tables": ["orders"], "functions": [], "buckets": [], "edge_functions": ["pay"] },
        "secrets": [{ "title": "Key exposed", "severity": "high", "value": "sk_l****", "script": "https://app.example.com/a.js" }],
        "unread": [{ "script": "https://app.example.com/c.js", "status": "no_body" }],
        "other_hosts": { "tracker.example.net": 1 },
    })
}

#[test]
fn the_answer_as_text() {
    let dir = Dir::new("text", &answer());
    let text = run(&dir.js(), env).unwrap();
    for part in [
        "Read 2 scripts.\n",
        "\napp.example.com\n  DELETE  /api/orders/{}  ?page&q  body: name\n",
        "\nOn a host that the script does not tell\n  ?       /api/x",
        "no call seen\n  /api/named [2J",
        "  tables: orders\n  edge functions: pay\n",
        "  high  Key exposed  sk_l****  in https://app.example.com/a.js\n",
        "c.js  not in the capture. Turn off the browser's cache",
        "  tracker.example.net  1 script\n",
        "3 more calls",
    ] {
        assert!(text.contains(part), "{part}\n{text}");
    }
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn as_json_it_is_the_engines_answer() {
    let dir = Dir::new("json", &answer());
    let mut js = dir.js();
    js.json = true;
    let text = run(&js, env).unwrap();
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap(), answer());
    assert!(!text.contains('\u{1b}'));
}

#[test]
fn the_hosts_of_a_scope_file_are_asked_for() {
    let dir = Dir::new("scope", &answer());
    let file = dir.0.join("scope.json");
    let mut js = dir.js();
    js.hosts = vec!["cdn.example.net".into()];
    js.scope = Some(file.clone());
    std::fs::write(&file, r#"{"scope": {"allow_hosts": ["*.example.com"]}}"#).unwrap();
    run(&js, env).unwrap();
    let asked = std::fs::read_to_string(dir.0.join("capture.args")).unwrap();
    assert!(
        asked.starts_with("capture-js --host cdn.example.net --host *.example.com "),
        "{asked}"
    );
    for bad in [
        r#"{"scope": {"allow_hosts": []}}"#,
        r#"{"scope": {"allow_hosts": [1]}}"#,
        "{}",
        "no",
    ] {
        std::fs::write(&file, bad).unwrap();
        assert!(run(&js, env).unwrap_err().contains("not a scope file"));
    }
}

#[test]
fn problems_are_named() {
    let dir = Dir::new("bad", &json!({ "scripts": [] }));
    assert!(run(&dir.js(), env)
        .unwrap_err()
        .contains("could not be read"));
    let none = |_: &str| Some("/nonexistent".to_string());
    assert!(run(&dir.js(), none)
        .unwrap_err()
        .contains("LEAKGRADE_ENGINE"));

    let parse = |s: &str| args::parse(&s.split(' ').map(String::from).collect::<Vec<_>>());
    let js = parse("a.har b.xml --host *.example.com --scope s.json --json").unwrap();
    assert_eq!((js.captures.len(), js.hosts.len(), js.json), (2, 1, true));
    for bad in [
        "--json",
        "a.har --host",
        "a.har --host https://app.example.com",
        "a.har --all",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
}
