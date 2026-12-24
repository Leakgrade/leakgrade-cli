//! Both platforms against a local server, with invented programs. The shapes
//! are those of the platforms' own references (read 2026-12-24).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

use serde_json::{json, Value};

use super::*;

impl Program {
    pub fn for_test(assets: Vec<Asset>) -> Program {
        Program {
            name: "hackerone:acme".into(),
            page: "https://hackerone.com/acme".into(),
            assets,
            rules: vec![],
            user_agent: None,
            header: None,
            max_rate: None,
        }
    }
}

type Asked = Arc<Mutex<Vec<String>>>;

/// Serves `answers[path]` and records the path and Authorization of each
/// request. Any other path is a 404.
fn server(answers: Vec<(&str, u16, Value)>) -> (String, Asked) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let answers: BTreeMap<String, (u16, String)> = answers
        .into_iter()
        .map(|(p, s, v)| (p.to_string(), (s, v.to_string())))
        .collect();
    let asked = Asked::default();
    let seen = asked.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut head = Vec::new();
            for line in BufReader::new(stream.try_clone().unwrap()).lines() {
                let line = line.unwrap();
                if line.is_empty() {
                    break;
                }
                head.push(line);
            }
            let path = head[0].split(' ').nth(1).unwrap().to_string();
            let auth = head
                .iter()
                .find(|l| l.to_ascii_lowercase().starts_with("authorization:"));
            seen.lock()
                .unwrap()
                .push(format!("{path} {}", auth.unwrap()));
            let (status, body) = answers.get(&path).cloned().unwrap_or((404, "{}".into()));
            write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        }
    });
    (base, asked)
}

struct Run {
    result: Result<String, String>,
    file: Option<Value>,
    asked: Vec<String>,
}

fn run_with(source: Source, rate: Option<u32>, answers: Vec<(&str, u16, Value)>) -> Run {
    run_after_reading(source, rate, answers, false)
}

fn run_after_reading(
    source: Source,
    rate: Option<u32>,
    answers: Vec<(&str, u16, Value)>,
    exclusions_read: bool,
) -> Run {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out = std::env::temp_dir().join(format!("lg-scope-{}-{n}.json", std::process::id()));
    let (base, asked) = server(answers);
    let request = Request {
        source,
        handle: "acme".into(),
        out: out.clone(),
        rate,
        deny: vec!["/added/".into()],
        exclusions_read,
    };
    let result = save(
        &request,
        &Platform::new("Test", &base, "Bearer s3cret".into()),
    );
    let file = std::fs::read_to_string(&out)
        .ok()
        .map(|t| serde_json::from_str(&t).unwrap());
    let _ = std::fs::remove_file(&out);
    let asked = asked.lock().unwrap().clone();
    Run {
        result,
        file,
        asked,
    }
}

fn h1_program(state: Value) -> Value {
    json!({"data": {"type": "program", "attributes": {"handle": "acme", "submission_state": state}}})
}

fn h1_row(kind: &str, name: &str, eligible: Value) -> Value {
    json!({"attributes": {"asset_type": kind, "asset_identifier": name, "eligible_for_submission": eligible}})
}

const PAGE_1: &str =
    "/hackers/programs/acme/structured_scopes?page%5Bnumber%5D=1&page%5Bsize%5D=100";
const PAGE_2: &str =
    "/hackers/programs/acme/structured_scopes?page%5Bnumber%5D=2&page%5Bsize%5D=100";

#[test]
fn hackerone_reads_every_page_and_follows_no_link() {
    let run = run_with(
        Source::HackerOne,
        None,
        vec![
            ("/hackers/programs/acme", 200, h1_program(json!("open"))),
            (
                PAGE_1,
                200,
                json!({"data": [h1_row("WILDCARD", "*.example.com", json!(true)),
                                h1_row("GOOGLE_PLAY_APP_ID", "com.example.app", json!(true))],
                       "links": {"next": "http://elsewhere.test/steal"}}),
            ),
            (
                PAGE_2,
                200,
                json!({"data": [h1_row("URL", "https://admin.example.com", json!(false))], "links": {}}),
            ),
        ],
    );
    let text = run.result.unwrap();
    assert!(text.contains("1 allowed, 2 denied. Automated testing is off."));
    assert!(text.contains("com.example.app: not a host"));
    let file = run.file.unwrap();
    assert_eq!(file["scope"]["allow_hosts"], json!(["*.example.com"]));
    assert_eq!(
        file["scope"]["deny"],
        json!(["/added/", "admin.example.com"])
    );
    assert_eq!(run.asked.len(), 3);
    assert!(run.asked.iter().all(|a| a.ends_with("Bearer s3cret")));
}

#[test]
fn hackerone_refuses_what_is_not_clearly_open_and_readable() {
    let scopes = |row: Value| (PAGE_1, 200, json!({"data": [row], "links": {}}));
    let good = h1_row("URL", "a.example.com", json!(true));
    for (state, row, want) in [
        (json!("paused"), good.clone(), "not open"),
        (Value::Null, good.clone(), "could not be read"),
        (
            json!("open"),
            h1_row("URL", "a.example.com", Value::Null),
            "could not be read",
        ),
        (json!("open"), json!({}), "could not be read"),
    ] {
        let run = run_with(
            Source::HackerOne,
            None,
            vec![
                ("/hackers/programs/acme", 200, h1_program(state)),
                scopes(row),
            ],
        );
        assert!(run.result.unwrap_err().contains(want));
        assert!(run.file.is_none());
    }
}

#[test]
fn an_error_names_neither_the_token_nor_the_answer() {
    for (status, want) in [
        (401, "refused the token"),
        (403, "does not show"),
        (404, "does not show"),
        (429, "too many"),
        (500, "answered 500"),
        (302, "answered 302"),
    ] {
        let answer = json!({"detail": "private program Acme"});
        let run = run_with(
            Source::HackerOne,
            None,
            vec![("/hackers/programs/acme", status, answer)],
        );
        let error = run.result.unwrap_err();
        assert!(error.contains(want), "{error}");
        assert!(!error.contains("Acme") && !error.contains("s3cret"));
    }
}

const ID: &str = "0b7c1d1e-0000-4000-8000-000000000001";

fn inti(
    status: &str,
    tooling: Value,
    domains: Vec<(&str, &str, &str)>,
) -> Vec<(&'static str, u16, Value)> {
    let content: Vec<Value> = domains
        .into_iter()
        .map(|(kind, tier, name)| json!({"type": {"id": 1, "value": kind}, "tier": {"id": 1, "value": tier}, "endpoint": name}))
        .collect();
    vec![
        (
            "/v1/programs?limit=500&offset=0",
            200,
            json!({"maxCount": 2, "records": [{"id": "ff", "handle": "other"}, {"id": ID, "handle": "Acme"}]}),
        ),
        (
            "/v1/programs/0b7c1d1e-0000-4000-8000-000000000001",
            200,
            json!({"status": {"id": 3, "value": status}, "domains": {"content": content},
                   "rulesOfEngagement": {"content": {"testingRequirements": {
                       "automatedTooling": tooling, "userAgent": null, "requestHeader": "X-Researcher: {name}\u{1b}[2J"}}}}),
        ),
    ]
}

#[test]
fn intigriti_reads_the_scope_and_the_rules() {
    let domains = vec![
        ("Wildcard", "Tier 2", "*.example.com"),
        ("Url", "No Bounty", "www.example.org"),
        ("Url", "Out Of Scope", "pay.example.com"),
        ("iOS", "Tier 1", "123456"),
    ];
    let run = run_with(Source::Intigriti, Some(5), inti("Open", json!(5), domains));
    let text = run.result.unwrap();
    assert!(text.contains("Automated tools: 5 requests a second at most."));
    assert!(text.contains("Required header: X-Researcher: {name}"));
    assert!(!text.contains('\u{1b}'));
    let file = run.file.unwrap();
    assert_eq!(file["mode"], "replay");
    assert_eq!(
        file["scope"],
        json!({"allow_hosts": ["*.example.com", "www.example.org"], "deny": ["/added/", "pay.example.com"]})
    );
}

#[test]
fn intigriti_refusals_write_nothing() {
    let host = || vec![("Url", "Tier 1", "a.example.com")];
    let odd = vec![
        ("Url", "Tier 1", "*.example.com"),
        ("Url", "Out of scope", "dev*.example.com"),
    ];
    for (rate, answers, want) in [
        (None, inti("Suspended", json!(5), host()), "not open"),
        (
            None,
            inti("Open", json!(5), vec![("Url", "Tier X", "a.example.com")]),
            "does not know",
        ),
        (
            Some(6),
            inti("Open", json!(5), host()),
            "5 requests a second",
        ),
        (Some(1), inti("Open", json!(0), host()), "does not allow"),
        (
            Some(1),
            inti("Open", Value::Null, odd.clone()),
            "dev*.example.com",
        ),
        (
            None,
            vec![(
                "/v1/programs?limit=500&offset=0",
                200,
                json!({"records": []}),
            )],
            "no program",
        ),
    ] {
        let run = run_with(Source::Intigriti, rate, answers);
        let error = run.result.unwrap_err();
        assert!(error.contains(want), "{error}");
        assert!(run.file.is_none());
    }
    // An exclusion in words stops automated testing too, until it is read.
    let words = || {
        let domains = vec![
            ("Url", "Tier 1", "a.example.com"),
            ("Other", "Out of scope", "our pages (/x/, /y/)"),
        ];
        inti("Open", json!(5), domains)
    };
    let error = run_with(Source::Intigriti, Some(2), words())
        .result
        .unwrap_err();
    assert!(error.contains("our pages (/x/, /y/)"), "{error}");
    let run = run_after_reading(Source::Intigriti, Some(2), words(), true);
    assert!(run.result.unwrap().contains("our pages (/x/, /y/)"));
    assert_eq!(run.file.unwrap()["mode"], "replay");
    // Without automated testing the same program gives a file and a warning.
    let run = run_with(Source::Intigriti, None, inti("Open", Value::Null, odd));
    assert!(run.result.unwrap().contains("OUT OF SCOPE"));
    assert_eq!(run.file.unwrap()["mode"], "manual-only");
}

#[test]
fn paths_in_a_sentence_are_suggested_and_safe_to_paste() {
    let text = "pages (/hs-fs/, landing/, /datasheet, /video/...) and/or CTF / $(id)/ /a;rm/ /`id`/ /../x/";
    assert_eq!(
        suggested(&[text.into()]),
        "--deny /a --deny /datasheet --deny /hs-fs/ --deny /landing/ --deny /rm/ --deny /video/ "
    );
    assert_eq!(suggested(&["any challenge".into()]), "");
}

#[test]
fn a_missing_token_is_named_and_nothing_is_asked() {
    let request = Request {
        source: Source::HackerOne,
        handle: "acme".into(),
        out: "unused.json".into(),
        rate: None,
        deny: vec![],
        exclusions_read: false,
    };
    let env = |name: &str| (name == "HACKERONE_USER").then(|| "me".to_string());
    assert!(run(&request, env).unwrap_err().contains("HACKERONE_TOKEN"));
    assert!(!std::path::Path::new("unused.json").exists());
}

#[test]
fn base64_of_every_length() {
    for (text, want) in [
        ("", ""),
        ("a", "YQ=="),
        ("ab", "YWI="),
        ("abc", "YWJj"),
        ("a:b?", "YTpiPw=="),
    ] {
        assert_eq!(base64(text.as_bytes()), want);
    }
}
