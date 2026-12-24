//! The engine's answer as text for a terminal. All of it comes from scripts of
//! strangers, so every line goes through `clean`.

use std::collections::BTreeMap;

use serde_json::Value;

use crate::scope::clean;

/// None when a part of the answer is missing.
pub fn text(found: &Value) -> Option<String> {
    let mut out = format!("Read {}.\n", scripts(found["scripts"].as_array()?.len()));
    let mut section = |title: &str, lines: Vec<String>| {
        if !lines.is_empty() {
            out.push_str(&format!("\n{}\n", clean(title)));
            for line in lines {
                out.push_str(&format!("  {}\n", clean(&line)));
            }
        }
    };

    let mut hosts: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    let mut named = Vec::new();
    for call in found["calls"].as_array()? {
        let line = line(call)?;
        if call["confidence"] == "string" {
            named.push(match call["host"].as_str() {
                Some(host) => format!("{host}{line}"),
                None => line,
            });
        } else {
            let method = call["method"].as_str().unwrap_or("?");
            let host = call["host"].as_str().unwrap_or("{}");
            let lines = hosts.entry(host).or_default();
            lines.push(format!("{method:<7} {line}"));
        }
    }
    let unknown = hosts.remove("{}");
    for (host, lines) in hosts {
        section(host, lines);
    }
    section(
        "On a host that the script does not tell",
        unknown.unwrap_or_default(),
    );
    section("Named in a script, and no call seen", named);

    let mut names = Vec::new();
    for (key, title) in [
        ("projects", "projects"),
        ("tables", "tables"),
        ("functions", "functions"),
        ("buckets", "buckets"),
        ("edge_functions", "edge functions"),
    ] {
        let list = list(&found["supabase"][key])?;
        if !list.is_empty() {
            names.push(format!("{title}: {list}"));
        }
    }
    section("Supabase", names);

    let mut secrets = Vec::new();
    for secret in found["secrets"].as_array()? {
        let part = |key: &str| secret[key].as_str();
        secrets.push(format!(
            "{}  {}  {}  in {}",
            part("severity")?,
            part("title")?,
            part("value")?,
            part("script")?
        ));
    }
    section("Secrets to check. Some keys are public by design", secrets);

    let mut unread = Vec::new();
    for script in found["unread"].as_array()? {
        let why = match script["status"].as_str()? {
            "no_body" => "not in the capture. Turn off the browser's cache and capture again",
            "syntax_error" => "not valid JavaScript, or a kind that is not read",
            "too_deep" => "nested too deeply",
            "too_large" => "too large",
            _ => "the reader failed on it",
        };
        unread.push(format!("{}  {why}", script["script"].as_str()?));
    }
    section("Not read", unread);

    let others = found["other_hosts"].as_object()?;
    section(
        "On other hosts, left out. Add one with --host",
        others
            .iter()
            .map(|(host, n)| Some(format!("{host}  {}", scripts(n.as_u64()? as usize))))
            .collect::<Option<Vec<_>>>()?,
    );
    match found["more"].as_u64()? {
        0 => {}
        n => out.push_str(&format!("\n{n} more calls did not fit the list.\n")),
    }
    Some(out)
}

/// `/api/orders/{} ?page,q body: id, name`
fn line(call: &Value) -> Option<String> {
    let mut line = call["path"].as_str()?.to_string();
    let (query, body) = (list(&call["query"])?, list(&call["body_keys"])?);
    if !query.is_empty() {
        line.push_str(&format!("  ?{}", query.replace(", ", "&")));
    }
    if !body.is_empty() {
        line.push_str(&format!("  body: {body}"));
    }
    Some(line)
}

fn list(names: &Value) -> Option<String> {
    let names: Option<Vec<&str>> = names.as_array()?.iter().map(Value::as_str).collect();
    Some(names?.join(", "))
}

fn scripts(n: usize) -> String {
    match n {
        1 => "1 script".into(),
        n => format!("{n} scripts"),
    }
}
