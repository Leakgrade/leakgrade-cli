//! What the answers mean, from the evidence file of a run.

use std::collections::BTreeMap;

use serde_json::Value;

use super::plan::Test;

pub fn tests(tests: &[Test]) -> String {
    match tests.len() {
        1 => "1 test".into(),
        n => format!("{n} tests"),
    }
}

/// The tests by outcome. An answer is never called a vulnerability: only the
/// researcher knows whether the data was private.
pub fn results(tests: &[Test], evidence: &[u8]) -> Result<String, String> {
    let har: Value = serde_json::from_slice(evidence)
        .map_err(|_| "The evidence file could not be read.".to_string())?;
    let answers: BTreeMap<&str, &Value> = har["log"]["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| Some((e["_planItemId"].as_str()?, &e["response"])))
        .collect();
    let (mut check, mut refused, mut ended) = (vec![], vec![], vec![]);
    let (mut other, mut unsent) = (vec![], vec![]);
    for test in tests {
        let Some(answer) = answers.get(test.id.as_str()) else {
            unsent.push(test.line());
            continue;
        };
        let status = answer["status"].as_u64().unwrap_or(0);
        let line = format!("{status}  {}", test.line());
        match status {
            200..=299 => check.push(line),
            401 if test.signed_in() => ended.push(line),
            401 | 403 | 404 => refused.push(line),
            _ => other.push(line),
        }
    }
    let mut out = format!(
        "Sent {} of {}.\n",
        tests.len() - unsent.len(),
        self::tests(tests)
    );
    for (title, lines) in [
        (
            "TO CHECK. The app answered. Is this data that the sender should not see?",
            check,
        ),
        ("Refused by the app:", refused),
        (
            "Not tested: the app did not accept the login. It may have ended, so make a new capture:",
            ended,
        ),
        ("Another answer:", other),
        (
            "No answer: blocked by the scope or failed. The reason is above or in audit.jsonl:",
            unsent,
        ),
    ] {
        if !lines.is_empty() {
            out.push_str(&format!("\n{title}\n"));
            for line in lines {
                out.push_str(&format!("  {line}\n"));
            }
        }
    }
    Ok(out)
}
