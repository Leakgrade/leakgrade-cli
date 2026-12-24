//! Whose object a test uses. A capture shows it when one of the accounts
//! creates the object. A change is not enough: following a stranger is one too.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::scope::clean;

/// An object that the user says is their own, as `order/42`.
pub fn mine(value: &str) -> Result<String, String> {
    match value.split_once('/') {
        Some((kind, id)) if !kind.is_empty() && !id.is_empty() => Ok(value.to_string()),
        _ => Err("--mine is an object of your own account, such as order/42".into()),
    }
}

/// The object that a planned test sends in its path, when the capture does not
/// show who it belongs to. An engine that does not tell is one of those.
pub fn unknown(item: &Value) -> Option<String> {
    let object = &item["object"];
    let sent = item["route"]["template"].as_str()?.contains('{');
    if !sent || item["owner_shown_by"] == "create" {
        return None;
    }
    let kind = object["type"].as_str().unwrap_or("object");
    Some(format!("{kind}/{}", object["id"].as_str()?))
}

/// What to add to the command for these objects. Their names come from the
/// app, so each is quoted for a shell.
pub fn options(objects: &BTreeSet<String>) -> String {
    let all = objects.iter().map(|o| format!("--mine {}", quoted(o)));
    all.collect::<Vec<_>>().join(" ")
}

fn quoted(object: &str) -> String {
    let object = clean(object);
    let plain = |c: char| c.is_ascii_alphanumeric() || "/_-.".contains(c);
    if object.chars().all(plain) {
        object
    } else {
        format!("'{}'", object.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_from_an_app_cannot_run_a_command() {
        let objects = ["order/42", "a/$(id)", "a/'; id #", "a/\u{1b}[2J`id`"];
        let objects = objects.map(String::from).into();
        assert_eq!(
            options(&objects),
            r"--mine 'a/ [2J`id`' --mine 'a/$(id)' --mine 'a/'\''; id #' --mine order/42"
        );
    }

    #[test]
    fn an_object_has_a_kind_and_an_id() {
        assert!(mine("order/42").is_ok() && mine("file/a/b").is_ok());
        for bad in ["42", "order/", "/42", ""] {
            assert!(mine(bad).is_err(), "{bad}");
        }
    }
}
