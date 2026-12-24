//! A program on HackerOne (api.hackerone.com/hacker-resources).

use serde_json::Value;

use super::platform::Platform;
use super::{Asset, Kind, Program};

pub const BASE: &str = "https://api.hackerone.com/v1";
const PAGE_SIZE: usize = 100;
const MAX_PAGES: usize = 30;

pub fn read(platform: &Platform, handle: &str) -> Result<Program, String> {
    let program = platform.get(&format!("/hackers/programs/{handle}"))?;
    let attributes = attributes_of(&program).ok_or_else(|| platform.unreadable())?;
    match attributes["submission_state"].as_str() {
        Some("open") => {}
        Some(_) => return Err("The program is not open for reports.".into()),
        None => return Err(platform.unreadable()),
    }
    let mut assets = Vec::new();
    for page in 1.. {
        if page > MAX_PAGES {
            return Err("The program lists more assets than this command reads.".into());
        }
        // The next page is asked by number: a link in an answer is not
        // followed, so the token only goes to HackerOne.
        let answer = platform.get(&format!(
            "/hackers/programs/{handle}/structured_scopes?page%5Bnumber%5D={page}&page%5Bsize%5D={PAGE_SIZE}"
        ))?;
        let rows = answer["data"]
            .as_array()
            .ok_or_else(|| platform.unreadable())?;
        for row in rows {
            assets.push(asset(&row["attributes"]).ok_or_else(|| platform.unreadable())?);
        }
        if answer["links"]["next"].is_null() || rows.is_empty() {
            break;
        }
    }
    Ok(Program {
        name: format!("hackerone:{handle}"),
        page: format!("https://hackerone.com/{handle}"),
        assets,
        rules: vec!["HackerOne gives testing rules only in the text of the policy.".into()],
        user_agent: None,
        header: None,
        max_rate: None,
    })
}

/// The attributes, with or without a `data` around the object.
fn attributes_of(program: &Value) -> Option<&Value> {
    [&program["data"]["attributes"], &program["attributes"]]
        .into_iter()
        .find(|a| a.is_object())
}

fn asset(attributes: &Value) -> Option<Asset> {
    Some(Asset {
        name: attributes["asset_identifier"].as_str()?.to_string(),
        kind: match attributes["asset_type"].as_str()? {
            "URL" | "WILDCARD" | "IP_ADDRESS" | "CIDR" | "API" => Kind::Host,
            _ => Kind::Other,
        },
        in_scope: attributes["eligible_for_submission"].as_bool()?,
    })
}
