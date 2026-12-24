//! A program on Intigriti (api.intigriti.com/external/researcher, v1).

use serde_json::Value;

use super::platform::Platform;
use super::{Asset, Kind, Program};

pub const BASE: &str = "https://api.intigriti.com/external/researcher";
const PAGE_SIZE: usize = 500;
const MAX_PAGES: usize = 20;

pub fn read(platform: &Platform, handle: &str) -> Result<Program, String> {
    let id = find(platform, handle)?;
    let program = platform.get(&format!("/v1/programs/{id}"))?;
    let status = word(&program["status"]).ok_or_else(|| platform.unreadable())?;
    if status != "open" {
        return Err("The program is not open.".into());
    }
    let mut assets = Vec::new();
    for row in program["domains"]["content"]
        .as_array()
        .ok_or_else(|| platform.unreadable())?
    {
        assets.push(asset(row).ok_or_else(|| platform.unreadable())??);
    }
    let asked = &program["rulesOfEngagement"]["content"]["testingRequirements"];
    let max_rate = asked["automatedTooling"].as_u64();
    let mut rules = Vec::new();
    if let Some(n) = max_rate {
        rules.push(format!("Automated tools: {n} requests a second at most."));
    }
    let required = |key: &str| {
        let value = asked[key].as_str().map(str::trim);
        value.filter(|v| !v.is_empty()).map(String::from)
    };
    let (user_agent, header) = (required("userAgent"), required("requestHeader"));
    for (label, value) in [
        ("Required User-Agent", &user_agent),
        ("Required header", &header),
    ] {
        if let Some(value) = value {
            rules.push(format!("{label}: {value}"));
        }
    }
    Ok(Program {
        name: format!("intigriti:{handle}"),
        page: "the program's page on Intigriti".into(),
        assets,
        rules,
        user_agent,
        header,
        max_rate,
    })
}

/// The id of the one program with this handle.
fn find(platform: &Platform, handle: &str) -> Result<String, String> {
    let mut ids = Vec::new();
    for page in 0..MAX_PAGES {
        let answer = platform.get(&format!(
            "/v1/programs?limit={PAGE_SIZE}&offset={}",
            page * PAGE_SIZE
        ))?;
        let rows = answer["records"]
            .as_array()
            .ok_or_else(|| platform.unreadable())?;
        for row in rows {
            if row["handle"]
                .as_str()
                .is_some_and(|h| h.eq_ignore_ascii_case(handle))
            {
                let id = row["id"].as_str().unwrap_or_default();
                if id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
                    return Err(platform.unreadable());
                }
                ids.push(id.to_string());
            }
        }
        if rows.len() < PAGE_SIZE {
            break;
        }
    }
    match ids.len() {
        1 => Ok(ids.remove(0)),
        0 => Err("Intigriti shows your account no program with this handle.".into()),
        _ => Err("Intigriti has more than one program with this handle.".into()),
    }
}

/// The name of an enumeration, in lower case and without spaces.
fn word(value: &Value) -> Option<String> {
    let name = value["value"].as_str()?;
    Some(
        name.chars()
            .filter(char::is_ascii_alphanumeric)
            .collect::<String>()
            .to_ascii_lowercase(),
    )
}

/// None when the row cannot be read; an error for a tier this command does not
/// know, which could mean out of scope.
fn asset(row: &Value) -> Option<Result<Asset, String>> {
    let in_scope =
        match word(&row["tier"])?.as_str() {
            "tier1" | "tier2" | "tier3" | "tier4" | "tier5" | "nobounty" => true,
            "outofscope" => false,
            _ => return Some(Err(
                "The program uses an asset tier this command does not know. Nothing was written."
                    .into(),
            )),
        };
    Some(Ok(Asset {
        name: row["endpoint"].as_str()?.to_string(),
        kind: match word(&row["type"])?.as_str() {
            "url" | "wildcard" | "iprange" => Kind::Host,
            _ => Kind::Other,
        },
        in_scope,
    }))
}
