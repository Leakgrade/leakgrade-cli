//! `leakgrade scope`: a bug bounty program's scope as a scope file.
//!
//! The token is the researcher's own. It goes to the platform and nowhere
//! else, and no host in the scope gets a request.

mod file;
mod hackerone;
mod hosts;
mod intigriti;
mod platform;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

pub use file::write as write_private;
pub use hosts::denied;
use platform::Platform;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The platform says it is a host, a wildcard or an address.
    Host,
    /// An app, source code, hardware, or anything else.
    Other,
}

#[derive(Debug, Clone)]
pub struct Asset {
    pub name: String,
    pub kind: Kind,
    pub in_scope: bool,
}

#[derive(Debug, Clone)]
pub struct Program {
    pub name: String,
    /// Where its rules can be read.
    pub page: String,
    pub assets: Vec<Asset>,
    pub rules: Vec<String>,
    /// The User-Agent and the header the program requires.
    pub user_agent: Option<String>,
    pub header: Option<String>,
    /// The most requests a second the program allows a tool. 0: none.
    pub max_rate: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    HackerOne,
    Intigriti,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub source: Source,
    pub handle: String,
    pub out: PathBuf,
    /// Requests a second. Only when the user says the rules allow automated
    /// testing.
    pub rate: Option<u32>,
    /// What the user denies on top of the program.
    pub deny: Vec<String>,
    /// The user has dealt with the exclusions the file cannot hold.
    pub exclusions_read: bool,
}

/// A scope as it is now, for one run.
#[derive(Debug)]
pub struct Current {
    pub name: String,
    pub hosts: Vec<String>,
    /// The text of the scope file.
    pub file: String,
    pub user_agent: Option<String>,
    pub header: Option<String>,
}

impl Current {
    fn new(program: Program, scope: &file::Scope, rate: Option<u32>) -> Current {
        Current {
            file: file::text(&program, scope, rate),
            hosts: scope.allow.iter().cloned().collect(),
            name: program.name,
            user_agent: program.user_agent,
            header: program.header,
        }
    }
}

/// Reads the program again, with the same checks as when a file is written.
pub fn current(request: &Request, env: impl Fn(&str) -> Option<String>) -> Result<Current, String> {
    let (program, scope) = read(request, &platform(request, env)?)?;
    Ok(Current::new(program, &scope, request.rate))
}

/// The scope of an app on this computer.
pub fn lab(host: &str, rate: u32, deny: &[String]) -> Current {
    let scope = file::Scope {
        allow: [host.to_string()].into(),
        deny: deny.iter().cloned().collect(),
        ..file::Scope::default()
    };
    let program = Program {
        name: "lab".into(),
        page: String::new(),
        assets: Vec::new(),
        rules: Vec::new(),
        user_agent: None,
        header: None,
        max_rate: None,
    };
    Current::new(program, &scope, Some(rate))
}

/// Reads the program, writes the file and returns what to print. `env` looks
/// up an environment variable.
pub fn run(request: &Request, env: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    save(request, &platform(request, env)?)
}

fn platform(request: &Request, env: impl Fn(&str) -> Option<String>) -> Result<Platform, String> {
    let token = |name: &str| {
        env(name)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
            .ok_or_else(|| format!("Set {name}. It is sent to the platform only."))
    };
    Ok(match request.source {
        Source::HackerOne => {
            let pair = format!("{}:{}", token("HACKERONE_USER")?, token("HACKERONE_TOKEN")?);
            let basic = format!("Basic {}", base64(pair.as_bytes()));
            Platform::new("HackerOne", hackerone::BASE, basic)
        }
        Source::Intigriti => {
            let bearer = format!("Bearer {}", token("INTIGRITI_TOKEN")?);
            Platform::new("Intigriti", intigriti::BASE, bearer)
        }
    })
}

fn read(request: &Request, platform: &Platform) -> Result<(Program, file::Scope), String> {
    let program = match request.source {
        Source::HackerOne => hackerone::read(platform, &request.handle)?,
        Source::Intigriti => intigriti::read(platform, &request.handle)?,
    };
    let scope = file::Scope::from_assets(&program.assets, &request.deny)?;
    if let Some(rate) = request.rate {
        check_automated(&program, &scope, rate, request.exclusions_read)?;
    }
    Ok((program, scope))
}

fn save(request: &Request, platform: &Platform) -> Result<String, String> {
    let (program, scope) = read(request, platform)?;
    file::write(&request.out, &file::text(&program, &scope, request.rate))
        .map_err(|e| format!("{}: {e}", request.out.display()))?;
    Ok(summary(request, &program, &scope))
}

fn check_automated(
    program: &Program,
    scope: &file::Scope,
    rate: u32,
    exclusions_read: bool,
) -> Result<(), String> {
    if let Some(max) = program.max_rate {
        if max == 0 {
            return Err("The program does not allow automated tools.".into());
        }
        if u64::from(rate) > max {
            return Err(format!(
                "The program allows a tool {max} requests a second at most. Use a lower --automated."
            ));
        }
    }
    let left: Vec<String> = [&scope.unsaid[..], &scope.by_hand[..]].concat();
    if !left.is_empty() && !exclusions_read {
        return Err(format!(
            "The program excludes these too, and a scope file cannot hold them. Nothing was written:\n{}Read them, then run the same command again with this added:\n\n  {}--exclusions-read\n\nCheck that every host and path they mean has its own --deny. --exclusions-read says that you did.",
            lines(&left),
            suggested(&left)
        ));
    }
    Ok(())
}

/// A `--deny` for each path in the sentences. Plain characters only: the text
/// is the platform's, and the user pastes this in a shell.
fn suggested(exclusions: &[String]) -> String {
    let mut found = std::collections::BTreeSet::new();
    for word in exclusions
        .iter()
        .flat_map(|e| e.split(|c: char| c.is_whitespace() || ",;()\"'".contains(c)))
    {
        let word = word.trim_end_matches(['.', ':', '*']);
        let plain = |b: u8| b.is_ascii_alphanumeric() || b"/-_.".contains(&b);
        let is_path = word.starts_with('/') || word.ends_with('/');
        if is_path && word.bytes().all(plain) {
            let path = format!("/{}", word.trim_start_matches('/'));
            if hosts::denied(&path).is_ok() {
                found.insert(path);
            }
        }
    }
    found.iter().map(|p| format!("--deny {p} ")).collect()
}

/// One line for each entry. What the platform sent cannot control the terminal.
fn lines(entries: &[String]) -> String {
    entries
        .iter()
        .map(|e| format!("  {}\n", clean(e)))
        .collect()
}

pub fn clean(text: &str) -> String {
    text.chars()
        .map(|c| {
            let turns = matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
            if c.is_control() || turns { ' ' } else { c }
        })
        .collect()
}

fn summary(request: &Request, program: &Program, scope: &file::Scope) -> String {
    let mut out = format!(
        "{} written: {} allowed, {} denied. ",
        request.out.display(),
        scope.allow.len(),
        scope.deny.len()
    );
    out.push_str(&match request.rate {
        Some(rate) => format!("Automated testing: {rate} requests a second at most.\n"),
        None => "Automated testing is off.\n".to_string(),
    });
    for (title, entries) in [
        ("In scope, but not in the file:", &scope.left_out),
        (
            "OUT OF SCOPE, and the file cannot say so. Keep to these yourself:",
            &scope.unsaid,
        ),
        ("Also out of scope:", &scope.by_hand),
        ("Rules:", &program.rules),
    ] {
        if !entries.is_empty() {
            out.push_str(&format!("\n{title}\n{}", lines(entries)));
        }
    }
    out.push_str(&format!(
        "\nThe rules of the program come first. Read them: {}\n",
        program.page
    ));
    out
}

/// Base64, for the one header that needs it.
fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(char::from(ABC[(n >> (18 - 6 * i)) as usize & 63]));
            } else {
                out.push('=');
            }
        }
    }
    out
}
