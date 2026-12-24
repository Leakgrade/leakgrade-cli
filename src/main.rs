//! leakgrade: send captures of your signed-in app to Leakgrade from CI.

mod api;
mod args;
mod js;
mod result;
mod run;
mod scope;

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use args::{Command, Upload};

/// The limit Leakgrade applies to one upload, both files together.
const MAX_BYTES: u64 = 25 * 1024 * 1024;

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match args::parse(&argv) {
        Ok(Command::Help) => {
            print!("{}", args::USAGE);
            ExitCode::SUCCESS
        }
        Ok(Command::Version) => {
            println!("leakgrade {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Ok(Command::Upload(up)) => match upload(&up) {
            Ok(code) => code,
            Err(msg) => {
                eprintln!("leakgrade: {msg}");
                ExitCode::from(2)
            }
        },
        Ok(Command::Scope(request)) => shown(scope::run(&request, |k| std::env::var(k).ok())),
        Ok(Command::Js(js)) => shown(js::run(&js, |k| std::env::var(k).ok())),
        Ok(Command::Run(request)) => shown(run::run(&request, |k| std::env::var(k).ok())),
        Err(msg) => {
            eprintln!("leakgrade: {msg}\n\n{}", args::USAGE);
            ExitCode::from(2)
        }
    }
}

fn shown(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(text) => {
            print!("{text}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("leakgrade: {msg}");
            ExitCode::from(2)
        }
    }
}

/// A capture file, checked before anything is sent: it exists, is not
/// empty and is a HAR (a JSON object with log.entries).
fn read_capture(path: &Path) -> Result<Vec<u8>, String> {
    let name = path.display();
    let bytes = fs::read(path).map_err(|e| format!("{name}: {e}"))?;
    if bytes.is_empty() {
        return Err(format!("{name} is empty."));
    }
    let doc: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| format!("{name} is not a HAR file (not JSON)."))?;
    if !doc["log"]["entries"].is_array() {
        return Err(format!("{name} is not a HAR file (no log.entries)."));
    }
    Ok(bytes)
}

fn upload(up: &Upload) -> Result<ExitCode, String> {
    let token = std::env::var("LEAKGRADE_TOKEN")
        .ok()
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .ok_or("Set LEAKGRADE_TOKEN to an API token from your Leakgrade account page.")?;
    let api = api::Api::new(
        api::base_url(std::env::var("LEAKGRADE_API_URL").ok())?,
        token,
    );

    let parts = up
        .files
        .iter()
        .map(|p| read_capture(p))
        .collect::<Result<Vec<_>, _>>()?;
    let total: u64 = parts.iter().map(|p| p.len() as u64).sum();
    if total > MAX_BYTES {
        return Err(format!(
            "The capture{} {} MB together; the limit is 25 MB. Record a shorter session.",
            if parts.len() == 2 { "s are" } else { " is" },
            total.div_ceil(1024 * 1024)
        ));
    }

    let mut query = format!("app={}", api::encode(&up.app));
    if parts.len() == 2 {
        let (a, b) = up
            .names
            .clone()
            .unwrap_or_else(|| ("Account A".into(), "Account B".into()));
        query.push_str(&format!(
            "&split={}&name_a={}&name_b={}",
            parts[0].len(),
            api::encode(&a),
            api::encode(&b)
        ));
    }
    let body = parts.concat();
    drop(parts);

    let sent = api.upload(&query, &body);
    drop(body);
    // Deleted whatever the upload's outcome: the files hold test sessions.
    if up.delete {
        for f in &up.files {
            if let Err(e) = fs::remove_file(f) {
                eprintln!("leakgrade: could not delete {}: {e}", f.display());
            }
        }
    }
    let (id, report) = sent?;
    println!("Leakgrade: capture sent. Report: {report}");
    github_output(&[("scan-id", &id), ("report", &report)]);
    if !up.wait {
        return Ok(ExitCode::SUCCESS);
    }

    let deadline = Instant::now() + Duration::from_secs(up.timeout_s);
    let scan: result::Scan = loop {
        let json = api.scan(&id)?;
        match json["status"].as_str() {
            Some("done") => {
                break serde_json::from_value(json)
                    .map_err(|_| "Leakgrade's answer about the scan could not be read.")?
            }
            Some("error") => {
                let why = json["error"].as_str().unwrap_or("no detail");
                return Err(format!("The scan failed: {why}. Report: {report}"));
            }
            _ => {}
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "The scan was not done after {} seconds. It goes on: {report}",
                up.timeout_s
            ));
        }
        std::thread::sleep(Duration::from_secs(5));
    };

    print!("{}", scan.text(up.fail_on));
    github_output(&[("grade", &scan.grade)]);
    github_summary(&scan.markdown(up.fail_on));
    Ok(if scan.failing(up.fail_on).is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn append(var: &str, text: &str) {
    let Some(path) = std::env::var_os(var) else {
        return;
    };
    let written = fs::OpenOptions::new()
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()));
    if let Err(e) = written {
        eprintln!("leakgrade: could not write {var}: {e}");
    }
}

/// Step outputs for GitHub Actions. Values are ids, links and a grade
/// letter: none can hold a newline.
fn github_output(pairs: &[(&str, &str)]) {
    let text: String = pairs
        .iter()
        .map(|(k, v)| format!("{k}={}\n", v.replace(['\n', '\r'], "")))
        .collect();
    append("GITHUB_OUTPUT", &text);
}

fn github_summary(markdown: &str) {
    append("GITHUB_STEP_SUMMARY", markdown);
}
