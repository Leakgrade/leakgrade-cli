//! `leakgrade js`: what an app's JavaScript calls, from captures.
//!
//! The engine reads the scripts, on this computer. Nothing here opens a
//! connection.

pub mod args;
mod show;
#[cfg(all(test, unix))]
mod tests;

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::run::engine::Engine;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Js {
    pub captures: Vec<PathBuf>,
    /// Read only scripts from these. All hosts when empty.
    pub hosts: Vec<String>,
    /// A file that `leakgrade scope` wrote: its allowed hosts are added.
    pub scope: Option<PathBuf>,
    pub json: bool,
}

/// Returns what to print. `env` looks up an environment variable.
pub fn run(js: &Js, env: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let mut hosts = js.hosts.clone();
    if let Some(file) = &js.scope {
        hosts.extend(allowed(file)?);
    }
    let found = Engine::from_env(env).scripts(&js.captures, &hosts)?;
    if js.json {
        return Ok(format!("{found:#}\n"));
    }
    show::text(&found).ok_or_else(|| "The engine's answer could not be read.".into())
}

/// The hosts that a scope file allows. A file without any would mean "all
/// hosts" to the engine, so that is an error.
fn allowed(file: &Path) -> Result<Vec<String>, String> {
    let text = std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))?;
    let hosts = serde_json::from_slice::<Value>(&text)
        .ok()
        .and_then(|doc| {
            let list = doc["scope"]["allow_hosts"].as_array()?.iter();
            list.map(|h| h.as_str().map(String::from))
                .collect::<Option<Vec<_>>>()
        })
        .filter(|hosts| !hosts.is_empty());
    hosts.ok_or_else(|| {
        format!(
            "{}: not a scope file with allowed hosts. Make one with leakgrade scope.",
            file.display()
        )
    })
}
