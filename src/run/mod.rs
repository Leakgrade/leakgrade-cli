//! `leakgrade run`: read-only tests from a capture, inside a program's scope.
//!
//! The scope is read again for every run. Anything that cannot be read stops
//! the run before the first request.

mod answers;
pub mod args;
pub mod engine;
mod logins;
mod owner;
mod plan;
mod report;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use crate::scope::{self, clean, Current};
use engine::Engine;
use logins::Logins;

/// Whose permission the run has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum From {
    Program(scope::Request),
    /// An app on this computer: `http://localhost:3000`.
    Lab {
        url: String,
        host: String,
        rate: u32,
        deny: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    pub from: From,
    pub captures: Vec<PathBuf>,
    pub headers: Vec<String>,
    pub user_agent: Option<String>,
    pub credentials: Option<PathBuf>,
    /// Do not use the logins that are in the captures.
    pub no_logins: bool,
    /// Objects of the user's own accounts, as `order/42`.
    pub mine: BTreeSet<String>,
    pub proxy: Option<SocketAddr>,
    pub proxy_ca: Option<PathBuf>,
    /// The directory for the run's files. It must not exist yet.
    pub out: PathBuf,
    pub dry_run: bool,
    /// In seconds since 1970, to know which logins have ended.
    pub now: u64,
}

/// Does the run and returns what to print. `env` looks up an environment
/// variable.
pub fn run(run: &Run, env: impl Fn(&str) -> Option<String>) -> Result<String, String> {
    let engine = Engine::from_env(&env);
    let current = match &run.from {
        From::Program(request) => scope::current(request, &env)?,
        From::Lab {
            host, rate, deny, ..
        } => scope::lab(host, *rate, deny),
    };
    go(run, &engine, &current)
}

fn go(run: &Run, engine: &Engine, current: &Current) -> Result<String, String> {
    check_required(run, current)?;
    let mut logins = Logins::from_file(run.credentials.as_deref())?;
    if !run.no_logins {
        logins = logins
            .with_captured(&engine.logins(&run.captures)?)
            .ok_or("The engine's list of logins could not be read. Nothing was sent.")?;
    }
    let made = engine.plan(&run.captures, &current.hosts)?;
    let chosen = plan::choose(&made, &logins, &run.mine, run.now)?;
    let mut text = format!("Scope: {}\n", clean(&current.name));
    if chosen.tests.is_empty() {
        text.push_str("\nNothing to send.\n");
        text.push_str(&chosen.left_out());
        return Ok(text);
    }
    if run.dry_run {
        text.push_str(&format!("\n{} to send:\n", report::tests(&chosen.tests)));
        for test in &chosen.tests {
            text.push_str(&format!("  {}\n", test.line()));
        }
        text.push_str(&chosen.left_out());
        text.push_str("\nDry run: nothing was sent.\n");
        return Ok(text);
    }

    make_private_dir(&run.out)?;
    let file = |name: &str| run.out.join(name);
    let save = |name: &str, text: &str| {
        scope::write_private(&file(name), text)
            .map_err(|e| format!("{}: {e}", file(name).display()))
    };
    save("scope.json", &current.file)?;
    save("plan.json", &chosen.file())?;
    let targets = chosen
        .hosts()
        .into_iter()
        .map(|host| {
            let url = match &run.from {
                From::Program(_) => format!("https://{host}"),
                From::Lab { url, .. } => url.clone(),
            };
            format!("{host}={url}")
        })
        .collect::<Vec<_>>();
    engine.replay(run, &targets, &chosen.confirmed())?;

    let evidence = std::fs::read(file("evidence.har"))
        .map_err(|e| format!("{}: {e}", file("evidence.har").display()))?;
    // The requests are sent: a comparison that fails must not hide the answers.
    let compared = engine.answers(run, &current.hosts);
    let answers = compared.as_ref().and_then(answers::Answers::read);
    if answers.is_none() {
        text.push_str(
            "The engine could not compare the answers with your captures, so read every answer.\n",
        );
    }
    let answers = answers.unwrap_or_default();
    text.push_str(&report::results(&chosen.tests, &answers, &evidence)?);
    text.push_str(&chosen.left_out());
    text.push_str(&format!(
        "\nFiles of this run: {}. evidence.har holds what was sent and answered, logins included: do not share it.\n",
        run.out.display()
    ));
    Ok(text)
}

/// A program that names a header or a User-Agent has to get it.
fn check_required(run: &Run, current: &Current) -> Result<(), String> {
    for (asked, given, option) in [
        (&current.header, !run.headers.is_empty(), "--header"),
        (
            &current.user_agent,
            run.user_agent.is_some(),
            "--user-agent",
        ),
    ] {
        if let (Some(asked), false) = (asked, given) {
            return Err(format!(
                "The program requires this: {}\nAdd it with {option}, with your own name filled in. Nothing was sent.",
                clean(asked)
            ));
        }
    }
    Ok(())
}

/// Only the user can open it: it will hold logins and a program's scope.
fn make_private_dir(path: &Path) -> Result<(), String> {
    let mut dir = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => format!(
            "{} exists already. Name a new directory with --out.",
            path.display()
        ),
        _ => format!("{}: {e}", path.display()),
    })
}
