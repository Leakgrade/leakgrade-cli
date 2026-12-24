//! The engine programs, run as separate processes. Only the sender opens a
//! connection, and it checks every request against the scope file first.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use super::Run;

const PLANNER: &str = "keelscan";
const SENDER: &str = "keelscan-active";
const READER: &str = "keelscan-engine";
/// Never passed on to the engine.
const SECRETS: [&str; 4] = [
    "HACKERONE_USER",
    "HACKERONE_TOKEN",
    "INTIGRITI_TOKEN",
    "LEAKGRADE_TOKEN",
];

pub struct Engine {
    /// Where the programs are. None: on PATH.
    dir: Option<PathBuf>,
}

impl Engine {
    pub fn from_env(env: impl Fn(&str) -> Option<String>) -> Engine {
        Engine {
            dir: env("LEAKGRADE_ENGINE")
                .filter(|d| !d.trim().is_empty())
                .map(PathBuf::from),
        }
    }

    fn command(&self, program: &str) -> Command {
        let mut command = match &self.dir {
            Some(dir) => Command::new(dir.join(program)),
            None => Command::new(program),
        };
        for name in SECRETS {
            command.env_remove(name);
        }
        command.stdin(Stdio::null());
        command
    }

    /// The test plan for the captures, for `hosts` only.
    pub fn plan(&self, captures: &[PathBuf], hosts: &[String]) -> Result<Value, String> {
        let mut command = self.command(PLANNER);
        command.args(["plan", "--format", "json", "--silent"]);
        for host in hosts {
            command.args(["--scope", host]);
        }
        command.arg("--").args(captures);
        let out = finished(PLANNER, command.stderr(Stdio::inherit()).output())?;
        serde_json::from_slice(&out.stdout)
            .map_err(|_| "The engine's test plan could not be read. Nothing was sent.".into())
    }

    /// Which answers of the run hold what the captures show only to the owner.
    /// None when the engine cannot tell. Opens no connection.
    pub fn answers(&self, run: &Run, hosts: &[String]) -> Option<Value> {
        let mut command = self.command(PLANNER);
        command.args(["answers", "--silent"]);
        for (option, file) in [("--plan", "plan.json"), ("--evidence", "evidence.har")] {
            command.arg(option).arg(run.out.join(file));
        }
        for host in hosts {
            command.args(["--scope", host]);
        }
        command.arg("--").args(&run.captures);
        let out = command.stderr(Stdio::null()).output().ok()?;
        serde_json::from_slice(&out.stdout).ok()
    }

    /// What the scripts in the captures call, for scripts from `hosts`, or from
    /// every host when there are none. Opens no connection.
    pub fn scripts(&self, captures: &[PathBuf], hosts: &[String]) -> Result<Value, String> {
        let mut command = self.command(READER);
        command.arg("capture-js");
        for host in hosts {
            command.args(["--host", host]);
        }
        command.args(captures);
        let out = finished(READER, command.stderr(Stdio::inherit()).output())?;
        serde_json::from_slice(&out.stdout)
            .map_err(|_| "The engine's answer could not be read.".into())
    }

    /// Which logins the captures hold: names and hosts, without a value. Opens no
    /// connection.
    pub fn logins(&self, captures: &[PathBuf]) -> Result<Value, String> {
        let mut command = self.command(SENDER);
        command.arg("logins").args(captures);
        let out = finished(SENDER, command.stderr(Stdio::inherit()).output())?;
        serde_json::from_slice(&out.stdout)
            .map_err(|_| "The engine's list of logins could not be read. Nothing was sent.".into())
    }

    /// Sends the plan in the run's directory. The user said that the objects of
    /// the tests in `owned` are theirs.
    pub fn replay(&self, run: &Run, targets: &[String], owned: &[&str]) -> Result<(), String> {
        let mut command = self.command(SENDER);
        command.arg("replay");
        for (option, file) in [
            ("--plan", "plan.json"),
            ("--policy", "scope.json"),
            ("--audit", "audit.jsonl"),
            ("--evidence", "evidence.har"),
        ] {
            command.arg(option).arg(run.out.join(file));
        }
        for target in targets {
            command.args(["--target", target]);
        }
        for test in owned {
            command.args(["--owned", test]);
        }
        for header in &run.headers {
            command.args(["--header", header]);
        }
        if let Some(value) = &run.user_agent {
            command.args(["--user-agent", value]);
        }
        if !run.no_logins {
            for capture in &run.captures {
                command.arg("--logins-from").arg(capture);
            }
        }
        if let Some(file) = &run.credentials {
            command.arg("--credentials").arg(file);
        }
        if let Some(proxy) = &run.proxy {
            command.args(["--upstream", &proxy.to_string()]);
        }
        if let Some(file) = &run.proxy_ca {
            command.arg("--ca-cert").arg(file);
        }
        // Its messages, such as why a request failed, are for the user.
        finished(SENDER, command.stderr(Stdio::inherit()).output())?;
        Ok(())
    }
}

fn finished(program: &str, result: std::io::Result<Output>) -> Result<Output, String> {
    match result {
        Ok(out) if out.status.success() => Ok(out),
        Ok(_) => Err(format!("{program} stopped with an error.")),
        Err(e) if e.kind() == ErrorKind::NotFound => Err(format!(
            "The program {program} was not found. Set LEAKGRADE_ENGINE to the directory that holds it."
        )),
        Err(e) => Err(format!("{program}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_engine_never_gets_a_token() {
        let command = Engine { dir: None }.command(SENDER);
        let removed: Vec<_> = command.get_envs().filter(|(_, v)| v.is_none()).collect();
        assert_eq!(removed.len(), SECRETS.len());
    }
}
