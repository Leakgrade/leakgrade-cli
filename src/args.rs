//! Command-line arguments, parsed by hand.

use std::path::PathBuf;

use crate::js::Js;
use crate::run::Run;
use crate::scope::{Request, Source};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    /// Never fail the build on findings.
    None,
    /// A new finding of any severity.
    New,
    /// A new critical or high finding.
    High,
    /// A new critical finding.
    Critical,
    /// A new "one account reached another account's data" finding.
    CrossAccount,
}

impl FailOn {
    pub fn parse(s: &str) -> Option<FailOn> {
        Some(match s {
            "none" => FailOn::None,
            "new" => FailOn::New,
            "high" => FailOn::High,
            "critical" => FailOn::Critical,
            "cross-account" => FailOn::CrossAccount,
            _ => return None,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upload {
    pub files: Vec<PathBuf>,
    pub app: String,
    pub names: Option<(String, String)>,
    pub wait: bool,
    pub fail_on: FailOn,
    pub delete: bool,
    pub timeout_s: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Command {
    Upload(Upload),
    Scope(Request),
    Run(Box<Run>),
    Js(Js),
    Help,
    Version,
}

pub const USAGE: &str = "\
Send captures of your signed-in app to Leakgrade.

Usage:
  leakgrade upload <capture.har> [<second-account.har>] --app <host> [options]
  leakgrade scope hackerone|intigriti <program> [options]
  leakgrade run hackerone|intigriti <program> <capture>... [options]
  leakgrade run lab http://localhost:<port> <capture>... [options]
  leakgrade js <capture>... [options]

Options of upload:
  --app <host>          Your app's address, for example app.example.com
  --names <A>,<B>       Names for the two accounts, shown in the report
  --wait                Wait for the scan and print the result
  --fail-on <rule>      With --wait, exit 1 when the scan adds:
                          none (default), new (any finding), high (high or
                          critical), critical, cross-account
  --delete              Delete the capture files after the upload
  --timeout <seconds>   How long --wait waits (default 600)

The API token is read from LEAKGRADE_TOKEN, never from an argument.
Make one on your Leakgrade account page.

Options of scope, which writes a bug bounty program's scope to a file:
  --out <file>          The file to write (default scope.json); it is replaced
  --automated <rate>    Allow automated testing, at most this many requests a
                        second. Only when the program's rules allow it
  --deny <entry>        Deny a host, host/path or /path as well. Can be repeated
  --exclusions-read     With --automated: you read the exclusions that do not
                        fit in the file and denied what they mean

It reads HACKERONE_USER and HACKERONE_TOKEN, or INTIGRITI_TOKEN. They are sent
to that platform only, and nothing is sent to Leakgrade.

Options of run, which reads the scope again and then sends read-only tests made
from your captures (HAR, Burp or Caido) to hosts in scope:
  --automated <rate>    As for scope; required for a program
  --deny, --exclusions-read   As for scope
  --dry-run             Show the tests and send nothing
  --header <line>       Send \"Name: value\" with every request. Can be repeated
  --user-agent <value>  The User-Agent of every request
  --mine <object>       This object, such as order/42, belongs to your own test
                        account. Asked when the capture does not show it
  --no-logins           Do not use the logins that are in the captures
  --credentials <file>  Logins, as {\"<identity>\": {\"Cookie\": \"...\"}}
  --proxy <addr>        Your own proxy, such as Burp on 127.0.0.1:8080
  --proxy-ca <file>     The certificate of that proxy
  --out <dir>           A new directory for the files of the run

Options of js, which lists what an app's JavaScript calls. It reads your
captures (HAR, Burp or Caido) on this computer and sends nothing:
  --host <host>         Read only scripts from this host, such as
                        app.example.com or *.example.com. Can be repeated
  --scope <file>        The same for the hosts in a file that scope wrote
  --json                Print the result as JSON

run and js need the engine programs, on PATH or in the directory LEAKGRADE_ENGINE.

Exit codes: 0 done, 1 --fail-on matched, 2 error.
";

pub fn parse(args: &[String]) -> Result<Command, String> {
    let mut it = args.iter();
    match it.next().map(String::as_str) {
        None | Some("help" | "-h" | "--help") => return Ok(Command::Help),
        Some("version" | "-V" | "--version") => return Ok(Command::Version),
        Some("upload") => {}
        Some("scope") => return scope(it.as_slice()),
        Some("js") => return crate::js::args::parse(it.as_slice()).map(Command::Js),
        Some("run") => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
            let run = crate::run::args::parse(it.as_slice(), now)?;
            return Ok(Command::Run(Box::new(run)));
        }
        Some(other) => return Err(format!("Unknown command: {other}")),
    }
    let mut up = Upload {
        files: Vec::new(),
        app: String::new(),
        names: None,
        wait: false,
        fail_on: FailOn::None,
        delete: false,
        timeout_s: 600,
    };
    while let Some(arg) = it.next() {
        let mut value = |flag: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{flag} needs a value"))
        };
        match arg.as_str() {
            "--app" => up.app = value("--app")?.trim().to_string(),
            "--names" => {
                let v = value("--names")?;
                let (a, b) = v
                    .split_once(',')
                    .ok_or("--names takes two names separated by a comma")?;
                up.names = Some((a.trim().to_string(), b.trim().to_string()));
            }
            "--wait" => up.wait = true,
            "--delete" => up.delete = true,
            "--fail-on" => {
                let v = value("--fail-on")?;
                up.fail_on = FailOn::parse(&v)
                    .ok_or("--fail-on is one of none, new, high, critical, cross-account")?;
            }
            "--timeout" => {
                up.timeout_s = value("--timeout")?
                    .parse()
                    .ok()
                    .filter(|n| (10..=3600).contains(n))
                    .ok_or("--timeout is a number of seconds from 10 to 3600")?;
            }
            "--token" => {
                return Err("Pass the token in LEAKGRADE_TOKEN, not as an argument.".into())
            }
            flag if flag.starts_with("--") => return Err(format!("Unknown option: {flag}")),
            file => up.files.push(PathBuf::from(file)),
        }
    }
    if up.files.is_empty() || up.files.len() > 2 {
        return Err("Give one capture file, or two (one per account).".into());
    }
    if up.app.is_empty() {
        return Err("--app is required: your app's address, for example app.example.com".into());
    }
    if up.names.is_some() && up.files.len() != 2 {
        return Err("--names is for two capture files, one per account.".into());
    }
    if up.fail_on != FailOn::None && !up.wait {
        return Err("--fail-on needs --wait.".into());
    }
    Ok(Command::Upload(up))
}

fn scope(args: &[String]) -> Result<Command, String> {
    let mut words = Vec::new();
    let mut out = PathBuf::from("scope.json");
    let mut given = None;
    let mut denied = Vec::new();
    let mut exclusions_read = false;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--out" => out = it.next().ok_or("--out needs a value")?.into(),
            "--deny" => {
                denied.push(deny(it.next().ok_or("--deny needs a value")?)?);
            }
            "--exclusions-read" => exclusions_read = true,
            "--automated" => {
                given = Some(rate(it.next().map_or("", String::as_str))?);
            }
            flag if flag.starts_with("--") => return Err(format!("Unknown option: {flag}")),
            word => words.push(word),
        }
    }
    let [platform, handle] = words[..] else {
        return Err("Give a platform and a program: scope hackerone <program>".into());
    };
    let (source, handle) = program(platform, handle)?;
    Ok(Command::Scope(Request {
        source,
        handle,
        out,
        rate: given,
        deny: denied,
        exclusions_read,
    }))
}

/// A platform and the handle of a program on it.
pub fn program(platform: &str, handle: &str) -> Result<(Source, String), String> {
    let source = match platform {
        "hackerone" => Source::HackerOne,
        "intigriti" => Source::Intigriti,
        _ => return Err("The platform is hackerone or intigriti.".into()),
    };
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
    if handle.is_empty() || handle.len() > 100 || !handle.bytes().all(plain) {
        return Err("The program is its handle: the last part of its address.".into());
    }
    Ok((source, handle.to_string()))
}

/// The value of `--automated`.
pub fn rate(value: &str) -> Result<u32, String> {
    value
        .parse()
        .ok()
        .filter(|n| (1..=50).contains(n))
        .ok_or_else(|| "--automated is a number of requests a second from 1 to 50".into())
}

/// The value of `--deny`.
pub fn deny(entry: &str) -> Result<String, String> {
    crate::scope::denied(entry).map_err(|why| format!("--deny {entry}: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Command, String> {
        parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>())
    }

    #[test]
    fn two_files_with_names() {
        let Command::Upload(u) =
            p("upload a.har b.har --app x.test --names Alice,Bob --wait --fail-on cross-account")
                .unwrap()
        else {
            panic!()
        };
        assert_eq!(u.files.len(), 2);
        assert_eq!(u.names, Some(("Alice".into(), "Bob".into())));
        assert_eq!(u.fail_on, FailOn::CrossAccount);
    }

    #[test]
    fn refusals() {
        assert!(p("upload --app x.test").is_err());
        assert!(p("upload a b c --app x.test").is_err());
        assert!(p("upload a.har").is_err());
        assert!(p("upload a.har --app x --names A,B").is_err());
        assert!(p("upload a.har --app x --fail-on new").is_err());
        assert!(p("upload a.har --app x --token abc").is_err());
        assert!(p("upload a.har --app x --wait --fail-on sometimes").is_err());
        assert!(p("frobnicate").is_err());
    }

    #[test]
    fn scope_of_a_program() {
        let Command::Scope(r) = p("scope intigriti acme --out a.json --automated 3").unwrap()
        else {
            panic!()
        };
        assert_eq!((r.source, r.handle.as_str()), (Source::Intigriti, "acme"));
        assert_eq!((r.out, r.rate), (PathBuf::from("a.json"), Some(3)));
        let Command::Scope(r) = p("scope intigriti acme --deny /x/ --deny b.test/y").unwrap()
        else {
            panic!()
        };
        assert_eq!(r.deny, ["/x/", "b.test/y"]);
        assert!(!r.exclusions_read);
        let Command::Scope(r) = p("scope hackerone acme").unwrap() else {
            panic!()
        };
        assert_eq!((r.out, r.rate), (PathBuf::from("scope.json"), None));
        for bad in [
            "scope",
            "scope hackerone",
            "scope bugcrowd acme",
            "scope hackerone acme/../me",
            "scope hackerone acme --automated 0",
            "scope hackerone acme --automated",
            "scope hackerone acme --token x",
            "scope hackerone acme --deny",
            "scope hackerone acme --deny /",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn help_and_version() {
        assert_eq!(p("").unwrap(), Command::Help);
        assert_eq!(p("--version").unwrap(), Command::Version);
    }
}
