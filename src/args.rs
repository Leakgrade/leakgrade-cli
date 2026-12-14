//! Command-line arguments, parsed by hand: the tool has one command.

use std::path::PathBuf;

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
    Help,
    Version,
}

pub const USAGE: &str = "\
Send captures of your signed-in app to Leakgrade.

Usage:
  leakgrade upload <capture.har> [<second-account.har>] --app <host> [options]

Options:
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

Exit codes: 0 done, 1 --fail-on matched, 2 error.
";

pub fn parse(args: &[String]) -> Result<Command, String> {
    let mut it = args.iter();
    match it.next().map(String::as_str) {
        None | Some("help" | "-h" | "--help") => return Ok(Command::Help),
        Some("version" | "-V" | "--version") => return Ok(Command::Version),
        Some("upload") => {}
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
    fn help_and_version() {
        assert_eq!(p("").unwrap(), Command::Help);
        assert_eq!(p("--version").unwrap(), Command::Version);
    }
}
