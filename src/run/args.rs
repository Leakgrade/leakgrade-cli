//! The arguments of `leakgrade run`.

use std::path::PathBuf;

use super::owner::mine;
use super::{From, Run};
use crate::args::{deny, program, rate};
use crate::scope::Request;

const LAB_RATE: u32 = 10;

/// `now`, in seconds since 1970, also names the directory of the run when the
/// user does not.
pub fn parse(args: &[String], now: u64) -> Result<Run, String> {
    let mut words: Vec<&String> = Vec::new();
    let mut run = Run {
        from: From::Lab {
            url: String::new(),
            host: String::new(),
            rate: LAB_RATE,
            deny: Vec::new(),
        },
        captures: Vec::new(),
        headers: Vec::new(),
        user_agent: None,
        credentials: None,
        no_logins: false,
        mine: Default::default(),
        proxy: None,
        proxy_ca: None,
        out: PathBuf::from(format!("leakgrade-run-{now}")),
        dry_run: false,
        now,
    };
    let (mut given_rate, mut denied, mut exclusions_read) = (None, Vec::new(), false);
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--automated" => given_rate = Some(rate(value()?)?),
            "--deny" => denied.push(deny(value()?)?),
            "--exclusions-read" => exclusions_read = true,
            "--header" => run.headers.push(value()?.clone()),
            "--user-agent" => run.user_agent = Some(value()?.clone()),
            "--credentials" => run.credentials = Some(value()?.into()),
            "--no-logins" => run.no_logins = true,
            "--mine" => {
                run.mine.insert(mine(value()?)?);
            }
            "--proxy" => {
                run.proxy = Some(
                    value()?
                        .parse()
                        .ok()
                        .filter(|a: &std::net::SocketAddr| a.ip().is_loopback())
                        .ok_or(
                            "--proxy is your own proxy on this computer, such as 127.0.0.1:8080",
                        )?,
                )
            }
            "--proxy-ca" => run.proxy_ca = Some(value()?.into()),
            "--out" => run.out = value()?.into(),
            "--dry-run" => run.dry_run = true,
            flag if flag.starts_with('-') => return Err(format!("Unknown option: {flag}")),
            _ => words.push(arg),
        }
    }
    let [place, name, captures @ ..] = &words[..] else {
        return Err(
            "Give a platform, a program and a capture: run intigriti <program> <capture>".into(),
        );
    };
    if captures.is_empty() {
        return Err("Give at least one capture file.".into());
    }
    run.captures = captures.iter().map(PathBuf::from).collect();
    run.from = if place.as_str() == "lab" {
        let (url, host) = lab(name)?;
        From::Lab {
            url,
            host,
            rate: given_rate.unwrap_or(LAB_RATE),
            deny: denied,
        }
    } else {
        let (source, handle) = program(place, name)?;
        if given_rate.is_none() {
            return Err("--automated is required: the most requests a second that the program's rules allow a tool.".into());
        }
        From::Program(Request {
            source,
            handle,
            out: PathBuf::new(),
            rate: given_rate,
            deny: denied,
            exclusions_read,
        })
    };
    Ok(run)
}

/// An app on this computer, as its address and its host.
fn lab(url: &str) -> Result<(String, String), String> {
    let address = url.trim_end_matches('/');
    let authority = address
        .strip_prefix("http://")
        .or_else(|| address.strip_prefix("https://"));
    let (host, port) = authority
        .map(|a| a.split_once(':').unwrap_or((a, "80")))
        .unwrap_or_default();
    if !matches!(host, "localhost" | "127.0.0.1") || port.parse::<u16>().is_err() {
        return Err(
            "A lab is an app on this computer, such as http://localhost:3000. Anything else needs a program."
                .into(),
        );
    }
    Ok((address.to_string(), host.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Run, String> {
        parse(
            &s.split_whitespace().map(String::from).collect::<Vec<_>>(),
            7,
        )
    }

    #[test]
    fn a_program_and_a_lab() {
        let run = p("intigriti acme a.har b.har --automated 2 --proxy 127.0.0.1:8080").unwrap();
        assert_eq!(run.captures.len(), 2);
        assert_eq!(run.out, PathBuf::from("leakgrade-run-7"));
        assert!(run.proxy.is_some());
        let From::Program(request) = run.from else {
            panic!()
        };
        assert_eq!((request.handle.as_str(), request.rate), ("acme", Some(2)));

        let run = p("lab http://localhost:3000/ a.har").unwrap();
        let From::Lab { url, host, .. } = run.from else {
            panic!()
        };
        assert_eq!(
            (url.as_str(), host.as_str()),
            ("http://localhost:3000", "localhost")
        );
    }

    #[test]
    fn refusals() {
        for bad in [
            "",
            "intigriti acme",
            "intigriti acme --automated 2",
            "intigriti acme a.har",
            "intigriti acme a.har --automated 0",
            "bugcrowd acme a.har --automated 2",
            "intigriti acme a.har --automated 2 --proxy 192.0.2.1:8080",
            "intigriti acme a.har --automated 2 --approve-writes",
            "intigriti acme a.har --automated 2 -x",
            "intigriti acme a.har --automated 2 --mine 42",
            "lab http://app.example.com a.har",
            "lab http://localhost.example.com a.har",
            "lab http://localhost:3000@app.example.com a.har",
            "lab http://localhost:3000/x a.har",
            "lab localhost:3000 a.har",
        ] {
            assert!(p(bad).is_err(), "{bad}");
        }
    }
}
