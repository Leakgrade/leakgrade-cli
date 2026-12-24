//! One asset of a program, read as a host and, when it names one, a path.

/// Where an asset points.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// A lowercase host name, `*.suffix` or an IPv4 address.
    pub host: String,
    pub path: Option<String>,
    /// The asset names a port, which a scope file cannot hold.
    pub port: bool,
}

/// Reads `https://app.example.com/x/*`, `*.example.com` and the like.
pub fn place(asset: &str) -> Result<Place, &'static str> {
    let text = asset.trim();
    if text.is_empty() || text.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err("not a host");
    }
    let rest = match text.split_once("://") {
        Some((scheme, rest))
            if scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http") =>
        {
            rest
        }
        Some(_) => return Err("not a web address"),
        None => text,
    };
    if rest.contains(['?', '#', '@', '\\']) {
        return Err("more than a host and a path");
    }
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (rest, None),
    };
    let (name, port) = match authority.split_once(':') {
        Some((n, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => (n, true),
        Some(_) => return Err("not a host"),
        None => (authority, false),
    };
    let host = host(name)?;
    if is_ipv4(&host)
        && path.is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()) && !p.is_empty())
    {
        return Err("an address range");
    }
    Ok(Place {
        host,
        path: path.map(self::path).transpose()?.flatten(),
        port,
    })
}

/// A denied entry the user gives: `host`, `host/path` or `/path`.
pub fn denied(entry: &str) -> Result<String, &'static str> {
    if let Some(rest) = entry.strip_prefix('/') {
        if rest.contains(|c: char| c.is_whitespace() || c.is_control() || "?#\\".contains(c)) {
            return Err("not a plain path");
        }
        return path(rest)?.ok_or("that would deny everything");
    }
    let p = place(entry)?;
    Ok(format!("{}{}", p.host, p.path.unwrap_or_default()))
}

fn is_ipv4(s: &str) -> bool {
    s.parse::<std::net::Ipv4Addr>().is_ok()
}

fn host(name: &str) -> Result<String, &'static str> {
    let name = name.to_ascii_lowercase();
    if is_ipv4(&name) {
        return Ok(name);
    }
    let base = name.strip_prefix("*.").unwrap_or(&name);
    if base.contains('*') {
        return Err("a wildcard in the middle of a name");
    }
    let labels: Vec<&str> = base.split('.').collect();
    let fits = |l: &&str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let last_is_name = labels
        .last()
        .is_some_and(|l| l.bytes().any(|b| b.is_ascii_alphabetic()));
    if labels.len() < 2 || name.len() > 253 || !last_is_name || !labels.iter().all(fits) {
        return Err("not a host");
    }
    Ok(name)
}

/// The path as a prefix. `/` and `/*` are the whole host: no path.
fn path(rest: &str) -> Result<Option<String>, &'static str> {
    let trimmed = rest.strip_suffix('*').unwrap_or(rest);
    // `/api*` also means `/apiary`, which a prefix of whole segments does not.
    if trimmed.len() != rest.len() && !trimmed.is_empty() && !trimmed.ends_with('/') {
        return Err("a wildcard in a path");
    }
    if trimmed.contains('*') {
        return Err("a wildcard in a path");
    }
    if trimmed.is_empty() {
        return Ok(None);
    }
    let body = trimmed.strip_suffix('/').unwrap_or(trimmed);
    if body.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err("not a plain path");
    }
    Ok(Some(format!("/{trimmed}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(s: &str) -> (String, Option<String>, bool) {
        let p = place(s).unwrap_or_else(|e| panic!("{s}: {e}"));
        (p.host, p.path, p.port)
    }

    #[test]
    fn hosts_with_and_without_a_path() {
        for s in [
            "App.Example.com",
            "https://app.example.com",
            "https://app.example.com/",
            "http://app.example.com/*",
        ] {
            assert_eq!(read(s), ("app.example.com".into(), None, false), "{s}");
        }
        assert_eq!(read("*.example.com").0, "*.example.com");
        assert_eq!(read("https://*.example.com/").0, "*.example.com");
        assert_eq!(read("192.0.2.7").0, "192.0.2.7");
        assert_eq!(
            read("a.example.com:8443"),
            ("a.example.com".into(), None, true)
        );
        assert_eq!(read("a.example.com/api/*").1.unwrap(), "/api/");
        assert_eq!(read("a.example.com/api").1.unwrap(), "/api");
    }

    #[test]
    fn entries_the_user_denies() {
        assert_eq!(denied("/hubfs/").unwrap(), "/hubfs/");
        assert_eq!(denied("/hubfs/*").unwrap(), "/hubfs/");
        assert_eq!(denied("A.example.com/x").unwrap(), "a.example.com/x");
        for bad in ["/", "/*", "", "/a?b", "/a b", "/../a", "pages"] {
            assert!(denied(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn what_is_not_one_host_is_refused() {
        for s in [
            "",
            "example",
            "*",
            "*.com",
            "api*.example.com",
            "example.*",
            "a.*.example.com",
            "ftp://a.example.com",
            "192.0.2.0/24",
            "1.2.3",
            "a.example.com and b.example.com",
            "a.example.com/../b",
            "a.example.com//b",
            "a.example.com/api*",
            "a.example.com/*/admin",
            "a.example.com/?x=1",
            "user@a.example.com",
            "a_b.example.com",
            "a.example.com:x",
            "[::1]",
        ] {
            assert!(place(s).is_err(), "{s}");
        }
    }
}
