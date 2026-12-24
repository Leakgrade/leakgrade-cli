//! The arguments of `leakgrade js`.

use super::Js;

pub fn parse(args: &[String]) -> Result<Js, String> {
    let mut js = Js {
        captures: Vec::new(),
        hosts: Vec::new(),
        scope: None,
        json: false,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || it.next().ok_or_else(|| format!("{arg} needs a value"));
        match arg.as_str() {
            "--host" => {
                let host = value()?.trim();
                if host.is_empty() || host.contains(['/', ':', '@', ' ']) {
                    return Err(
                        "--host is a host alone, such as app.example.com or *.example.com".into(),
                    );
                }
                js.hosts.push(host.to_string());
            }
            "--scope" => js.scope = Some(value()?.into()),
            "--json" => js.json = true,
            flag if flag.starts_with('-') => return Err(format!("Unknown option: {flag}")),
            file => js.captures.push(file.into()),
        }
    }
    if js.captures.is_empty() {
        return Err("Give at least one capture file: js <capture>".into());
    }
    Ok(js)
}
