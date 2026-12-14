//! A finished scan as the status endpoint gives it, and what to do with it:
//! which findings fail the build, and the text for the log and the job
//! summary.

use serde::Deserialize;

use crate::args::FailOn;

#[derive(Debug, Clone, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: String,
    pub title: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub new: bool,
    #[serde(default)]
    pub set_aside: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Scan {
    pub report: String,
    #[serde(default)]
    pub app: String,
    #[serde(default)]
    pub grade: String,
    #[serde(default)]
    pub total: u64,
    /// False on the first capture of an app: nothing to compare with.
    #[serde(default)]
    pub compared: bool,
    #[serde(default)]
    pub findings: Vec<Finding>,
}

const CROSS_ACCOUNT: &str = "capture.cross_account";

fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

impl Scan {
    /// The findings this run added. On the first capture of an app every
    /// finding counts, so a first run can fail the build too. Rules set
    /// aside as "Not an issue" never count.
    pub fn added(&self) -> Vec<&Finding> {
        self.findings
            .iter()
            .filter(|f| !f.set_aside && (f.new || !self.compared))
            .collect()
    }

    /// The added findings that fail the build under `fail_on`.
    pub fn failing(&self, fail_on: FailOn) -> Vec<&Finding> {
        self.added()
            .into_iter()
            .filter(|f| match fail_on {
                FailOn::None => false,
                FailOn::New => true,
                FailOn::High => rank(&f.severity) >= 3,
                FailOn::Critical => f.severity == "critical",
                FailOn::CrossAccount => f.rule_id == CROSS_ACCOUNT,
            })
            .collect()
    }

    pub fn text(&self, fail_on: FailOn) -> String {
        let mut out = format!(
            "Leakgrade: grade {} for {}, {} finding{}.\n",
            or_q(&self.grade),
            self.app,
            self.total,
            if self.total == 1 { "" } else { "s" }
        );
        let added = self.added();
        if !self.compared {
            out.push_str("First capture of this app: nothing to compare with.\n");
        } else if added.is_empty() {
            out.push_str("Nothing new since the previous capture.\n");
        } else {
            out.push_str(&format!(
                "New since the previous capture: {}\n",
                added.len()
            ));
        }
        for f in sorted(&added) {
            out.push_str(&format!("  {:<8} {} ({})\n", f.severity, f.title, f.host));
        }
        let failing = self.failing(fail_on);
        if !failing.is_empty() {
            out.push_str(&format!(
                "Failing the build: {} match{} --fail-on.\n",
                count(failing.len(), "finding"),
                if failing.len() == 1 { "es" } else { "" }
            ));
        }
        out.push_str(&format!("Report: {}\n", self.report));
        out
    }

    /// Markdown for $GITHUB_STEP_SUMMARY. Titles come from Leakgrade's own
    /// rules; `|` and newlines are escaped so a table row stays one row.
    pub fn markdown(&self, fail_on: FailOn) -> String {
        let mut out = format!(
            "### Leakgrade capture scan: grade {}\n\n{}, {} finding{}. [Open the report]({})\n\n",
            or_q(&self.grade),
            md(&self.app),
            self.total,
            if self.total == 1 { "" } else { "s" },
            self.report
        );
        let added = self.added();
        if !self.compared {
            out.push_str("First capture of this app: nothing to compare with.\n");
        } else if added.is_empty() {
            out.push_str("Nothing new since the previous capture.\n");
        }
        if !added.is_empty() {
            out.push_str("\n| Severity | Finding | Host |\n|---|---|---|\n");
            for f in sorted(&added) {
                out.push_str(&format!(
                    "| {} | {} | {} |\n",
                    md(&f.severity),
                    md(&f.title),
                    md(&f.host)
                ));
            }
        }
        let failing = self.failing(fail_on);
        if !failing.is_empty() {
            out.push_str(&format!(
                "\n**The build fails:** {} match{} `fail-on`.\n",
                count(failing.len(), "finding"),
                if failing.len() == 1 { "es" } else { "" }
            ));
        }
        out
    }
}

fn count(n: usize, noun: &str) -> String {
    format!("{n} {noun}{}", if n == 1 { "" } else { "s" })
}

fn or_q(s: &str) -> &str {
    if s.is_empty() {
        "?"
    } else {
        s
    }
}

fn sorted<'a>(f: &[&'a Finding]) -> Vec<&'a Finding> {
    let mut v = f.to_vec();
    v.sort_by_key(|a| std::cmp::Reverse(rank(&a.severity)));
    v
}

fn md(s: &str) -> String {
    s.replace('|', "\\|").replace(['\n', '\r'], " ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(compared: bool) -> Scan {
        serde_json::from_value(serde_json::json!({
            "status": "done", "report": "https://leakgrade.com/scan/x", "app": "crapi.example.com",
            "grade": "D", "total": 3, "compared": compared,
            "findings": [
                {"rule_id": "capture.cross_account", "severity": "high", "title": "One account reached another account's data", "host": "h", "new": true, "set_aside": false},
                {"rule_id": "capture.cookie_flags", "severity": "low", "title": "Cookie | flags", "host": "h", "new": false, "set_aside": false},
                {"rule_id": "capture.jwt_weak", "severity": "critical", "title": "x", "host": "h", "new": true, "set_aside": true}
            ]
        }))
        .unwrap()
    }

    #[test]
    fn only_new_and_not_set_aside_findings_fail() {
        let s = scan(true);
        assert_eq!(s.failing(FailOn::New).len(), 1);
        assert_eq!(s.failing(FailOn::CrossAccount).len(), 1);
        assert_eq!(s.failing(FailOn::High).len(), 1);
        assert!(s.failing(FailOn::Critical).is_empty());
        assert!(s.failing(FailOn::None).is_empty());
    }

    #[test]
    fn a_first_capture_counts_every_finding() {
        let s = scan(false);
        assert_eq!(s.failing(FailOn::New).len(), 2);
        assert!(s.text(FailOn::None).contains("First capture"));
    }

    #[test]
    fn markdown_keeps_rows_whole() {
        let m = scan(false).markdown(FailOn::New);
        assert!(m.contains("Cookie \\| flags"));
        assert!(m.contains("**The build fails:** 2 findings match `fail-on`."));
        let t = scan(true).text(FailOn::New);
        assert!(t.contains("Failing the build: 1 finding matches --fail-on."));
    }
}
