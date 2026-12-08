//! Text, JSON and SARIF output.

use crate::model::{Category, Finding, RuleInfo, Severity};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const TOOL_URL: &str = "https://github.com/ethoic-inc/pqscan";

pub struct Summary {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub post_quantum: usize,
}

pub fn summarize(findings: &[Finding]) -> Summary {
    let count = |s: Severity| {
        findings
            .iter()
            .filter(|f| f.rule.severity == s && f.rule.category != Category::PostQuantum)
            .count()
    };
    Summary {
        high: count(Severity::High),
        medium: count(Severity::Medium),
        low: count(Severity::Low),
        post_quantum: findings
            .iter()
            .filter(|f| f.rule.category == Category::PostQuantum)
            .count(),
    }
}

pub fn text(findings: &[Finding], scanned: &str) -> String {
    let mut out = String::new();
    let mut sorted: Vec<&Finding> = findings.iter().collect();
    sorted.sort_by(|a, b| {
        b.rule
            .severity
            .cmp(&a.rule.severity)
            .then(a.location.cmp(&b.location))
            .then(a.line.cmp(&b.line))
    });
    let mut current: Option<Severity> = None;
    for f in &sorted {
        if current != Some(f.rule.severity) {
            current = Some(f.rule.severity);
            out.push_str(&format!("\n{}\n", f.rule.severity.label()));
        }
        let loc = match f.line {
            Some(l) => format!("{}:{l}", f.location),
            None => f.location.clone(),
        };
        out.push_str(&format!(
            "  {} [{}] {}\n      {}\n      {}\n",
            f.rule.id,
            f.rule.category.label(),
            f.rule.title,
            loc,
            f.detail
        ));
    }
    let s = summarize(findings);
    out.push_str(&format!(
        "\n{scanned}. Quantum-vulnerable or weak: {} high, {} medium, {} low. Post-quantum already in use: {}.\n",
        s.high, s.medium, s.low, s.post_quantum
    ));
    if s.high + s.medium + s.low > 0 {
        out.push_str("Fix key exchange first: traffic recorded today can be decrypted once a large quantum computer exists.\n");
    }
    out
}

pub fn json(findings: &[Finding], scanned: &str) -> Value {
    let s = summarize(findings);
    json!({
        "tool": "pqscan",
        "version": env!("CARGO_PKG_VERSION"),
        "scanned": scanned,
        "summary": { "high": s.high, "medium": s.medium, "low": s.low, "post_quantum": s.post_quantum },
        "findings": findings,
    })
}

fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

/// SARIF wants a URI reference: percent-encode everything except unreserved characters and `/`.
fn uri_path(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn security_severity(s: Severity) -> &'static str {
    match s {
        Severity::High => "7.5",
        Severity::Medium => "5.0",
        Severity::Low => "3.0",
        Severity::Info => "0.0",
    }
}

pub fn sarif(findings: &[Finding], all_rules: &[RuleInfo]) -> Value {
    let used: BTreeMap<&str, RuleInfo> = findings.iter().map(|f| (f.rule.id, f.rule)).collect();
    let rules: Vec<Value> = all_rules
        .iter()
        .filter(|r| used.contains_key(r.id))
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.title,
                "shortDescription": { "text": r.title },
                "help": { "text": r.fix },
                "helpUri": format!("{TOOL_URL}#rules"),
                "defaultConfiguration": { "level": sarif_level(r.severity) },
                "properties": {
                    "tags": ["security", "cryptography", "post-quantum", r.category.label()],
                    "security-severity": security_severity(r.severity),
                },
            })
        })
        .collect();
    let results: Vec<Value> = findings
        .iter()
        .map(|f| {
            let mut loc = json!({ "artifactLocation": { "uri": uri_path(&f.location) } });
            if let Some(l) = f.line {
                loc["region"] = json!({ "startLine": l });
            }
            json!({
                "ruleId": f.rule.id,
                "level": sarif_level(f.rule.severity),
                "message": { "text": format!("{}: {}", f.rule.title, f.detail) },
                "locations": [{ "physicalLocation": loc }],
            })
        })
        .collect();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "pqscan",
                "version": env!("CARGO_PKG_VERSION"),
                "informationUri": TOOL_URL,
                "rules": rules,
            }},
            "results": results,
        }],
    })
}
