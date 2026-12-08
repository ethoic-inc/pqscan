use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    /// Key exchange or public-key encryption: exposed to "harvest now, decrypt later".
    KeyExchange,
    /// Digital signatures: forgeable once a large quantum computer exists.
    Signature,
    /// Broken or deprecated even against classical computers.
    Weak,
    /// Private key material stored where it should not be.
    Secret,
    /// Post-quantum cryptography already in use (good news).
    PostQuantum,
}

impl Category {
    pub fn label(self) -> &'static str {
        match self {
            Category::KeyExchange => "key-exchange",
            Category::Signature => "signature",
            Category::Weak => "weak",
            Category::Secret => "secret",
            Category::PostQuantum => "post-quantum",
        }
    }
}

/// Static description of a check. Source rules, key checks and TLS checks all share it.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct RuleInfo {
    pub id: &'static str,
    pub title: &'static str,
    pub category: Category,
    pub severity: Severity,
    pub fix: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    #[serde(flatten)]
    pub rule: RuleInfo,
    /// Relative file path, or `host:port` for TLS checks.
    pub location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    /// What was seen. Never contains key material.
    pub detail: String,
}

/// Control characters and invisible format characters (bidi overrides, zero-width marks)
/// that can fake terminal output, GitHub workflow commands or hide text.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Make untrusted text safe to print: no control or bidi characters, bounded length.
pub fn clean(s: &str, max: usize) -> String {
    let mut out: String = s
        .trim()
        .chars()
        .map(|c| if is_unsafe_char(c) { ' ' } else { c })
        .collect();
    if out.chars().count() > max {
        out = out.chars().take(max).collect::<String>() + "...";
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_control_chars_and_truncates() {
        assert_eq!(clean("  a\x1b[31mb\t ", 50), "a [31mb");
        assert_eq!(clean("abcdef", 3), "abc...");
        assert_eq!(clean("a\u{202E}b\u{200B}c", 50), "a b c");
    }
}
