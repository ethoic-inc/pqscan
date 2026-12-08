//! Walks files and applies source rules and key checks.

use crate::keys;
use crate::model::{Category, Finding, clean, is_unsafe_char};
use crate::rules;
use anyhow::{Context, Result};
use ignore::WalkBuilder;
use ignore::overrides::OverrideBuilder;
use std::collections::HashSet;
use std::path::Path;

const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE_CHARS: usize = 1000;
pub const SUPPRESS: &str = "pqscan:ignore";
pub const IGNORE_FILE: &str = ".pqscanignore";

const SOURCE_EXTS: &[&str] = &[
    "rs",
    "go",
    "py",
    "js",
    "mjs",
    "cjs",
    "jsx",
    "ts",
    "tsx",
    "java",
    "kt",
    "kts",
    "scala",
    "groovy",
    "cs",
    "fs",
    "vb",
    "c",
    "h",
    "cc",
    "cpp",
    "cxx",
    "hpp",
    "hh",
    "m",
    "mm",
    "swift",
    "rb",
    "php",
    "pl",
    "pm",
    "sh",
    "bash",
    "zsh",
    "ps1",
    "psm1",
    "ex",
    "exs",
    "erl",
    "dart",
    "lua",
    "r",
    "jl",
    "zig",
    "nim",
    "sol",
    "conf",
    "cnf",
    "cfg",
    "ini",
    "toml",
    "yaml",
    "yml",
    "json",
    "xml",
    "tf",
    "hcl",
    "properties",
    "gradle",
    "nix",
];
const SOURCE_NAMES: &[&str] = &[
    "Dockerfile",
    "Containerfile",
    "Makefile",
    "Jenkinsfile",
    "Caddyfile",
    "Vagrantfile",
    "sshd_config",
    "ssh_config",
    "openssl.cnf",
];
const KEY_EXTS: &[&str] = &[
    "pem",
    "crt",
    "cer",
    "cert",
    "key",
    "pub",
    "csr",
    "ca-bundle",
];
const KEY_NAMES: &[&str] = &[
    "authorized_keys",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
];

#[derive(Default)]
pub struct ScanStats {
    pub files: usize,
}

fn kind_of(path: &Path) -> (bool, bool) {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_source = SOURCE_EXTS.contains(&ext.as_str())
        || SOURCE_NAMES.contains(&name)
        || name.starts_with("Dockerfile");
    let is_key = KEY_EXTS.contains(&ext.as_str()) || KEY_NAMES.contains(&name);
    (is_source, is_key)
}

/// Path relative to the working directory (the repo root in CI, so SARIF maps to files),
/// with forward slashes. Characters that could fake terminal output or GitHub workflow
/// commands are replaced, because file names come from untrusted pull requests.
fn display_path(cwd: Option<&Path>, path: &Path) -> String {
    let rel = cwd
        .and_then(|c| path.strip_prefix(c).ok())
        .filter(|r| !r.as_os_str().is_empty())
        .unwrap_or(path);
    let s = rel.to_string_lossy().replace('\\', "/");
    let s = s.strip_prefix("./").unwrap_or(&s);
    s.chars()
        .map(|c| if is_unsafe_char(c) { '?' } else { c })
        .collect()
}

/// Lines that are, or may be, inside a PEM private key. Their text is never echoed:
/// base64 key bytes can match word-bounded rules such as `\bX25519\b`.
fn private_key_lines(text: &str) -> HashSet<usize> {
    let mut hidden = HashSet::new();
    let mut inside = false;
    for (i, line) in text.lines().enumerate() {
        let names_key = line.contains("PRIVATE KEY");
        if inside || names_key {
            hidden.insert(i + 1);
        }
        if names_key && line.contains("-----BEGIN ") && !line.contains("-----END ") {
            inside = true;
        } else if inside && line.contains("-----END ") {
            inside = false;
        }
    }
    hidden
}

const HIDDEN_DETAIL: &str = "line not shown: it may contain private key material";

fn is_comment(line: &str) -> bool {
    let t = line.trim_start();
    ["//", "#", "/*", "*", "--", ";", "<!--"]
        .iter()
        .any(|m| t.starts_with(m))
}

pub fn scan_text(location: &str, text: &str, is_source: bool, is_key: bool) -> Vec<Finding> {
    let mut out = Vec::new();
    // PEM blocks can sit in any text file (fixtures, YAML secrets, Terraform).
    if text.contains("-----BEGIN ") {
        out.extend(keys::scan_pem(location, text));
    }
    let hidden = private_key_lines(text);
    for (i, line) in text.lines().enumerate() {
        if line.len() > MAX_LINE_CHARS || line.contains(SUPPRESS) {
            continue;
        }
        if is_source {
            for r in rules::match_line(line) {
                // A comment that names ML-KEM is not evidence it is used: never overclaim.
                if r.info.category == Category::PostQuantum && is_comment(line) {
                    continue;
                }
                out.push(Finding {
                    rule: r.info,
                    location: location.into(),
                    line: Some(i + 1),
                    detail: if hidden.contains(&(i + 1)) {
                        HIDDEN_DETAIL.into()
                    } else {
                        clean(line, 160)
                    },
                });
            }
        }
        if (is_source || is_key) && !hidden.contains(&(i + 1)) {
            out.extend(keys::scan_ssh_line(location, i + 1, line));
        }
    }
    // A line suppressed with pqscan:ignore also silences a PEM block that starts on it.
    let suppressed: HashSet<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| l.contains(SUPPRESS))
        .map(|(i, _)| i + 1)
        .collect();
    out.retain(|f| f.line.is_none_or(|l| !suppressed.contains(&l)));
    out
}

pub fn scan_paths(
    paths: &[String],
    excludes: &[String],
    stats: &mut ScanStats,
) -> Result<Vec<Finding>> {
    let mut findings = Vec::new();
    let cwd = std::env::current_dir().ok();
    for p in paths {
        let root = Path::new(p);
        anyhow::ensure!(root.exists(), "path not found: {p}");
        let root_dir = if root.is_file() {
            root.parent().unwrap_or(Path::new("."))
        } else {
            root
        };
        let mut ob = OverrideBuilder::new(root_dir);
        for ex in excludes {
            ob.add(&format!("!{ex}"))
                .with_context(|| format!("bad --exclude pattern: {ex}"))?;
        }
        let walker = WalkBuilder::new(root)
            .hidden(false)
            .add_custom_ignore_filename(IGNORE_FILE)
            .overrides(ob.build()?)
            .filter_entry(|e| {
                let n = e.file_name().to_str().unwrap_or("");
                !matches!(
                    n,
                    ".git"
                        | "node_modules"
                        | "target"
                        | "vendor"
                        | "dist"
                        | "build"
                        | ".venv"
                        | "venv"
                        | "__pycache__"
                )
            })
            .build();
        for entry in walker {
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            let path = entry.path();
            let (is_source, is_key) = kind_of(path);
            let maybe_pem =
                !is_source && !is_key && path.extension().is_some_and(|e| e == "txt" || e == "env");
            if !(is_source || is_key || maybe_pem) {
                continue;
            }
            if entry
                .metadata()
                .map(|m| m.len() > MAX_FILE_BYTES)
                .unwrap_or(true)
            {
                continue;
            }
            let Ok(bytes) = std::fs::read(path) else {
                continue;
            };
            if bytes.iter().take(8192).any(|b| *b == 0) {
                continue; // binary
            }
            stats.files += 1;
            let text = String::from_utf8_lossy(&bytes);
            findings.extend(scan_text(
                &display_path(cwd.as_deref(), path),
                &text,
                is_source,
                is_key,
            ));
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suppression_comment_silences_a_line() {
        let src = "a = hashlib.md5(x)  # pqscan:ignore checksum only\nb = hashlib.md5(y)\n";
        let f = scan_text("x.py", src, true, false);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].line, Some(2));
    }

    #[test]
    fn pq_mentions_in_comments_are_not_credit() {
        assert!(scan_text("a.js", "// we avoid ML-DSA-44 on Node 20\n", true, false).is_empty());
        assert_eq!(
            scan_text(
                "a.go",
                "groups := []tls.CurveID{tls.X25519MLKEM768}\n",
                true,
                false
            )
            .len(),
            1
        );
    }

    #[test]
    fn private_key_text_is_never_echoed() {
        let pem = format!("-----BEGIN {}-----", "PRIVATE KEY");
        let end = format!("-----END {}-----", "PRIVATE KEY");
        // Multi-line key whose base64 happens to contain a word-bounded rule match.
        let multi = format!("key: |\n  {pem}\n  MIIEvQ/X25519+AbCdEf\n  {end}\n");
        // Whole key on one line next to a rule keyword.
        let single = format!("ecdh_key: \"{pem} MHcCAQEEIB/x9Zz {end}\"  # ECDH\n");
        for text in [multi, single] {
            let found = scan_text("c.yml", &text, true, false);
            assert!(found.iter().any(|f| f.rule.id == "PQ401"));
            for f in &found {
                assert!(
                    !f.detail.contains("MII") && !f.detail.contains("MHc"),
                    "{f:?}"
                );
            }
        }
    }

    #[test]
    fn crafted_pem_headers_stay_fast() {
        let text = "-----BEGIN A-----\n".repeat(100_000);
        let t = std::time::Instant::now();
        scan_text("x.txt", &text, false, false);
        let keys = format!("-----BEGIN {}-----\n", "PRIVATE KEY").repeat(70_000);
        assert!(scan_text("y.txt", &keys, false, false).len() <= 1000);
        assert!(t.elapsed().as_secs() < 5, "took {:?}", t.elapsed());
    }

    #[test]
    fn display_paths_are_repo_relative_and_safe() {
        let cwd = Path::new("/repo");
        assert_eq!(
            display_path(Some(cwd), Path::new("/repo/src/a.go")),
            "src/a.go"
        );
        assert_eq!(display_path(None, Path::new("./src/a.go")), "src/a.go");
        assert_eq!(
            display_path(None, Path::new("a\n::warning::x\u{1b}[31m.py")),
            "a?::warning::x?[31m.py"
        );
    }

    #[test]
    fn file_kinds() {
        assert_eq!(kind_of(Path::new("a/main.go")), (true, false));
        assert_eq!(kind_of(Path::new("certs/server.crt")), (false, true));
        assert_eq!(kind_of(Path::new("Dockerfile.prod")), (true, false));
        assert_eq!(kind_of(Path::new("README.md")), (false, false));
    }
}
