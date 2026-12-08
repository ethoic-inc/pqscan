//! Key material and certificates: PEM blocks and OpenSSH public keys.
//! Reports algorithm and size only. Key bytes never reach the output.

use crate::model::{Category, Finding, RuleInfo, Severity};
use regex::Regex;
use std::sync::OnceLock;
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

pub const KEY_RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "PQ401",
        title: "Private key stored in the repository",
        category: Category::Secret,
        severity: Severity::High,
        fix: "Remove the key, rotate it, and load keys from a secret store. Git history still holds it until rewritten.",
    },
    RuleInfo {
        id: "PQ402",
        title: "Certificate or public key uses a quantum-vulnerable algorithm",
        category: Category::Signature,
        severity: Severity::Low,
        fix: "Expected today: public CAs do not issue post-quantum certificates yet. Record it in your inventory and keep certificate lifetimes short.",
    },
    RuleInfo {
        id: "PQ403",
        title: "SSH public key uses a quantum-vulnerable algorithm",
        category: Category::Signature,
        severity: Severity::Low,
        fix: "Inventory SSH keys. Prefer hybrid post-quantum key exchange in sshd now; post-quantum SSH user keys are not standardized yet.",
    },
    RuleInfo {
        id: "PQ404",
        title: "Key or certificate is too weak even today",
        category: Category::Weak,
        severity: Severity::High,
        fix: "Replace it: RSA keys need at least 2048 bits (3072 preferred), and DSA keys should be retired.",
    },
    RuleInfo {
        id: "PQ903",
        title: "Post-quantum certificate or public key",
        category: Category::PostQuantum,
        severity: Severity::Info,
        fix: "Post-quantum cryptography in use. Nothing to fix.",
    },
];

fn rule(id: &str) -> RuleInfo {
    *KEY_RULES
        .iter()
        .find(|r| r.id == id)
        .expect("known key rule")
}

/// Describe a SubjectPublicKeyInfo as (name, bits, is_post_quantum).
fn describe_spki(spki: &SubjectPublicKeyInfo) -> (String, Option<usize>, bool) {
    let oid = spki.algorithm.algorithm.to_id_string();
    // NIST CSOR OIDs: ML-DSA 2.16.840.1.101.3.4.3.17-19, SLH-DSA .20-.31, ML-KEM 2.16.840.1.101.3.4.4.1-3.
    if let Some(n) = oid
        .strip_prefix("2.16.840.1.101.3.4.3.")
        .and_then(|s| s.parse::<u32>().ok())
    {
        match n {
            17..=19 => {
                return (
                    format!("ML-DSA-{}", [44, 65, 87][(n - 17) as usize]),
                    None,
                    true,
                );
            }
            20..=31 => return ("SLH-DSA".into(), None, true),
            _ => {}
        }
    }
    if let Some(n) = oid
        .strip_prefix("2.16.840.1.101.3.4.4.")
        .and_then(|s| s.parse::<u32>().ok())
        && (1..=3).contains(&n)
    {
        return (
            format!("ML-KEM-{}", [512, 768, 1024][(n - 1) as usize]),
            None,
            true,
        );
    }
    match spki.parsed() {
        Ok(PublicKey::RSA(k)) => ("RSA".into(), Some(k.key_size()), false),
        Ok(PublicKey::EC(k)) => ("ECDSA".into(), Some(k.key_size()), false),
        Ok(PublicKey::DSA(_)) => ("DSA".into(), None, false),
        _ => match oid.as_str() {
            "1.3.101.110" => ("X25519".into(), Some(256), false),
            "1.3.101.111" => ("X448".into(), Some(448), false),
            "1.3.101.112" => ("Ed25519".into(), Some(256), false),
            "1.3.101.113" => ("Ed448".into(), Some(456), false),
            other => (format!("unknown algorithm {other}"), None, false),
        },
    }
}

/// Turn a public key description into a finding.
pub fn key_finding(
    location: &str,
    line: Option<usize>,
    what: &str,
    spki: &SubjectPublicKeyInfo,
) -> Finding {
    let (name, bits, pq) = describe_spki(spki);
    let size = bits.map(|b| format!(" {b}-bit")).unwrap_or_default();
    let weak = (name == "RSA" && bits.is_some_and(|b| b < 2048)) || name == "DSA";
    let id = if pq {
        "PQ903"
    } else if weak {
        "PQ404"
    } else {
        "PQ402"
    };
    Finding {
        rule: rule(id),
        location: location.into(),
        line,
        detail: format!("{what}: {name}{size}"),
    }
}

fn line_of(text: &str, byte_offset: usize) -> usize {
    text[..byte_offset.min(text.len())]
        .bytes()
        .filter(|b| *b == b'\n')
        .count()
        + 1
}

pub fn scan_pem(location: &str, text: &str) -> Vec<Finding> {
    static BEGIN: OnceLock<Regex> = OnceLock::new();
    let begin = BEGIN.get_or_init(|| Regex::new(r"-----BEGIN ([A-Z0-9 ]{1,40})-----").unwrap());
    let mut out = Vec::new();
    for caps in begin.captures_iter(text) {
        let label = &caps[1];
        let start = caps.get(0).unwrap().start();
        let line = Some(line_of(text, start));
        if label.contains("PRIVATE KEY") {
            let alg = match label {
                "RSA PRIVATE KEY" => "RSA",
                "EC PRIVATE KEY" => "EC",
                "DSA PRIVATE KEY" => "DSA",
                "OPENSSH PRIVATE KEY" => "OpenSSH",
                // shortcut: PKCS#8 algorithm is not decoded; parse PrivateKeyInfo if users ask for it.
                _ => "PKCS#8",
            };
            out.push(Finding {
                rule: rule("PQ401"),
                location: location.into(),
                line,
                detail: format!("{alg} private key ({label})"),
            });
            continue;
        }
        let end_marker = format!("-----END {label}-----");
        let Some(end_rel) = text[start..].find(&end_marker) else {
            continue;
        };
        let block = &text[start..start + end_rel + end_marker.len()];
        let Ok((_, pem)) = x509_parser::pem::parse_x509_pem(block.as_bytes()) else {
            continue;
        };
        match label {
            "CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                if let Ok((_, cert)) = X509Certificate::from_der(&pem.contents) {
                    let subject = crate::model::clean(&cert.subject().to_string(), 80);
                    out.push(key_finding(
                        location,
                        line,
                        &format!("certificate {subject}"),
                        cert.public_key(),
                    ));
                }
            }
            "PUBLIC KEY" => {
                if let Ok((_, spki)) = SubjectPublicKeyInfo::from_der(&pem.contents) {
                    out.push(key_finding(location, line, "public key", &spki));
                }
            }
            _ => {}
        }
    }
    out
}

pub fn scan_ssh_line(location: &str, line_no: usize, line: &str) -> Option<Finding> {
    static SSH: OnceLock<Regex> = OnceLock::new();
    let re = SSH.get_or_init(|| {
        Regex::new(r"\b(ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|ssh-ed25519|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+AAAA[0-9A-Za-z+/]{20,}")
            .unwrap()
    });
    let kind = re.captures(line)?.get(1)?.as_str();
    let id = if kind == "ssh-dss" { "PQ404" } else { "PQ403" };
    Some(Finding {
        rule: rule(id),
        location: location.into(),
        line: Some(line_no),
        detail: format!("SSH public key: {kind}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_key_reported_without_contents() {
        // Built at runtime so this file does not itself look like a key.
        let pem = format!(
            "x\n-----BEGIN EC {}-----\nQUJDRA==\n-----END EC {}-----\n",
            "PRIVATE KEY", "PRIVATE KEY"
        );
        let f = scan_pem("k.pem", &pem);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule.id, "PQ401");
        assert_eq!(f[0].line, Some(2));
        assert!(!f[0].detail.contains("QUJD"));
    }

    #[test]
    fn ssh_keys_classified() {
        let k = format!(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5{} deploy@host",
            "A".repeat(40)
        );
        assert_eq!(scan_ssh_line("a", 1, &k).unwrap().rule.id, "PQ403");
        let d = format!("ssh-dss AAAAB3NzaC1kc3M{}", "A".repeat(40));
        assert_eq!(scan_ssh_line("a", 1, &d).unwrap().rule.id, "PQ404");
        assert!(scan_ssh_line("a", 1, "ssh-rsa is mentioned here").is_none());
    }
}
