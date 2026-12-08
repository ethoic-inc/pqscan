//! Line-based source and config rules.
//!
//! Patterns target specific API calls and config keys rather than bare words, so
//! prose that merely mentions an algorithm stays quiet. Each rule may carry an
//! `unless` pattern: a line that also matches it is skipped (for example an
//! X25519 line that is really the X25519MLKEM768 hybrid).

use crate::model::{Category, RuleInfo, Severity};
use regex::Regex;
use std::sync::OnceLock;

pub struct SourceRule {
    pub info: RuleInfo,
    pub pattern: &'static str,
    pub unless: Option<&'static str>,
}

pub struct CompiledRule {
    pub info: RuleInfo,
    pub re: Regex,
    pub unless: Option<Regex>,
}

const PQ_HYBRID: &str = r"(?i)ml[-_]?kem|kyber|sntrup";
/// Hybrid lines, plus TLS group lists (PQ105 reports those, so PQ104 stays quiet).
const PQ_HYBRID_OR_GROUPS: &str = r"(?i)ml[-_]?kem|kyber|sntrup|ssl_ecdh_curve|ssl_conf_command|CurvePreferences|set1_(groups|curves)|ecdhCurve|^\s*Groups\s*=";

const FIX_KEX: &str = "Move key exchange to a hybrid post-quantum scheme (X25519MLKEM768 in TLS 1.3, ML-KEM-768 per FIPS 203). Data captured today can be decrypted later, so this comes first.";
const FIX_SIG: &str = "Inventory this key and plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) once your platform supports it. Signatures can only be forged after a quantum computer exists, so this is lower urgency than key exchange.";
const FIX_JWT: &str = "Classical JOSE algorithm. Keep tokens short-lived and track ML-DSA support in your JOSE library.";
const FIX_TLS_GROUPS: &str = "Add the hybrid group X25519MLKEM768 ahead of the classical groups (OpenSSL 3.5+, BoringSSL, rustls, Go 1.24+).";
const FIX_SSH_KEX: &str =
    "Put mlkem768x25519-sha256 (OpenSSH 9.9+) or sntrup761x25519-sha512 first in KexAlgorithms.";
const FIX_WEAK_HASH: &str = "Use SHA-256 or SHA-3 for anything security-relevant. Fine to suppress (pqscan:ignore) for non-security checksums.";
const FIX_WEAK_CIPHER: &str = "Replace with AES-256-GCM or ChaCha20-Poly1305.";
const FIX_SMALL_RSA: &str = "RSA under 2048 bits is breakable today. Use at least 3072 bits while you plan the post-quantum move.";
const FIX_LEGACY_TLS: &str = "Disable SSLv3, TLS 1.0 and TLS 1.1. Allow TLS 1.2 and 1.3 only; hybrid post-quantum key exchange needs TLS 1.3.";
const FIX_ECB: &str = "ECB leaks patterns in the plaintext. Use an AEAD mode such as AES-GCM.";
const FIX_PQ: &str = "Post-quantum cryptography in use. Nothing to fix.";

macro_rules! rule {
    ($id:expr, $title:expr, $cat:ident, $sev:ident, $fix:expr, $pat:expr) => {
        rule!($id, $title, $cat, $sev, $fix, $pat, None)
    };
    ($id:expr, $title:expr, $cat:ident, $sev:ident, $fix:expr, $pat:expr, $unless:expr) => {
        SourceRule {
            info: RuleInfo {
                id: $id,
                title: $title,
                category: Category::$cat,
                severity: Severity::$sev,
                fix: $fix,
            },
            pattern: $pat,
            unless: $unless,
        }
    };
}

pub const SOURCE_RULES: &[SourceRule] = &[
    // Key exchange and public-key encryption: harvest now, decrypt later.
    rule!(
        "PQ101",
        "RSA encryption or key transport",
        KeyExchange,
        High,
        FIX_KEX,
        r#"rsa\.Encrypt(OAEP|PKCS1v15)\b|padding\.OAEP\(|Cipher\.getInstance\(\s*"RSA|\bpublicEncrypt\(|RSA_public_encrypt|\bOaep::new|Pkcs1v15Encrypt|RSA-OAEP|RSA_PKCS1_OAEP_PADDING"#
    ),
    rule!(
        "PQ102",
        "Elliptic-curve Diffie-Hellman (ECDH)",
        KeyExchange,
        High,
        FIX_KEX,
        r#"\bECDH\b|createECDH\(|\becdh\.(P256|P384|P521|X25519|GenerateKey)\b|KeyAgreement\.getInstance\(\s*"ECDH|\bec\.ECDH\(|p256::ecdh|\bEcdhSecret\b|ECDiffieHellman"#,
        Some(PQ_HYBRID)
    ),
    rule!(
        "PQ103",
        "Finite-field Diffie-Hellman",
        KeyExchange,
        High,
        FIX_KEX,
        r#"createDiffieHellman(Group)?\(|KeyAgreement\.getInstance\(\s*"DH"|\bdh\.generate_parameters\(|DH_generate_parameters|openssl\s+dhparam\b|\bssl_dhparam\b"#
    ),
    rule!(
        "PQ104",
        "X25519 / X448 key exchange without a post-quantum hybrid",
        KeyExchange,
        High,
        FIX_KEX,
        r#"\bX25519\b|\bX448\b|x25519_dalek|\bcurve25519\.X25519\b|\bcrypto_box_|\bcrypto_kx_|nacl\.public\.Box|\bSealedBox\b|\bECIES\b"#,
        Some(PQ_HYBRID_OR_GROUPS)
    ),
    rule!(
        "PQ105",
        "TLS key-exchange groups without a post-quantum hybrid",
        KeyExchange,
        Medium,
        FIX_TLS_GROUPS,
        r#"\bssl_ecdh_curve\b|ssl_conf_command\s+(Groups|Curves)\b|\bCurvePreferences\b|SSL_CTX_set1_(groups|curves)|\becdhCurve\b|^\s*Groups\s*="#,
        Some(PQ_HYBRID)
    ),
    rule!(
        "PQ106",
        "SSH key exchange without a post-quantum hybrid",
        KeyExchange,
        Medium,
        FIX_SSH_KEX,
        r#"^\s*KexAlgorithms\s"#,
        Some(PQ_HYBRID)
    ),
    // Signatures.
    rule!(
        "PQ201",
        "RSA key generation or signing",
        Signature,
        Medium,
        FIX_SIG,
        r#"\brsa\.GenerateKey\(|\brsa\.generate_private_key\(|\bRSA\.generate\(|KeyPairGenerator\.getInstance\(\s*"RSA"|generateKeyPair(Sync)?\(\s*['"]rsa['"]|openssl\s+genrsa\b|openssl\s+genpkey\b.*\bRSA\b|RSA_generate_key|\bRSA\.Create\(|RsaPrivateKey::new|\brsa\.Sign(PKCS1v15|PSS)\b|SHA\d+withRSA|ssh-keygen\b.*-t\s*rsa\b"#
    ),
    rule!(
        "PQ202",
        "Elliptic-curve key generation or ECDSA signing",
        Signature,
        Medium,
        FIX_SIG,
        r#"\becdsa\.(GenerateKey|Sign|SignASN1)\b|\bec\.generate_private_key\(|SHA\d+withECDSA|KeyPairGenerator\.getInstance\(\s*"EC"|generateKeyPair(Sync)?\(\s*['"]ec['"]|ssh-keygen\b.*-t\s*ecdsa\b|\bECDsa\.Create\("#
    ),
    rule!(
        "PQ203",
        "EdDSA (Ed25519 / Ed448) signing",
        Signature,
        Medium,
        FIX_SIG,
        r#"(?i)\bed25519\b|ed25519_dalek|\bEd448\b|\bcrypto_sign_|ssh-keygen\b.*-t\s*ed25519\b"#
    ),
    rule!(
        "PQ204",
        "Classical JWT / JOSE signing algorithm",
        Signature,
        Low,
        FIX_JWT,
        r#"["'](RS|PS|ES)(256|384|512)["']|["']ES256K["']|["']EdDSA["']"#
    ),
    // Broken or deprecated today.
    rule!(
        "PQ301",
        "DSA",
        Weak,
        High,
        FIX_SIG,
        r#"KeyPairGenerator\.getInstance\(\s*"DSA"|\bdsa\.(GenerateKey|GenerateParameters|generate_private_key)\b|SHA\d*withDSA|\bssh-dss\b"#
    ),
    rule!(
        "PQ302",
        "RSA key under 2048 bits",
        Weak,
        High,
        FIX_SMALL_RSA,
        r#"(?i)(genrsa|rsa)\b.{0,60}?\b(512|768|1024)\b"#
    ),
    rule!(
        "PQ303",
        "DES, 3DES or RC4 cipher",
        Weak,
        High,
        FIX_WEAK_CIPHER,
        r#"(?i)\b(DESede|TripleDES|3DES|des-ede3|RC4|ARCFOUR)\b|Cipher\.getInstance\(\s*"DES|createCipheriv\(\s*['"]des|crypto/(des|rc4)\b"#
    ),
    rule!(
        "PQ304",
        "Legacy TLS or SSL protocol version enabled",
        Weak,
        High,
        FIX_LEGACY_TLS,
        r#"ssl_protocols\b[^;\n]*\b(SSLv3|TLSv1(\.1)?)(\s|;|$)|MinVersion:\s*tls\.VersionTLS1[01]\b|ssl\.PROTOCOL_TLSv1(_1)?\b|\bTLSv1_(1_)?method\(|SslProtocols\.(Tls|Tls11|Ssl3)\b"#
    ),
    rule!(
        "PQ305",
        "ECB block-cipher mode",
        Weak,
        Medium,
        FIX_ECB,
        r#"AES/ECB|\bMODE_ECB\b|(?i)\baes-\d+-ecb\b|\bmodes\.ECB\("#
    ),
    rule!(
        "PQ306",
        "MD5 hash",
        Weak,
        Low,
        FIX_WEAK_HASH,
        r#"hashlib\.md5\b|MessageDigest\.getInstance\(\s*"MD5"|createHash\(\s*['"]md5|"crypto/md5"|\bMd5::new\b|\bMD5\.Create\(|\bmd5\s*\("#
    ),
    rule!(
        "PQ307",
        "SHA-1 hash",
        Weak,
        Low,
        FIX_WEAK_HASH,
        r#"hashlib\.sha1\b|MessageDigest\.getInstance\(\s*"SHA-?1"|createHash\(\s*['"]sha1|"crypto/sha1"|\bSha1::new\b|\bSHA1\.Create\(|SHA1withRSA"#
    ),
    // Post-quantum in use (reported as good news).
    rule!(
        "PQ901",
        "Post-quantum key exchange (ML-KEM / hybrid) in use",
        PostQuantum,
        Info,
        FIX_PQ,
        r#"(?i)\bml[-_]?kem(512|768|1024|[-_]\d+)?\b|\bkyber\d*\b|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|X25519Kyber768|mlkem768x25519-sha256|sntrup761x25519-sha512"#
    ),
    rule!(
        "PQ902",
        "Post-quantum signatures (ML-DSA / SLH-DSA / Falcon) in use",
        PostQuantum,
        Info,
        FIX_PQ,
        r#"(?i)\bml[-_]?dsa([-_]?(44|65|87))?\b|\bslh[-_]?dsa\b|\bdilithium\d*\b|\bsphincs\b|\bfalcon[-_]?(512|1024)\b|\bfn[-_]dsa\b|\bxmss\b"#
    ),
];

pub fn compiled() -> &'static [CompiledRule] {
    static RULES: OnceLock<Vec<CompiledRule>> = OnceLock::new();
    RULES.get_or_init(|| {
        SOURCE_RULES
            .iter()
            .map(|r| CompiledRule {
                info: r.info,
                re: Regex::new(&format!("(?m){}", r.pattern))
                    .unwrap_or_else(|e| panic!("bad pattern in {}: {e}", r.info.id)),
                unless: r.unless.map(|u| Regex::new(u).expect("bad unless pattern")),
            })
            .collect()
    })
}

/// Rule ids that fire on one line.
pub fn match_line(line: &str) -> Vec<&'static CompiledRule> {
    compiled()
        .iter()
        .filter(|r| r.re.is_match(line) && !r.unless.as_ref().is_some_and(|u| u.is_match(line)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(line: &str) -> Vec<&'static str> {
        match_line(line).iter().map(|r| r.info.id).collect()
    }

    #[test]
    fn all_patterns_compile_and_ids_are_unique() {
        let all = compiled();
        let mut seen: Vec<_> = all.iter().map(|r| r.info.id).collect();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), all.len());
    }

    #[test]
    fn detects_classical_key_exchange() {
        assert!(
            ids("ciphertext, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, msg, nil)")
                .contains(&"PQ101")
        );
        assert!(ids("const alice = crypto.createECDH('prime256v1');").contains(&"PQ102"));
        assert!(ids("priv, _ := ecdh.X25519().GenerateKey(rand.Reader)").contains(&"PQ102"));
        assert!(ids("let secret = x25519_dalek::EphemeralSecret::random();").contains(&"PQ104"));
        assert_eq!(ids("    ssl_ecdh_curve X25519:prime256v1;"), vec!["PQ105"]);
        assert!(ids("KexAlgorithms curve25519-sha256").contains(&"PQ106"));
    }

    #[test]
    fn hybrid_lines_are_not_classical() {
        assert!(!ids("ssl_ecdh_curve X25519MLKEM768:X25519;").contains(&"PQ105"));
        assert!(ids("ssl_ecdh_curve X25519MLKEM768:X25519;").contains(&"PQ901"));
        assert!(
            !ids("CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}")
                .contains(&"PQ104")
        );
        assert!(!ids("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256").contains(&"PQ106"));
    }

    #[test]
    fn detects_signatures_and_weak_crypto() {
        assert!(
            ids("key = rsa.generate_private_key(public_exponent=65537, key_size=2048)")
                .contains(&"PQ201")
        );
        assert!(
            ids("key = rsa.generate_private_key(public_exponent=65537, key_size=1024)")
                .contains(&"PQ302")
        );
        assert!(
            ids("priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)").contains(&"PQ202")
        );
        assert!(ids("ssh-keygen -t ed25519 -C deploy").contains(&"PQ203"));
        assert!(ids(r#"jwt.sign(payload, key, { algorithm: "RS256" })"#).contains(&"PQ204"));
        assert!(ids("ssl_protocols TLSv1 TLSv1.1 TLSv1.2;").contains(&"PQ304"));
        assert!(
            ids(r#"Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");"#).contains(&"PQ305")
        );
        assert!(ids("h = hashlib.md5(data).hexdigest()").contains(&"PQ306"));
    }

    #[test]
    fn modern_config_and_prose_stay_quiet() {
        assert!(ids("ssl_protocols TLSv1.2 TLSv1.3;").is_empty());
        assert!(ids("We use ECDHE-RSA-AES128-GCM-SHA256 for legacy clients").is_empty());
        assert!(ids("key = AESGCM.generate_key(bit_length=256)").is_empty());
        assert!(ids("let hash = sha256(&bytes);").is_empty());
    }
}
