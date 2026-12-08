//! Live TLS check: does a server negotiate hybrid post-quantum key exchange?
//!
//! The client offers X25519MLKEM768 first, then classical groups. The group the
//! server picks answers the question. Only a handshake is performed; no
//! application data is sent. The certificate is verified against the Mozilla
//! roots and the outcome is reported, but a failed check does not stop the
//! inspection.

use crate::model::{Category, Finding, RuleInfo, Severity};
use anyhow::{Context, Result, anyhow, bail};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x509_parser::prelude::*;

pub const TLS_RULES: &[RuleInfo] = &[
    RuleInfo {
        id: "PQ501",
        title: "Server negotiated classical key exchange (no ML-KEM hybrid)",
        category: Category::KeyExchange,
        severity: Severity::High,
        fix: "Enable X25519MLKEM768 on the server or CDN (OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls, Cloudflare, nginx built on OpenSSL 3.5). It needs TLS 1.3.",
    },
    RuleInfo {
        id: "PQ502",
        title: "Server certificate does not verify",
        category: Category::Weak,
        severity: Severity::Medium,
        fix: "Serve a certificate chain that validates for this host name.",
    },
    RuleInfo {
        id: "PQ904",
        title: "Server negotiated hybrid post-quantum key exchange",
        category: Category::PostQuantum,
        severity: Severity::Info,
        fix: "Post-quantum key exchange in use. Nothing to fix.",
    },
];

fn rule(id: &str) -> RuleInfo {
    *TLS_RULES
        .iter()
        .find(|r| r.id == id)
        .expect("known tls rule")
}

/// Accepts `host`, `host:port`, `[v6]:port` or an https:// URL. Default port 443.
pub fn parse_target(t: &str) -> Result<(String, u16)> {
    let mut s = t.trim();
    if let Some(rest) = s.strip_prefix("https://") {
        s = rest;
    } else if s.contains("://") {
        bail!("only https:// targets are supported: {t}");
    }
    let s = s.split(['/', '?', '#']).next().unwrap_or("");
    let s = s.rsplit_once('@').map(|(_, h)| h).unwrap_or(s);
    let (host, port) = if let Some(rest) = s.strip_prefix('[') {
        let (h, after) = rest
            .split_once(']')
            .ok_or_else(|| anyhow!("bad IPv6 target: {t}"))?;
        (h.to_string(), after.strip_prefix(':').map(str::to_string))
    } else if s.matches(':').count() == 1 {
        let (h, p) = s.split_once(':').unwrap();
        (h.to_string(), Some(p.to_string()))
    } else {
        (s.to_string(), None)
    };
    if host.is_empty()
        || host.len() > 253
        || host.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("bad target: {t}");
    }
    let port = match port {
        Some(p) => p
            .parse::<u16>()
            .with_context(|| format!("bad port in {t}"))?,
        None => 443,
    };
    Ok((host, port))
}

#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    error: Mutex<Option<String>>,
}

impl RecordingVerifier {
    fn note(&self, e: rustls::Error) {
        let mut slot = self.error.lock().unwrap();
        slot.get_or_insert_with(|| e.to_string());
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if let Err(e) =
            self.inner
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
        {
            self.note(e);
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if let Err(e) = self.inner.verify_tls12_signature(message, cert, dss) {
            self.note(e);
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        if let Err(e) = self.inner.verify_tls13_signature(message, cert, dss) {
            self.note(e);
        }
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

pub fn scan_target(target: &str, timeout: Duration) -> Result<Vec<Finding>> {
    let (host, port) = parse_target(target)?;
    let location = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        kx_group::X25519MLKEM768,
        kx_group::X25519,
        kx_group::SECP256R1,
        kx_group::SECP384R1,
    ];
    let provider = Arc::new(provider);
    let roots = Arc::new(RootCertStore::from_iter(
        webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
    ));
    let verifier = Arc::new(RecordingVerifier {
        inner: WebPkiServerVerifier::builder_with_provider(roots, provider.clone()).build()?,
        error: Mutex::new(None),
    });
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();

    let server_name =
        ServerName::try_from(host.clone()).with_context(|| format!("bad host name: {host}"))?;
    // shortcut: DNS resolution uses the system resolver without its own timeout.
    let addrs: Vec<_> = (host.as_str(), port)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {host}"))?
        .collect();
    anyhow::ensure!(!addrs.is_empty(), "no address for {host}");
    // Try each address (an unreachable IPv6 must not hide a working IPv4) within one deadline.
    let deadline = std::time::Instant::now() + timeout;
    let mut last_err = None;
    let mut sock = None;
    for addr in &addrs {
        let left = deadline.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(addr, left) {
            Ok(s) => {
                sock = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let mut sock = sock.ok_or_else(|| match last_err {
        Some(e) => anyhow!("cannot connect to {location}: {e}"),
        None => anyhow!("cannot connect to {location}: timed out"),
    })?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;

    let mut conn = ClientConnection::new(Arc::new(config), server_name)?;
    while conn.is_handshaking() {
        conn.complete_io(&mut sock).map_err(|e| {
            anyhow!("TLS handshake with {location} failed: {e} (the server may offer only legacy key exchange or protocol versions)")
        })?;
    }

    let version = conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "unknown".into());
    let group = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unknown".into());
    let suite = conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_default();
    let leaf = conn
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.to_vec());
    conn.send_close_notify();
    let _ = conn.complete_io(&mut sock);

    let pq = group.contains("MLKEM") || group.contains("KYBER");
    let mut findings = vec![Finding {
        rule: rule(if pq { "PQ904" } else { "PQ501" }),
        location: location.clone(),
        line: None,
        detail: format!("{version}, key exchange {group}, cipher {suite}"),
    }];
    if let Some(der) = leaf
        && let Ok((_, cert)) = X509Certificate::from_der(&der)
    {
        let days = cert.validity().time_to_expiration().map(|d| d.whole_days());
        let expiry = days
            .map(|d| format!(", expires in {d} days"))
            .unwrap_or_else(|| ", expired".into());
        let mut f =
            crate::keys::key_finding(&location, None, "leaf certificate", cert.public_key());
        f.detail.push_str(&expiry);
        findings.push(f);
    }
    if let Some(err) = verifier.error.lock().unwrap().take() {
        findings.push(Finding {
            rule: rule("PQ502"),
            location,
            line: None,
            detail: crate::model::clean(&err, 160),
        });
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_targets() {
        assert_eq!(
            parse_target("example.com").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(
            parse_target("example.com:8443").unwrap(),
            ("example.com".into(), 8443)
        );
        assert_eq!(
            parse_target("https://example.com/path?q=1").unwrap(),
            ("example.com".into(), 443)
        );
        assert_eq!(parse_target("[::1]:4433").unwrap(), ("::1".into(), 4433));
        assert!(parse_target("http://example.com").is_err());
        assert!(parse_target("exa mple.com").is_err());
        assert!(parse_target("example.com:99999").is_err());
    }
}
