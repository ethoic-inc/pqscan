# pqscan

Find the cryptography a quantum computer will break, before it matters.

`pqscan` is a fast, single-binary scanner for **quantum-vulnerable cryptography**: RSA and elliptic-curve key exchange, ECDSA and EdDSA signatures, classical TLS and SSH key-exchange settings, certificates and keys committed to a repo, and live TLS endpoints that still negotiate classical key exchange. It also flags crypto that is weak *today* (RSA under 2048 bits, DES/3DES/RC4, TLS 1.0/1.1, ECB, MD5, SHA-1) and gives credit where post-quantum cryptography (ML-KEM, ML-DSA, SLH-DSA) is already in use.

It runs locally or as a GitHub Action, writes text, JSON or SARIF, and sends nothing anywhere.

An open-source project from Ethoic Inc.

## Why key exchange first

Attackers can record encrypted traffic today and decrypt it once a large quantum computer exists ("harvest now, decrypt later"). That makes **key exchange** the urgent part: anything protected by RSA or (EC)DH key exchange now is exposed later. Signatures can only be forged once such a computer exists, so they are lower urgency. `pqscan` ranks findings that way: classical key exchange is `high`, classical signatures are `medium`.

NIST finalized the replacements in 2024: ML-KEM (FIPS 203) for key exchange, ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) for signatures. The practical first step for most teams is the hybrid TLS group `X25519MLKEM768`, already supported by OpenSSL 3.5+, BoringSSL, Go 1.24+, rustls and the major CDNs.

## Install

From [crates.io](https://crates.io/crates/pqscan) (Rust 1.88+):

```bash
cargo install pqscan --locked
```

Or the latest source: `cargo install --git https://github.com/ethoic-inc/pqscan --locked`.

Prebuilt binaries for Linux (x86_64, arm64) and macOS (arm64) are attached to each [release](https://github.com/ethoic-inc/pqscan/releases), with a SHA-256 file next to each one.

## Usage

```bash
pqscan scan .                         # scan a repo
pqscan scan src config --exclude 'tests/**'
pqscan scan . --format sarif -o pqscan.sarif
pqscan tls example.com api.example.com:8443
pqscan rules                          # list every rule and its fix
```

Example output on [`examples/demo`](examples/demo):

```text
HIGH
  PQ302 [weak] RSA key under 2048 bits
      examples/demo/app.py:5
      legacy = rsa.generate_private_key(public_exponent=65537, key_size=1024)
  PQ102 [key-exchange] Elliptic-curve Diffie-Hellman (ECDH)
      examples/demo/app.py:6
      shared = ec.generate_private_key(ec.SECP256R1()).exchange(ec.ECDH(), peer_public)
  PQ304 [weak] Legacy TLS or SSL protocol version enabled
      examples/demo/nginx.conf:3
      ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
...
Scanned 6 files. Quantum-vulnerable or weak: 5 high, 5 medium, 3 low. Post-quantum already in use: 1.
Fix key exchange first: traffic recorded today can be decrypted once a large quantum computer exists.
```

The TLS check offers `X25519MLKEM768` first and reports what the server picks, the TLS version, and the leaf certificate's key. It completes the handshake and sends no application data.

### Options

| Option | Meaning |
| --- | --- |
| `--format text\|json\|sarif` | Output format (default `text`). |
| `-o, --output FILE` | Write the report to a file instead of stdout. |
| `--fail-on high\|medium\|low\|never` | Exit 1 when a finding is at or above this severity (default `high`). |
| `--no-pq-info` | Hide the "post-quantum already in use" findings. |
| `--exclude GLOB` | Skip matching paths (`scan` only, repeatable). |
| `--timeout SECS` | Connection and handshake timeout per target, 1 to 120 (`tls` only, default 10). |

Exit codes: `0` nothing at the threshold, `1` findings at or above `--fail-on`, `2` a usage error, a path that does not exist, or an unreachable target. Files that cannot be read are skipped.

Paths in reports are relative to the current directory, so run from the repo root for SARIF uploads to map to files.

### Suppressing findings

- Add `pqscan:ignore` in a comment on the line (for example an MD5 used as a non-security checksum).
- List paths in a `.pqscanignore` file (gitignore syntax).
- `.gitignore`d files, `node_modules`, `target`, `vendor`, `dist`, `build` and virtualenvs are skipped, as are binary files, files over 2 MB and lines over 1,000 characters.

## GitHub Action

```yaml
name: PQ readiness
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only for the SARIF upload
jobs:
  pqscan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: ethoic-inc/pqscan@v1.0.0
        with:
          fail-on: high
          exclude: |
            tests/**
          sarif-file: pqscan.sarif
          tls-targets: example.com
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: pqscan.sarif
```

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Files or folders to scan, separated by spaces. |
| `fail-on` | `high` | `high`, `medium`, `low` or `never`. |
| `exclude` | | Glob patterns to skip, one per line. |
| `tls-targets` | | Hosts to check over TLS, separated by spaces or new lines. |
| `sarif-file` | | Also write a SARIF report of the code scan here. |

Runs on Linux (x64, arm64) and macOS (arm64) runners. A version tag (`@v1.0.0`) downloads the release binary, checks its SHA-256 and verifies its signed [build provenance](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) with the `gh` CLI. Any other ref, or a release with no binary for the runner, builds from source with the runner's Rust toolchain. Pin to a full commit SHA if your policy requires it (that path builds from source). If the code scan fails, the TLS check still runs.

## Rules

| ID | Severity | What it finds |
| --- | --- | --- |
| PQ101 | high | RSA encryption or key transport (OAEP, PKCS#1 v1.5 encryption) |
| PQ102 | high | Elliptic-curve Diffie-Hellman (ECDH) |
| PQ103 | high | Finite-field Diffie-Hellman |
| PQ104 | high | X25519 / X448 / NaCl box / ECIES without a post-quantum hybrid |
| PQ105 | medium | TLS key-exchange group settings without a hybrid group |
| PQ106 | medium | SSH `KexAlgorithms` without a post-quantum hybrid |
| PQ201 | medium | RSA key generation or signing |
| PQ202 | medium | Elliptic-curve key generation or ECDSA signing |
| PQ203 | medium | EdDSA (Ed25519 / Ed448) signing |
| PQ204 | low | Classical JWT / JOSE algorithms (RS*, PS*, ES*, EdDSA) |
| PQ301 | high | DSA |
| PQ302 | high | RSA key under 2048 bits |
| PQ303 | high | DES, 3DES or RC4 |
| PQ304 | high | SSLv3, TLS 1.0 or TLS 1.1 enabled |
| PQ305 | medium | ECB mode |
| PQ306 | low | MD5 |
| PQ307 | low | SHA-1 |
| PQ401 | high | Private key committed to the repository (key contents are never printed, not even on lines other rules match) |
| PQ402 | low | Quantum-vulnerable certificate or public key (PEM) |
| PQ403 | low | SSH public key with a classical algorithm |
| PQ404 | high | Key too weak today (RSA under 2048 bits, DSA) |
| PQ501 | high | TLS endpoint negotiated classical key exchange |
| PQ502 | medium | TLS endpoint certificate does not verify |
| PQ901–904 | info | Post-quantum cryptography already in use (code, signatures, certificates, TLS) |

Run `pqscan rules` for each rule's suggested fix.

## Limits

`pqscan` is a pattern-based scanner, not a full cryptographic bill of materials (CBOM). It reads source, config and key files line by line, so it can miss crypto hidden behind wrappers or in compiled dependencies, and it can flag a line that only mentions an algorithm. Treat the output as an inventory to review, not a certification. Post-quantum matches in comments get no credit, so it errs toward reporting work still to do.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
