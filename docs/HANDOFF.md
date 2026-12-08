# Handoff

Updated 2026-12-08.

## State

- v0.1.0 is built on `claude/initial-scanner`: Rust CLI (`scan`, `tls`, `rules`), text/JSON/SARIF output, composite Action, CI, release workflow.
- Not yet public: the `ethoic-inc/pqscan` repo, first release, crates.io and Marketplace listing all wait on Jake.

## Verified locally

- Unit and integration tests pass; clippy clean.
- Demo scan: 5 high, 5 medium, 3 low, 1 post-quantum.
- Live TLS: cloudflare.com, google.com, example.com negotiate X25519MLKEM768; expired.badssl.com reports classical key exchange and a failing certificate.
- Ran on several private Ethoic repos in under 0.4 s each with plausible findings.

## Next

1. Jake: approve creating the public repo and pushing; CI must pass on GitHub (the Action smoke job is only testable there).
2. Tag `v0.1.0` to build release binaries, then confirm the Action's download path works with `@v0.1.0`.
3. Optional after release: `cargo publish`, Marketplace listing.

## Known limits

- Pattern-based, not a full CBOM. PKCS#8 private key algorithm is not decoded.
- No Windows release binary (aws-lc-rs build needs NASM/CMake).
