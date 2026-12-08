# Handoff

Updated 2026-12-08.

## State

- v0.1.0 is built on `claude/initial-scanner`: Rust CLI (`scan`, `tls`, `rules`), text/JSON/SARIF output, composite Action, CI, release workflow.
- Not yet public: the `ethoic-inc/pqscan` repo, first release, crates.io and Marketplace listing all wait on the maintainer's OK.

## Verified locally

- Unit and integration tests pass; clippy clean.
- Pre-publish review fixed: key text never echoed by other rules, linear PEM scan capped at 1,000 headers per file, file names sanitised against ANSI and workflow-command injection, repo-relative SARIF paths, all-or-nothing releases with build provenance, Linux binaries built on 22.04.
- Demo scan: 5 high, 5 medium, 3 low, 1 post-quantum.
- Live TLS: cloudflare.com, google.com, example.com negotiate X25519MLKEM768; expired.badssl.com reports classical key exchange and a failing certificate.
- Ran on several real-world repos in under 0.4 s each with plausible findings.

## Next

1. Maintainer: approve creating the public repo and pushing; turn on immutable releases in repo settings before the first tag; CI must pass on GitHub (the Action smoke job is only testable there).
2. Tag `v0.1.0` to build release binaries, then confirm the Action's download and provenance check work with `@v0.1.0` (check the run's notice line).
3. Optional after release: `cargo publish`, Marketplace listing.

## Known limits

- Pattern-based, not a full CBOM. PKCS#8 private key algorithm is not decoded.
- No Windows release binary (aws-lc-rs build needs NASM/CMake).
