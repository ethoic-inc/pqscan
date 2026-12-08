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

1. Live: v0.1.0 released 2026-12-08 (immutable releases on; macOS binary checksum and provenance verified by hand). v1.0.0 is prepared on this branch.
2. Maintainer: `cargo login` with a crates.io token, then `cargo publish --locked` from main after this merges (name `pqscan` was free on 2026-12-08).
3. Tag `v1.0.0`; then in the release's web UI tick "Publish this Action to the GitHub Marketplace" (needs the org's Developer Agreement and 2FA; web UI only). The name "PQScan" had no Marketplace match on 2026-12-08.
4. After each release, bump the `release-action` CI job and the README pin to the new tag.
5. GitHub macOS runners are capacity-limited: a job cancelled with 0 steps ("not acquired by Runner") is a rerun, not a code failure.

## Known limits

- Pattern-based, not a full CBOM. PKCS#8 private key algorithm is not decoded.
- No Windows release binary (aws-lc-rs build needs NASM/CMake).
