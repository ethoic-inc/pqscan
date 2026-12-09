# Handoff

Updated 2026-12-09.

## State

- Live and open source (MIT): v1.0.0 released 2026-12-08 from `main` (immutable release; all three binaries pass checksum and `gh attestation verify`).
- crates.io: `pqscan` 1.0.0 published 2026-12-09; a clean `cargo install pqscan --locked` reports `pqscan 1.0.0`.
- GitHub Marketplace: listed as "PQScan" (Security, Code quality) at https://github.com/marketplace/actions/pqscan.

## Verified locally

- Unit and integration tests pass; clippy clean.
- Pre-publish review fixed: key text never echoed by other rules, linear PEM scan capped at 1,000 headers per file, file names sanitised against ANSI and workflow-command injection, repo-relative SARIF paths, all-or-nothing releases with build provenance, Linux binaries built on 22.04.
- Demo scan: 5 high, 5 medium, 3 low, 1 post-quantum.
- Live TLS: cloudflare.com, google.com, example.com negotiate X25519MLKEM768; expired.badssl.com reports classical key exchange and a failing certificate.
- Ran on several real-world repos in under 0.4 s each with plausible findings.

## Next

1. Releasing: bump `Cargo.toml` and `CHANGELOG.md`, merge, tag `vX.Y.Z`; the release workflow builds and attaches binaries. Then `cargo publish --locked` from main (maintainer's crates.io token; the account needs a verified email). In the release's web UI, keep "Publish this Action to the GitHub Marketplace" ticked (needs a passkey; a sudo prompt can drop the form, so re-submit after confirming).
2. After each release, bump the `release-action` CI job and the README pin to the new tag.
3. GitHub macOS runners are capacity-limited: a job cancelled with 0 steps ("not acquired by Runner") is a rerun, not a code failure.

## Known limits

- Pattern-based, not a full CBOM. PKCS#8 private key algorithm is not decoded.
- No Windows release binary (aws-lc-rs build needs NASM/CMake).
