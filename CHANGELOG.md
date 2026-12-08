# Changelog

## 1.0.0 (2026-12-08)

- First stable release. Same rules and output as 0.1.0; the CLI flags, exit codes, JSON and SARIF shapes are now covered by semver.
- CI runs the Action from a published release to check the download, checksum and provenance path.

## 0.1.0 (2026-12-08)

- First release: `scan` for source, config, PEM and SSH key files; `tls` for live endpoints with an `X25519MLKEM768` offer; `rules`.
- Text, JSON and SARIF 2.1.0 output; `--fail-on`, `--exclude`, `pqscan:ignore` and `.pqscanignore`.
- Composite GitHub Action with SARIF output and checksum-verified release downloads.
