# Contributing

Issues and pull requests are welcome. For a new rule or a false positive, include a small snippet that shows it.

## Development

```bash
cargo fmt
cargo clippy --all-targets -- -D warnings
cargo test
cargo run -- scan examples/demo
```

- Rules live in `src/rules.rs` (source and config patterns), `src/keys.rs` (PEM, certificates, SSH keys) and `src/tls.rs` (live endpoints).
- Every new rule needs a positive test and, where it could misfire, a negative one (a hybrid line, modern config, or prose).
- Severity follows urgency: classical key exchange is `high`, classical signatures `medium`, informational JOSE and hash findings `low`.
- Never print private key material. Report keys by type and location only.
- Never claim post-quantum readiness the code does not show: matches in comments get no credit.

Questions: hello@ethoic.com.
