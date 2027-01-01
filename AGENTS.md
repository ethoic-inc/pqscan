# pqscan: agent instructions

Public open-source repo from Ethoic Inc. Everything here is public: no credentials, no personal email, no private Ethoic details.

- Read `docs/HANDOFF.md` first for current state and next steps.
- Work on a `claude/<topic>` or `codex/<topic>` branch; open a PR to `main`.
- Gate before every PR: `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- Pin third-party Actions to full commit SHAs with the version in a comment.
- Rules: see CONTRIBUTING.md. Never print private key material; never give post-quantum credit the code does not show.
- Releases, crates.io publishing and Marketplace listing need the maintainer's explicit OK each time.
- Commit as the GitHub noreply address.
- Update `docs/HANDOFF.md` in the same PR when state, decisions or next steps change.

## Release (autonomous release rule)
Merging to main deploys: no. No deploying workflow on `main`, Pages project or other hookup (checked 2026-12-13); releases publish only on a `v*.*.*` tag and Action users pin tags.
- **Before:** record `git rev-parse origin/main`.
- **Deploy:** merge-only on `main` (GitHub releases publish on a `v*.*.*` tag; `crates.io` publishes manually via `cargo publish --locked` from `main`; both require maintainer approval).
- **Health check:** `cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked` exits 0.
- **Rollback:** open and merge a revert PR on `main`.
