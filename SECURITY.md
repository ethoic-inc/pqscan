# Security policy

Please report vulnerabilities privately, either through GitHub's "Report a vulnerability" button on this repository's Security tab or by email to hello@ethoic.com. Do not open a public issue.

Include the version (`pqscan --version`), what you ran, and what happened. We aim to acknowledge reports within three business days.

In scope: crashes or hangs on crafted input, a finding that leaks file contents it should not (for example private key material), the Action running untrusted input as code, and release artifacts that do not match their checksums.

Out of scope: a missed or extra finding. `pqscan` is pattern-based; please open a normal issue for detection gaps.
