# Security policy

## Scope

In scope: the cryptographic core (`c/rmdq.c`, `c/ntt.c`, `c/ntt_avx2.c`,
`c/blake3.c`, `c/chacha20.c`), the public API (`c/rmdq_api.c`), the Python
reference (`ref/`), the known-answer bundles, and the packaged artifacts
(wire formats, parameters, failure bounds).

The shared-assumption signature track was **redesigned** after the P0
finding: v4 (large-q, verifier range-checks first, full-width `py`
binding) is shipped as `rmdq_sig4_*` with the retargeted forgery rejected
in CI (`docs/audit/P0-signature-forgery.md`, `docs/17-sig-v4-design.md`).
The v3 `rmdq_sig_*` entry points remain intentionally broken (regression
corpus); reports against v3 are known findings, not new vulnerabilities.
The joint v4 claim is conditioned on P1 (planted-MQ response
unforgeability), named open in `docs/14-proof-sketches.md` §B.

Documented limitations are not vulnerabilities: RMD-Q is a research
prototype, claims no NIST category, and is not recommended for deployment
(`docs/06-open-items.md`, `docs/audit/REPORT.md`). Cryptanalytic attacks on
the assumption itself — at any scale — are the most valuable reports and
are explicitly wanted.

## Reporting

Preferred: GitHub private vulnerability reporting — **Security** tab →
**Report a vulnerability** (Security Advisory). If unavailable, email
`futureproofs@proton.me` with `RMD-Q SECURITY` in the subject.

Please include: the revision (tag or commit hash), platform and toolchain,
a minimal reproduction (command and artifact), expected vs. observed
behavior, and the impact if confirmed. Do not open a public issue for an
unpatched vulnerability; public *break attempts* against the conjecture
go through the "Break attempt" issue template instead.

## Process

Confirmed findings are fixed, or — where a fix requires redesign — recorded
in `docs/audit/` with the same prominence as every prior result; this
project publishes its breaks. Timelines are best-effort; there is no bug
bounty.
