# Changelog

Notable changes per release. Dates follow the repository's release tags;
v0.3.1 is the current release.

## v0.3.1 — 2026-10-18

SIMD and finalization revision of the v0.3 line (the K8–K11 work rounds
plus the documentation consolidation).

### Added

- GitHub Actions CI (`.github/workflows/run-all.yml`) running the full
  `run_all.sh` gate on every push and pull request; CI badge in the README.
- `Dockerfile` (pinned Ubuntu 24.04 base, GCC + `gcc-arm-none-eabi` +
  Python deps) for one-command containerized verification.
- `CONTRIBUTING.md` (evidence rules, byte-exactness discipline, frozen
  parameters), `SECURITY.md` (private disclosure via GitHub advisories or
  the project email), `CITATION.cff`, `.zenodo.json` (archival metadata),
  and issue templates including a structured "Break attempt" form.
- `paper/` de-jargonized: internal milestone codes removed from all three
  documents (now descriptive terms only).

### Changed

- AVX2 backend extended and retimed: shared-transform encaps/decaps
  (K8), `vpmaddwd` Barrett8 plus ChaCha20 tail kernel (K9), 16-bit
  Montgomery wide NTT layers with pre-folded zetas (K10), and 16-bit tail
  layers plus `basemul16` (K11) — the entire transform is now 16-bit
  Montgomery and the 32-bit `barrett8` chain is gone. NTT forward
  1.10 → 0.13 µs and inverse 1.05 → 0.12 µs across the rounds; KEM E2E
  12 / 8 / 11 µs at k=2.
- Head-to-head KEM comparison vs OpenSSL 3.5.9 ML-KEM as shipped: ahead in
  **9 of 9** operation/size cells (0.44–0.67×).
- Stack-frame claims corrected from fresh `-fstack-usage` on the M4 build:
  streaming path ≤ 64 B (batch schoolbook 2,096 B), BLAKE3 ≤ 312 B,
  NTT matrix-vector locals ≤ 1,104 B. Core footprint 7,456 B text /
  24,656 B bss (raw objects 9,468 B).
- README rewritten to final state: current highlights, KEM parity table,
  performance, verification, quick start, API; historical deltas moved to
  this changelog.
- Papers fact-reconciled with the shipped state (core size 7,456 B; API
  secret-key definition; signature track marked suspended throughout) and
  given a formal-style pass; all three PDFs rebuilt.

### Notes

- All known-answer tests byte-exact across every round; `run_all.sh` ends
  in `ALL_OK`, fresh-clone verified at the K11 revision; the tagged
  release re-verifies the same gate.

## v0.3 — October 2026

The NIST-grade track.

### Added

- Frozen Category I/III/V parameter sets (RMD-Q-512/768/1024) with the
  measured wire rule: (10,4)/(12,3)/(12,4) → 768/1248/1664-byte
  ciphertexts (Category I ties ML-KEM-512 exactly).
- KEM at all three sets in C and Python, byte-exact against each other,
  sparse and CBD flavors, compressed wire end to end, implicit rejection
  on every path.
- Exact decrypt-failure analysis by convolution (2^-184.9 / 2^-192.7 /
  2^-205.3 per KEM) plus 300k zero-failure C trials.
- Constant-time-by-default build; measured CT penalty 1.04–1.17×; timing
  smoke tests and Welch t-test.
- Public API (`c/rmdq_api.c`) and a blind KAT bundle (12/12 production
  vectors provable through the API alone).
- Cryptanalysis program: kill-phase attack log, dual-BKZ/hybrid/XL/BKW/
  quantum-walk estimates with regression pins, challenge instances L1–L4.
- Audit report (`docs/audit/REPORT.md`) with CBMC/Frama-C/static/dynamic
  tooling results; findings A-01–A-10 and the kill-phase records.
- Papers: research paper, whitepaper, and yellowpaper.

### Findings

- **Signature track suspended.** The production signature construction is
  existentially forgeable as specified (no norm bound on the response);
  confirmed on both implementations and documented in
  `docs/audit/P0-signature-forgery.md`. The KEM is unaffected; signature
  tables are retained as the redesign record.

## v0.1 — September 2026

Initial design release: the RMD-Q assumption (noisy module-lattice
relation plus planted homogeneous-quadratic constraint over one sparse
secret), toy KEM and signature v1 with Python reference and first C
implementation, kill-phase attacks on the toy scales, and the first
specification under `spec/`.
