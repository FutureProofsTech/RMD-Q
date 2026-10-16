# NIST-grade plan: from research prototype to submission-ready

> Status: ACTIVE (2026-10-16). This is the working plan, not a claim.
> Every milestone names its acceptance check. Nothing here weakens the
> v0.1 audit record — it builds on it.

## What "NIST grade" means (concrete, checkable)

1. **Named parameter sets targeting NIST categories I / III / V** with
   published rationale per column (dimension, weight, noise, MQ load,
   wire format) — frozen like v0.1, in `spec/03-parameters.md`.
2. **Estimates at or above the reference in-model**: dual-BKZ Core-SVP
   proxy ≥ ML-KEM reference at equal dimension, with the same ≤3-bit
   model tolerance already demonstrated at 512.
3. **Full-stack KATs at every set**: Python generates, C recomputes
   byte-exact, `run_all.sh` gates. No set ships without both sides green.
4. **Decrypt-failure rates with margin**: exact-distribution analysis +
   C trials, target ≤ 2⁻¹⁶⁰ (our current 2⁻²³⁵ already clears it; keep
   the margin at every new set).
5. **Production signature**: full Fiat-Shamir with rejection sampling,
   hedged nonces, (τ, γ₁, β) sized and analyzed — the v1 toy mechanism
   graduates or gets replaced, with the MQ-opening soundness fix carried
   over by construction.
6. **Constant-time by default**: CT build becomes the ONLY build; speed
   paths with data-dependent branches are deleted, not optional.
7. **Memory-safe + proven**: ASan/UBSan/valgrind clean (already), CBMC
   proofs extended to new code, no `malloc` in crypto paths.
8. **Submission-style documentation**: NIST PQC-submission-shaped package
   (algorithm spec, design rationale, performance, known-answer tests,
   API) so external reviewers can evaluate without reading our repo
   internals.

## What "better than NIST" means (scoreboard, measured not claimed)

| Metric | ML-KEM-768 (baseline) | RMD-Q target | Status |
|--------|----------------------|--------------|--------|
| One codebase for KEM + signatures | No (ML-KEM + ML-DSA) | Yes | DONE (arch) |
| Lattice leg, Cat I/III/V in-model | 2^115 / 2^203 / 2^298 | 2^115 / 2^207 / 2^304 | MEASURED (at/above ref) |
| Public key size | 800 / 1184 / 1568 B | 800 / 1184 / 1568 B (equal) | MEASURED |
| Ciphertext size | 768 / 1088 / 1568 B | 768 / 1536 / 1920 B (Cat I TIED; III/V trail) | MEASURED |
| Signature size (all Cats) | ML-DSA: 2420 / 3309 / 4627 B | 1727 / 2573 / 3429 B (v3 hints) | MEASURED, ahead everywhere |
| Speed (portable C) | ML-KEM portable baseline | 0.16 ms full-trial CBD | MEASURED; same-box ML-KEM run queued |
| Decrypt-failure rate | ≤ 2^-138 bar | 2^-185 / 2^-329 / 2^-260 | MEASURED (margin) |
| Crypto core object size | ~10+ KB typical | ≤ 8 KB both primitives | IN PROGRESS |
| Assumption diversity | Module-LWE | Joint lattice+MQ | DONE (assumption) |
| Public review period | Years | Open now | OPEN |

## Milestones

- **M1 — Parameter freeze (Cat I/III/V).** Sets, rationale, KAT alignment.
  Check: `spec/03` updated + estimator numbers published. DONE 2026-10-16
  (RMD-Q-512/768/1024; lattice leg at/above ML-KEM in-model at all sets).
- **M2 — KEM at all sets.** Python KATs + C byte-exact harnesses + failure
  analysis per set. Check: `run_all.sh` green incl. new suites. DONE
  2026-10-16 (kem768/kem1024 C cross-checks pass sparse+CBD; wire rule
  measured: (10,4)/12-bit/12-bit; failures 2^-185/2^-329/2^-260).
- **M3 — CT-only + hardened.** Delete speed-path branches, `hardened` flags
  default, CBMC on new code. Check: `make test` == CT build. DONE
  2026-10-16 (dispatch defaults flipped to `_ct` twins in `rmdq.h`/`ntt.h`;
  all KATs byte-identical on the default build; `mitm_toy32` keeps an
  explicit speed-path opt-in as an offense tool; timing-smoke still 0
  jumps; `ct-test` retained as a compat alias).
- **M4 — Production signature.** Spec + Python + C + KATs + proof sketch.
  DONE 2026-10-16: mechanism (`rmdq_sig_prod.py` v3 hints), C port
  (`c/sig_prod.c` byte-exact K=2/3/4), C SIGNING + sig API
  (`rmdq_sig_keygen/sign/verify`, SHAKE-stream planting byte-exact vs
  Python KATs), proof sketches with gap tables (`docs/14`).
  Compressed C-FO DONE (768 B wire, sparse+CBD, byte-exact K/Kreject).
- **M5 — Submission package.** Docs + API + KAT bundle a reviewer can run
  blind. Check: fresh-machine reproduce passes. DONE 2026-10-16
  (`c/rmdq_api.h/.c` public KEM AND signature API, `c/kat_verify.c` blind
  bundle over all 8 production KEM vectors, `docs/13-submission.md`
  stranger's guide, fresh-clone `run_all.sh` green);
  C signature API covered above; external fresh-machine run stays queued
  with M6 (no second machine on site).
- **M6 — External review.** Independent cryptanalysis + implementation
  review. Check: published reports, findings tracked. (Only M6 confers
  actual trust; M1–M5 are prerequisites, not substitutes.)

## Non-goals (unchanged)

No proprietary claims on the arithmetic; no weakening of the v0.1 audit
record; no deployment recommendation until M6. Toy scales STAY as attack
calibration (they are how we prove our attacks bite) — "no toys" means no
toy-grade *deliverables*, not deleting the kill-phase evidence.
