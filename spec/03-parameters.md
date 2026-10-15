# 03 — Parameter sets (frozen v0.1)

`w` = per-polynomial weight bound (`W_total = k*w`). `B_e` = residual slack.

| set | n | q | k | eta | w/poly | eta_e | t | m | wire | purpose |
|-----|---|---|---|-----|--------|-------|---|---|------|---------|
| TOY-16 | 16 | 17 | 1 | 1 | 4 | 1 | 2 | 4 | raw | brute-force seconds; sig toy |
| TOY-32 | 32 | 97 | 1 | 1 | 6 | 1 | 3 | 6 | raw | MITM/Gröbner calibration |
| PROD-256 | 256 | 3329 | 2 | 2 | 128 | 2 | 8 | 12 | 12-bit | primary target; KATs green |
| PROD-384 | 256 | 3329 | 3 | 2 | 160 | 2 | 10 | 12 | 12-bit | estimates only; NO KATs yet |

## Per-column rationale

- `n=256, q=3329`: THE standard lattice ring (same as ML-KEM/FIPS 203) --
  chosen deliberately for NTT reuse, mature cryptanalysis of the ring
  itself, and implementation comparability. Novelty is claimed ONLY for the
  joint assumption and constructions, never the arithmetic.
- `k=2/3`: module rank; scales dimension N=512/768 matching ML-KEM-512/768
  for apples-to-apples comparison.
- `eta=2`, `eta_e=2`: CBD-standard noise levels (Kyber-compatible margins).
- `w=128 (k=2)`: total weight 256 = the hybrid-analysis recommendation
  (docs/09): closes the 5-bit model gap to the Kyber reference at ~zero
  size cost. Aligned in KATs/tests 2026-09-25 (was 64; KAT churn logged).
  `w=160 (k=3)`: same density class; analysis pending (flagged).
- `t=8/m=12 (k=2)`: MQ load; Gröbner scaling (0.3s@16, 180s@24) and XL
  infeasibility at prod support this shape; degree-of-regularity study open.
- Wire `12-bit`: lossless packing (sizes: pk ~0.8KB, ct ~0.8/1.1KB,
  sig ~2.0/2.7KB unpacked-conjectured). Compressed `(10,5)` analyzed
  (2^-268.6 exact) but not wired.

## What is NOT specified here

Sig prod parameters (challenge tau/gamma1/beta with size analysis),
compressed wire formats, KATs for PROD-384 (partial), any security category
mapping. See 07 for the blocking list.

---

# v0.2-draft — NIST-target sets (ACTIVE TRACK, 2026-10-16)

These sets target NIST categories I / III / V head-on. Status is
"candidate": estimates + KATs + C cross-checks land with the freeze;
external review (plan M6) is what promotes candidate → trusted.

| set | NIST target | n | q | k | eta | w/poly | W_total | eta_e | t | m | wire | fail rate |
|-----|-------------|---|---|---|-----|--------|---------|-------|---|---|------|-----------|
| RMD-Q-512 | Category I | 256 | 3329 | 2 | 2 | 128 | 256 | 2 | 8 | 12 | (10,4) | 2⁻¹⁸⁴·⁹ |
| RMD-Q-768 | Category III | 256 | 3329 | 3 | 2 | 160 | 480 | 2 | 10 | 12 | 12-bit | 2⁻³²⁸·⁹ |
| RMD-Q-1024 | Category V | 256 | 3329 | 4 | 2 | 160 | 640 | 2 | 12 | 16 | 12-bit | 2⁻²⁶⁰·² |

Wire rule (measured, `failure_exact.py`): the strongest compression whose
exact per-KEM failure rate clears 2⁻¹⁶⁰ with margin. (10,4) fails at k=3
(2⁻⁸⁰·⁵) and k=4 (2⁻⁴⁸·⁸); (11,5) fails at k=4 (2⁻¹⁰¹·⁴) and is marginal
at k=3 (2⁻¹⁵⁴·⁴) — so 768/1024 ship lossless 12-bit wire. Sizes follow:
768 pk 1184B (= ML-KEM-768 exactly), ct 1536B; 1024 pk 1568B (= ML-KEM-1024
exactly), ct 1920B. Ciphertext size is where we trail — recorded openly
in the plan scoreboard.

Rationale deltas vs v0.1: RMD-Q-512 == PROD-256 with the compressed
(10,4) wire now the default (2⁻²³⁵ exact failure rate keeps margin);
RMD-Q-768 promotes PROD-384 (was estimates-only) to full KATs + C;
RMD-Q-1024 is new (k=4, same density class as k=3, MQ load t=12/m=16
scaled with dimension). Supersedes: PROD-384 row above (folded into
RMD-Q-768); sparse-only defaults (CBD is now a first-class flavor at
every set, not an afterthought).
