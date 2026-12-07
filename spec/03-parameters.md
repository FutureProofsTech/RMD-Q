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
- Wire: `comp=0` is lossless 12-bit packing (mechanism/raw mode). The
  per-set compressed wires are the frozen default: (10,4)/(12,3)/(12,4)
  — see the set table and wire-rule paragraph below (K4 sweep).

## What is NOT specified here

Sig prod parameters (challenge tau/gamma1/beta with size analysis),
compressed wire formats, KATs for PROD-384 (partial), any security category
mapping. See 07 for the blocking list.

---

# v0.2 — NIST-target sets (FROZEN, K4.1 2026-10-17)

These sets target NIST categories I / III / V head-on. Status: frozen
(wires + defaults, K4.1); estimates, KATs and C cross-checks landed at
every set. No NIST category is claimed; the parameter and evidence
status is recorded in this repository.

| set | NIST target | n | q | k | eta | w/poly | W_total | eta_e | t | m | wire | fail rate |
|-----|-------------|---|---|---|-----|--------|---------|-------|---|---|------|-----------|
| RMD-Q-512 | Category I | 256 | 3329 | 2 | 2 | 128 | 256 | 2 | 8 | 12 | (10,4) | 2⁻¹⁸⁴·⁹ |
| RMD-Q-768 | Category III | 256 | 3329 | 3 | 2 | 160 | 480 | 2 | 10 | 12 | (12,3) | 2⁻¹⁹²·⁷ |
| RMD-Q-1024 | Category V | 256 | 3329 | 4 | 2 | 160 | 640 | 2 | 12 | 16 | (12,4) | 2⁻²⁰⁵·³ |

Wire rule (measured, `failure_exact.py`): the smallest wire whose exact
per-KEM failure rate clears 2⁻¹⁶⁰ with margin. The rule was first applied
to two candidates only — (10,4) fails at k=3/k=4 (2⁻⁸⁰·⁵ / 2⁻⁴⁸·⁸) and
(11,5) fails at k=4 (2⁻¹⁰¹·⁴) and is marginal at k=3 (2⁻¹⁵⁴·⁴) — and
768/1024 shipped the lossless 12-bit wire. The K4 sweep
(`docs/audit/evidence/k4-failure-sweep.log`) evaluated the full (du,dv)
grid including mixed lossless-u/compressed-v wires and found strictly
smaller wires that still clear the bar with margin at every set:
512 (10,4) 768B = ML-KEM-512 tie is Pareto-optimal (smaller candidates
fail: (10,3) 2⁻¹³⁷·³, (9,4) 2⁻⁶⁹·⁹); 768 moves to (12,3) 1248B (2⁻¹⁹²·⁷;
next smaller (12,2) fails 2⁻⁸⁸·³) and 1024 to (12,4) 1664B (2⁻²⁰⁵·³;
next smaller (12,3) fails 2⁻¹⁵²·⁶). Sizes follow: 768 pk 1184B
(= ML-KEM-768 exactly), ct 1248B; 1024 pk 1568B (= ML-KEM-1024 exactly),
ct 1664B. Ciphertext size still trails ML-KEM at III/V (by 160B/96B,
down from 448B/352B) — recorded openly in the plan scoreboard.

Rationale deltas vs v0.1: RMD-Q-512 == PROD-256 with the compressed
(10,4) wire the default (2⁻¹⁸⁴·⁹ exact failure rate keeps margin; K4
confirmed it Pareto-optimal against the full grid);
RMD-Q-768 promotes PROD-384 (was estimates-only) to full KATs + C;
RMD-Q-1024 is new (k=4, same density class as k=3, MQ load t=12/m=16
scaled with dimension). Supersedes: PROD-384 row above (folded into
RMD-Q-768); sparse-only defaults (CBD is now a first-class flavor at
every set, not an afterthought).
