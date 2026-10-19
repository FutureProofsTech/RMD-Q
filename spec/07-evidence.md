# 07 — Evidence gap table

Each spec claim mapped to its evidence and review status. "Blocking" =
must resolve before the corresponding claim upgrades.

| # | Claim (where) | Evidence | Status |
|---|---------------|----------|--------|
| C1 | KEM correctness + failure rates (04) | `ref/failure_exact.py` (exact convolution; compressed wires); empirical 0-fail runs; compressed KATs byte-exact in C | DONE (analytic + KAT level) |
| C2 | FO mechanics (04) | `kat_fo16/cbd16`, `kat_kem256/768/1024(+cbd)` and comp twins green in C+Python incl. reject | DONE at KAT level (12/12 API vectors) |
| C3 | Toy breakability (02) | brute/MITM/LLL/Gröbner/msolve/hybrid at calibrated scales | DONE (ongoing: harder engines welcome) |
| C4 | Hygiene (00) | ASan/UBSan/valgrind/M4/strict/analyzer/smoke; EVA 48 alarms triaged, 90% coverage | DONE (re-run per change via `run_all.sh`) |
| C5 | Relative lattice estimates (02) | `ref/estimate_security.py` + fpylll 0.3% check; per-N deviations measured | PARTIAL: N=768 +20-bit optimism stated; corrected absolutes published |
| N2 | Reductions | FO sketch with game hops (docs/10); spreadness CLOSED (gamma>=255 analytic + 500/500) | PARTIAL: GAP-3/4 + Sig proofs (track suspended) |
| N3a | Planted-MQ hardness | uniformity stats; msolve curve 0.5s/180s/>1200s/OOM; Bardet uninformative | PARTIAL: larger-scale regularity study open |
| N3b | Joint lattice+MQ | XL model (lattice binds); joint toy demo; `joint_hardness.py`: single in-class solution, 3700-bit slack | PARTIAL: planted-structure attacks unmodeled |
| N3c | Hybrid/hints/BKW | guessing g=0; K7: value/zero/exact-support curves, BKW pinned (2^296.7/437.7/578.5; p>=q), quantum-walk 0.2570 QRAM column, ternary S^0.225 envelope | CLOSED at analysis level (K7; no BKW/quantum implementations -- directional) |
| N4 | Side channels | K3: WP 1979/1979 NTT + CT congruence (CBMC+WP chain); timing-smoke automated; K7 exact-support leakage quantified | PARTIAL: end-to-end timing theorem + power/EM/fault out of scope v0 |
| N5 | Sig security | mechanism + toy KATs; **P0 forgery found** (`docs/audit/P0-signature-forgery.md`) | SUSPENDED: redesign (large-q) not started; kept as record |
| Sizes | pk/ct/sig bytes (03) | pk 800/1184/1568; ct frozen 768/1248/1664 (raw 1152/1536/1920); sig C-measured 2158/3208/4275 (projection 1727/2573/3429) | DONE for KEM; sig wire measured on the suspended track |

## Review guide (where to attack this spec)

1. `02-problem.md`: is planted-MQ well-posed? Attack the uniformity argument.
2. `04-kem.md`: FO transform soundness over the joint relation; implicit-reject edge cases.
3. `05-signature.md`: the shipped v5 single opening (the v4 dual opening was removed after P0.2); the homogeneity restriction in the v1-v4 record — necessary and sufficient?
4. `ref/joint_hybrid.py`: XL counting assumptions; find a cheaper joint path.
5. `ref/estimate_security.py`: the 20-bit N=768 optimism — model bug or reality?
