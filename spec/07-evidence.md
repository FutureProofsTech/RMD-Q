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
| N2 | Reductions | FO sketch with game hops (docs/10); G-A1 spreadness analysis draft only; G-A2 modeled, not reduced | OPEN: G-A1/G-A2, FO/QROM, full v5 proof; see docs/security-roadmap.md |
| N3a | Planted-MQ hardness | uniformity stats; msolve curve 0.5s/180s/>1200s/OOM; Bardet uninformative | PARTIAL: larger-scale regularity study open |
| N3b | Joint lattice+MQ | Historical record only; KEM has `t=0`; `joint_hardness.py` shows the lattice relation already pins the secret; joint multiplier retracted | NOT CLAIMED for shipped system |
| N3c | Hybrid/hints/BKW | guessing g=0; K7: value/zero/exact-support curves, BKW pinned (2^296.7/437.7/578.5; p>=q), quantum-walk 0.2570 QRAM column, ternary S^0.225 envelope | CLOSED at analysis level (K7; no BKW/quantum implementations -- directional) |
| N4 | Side channels | K3: WP 1979/1979 NTT + CT congruence (CBMC+WP chain); timing-smoke automated; K7 exact-support leakage quantified | PARTIAL: end-to-end timing theorem + power/EM/fault out of scope v0 |
| N5 | Sig security | v5 shipped, KAT-pinned; P0/P0.2 records; signature-side proof gaps closed where possible; full EUF-CMA proof not written | PARTIAL: full proof + QROM tightness open; see docs/security-roadmap.md |
| Sizes | pk/ct/sig bytes (03) | KEM pk 800/1184/1568, ct 768/1248/1664 (raw 1152/1536/1920); v5 sig 1186/1762/2338, pk 1552/2320/3088, sk 4624/6928/9232 | DONE (KAT-pinned) |

## Review guide (where to attack this spec)

1. `02-problem.md`: the planted-MQ record is historical; the shipped KEM
   has no MQ (`t=0`). Attack the lattice-only KEM in `04-kem.md`.
2. `04-kem.md`: FO transform soundness over the lattice relation; implicit-reject edge cases.
3. `05-signature.md`: the shipped v5 single opening (the v4 dual opening was removed after P0.2); the homogeneity restriction in the v1-v4 record — necessary and sufficient?
4. `ref/joint_hybrid.py`: XL counting assumptions; find a cheaper joint path.
5. `ref/estimate_security.py`: the 20-bit N=768 optimism — model bug or reality?
