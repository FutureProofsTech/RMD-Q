# Results: NTT and performance

Ring `(n,q) = (256,3329)` only (roots provably exist; schedule verified:
forward pairs equal direct CRT reduction, full multiply equals schoolbook).
Other params fall back to schoolbook automatically. Reproduce: `./c/bench`.

## Host x86-64, project build (AVX2, -O3), fresh run 2026-10-18

| Op (n=256) | Schoolbook | NTT | Speedup |
|------------|-----------|-----|---------|
| Poly multiply | 49.8 µs | 4.2 µs | **11.8×** |
| Matrix-vector k=2 | 203.5 µs | 13.6 µs | **15.0×** |
| Matrix-vector k=2 cold / Ahat-hot | — | 15.2 µs / 9.4 µs | — |
| Full KEM k=2 (measured, same box) | — | keygen/encap/decap ≈ 25/35/49 µs | — |

CT twins: 1.12× (NTT 4.0 → 4.5 µs) and 1.07× (schoolbook, n=256). CT-NTT
being near-parity is explained: the tables killed the fast path's
per-block `pow()`. Barrett is branchless (objdump-verified 0 jumps) since
the M3 round; NTT butterflies are 4×-unrolled (ILP, identical schedule,
KAT-proven). The fixed-schedule rank-count subsetter replaced the
sort/Fisher-Yates samplers (byte-exact regen): full-trial CBD 0.10 ms,
sparse 0.12 ms (`trial_kem`, 20k trials). Same-box ML-KEM baseline
(OpenSSL 3.5.9) is measured — full context and caveats in the README
performance note; evidence `k5-parity-bench.log` and `k7-simd-bench.log`.

## Projected Cortex-M4 (static model, `ref/m4_cycles.py`)

PROD-256 k=2 KEM ≈ 1.36M cycles (~8.1 ms @168 MHz); k=3 ≈ 2.98M
(~17.8 ms). Schoolbook-only would be ~16.1M/96 ms at k=2. Model
assumptions documented in-file (45c/mod64, BLAKE3 8c/B, ChaCha20 4c/B);
M4 execution evidence is static only (no hardware on site).

## Stack (M4 target, `-fstack-usage`)

Primitive frames ≤ 56 B; matrix-vector ~1100 B (locals); NTT scratch 24 KB
shared static (was 60 KB per-function statics). Streaming schoolbook path
kept for tiny RAM. See [embedded](embedded.md).

## Correctness proof status (arithmetic only)

Barrett (MU=20158) exhaustively proven over all 11M products
(`./barrett_test`); NTT equivalence + roundtrip on LCG vectors
(selftest); ZINVW table verified (`pow(z,-1)` agreement, all 127).
