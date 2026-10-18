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
| Full KEM k=2 (measured, same box) | — | keygen/encap/decap ≈ 12/8/11 µs (K11; was 25/35/49 at K7) | — |
| Full KEM k=3 / k=4 (K11) | — | 20/13/14 µs / 29/19/20 µs | — |

CT twins: 1.12× (NTT 4.0 → 4.5 µs) and 1.07× (schoolbook, n=256). CT-NTT
being near-parity is explained: the tables killed the fast path's
per-block `pow()`. Barrett is branchless (objdump-verified 0 jumps) since
the M3 round; NTT butterflies are 4×-unrolled (ILP, identical schedule,
KAT-proven). The fixed-schedule rank-count subsetter replaced the
sort/Fisher-Yates samplers (byte-exact regen): full-trial CBD 0.10 ms,
sparse 0.12 ms (`trial_kem`, 20k trials). Same-box ML-KEM baseline
(OpenSSL 3.5.9) is measured — full context and caveats in the README
performance note; evidence `k5-parity-bench.log`, `k7-simd-bench.log`,
`k8-simd-bench.log`, `k9-simd-bench.log`, `k10-simd-bench.log`,
`k11-simd-bench.log`.

## K8 AVX2 kernels (measured 2026-10-18; `k8-simd-bench.log`)

The `./c/bench` rows above measure the portable C90 paths
(`rmdq_poly_mul_ntt` / `rmdq_mat_vec_mul_ntt`, `nm`-verified); the
shipped AVX2 build runs `rmdq_ntt_*_avx2` through the KEM API.

- Tail-layer kernels (`fwd_len4/len2`, `inv_len2/len4`: 2/4-block merges
  with in-register permutes, FWT/ZINVW table drives, byte-identical):
  forward 1.10 µs → 0.41 µs, inverse 1.05 µs → 0.40 µs (~2.6×). The
  len≤4 layers had been ~70% of forward time (tail-off probe: 0.28 µs).
- Shared-transform planning (`rmdq_encaps_uv_avx2`, `rmdq_ntt_dot_avx2`):
  encaps/decaps pass u and v through one rhat/bhat pointwise pass instead
  of `k` redundant forward transforms per side.
- AVX2 compress/decompress (fast division, exhaustively domain-checked)
  and CBD eta=2; pack/unpack got scalar fast paths (codecs were ~10.7% of
  the op, now ~2%).
- End-to-end k=2 improves to 14/12/16 µs; vs OpenSSL 3.5.9 as-shipped
  RMD-Q leads 7 of 9 op/size cells (0.64×–0.88×), trailing only
  encapsulate at k=3/k=4 (1.17×); all KATs byte-exact.

## K9 AVX2 kernels (measured 2026-10-18; `k9-simd-bench.log`)

- `barrett8` rewritten to compute all four 32×32 products with
  `vpmaddwd` (measured 2× `vpmulld` throughput on this core): exact
  because every operand is < 2^15 and the 15-bit split keeps `t < 2^14`
  (`t·q < 2^26`); output is the same canonical `p mod Q`, NTT dump
  byte-identical, and the two K4.4-proven masked corrections still
  suffice (split + `MU < 2^26/Q` each undershoot by at most 1). Removes
  all `vpmulld` from the NTT: forward 0.41–0.45 → 0.34–0.38 µs, inverse
  0.40–0.44 → 0.35–0.39 µs.
- ChaCha20 keystream tail uses one padded `blocks8` call into a 512-B
  scratch for tails ≥ 256 B (768 B stream: 573–633 → 518–556 ns, no
  regression below the threshold), cutting `rmdq_prf_stream` cost.
- NTT wide loops are 2×-unrolled (neutral, kept byte-identical).
- End-to-end K9 (k=2) 13/13/15 µs; vs OpenSSL 3.5.9 as-shipped RMD-Q
  now leads **8 of 9** op/size cells (0.60×–0.95×); only encapsulate at
  k=4 remains at 1.05× (parity).

## K10 AVX2 kernels (measured 2026-10-18; `k10-simd-bench.log`)

- Wide DIT layers (len 128..8) now run with coefficients as 16-bit
  lanes (16 per ymm) and multiply via 16-bit Montgomery REDC (`mont16`,
  probe: 1.44 cycles per 16 coeffs vs ~10 for `barrett8`), with zetas
  pre-folded into the Montgomery domain (`RMDQ_FWT_M`/`RMDQ_ZINVW_M`,
  generated and self-checked by `ref/ntt_mont_tables.py`; REDC emulated
  on all 259,922 pairs + `mont(a,FWT_M) == a*FWT mod q` for all a,k).
  One int↔short conversion per transform (`pack16`/`expand16`, exact:
  canonical inputs < 2^15). Tail layers (len 4/2) and pointwise keep the
  32-bit path. Forward 0.36 → 0.22 µs, inverse 0.37 → 0.24 µs (~1.7×
  again); 64-round NTT dump byte-identical to the committed build.
- End-to-end K10 (k=2) 13/10/12 µs; vs OpenSSL 3.5.9 as-shipped RMD-Q
  now leads **9 of 9** op/size cells (0.51×–0.89×). K10 cut K9 by
  keygen −9..−10%, encaps −15%, decaps −17..−18%; cumulative since K7
  (k=2 baseline 24.6/35.4/49.1): keygen ~1.9×, encaps ~3.5×, decaps
  ~4.1×.

## K11 AVX2 kernels (measured 2026-10-18; `k11-simd-bench.log`)

- Tail layers (len 4/2) and pointwise moved to the same 16-bit Montgomery
  path as K10's wide layers; the 32-bit `barrett8` chain is gone. Tails
  get twin 2×16-coeff kernels (len=2 via a self-inverse gather pshufb
  encoding the K8 coefficient perm `[0,1,4,5,2,3,6,7]`); pointwise
  `basemul16` (two `mont16` + swaps + 16-bit blend) folds its three
  `R^-1` factors back with one `fix16` per block (`R2 = 2^32 mod q`).
  Probe: pointwise ~27 → ~14-15 cycles per 16 coeffs.
- The whole transform is now one `pack16`/`expand16` pair around pure
  16-bit kernels, including the final `NINV128` Montgomery scaling pass
  inside `inv16_core`. Forward 0.22 → 0.13 µs, inverse 0.24 → 0.12 µs
  (~2×); cumulative vs K7 ~8-10× both directions. 64-round NTT dump
  byte-identical to the committed K10 build.
- End-to-end K11 (k=2) 12/8/11 µs (k=3 20/13/14, k=4 29/19/20); vs
  OpenSSL 3.5.9 as-shipped RMD-Q leads 9 of 9 op/size cells at
  0.44×-0.67×. Re-pinned 2026-10-18 after the K12.1 decaps fix (same
  protocol; harness committed): k=2 12/8/10, k=3 19/13/17, k=4 27/19/22,
  9 of 9 at 0.43×-0.68× — `docs/audit/evidence/k12-e2e-repin.log`. K15
  re-pin after the Track 5 levers (same protocol): k=2 10.3/8.0/10.2,
  k=3 17.3/13.1/16.3, k=4 25.5/19.1/22.7 µs, 9 of 9 at 0.43×-0.66× —
  `docs/audit/evidence/k15-e2e-repin.log` (keygen cells −5..−11% vs K12
  from the sparse-sampler sweep and the ChaCha 16-block streams).
  K15c re-pin after the idiv removal + declass rewrites (same protocol,
  appended): k=2 10.2/8.0/10.5, k=3 17.1/13.1/16.4, k=4 25.0/18.9/22.8 µs,
  9 of 9 at 0.45×-0.66× (keygen −1..−2% vs K15). K11 cut K10 by keygen −10..−15%, encaps −20..−24%,
  decaps −23..−27% (per-cell minima; the 512 keygen/decaps cells were
  bimodal this session — see evidence); cumulative since K7 (k=2
  baseline 24.6/35.4/49.1): keygen ~2.1×, encaps ~4.3×, decaps ~4.4×.
- Build fix (caught by `run_all.sh` during K11): the K10
  dependency-only rule `ntt_avx2.c: ntt_tables_mont.h` was the
  Makefile's first rule, so it silently became the default goal and
  plain `make` built nothing. The header is now an explicit
  prerequisite of every AVX2 NTT consumer target (`touch`-verified;
  GNU make does not propagate through recipe-less file rules).

## Projected Cortex-M4 (static model, `ref/m4_cycles.py`)

PROD-256 k=2 KEM ≈ 1.36M cycles (~8.1 ms @168 MHz); k=3 ≈ 2.98M
(~17.8 ms). Schoolbook-only would be ~16.1M/96 ms at k=2. Model
assumptions documented in-file (45c/mod64, BLAKE3 8c/B, ChaCha20 4c/B);
M4 execution evidence is static only (no hardware on site).

## Stack (M4 target, `-fstack-usage`, 2026-10-18)

Streaming path ≤ 64 B (`poly_mul_stream` 28 B, `mat_vec_stream` 56 B, NTT
fwd 64 B / inv 112 B); BLAKE3 ≤ 312 B, ChaCha20 248 B; NTT matrix-vector
≤ 1104 B; batch schoolbook `poly_mul` 2096 B (2 KB local accumulator —
streaming variant is the embedded path); NTT scratch 24 KB shared static
(was 60 KB per-function statics). See [embedded](embedded.md).

## Correctness proof status (arithmetic only)

Barrett (MU=20158) exhaustively proven over all 11M products
(`./barrett_test`); NTT equivalence + roundtrip on LCG vectors
(selftest); ZINVW table verified (`pow(z,-1)` agreement, all 127).
