# NTT speedup (v1 backend, q=3329 n=256 only)

## What was slow

Schoolbook negacyclic mul: O(n^2) = 65k mult-adds per multiply at n=256, each
with data-dependent zero-skips (fast but leaky) or branch-free (1.15x cost).
Full KEM projected ~16M M4 cycles (~98ms) — feasible but ~15x off ML-KEM pace.

## What changed

Standard 7-layer DIT NTT for this exact ring (X^256+1, q=3329), the same
transform shape standardized implementations use for ML-KEM. **Our novelty
remains the RMD-Q cryptosystem, not the arithmetic**: ring arithmetic for a
given ring is standard practice (like using a standard XOF). Everything
re-derived and independently verified:

1. `ref/ntt_gen.py` proves: forward pairs == direct CRT reduction mod
   (X^2-Z[i]) with odd-power moduli Z[i]=w^e (negacyclic proof), inv(fwd)==id,
   ntt-mul==schoolbook (5 trials). Tables emitted by script, never hand-copied.
2. `c/ntt.c` + `c/ntt_tables.h`: independent C implementation; selftest proves
   equivalence vs schoolbook on LCG vectors + fwd/inv roundtrip.
3. Barrett q=3329 (MU=20158): **exhaustively** proven over all 11M products
   (`./barrett_test`), max 1 correction.
4. `c/bench`: n=256 mul 48.6→7.5us (**6.0x**), mat-vec k=2 182.9→20.9us
   (**8.8x**). (Bring-up numbers; the current implementation measures
   49.8→4.2 µs (11.8×) and mat-vec 203.5→13.6 µs (15.0×) — canonical
   table in [ntt-performance](results/ntt-performance.md).)

## New numbers

- M4 projection (static count): PROD-256 k=2 KEM ~1.6M cycles (~10ms), k=3 ~3.4M (~20ms).
- Cost: NTT path needs ~2KB scratch (static buffers; single-threaded) vs O(1) streaming schoolbook. Speed-optimized vs RAM-optimized backends coexist; q!=3329 or n!=256 falls back to schoolbook automatically. M4 bss reality: ntt.o carries a 24KB static workspace (shared k=4-sized slices; was 60KB per-function statics) -- fine on host, fat for small MCUs; streaming path is the embedded story until buffers are caller-provided.
- Ahat update: precompute measured, not just planned -- hot 25.6us vs cold 32us (~20%; pointwise+inverse dominate).
- Remaining CT gap (CLOSED this round, see below): butterfly `if (x<0)`
  adjusts + `%` in basemul were data-dependent.

## Still to do (speed)

- Precompute Ahat — DONE (K8): keygen hot path + shared-transform
  encaps/decaps in `c/ntt_avx2.c` (`rmdq_encaps_uv_avx2` /
  `rmdq_ntt_dot_avx2`), plus AVX2 codecs/CBD and tail-layer NTT kernels
  (fwd 1.10→0.41 µs, inv 1.05→0.40 µs). Current table and evidence in
  [ntt-performance](results/ntt-performance.md) / `k8-simd-bench.log`.
- Barrett with `vpmaddwd` — DONE (K9): all four 32×32 products of
  `barrett8` are exact `vpmaddwd` (2× `vpmulld` throughput) via a 15-bit
  split; canonical output unchanged, NTT dump byte-identical (fwd
  0.41→0.36 µs, inv 0.40→0.37 µs). ChaCha tail `blocks8` scratch ≥256 B
  (768 B: −10..18%). Evidence `k9-simd-bench.log`.
- 16-bit Montgomery wide layers — DONE (K10): len 128..8 in 16-bit
  lanes (16/ymm) with `mont16` REDC and zetas pre-folded into the
  Montgomery domain (`ref/ntt_mont_tables.py` → `c/ntt_tables_mont.h`;
  REDC + zeta mappings exhaustively self-checked); one
  `pack16`/`expand16` per transform. Fwd 0.36→0.22 µs, inv 0.37→0.24 µs
  (further ~1.7×; ~3.7× vs K7). Evidence `k10-simd-bench.log`.
- 16-bit tails + pointwise — DONE (K11): tail layers (len 4/2, twin
  2×16-coeff kernels; len=2 via the self-inverse gather pshufb with the
  K8 coeff perm `[0,1,4,5,2,3,6,7]`) and pointwise `basemul16` (two
  `mont16` + swaps + 16-bit blend; three `R^-1` factors folded back with
  one `fix16` per block, `R2 = 2^32 mod q`) all on 16-bit lanes now; the
  final `NINV128` scaling is a Montgomery pass (`RMDQ_NINV128_M`). The
  32-bit `barrett8` chain is fully gone. Fwd 0.22→0.13 µs, inv 0.24→
  0.12 µs (~2×; ~8-10× vs K7); pointwise probe ~27→~14-15 cycles per 16
  coeffs; E2E k=2 12/8/11 µs, 9/9 cells ahead of OpenSSL. Evidence
  `k11-simd-bench.log`.
- M4 DSP assembly only after portable C is frozen.

## CT-NTT (landed)

Branch-free twins `rmdq_ntt_fwd_ct/inv_ct`, `rmdq_poly_mul_ntt_ct`,
`rmdq_mat_vec_mul_ntt_ct`: masked adds/subs, Barrett-only reduction,
precomputed `RMDQ_ZINVW` table (also removed the `pow()`-per-block crutch,
which is why CT is FASTER: 3.8us vs 7.3us fast-path).
- Equivalence: selftest proves CT == branching on LCG vectors (fwd, inv,
  roundtrip, mul, matvec) + `make ct-test` runs the full n=256 KEM
  cross-check under `-DRMDQ_NTT=_ct -DRMDQ_MATVEC_NTT=_ct` byte-identical.
- Objdump smoke (x86_64 -O2): CT fwd contains no sign-test jumps (`js/jns`
  absent); remaining conditionals are fixed-trip loop back-edges
  (secret-independent by construction). The branching twin retains one `js`
  on a reduce adjust. Smoke only, not a proof; formal object-level check
  (HOL-Light style) is out of scope for v0.
- Caveats: `>>31` arithmetic shift is implementation-defined (universal on
  gcc/x86_64+ARM, equivalence-tested); toy fallback path in `_ct` matvec
  still uses `%`+`if` (toy-only, documented); static scratch buffers are
  single-thread-only.
