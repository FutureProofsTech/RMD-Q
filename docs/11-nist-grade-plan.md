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
| Ciphertext size | 768 / 1088 / 1568 B | 768 / 1248 / 1664 B (Cat I TIED; III/V trail 160/96 B) | MEASURED |
| Signature size (all Cats) | ML-DSA: 2420 / 3309 / 4627 B | 1186 / 1762 / 2338 B measured in C (v5; nh=0, +3 B at nh=1) | MEASURED; ≈half ML-DSA (0.49×/0.53×/0.51×); joint hardening retracted (K15e: MQ leg carried no soundness; deleted in v5 after P0.2) |
| Speed (same-box C) | OpenSSL 3.5.9 ML-KEM as-shipped | k=3 17.1/13.1/16.4 µs keygen/encap/decap | MEASURED; 9 of 9 op-size cells ahead (0.45-0.66x) as of the K15c re-pin (keygen 10.2/17.1/25.0 µs at k=2/3/4); cross-primitive |
| Decrypt-failure rate | ≤ 2^-138 bar | 2^-184.9 / 2^-192.7 / 2^-205.3 | MEASURED (margin) |
| Crypto core object size | ~10+ KB typical | ≤ 8 KB both primitives | MEASURED: 7.3 KiB linked core (M4 -Os); raw 9.2 KiB (K8 note) |
| Assumption diversity | Module-LWE | Joint lattice+MQ | DONE (assumption) |
| Public review period | Years | Open now | OPEN |

## K4 — Pareto push (rows measured 2026-10-18; K4.2 optimizations landed)

- Speed, same-box (`taskset -c 2` pinned medians, 300 reps; RMD-Q
  default build vs OpenSSL 3.5.9 ML-KEM as-shipped; evidence
  `docs/audit/evidence/k4-parity-bench.log`): keygen/encap/decap µs —
  k=2 37/47/61 vs 22/15/24; k=3 67/75/89 vs 34/21/32;
  k=4 106/115/135 vs 51/28/43. RMD-Q trails OpenSSL here by ~1.7-3.6x;
  OpenSSL's ML-KEM internals (possible platform-optimized paths) were
  not audited, and the old "0.16 ms" figure was ours alone — the row is
  now a real same-box comparison, honest about the direction.
  Two measured K4.2 wins cut our side 30-40% (all KATs byte-identical,
  `timing-smoke` 0 sign-jumps on both NTT backends): (1) `-O3` for the
  production build — `-O2` was leaving 2.2x in `keccakf` (2344 -> ~1030
  cycles/permutation, reference-C quality; SHAKE128/1024B squeeze
  4558 -> 2190 ns) and catches a latent buffer bug in the legacy toy
  harness (fixed); (2) `barrett8` rewritten to 32-bit lanes (`vpmulld`
  one-uop products; all NTT operands < q so every product < 2^24) —
  halves the AVX2 Barrett cost.
- K4.3 -- 4-way Keccak for `expand_A` (c/keccak4x_avx2.c): the k^2
  matrix-entry SHAKE128 squeezes are independent and same-length, so
  they run as one 4-way AVX2 permutation (groups of 4, leftover scalar).
  Measured 2.27x vs 4 scalar calls; byte-identical (fips202_test +
  selftest equiv checks; every KAT re-passed).
- K4.4 -- (1) `rmdq_cbd` removed its per-coefficient runtime modulo (the
  old `d %= q` compiled to idiv; for d in [-eta, eta] and eta < q one
  masked add is exactly equivalent, general modulo kept otherwise);
  (2) AVX2 vectorized pointwise base-mul (`basemul8` in ntt_avx2.c:
  3 barrett8 + shuffles per 8 coefficients, replaces 5 scalar
  Barrett/products per pair) for matvec and polymul; (3) exhaustive
  Barrett-bound check (docs/audit/barrett_bound.c,
  evidence k4-barrett-bound.log) proved the 16-bit-split t can undershoot
  the true floor by 1 and the second masked correction is required
  (12675 of 3329^2 products) — the K4.2 code was already correct, its
  comment was fixed.
  Final medians (median-of-medians over four pinned runs; per-run spread
  up to ~10% under background load; evidence k4-parity-bench.log):
  k=2 27/37/52, k=3 49/58/68, k=4 72/75/97 µs vs OpenSSL
  22/15/22, 33/21/32, 51/28/41 — trail 1.3-2.8x (from 3-7x at K4.1
  start; cumulative -40..-60% our side). Cat I keygen is 1.3x.
  Remaining levers recorded in docs/06 item 6.
- K5 -- primitive suite swap LANDED (commit 10ab147, 2026-10-18):
  BLAKE3 (hash + XOF) and ChaCha20 (streams/PRF) replace SHAKE128/256 +
  SHA3 across KEM, signature, toys, ref model, KATs. Mapping is 1:1 on
  formats/lengths: A-expansion = BLAKE3-XOF (same tag/seed/idx input;
  squeeze reduced 1024->512 B, XOF prefix property => byte-identical A);
  all former SHAKE128 streams (s/e sparse, CBD, sig mask/challenge,
  planted-MQ) = `rmdq_prf_stream(in) = ChaCha20(key=BLAKE3(b"RMDQ-prf"||in,32),
  nonce 0, ctr 0)`; all SHAKE256 hashes (mu, pk_hash, sigma, coins, KDF,
  cseed, 2B c_scalar) = BLAKE3-XOF. Keccak files retired
  (fips202/keccak4x/fips202_test deleted). All KATs regenerated from the
  ref model; C<->Python primitive cross-check (500 cases) added to
  `make test`. Verified byte-exact: 8/8 KEM KATs, sigprod 512/768/1024,
  sig_v1, toy/fo KEMs; full gate ALL_OK.
  Perf (same method as K4.4; loadavg ~1.5-1.8; evidence
  k5-parity-bench.log); K7 SIMD refresh (k7-simd-bench.log) and K8
  SIMD+algorithmic round (k8-simd-bench.log): k=2 14/12/16, k=3
  27/22/26, k=4 41/33/38 µs vs
  OpenSSL 22/14/21, 30/19/33, 51/28/43 — RMD-Q ahead in 7/9 cells
  (0.64-0.88x; only encapsulate at k=3/k=4 trails, 1.17-1.18x); every
  cell faster than the K4.4 Keccak suite (keygen -11..-20%). The OpenSSL
  row is now a cross-primitive reference (ML-KEM is Keccak-based), kept
  and clearly labelled. EVA refreshed: 48 alarms (better than 51
  pre-K5), zero from the new primitives; coverage 1307/1449 statements
  (90%). M4 -Os: linked core 7456 B (K8 +672 B portable codecs; K5 was
  6784 B, +404 B vs Keccak), API 17028+32 B.
  Superseded levers: per-poly SHAKE batching (K4.3 keccak4x removed),
  scalar-Keccak tuning.
- Object size (`make -C c m4-check m4-footprint`; evidence
  `docs/audit/evidence/k5-m4-size.log`): linked core footprint 7456 B
  text at Cortex-M4 -Os with `--gc-sections` (production entry set of
  `rmdq_api.o` via `nm -u`; test-only cross-check NTT variants dropped
  as dead code) — under the 8 KB target;   raw core objects 9468 B
  (2540 rmdq + 1588 blake3 + 436 chacha20 + 4904 ntt; K8 added +672 B
  portable fast codecs — the AVX2 kernels are host-only `#ifdef`; K5
  was 8796 B, +404 B vs Keccak's fips202 1620 B). Full
  KEM+signature API package: 17028+32 B
  text+data (K5 +380 B text). RAM: core 24 KiB static workspace (k=4
  matvec), API layer ~354 KiB static scratch (bss 363328 B) — relevant
  for small-MCU users, not a size row.
- Ciphertext size III/V: the original wire rule evaluated two candidates
  only. The K4 full-grid sweep (`ref/failure_exact.py`, evidence
  `docs/audit/evidence/k4-failure-sweep.log`: every (du,dv) candidate
  with exact per-KEM failure; overlapping rows reproduce the committed
  spec numbers exactly) found strictly smaller wires that still clear
  the ≤2^-160 bar: 768 (12,3) 1248B exact 2^-192.7 and 1024 (12,4)
  1664B exact 2^-205.3, replacing the (12,12) raw wires (1536/1920B) —
  a 288B/256B Pareto win with margins 33/45 bits above target. 512
  (10,4) 768B confirmed Pareto-optimal ((10,3) fails 2^-137.3). Wire
  frozen per set, API `comp=1` generalized (per-set du,dv), KATs added
  (`kat_kem768_comp*.json`, `kat_kem1024_comp*.json`), C byte-exact via
  `make test768 test1024 test-api`; `spec/03` + `docs/13` updated.
- K6 -- one-truth documentation pass (2026-10-18): research paper,
  whitepaper, yellowpaper, and docs re-baselined on the shipped state —
  measured C sig wires 2362/3520/4678 B (v4 then; v5 re-baseline
  1186/1762/2338 B in K16.6 — v3/v4 records in docs/12/P0),
  frozen
  (10,4)/(12,3)/(12,4) wires, failures 2^-184.9/2^-192.7/2^-205.3, CBMC
  3,626 all-inputs core checks + 3,531 challenge-sampler checks (0
  failed), bench 11.8x multiply / 15.0x matvec-k2 (fresh run), NTT-KEM
  1.36M M4 cycles projected, K5 suite throughout; PDFs rebuilt.
- K7 -- cryptanalysis closes (2026-10-18): BKW pinned to ACFFP
  2012/636 + PKC 2014 constants (2^296.7/2^437.7/2^578.5 classical;
  modulus switching p>=q; exponent-halving sensitivity still at/above
  the lattice legs at I/III and >2^256 at V); quantum-walk sieving QRAM
  column 2^{0.2570b} added to the estimator (2^101/182/268; primary
  stays 0.265); ternary quantum combinatorial envelope S^0.225 =
  2^229/380/507; Chen 2024 poly-time claim withdrawn + 2025 repair
  rebutted (tracked); hints-variants closed with value/zero/exact-
  support curves (exact-support 2^42 at k=2 -- support is the side
  channel crown jewel; MQ filter is a verifier, not a generator).
  Evidence k7-bkw.log, k7-hints-variants.log, k7-estimator.log;
  spec/07 N3c closed at analysis level.
- K7 -- SIMD primitives (2026-10-18): AVX2 BLAKE3 kernels (single
  compress 4x32 rows + 8-block root XOF) in c/blake3_avx2.c and
  8-block ChaCha20 in c/chacha20_avx2.c; blake3.c/chacha20.c dispatch
  on __AVX2__, Cortex-M4/other platforms keep the portable C90 path.
  Primitive squeezes 2.1-2.4x (xof512 585->256 ns, chacha512 630->259;
  microbench k7-simd-bench.log); E2E parity refresh: k=2 25/35/49,
  k=3 43/51/58, k=4 58/67/84 us vs OpenSSL 20/14/21, 30/18/29,
  46/25/39 (gain scales with k^2: ~1-2% / ~6% / ~8%; shared-host
  caveat). Byte-exactness: all KATs + portable-vs-avx2 dump parity
  (200 cases) + Python model cross-check (400 lines); strict
  -Wconversion on the SIMD TUs; M4 objects unchanged.
- K8 — SIMD + algorithmic optimizations (2026-10-18): shared-transform
  encaps/decaps (`rmdq_encaps_uv_avx2`/`rmdq_ntt_dot_avx2`: one Ahat
  pass, one rhat/bhat pointwise pass per side, `k` redundant forward
  NTTs removed), AVX2 compress/decompress + CBD eta=2, scalar fast
  pack/unpack 12/10/4/3-bit, and SIMD tail-layer NTT kernels
  (fwd_len4/len2, inv_len2/len4). Measured (`k8-simd-bench.log`, pooled
  interleaved 3x3000 vs the K7 binary): k=2 14/12/16, k=3 27/22/26,
  k=4 41/33/38 µs vs OpenSSL 22/14/21, 30/19/33, 51/28/43 — ahead in
  7/9 cells (0.64-0.88x; only encapsulate at k=3/k=4 trails at
  1.17-1.18x). NTT microbench fwd 1.10 -> 0.41 µs, inv 1.05 -> 0.40 µs.
  Byte-exact: all KATs + exhaustive codec differentials + 64-round NTT
  dump parity vs the pre-K8 binary; strict/m4/sanitize graded; M4
  portable path +672 B (host-only AVX2 `#ifdef`'d out).

## Milestones

- **M1 — Parameter freeze (Cat I/III/V).** Sets, rationale, KAT alignment.
  Check: `spec/03` updated + estimator numbers published. DONE 2026-10-16
  (RMD-Q-512/768/1024; lattice leg at/above ML-KEM in-model at all sets).
- **M2 — KEM at all sets.** Python KATs + C byte-exact harnesses + failure
  analysis per set. Check: `run_all.sh` green incl. new suites. DONE
  2026-10-16 (kem768/kem1024 C cross-checks pass sparse+CBD; wire rule
  measured: (10,4)/(12,3)/(12,4); failures 2^-184.9/2^-192.7/2^-205.3 —
  the III/V wires were tightened by the K4 sweep, see K4 note above).
- **M3 — CT-only + hardened.** Delete speed-path branches, `hardened` flags
  default, CBMC on new code. Check: `make test` == CT build. DONE
  2026-10-16 (dispatch defaults flipped to `_ct` twins in `rmdq.h`/`ntt.h`;
  all KATs byte-identical on the default build; `mitm_toy32` keeps an
  explicit speed-path opt-in as an offense tool; timing-smoke still 0
  jumps; `ct-test` retained as a compat alias).
- **M4 — Production signature.** Spec + Python + C + KATs + proof sketch.
  DONE 2026-10-16: mechanism (`rmdq_sig_prod.py` v3 hints), C port
  (`c/sig_prod.c` byte-exact K=2/3/4), C SIGNING + sig API
  (`rmdq_sig_keygen/sign/verify`, planted-MQ byte-exact vs
  Python KATs; the sampling stream was swapped to the PRF in K5), proof
  sketches with gap tables (`docs/14`).
  Compressed C-FO DONE (768 B wire, sparse+CBD, byte-exact K/Kreject).
- **M5 — Submission package.** Docs + API + KAT bundle a reviewer can run
  blind. Check: fresh-machine reproduce passes. DONE 2026-10-16
  (`c/rmdq_api.h/.c` public KEM AND signature API, `c/kat_verify.c` blind
  bundle over all production KEM vectors (8 at the time; 12 since the
  compressed wires landed), `docs/13-submission.md`
  stranger's guide, fresh-clone `run_all.sh` green);
  C signature API covered above; fresh-clone reproduction is in CI.
- **M6 — Independent evaluation.** The project publishes the attack
  surface, KATs, open gaps, and audit record. Independent cryptanalysis
  and implementation review are welcome and useful, but they are not a
  project gate and are not used as a quality caveat. The evidence stands
  or falls on the artifacts.

## Non-goals (unchanged)

No proprietary claims on the arithmetic; no weakening of the v0.1 audit
record; no deployment recommendation. Toy scales STAY as attack
calibration (they are how we prove our attacks bite) — "no toys" means no
toy-grade *deliverables*, not deleting the kill-phase evidence.
