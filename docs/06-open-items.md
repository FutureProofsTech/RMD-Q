# Open items (honest backlog, updated as work lands)

1. **Planted-P keygen [DONE v2, analysis in docs/07]**: supports independent
   of s, solved fix coeff, resample-to-nonzero + pad pure-random. Fix coeffs
   uniform (chi2 17.4 vs H0 15); end-to-end FO roundtrip on planted n=256/t=8
   key. Residual: pad-term zero-coord hint (accepted, documented).
   Kill-phase rounds 1-3 DONE: planted n=16 Gröbner BASIS in ~2s (sympy)
   / 0.3-0.5s (msolve) but FULL msolve solve >300s even at n=16 --
   basis-trivial, solution-enumeration-hard (the variety is huge; attacker
   must filter for the sparse root). msolve GB scaling with bounds:
   n=16 ~0.5s, n=24 180s, n=28 OOM, n=32 OOM at 114GB (both kernel-logged)
   at 114GB on 16 cores (kernel-logged). Pure-MQ (no bounds) GB trivially
   terminates everywhere (0.1s) but recovers nothing (positive-dimensional).
   Hardness sits where theory says: bounds force zero-dimensionality and
   drive the blowup. Planted vs random MQ show NO
   measurable non-genericity at n=16 (both trivial GB with bounds; without
   bounds planted needs zero F4 rounds vs random deg-4 -- same 0.0s class).
   Bardet d_reg bounds uninformative here (15/27/None vs observed 2-4).
   Support floor 2^411 at prod. Hybrid-guessing round 1 DONE (docs/09):
   optimum g=0, enumeration validated, wt lever quantified (wt=256 closes
   gap). Joint XL model DONE round 2: MQ subsystem contributes negligibly
   (XL infeasible at prod even with field equations); lattice path binds
   in-model. msolve scaling: 0.5s/180s/OOM/OOM across n=16/24/28/32.
   K7 (2026-10-18) CLOSED the hints-variant/BKW/quantum-walk items
   (analysis level; evidence k7-hints-variants.log, k7-bkw.log,
   k7-estimator.log; exact-support leakage 2^42 at k=2 — protect the
   support first). NEXT: larger-scale regularity study (N3a residual).
2. **CT-NTT [DONE; K3 CLOSED]**: branch-free twins + ZINVW
   table + masked accumulation; equivalence-tested + `ct-test` KEM256 green
   (docs/05). Timing smoke AUTOMATED (`make timing-smoke`: 0 sign-jumps in
   4 CT fns, reference still shows its js). K3 (docs/results/formal-core.md):
   WP toolchain operational (frama-c 33 + alt-ergo 2.4.3 via /usr/local/bin
   wrapper; why3 driver note; z3 5.1.0 usable after all -- `-wp-prover
   alt-ergo,z3` closes every former residual). WP five runs, all green:
   core 120/120, codec 147/147, butterfly 58/58, NTT (fwd/inv, scalar+CT,
   + extracted 4x blocks) 714/714 -- object-level NTT closed with zero
   schedule axioms via finite-set enumeration invariants and proof-code
   extraction (see formal-core.md §5; probe/matrix completeness argument),
   basemul 76/76. CBMC all-inputs stands as the independent layer
   (barrett 0/1182 failed incl. x <= Q^2; sub/add_q_masked; bits harness
   0/871 failed incl. symbolic widths 1..16 and toy-q symbolic-d bounds;
   a CT==scalar basemul CBMC harness was attempted and abandoned:
   division circuits exceed a 15-minute budget in all solver configs).
   EVA campaign re-baselined (K5.5, after the primitive swap; evidence
   formal-core-eva.log): 90% statement coverage 1307/1449, 48 summary
   alarm instances (36 uninit reads, 8 invalid mem, 4 overflow), ZERO
   alarms from blake3.c/chacha20.c (the byte-wise block fill was rewritten
   with memcpy/memset so EVA sees full initialization; the pre-K5 Keccak
   campaign had 51 alarms at 1249/1366) + quantified
   status-unknown noise; EVA caught FOUR real driver defects: cbd eta=3
   buffer size, pack domain violations, k=2 A/Ahat 512->1024, and
   out 256->512 (the last had truncated the analysis). Basemul CT congruence CLOSED
   (all-inputs composition: CBMC barrett/sub_q_masked + WP chain lemma
   in clean context via euclidean decomposition
   `a1*b1*z == Q*((a1*b1)/Q)*z + p2*z`, docs/audit/wp_basemul_chain.c
   23/23). Pipeline lift CLOSED (K3.3): whole c/ntt.c proved 1979/1979 --
   canonicality + workspace contracts for poly-mul/matvec entry points
   and batch_fwd (production config; toy fallbacks dead under the
   precondition). Still open: EVA noise reduction; toy-fallback `%`
   (toy-only).
3. **Sampling [DONE, K2.3]**: production sampler is
   `rmdq_sample_sparse_ct` / `sample_sparse_poly_ct` -- fixed-schedule
   rank-count selection over 16-bit stream keys, branch-free, no rejection
   loop; wired into keygen/encaps/decaps (rmdq_api.c), kem256.c, kem_fo.c,
   trial_kem.c; all KATs regenerated, C/Python byte-identical; legacy
   Fisher-Yates retained only for historical KATs/offense probes and is
   compiled out under `-DRMDQ_NO_LEGACY`; `make no-legacy-test` now covers
   sparse KATs too (the old exit-2 skip is gone). CBD stays for error
   randomness.
4. **Prod params freeze [ESTIMATES DONE, docs/08 + spec/07 — NO CLAIMS]**:
   dual-BKZ validates within 3 bits on Kyber512 (20 bits optimistic on 768,
   stated); fpylll BKZ-constant check agrees 0.3%; ours ~5-7 bits under
   same-N reference IN-MODEL. Exact failure distributions computed
   (v0.1 profile: uncompressed 2^-910..2^-512; compressed (10,5)
   2^-268.6, (10,4) 2^-235.4 — all far under the 2^-138 bar; current
   sets + K4-tightened wires: spec/03). wt ALIGNED to 192 (0 failures
   re-measured). FO proof sketch written (docs/10): GAP-1 game hops
   spelled out, GAP-2 spreadness is an analysis draft (256-bit coin
   domain + 500/500 distinct measured; full ciphertext bound still open,
   `docs/security-roadmap.md` G-A1). Sig tau=39 works end-to-end at n=256
   (measured slack 64, 2x margin). Dual-advantage formula validated
   end-to-end via fpylll (within ~1 bit, conservative). 100k
   compressed (10,5) C trials: 0 failures.
   BLOCKING for Cats (post-K7): MQ rationale (N3b), planted kill-phase
   at scale (N3a regularity), GAP-3/4 (proofs), Sig analysis (v5 shipped:
   MQ leg deleted after P0/P0.2; signature-side proof gaps closed in
   K16.5; joint claim retracted — P1 dissolved, K15e). K7 closed
   hints-variants/BKW/quantum-walk at analysis level.
5. **Toolchains [CLOSED]**: arm-none-eabi-gcc-cs, valgrind,
   libasan/ubsan installed. ASan+UBSan clean, valgrind 0 errors
   (selftest/kem_fo/kem256), M4    `-Werror` clean (K5.5 re-measure, 2026-10-18;
   evidence k5-m4-size.log: rmdq 2540B (K8 +672B portable fast codecs;
   the K8 AVX2 kernels are host-only `#ifdef`) + blake3 1588B + chacha20
   436B + ntt 4904B raw text = 9468B core objects; linked deployment
    footprint 7456B via `make m4-footprint`, gc-sections (K5 was 6784B,
    +404B vs the Keccak suite fips202 1620B); v0.1 was 7382B; frames
    ≤56B as measured then — current re-measure (2026-10-18): BLAKE3
    ≤312B, streaming ≤64B, NTT mat-vec ≤1104B, batch schoolbook 2096B
    (`docs/results/embedded.md`)). fpylll installed: BKZ-constant
   cross-check agrees 0.3% at β=20/25/35 (β=45 dim-200 exceeds patience;
   trend flat, documented).
   NOTE: ntt.o bss dieted to 24KB shared workspace (was 60KB per-function
   statics); still too fat for small MCUs — streaming path or
   caller-provided buffers required first (`make m4-check` pins).
 6. **Perf [K8 SIMD+ALGORITHMIC MEASURED 2026-10-18]**: taskset-pinned
     medians, 3000 reps, interleaved A/B (K7 binary vs K8 tree) and
     OpenSSL 3.5.9 ML-KEM as-shipped in the same runs (evidence
     `docs/audit/evidence/k8-simd-bench.log`; K5/K7 history in
     `k5-parity-bench.log`, `k7-simd-bench.log`): keygen/encap/decap us,
     median-of-medians over three runs (per-run spread up to ~14% under
     background load) — k=2 14/12/16 vs OpenSSL 22/14/21;
     k=3 27/22/26 vs 30/19/33; k=4 41/33/38 vs 51/28/43. RMD-Q is now
     AHEAD in 7 of 9 op/size cells (0.64-0.88x); only encapsulate at
     k=3/k=4 trails (1.18x/1.17x). K8 cut the K7 build by keygen
     -29..-43%, encaps -50..-67%, decaps -54..-67% via: shared-transform
     encaps/decaps (`rmdq_encaps_uv_avx2`/`rmdq_ntt_dot_avx2` — one
     rhat/bhat pointwise pass serves u and v, no redundant per-vector
     forward transforms), AVX2 compress/decompress (fast division,
     exhaustively domain-checked) + CBD eta=2, scalar-specialized
     pack/unpack (12/10/4/3-bit; codecs ~10.7% -> ~2%), and SIMD
     tail-layer NTT kernels (fwd_len4/len2 + inv_len2/len4; fwd
     1.10us -> 0.41us, inv 1.05 -> 0.40; the len<=4 layers were ~70% of
     forward time). Byte-exactness: all KATs + 64-round NTT dump parity
     vs the pre-K8 binary + exhaustive codec differentials;
     timing-smoke still 0 sign-jumps. OpenSSL ML-KEM is Keccak-based, so
     this column is a CROSS-PRIMITIVE reference, kept clearly labelled.
     Accumulated wins since K4.1: -O3 build + 32-bit-lane barrett8 +
     CBD idiv removal + AVX2 vectorized pointwise basemul8 + K5 suite +
     K7 AVX2 BLAKE3/ChaCha20 (all equiv-checked, KATs byte-exact).
 6b. **Perf [K9 SIMD MEASURED 2026-10-18]**: same method, interleaved
     A/B (K8 binary vs K9 tree; evidence `docs/audit/evidence/k9-simd-bench.log`).
     K9 = `barrett8` rewritten to compute all four 32x32 products with
     `vpmaddwd` (measured 2x `vpmulld` throughput on this core; exact via
     15-bit split keeping t < 2^14, canonical output unchanged, NTT dump
     byte-identical, K4.4 two-correction bound still sufficient) + ChaCha20
     keystream tail via padded `blocks8` scratch for tails >= 256 B.
     k=2 13/13/15 vs OpenSSL 22/15/24; k=3 25/20/23 vs 34/21/33;
     k=4 38/30/34 vs 51/28/41. RMD-Q is now AHEAD in 8 of 9 op/size
     cells (0.60-0.95x); only encapsulate at k=4 remains at 1.05x
     (parity). K9 cut K8 by keygen -8..-16%, encaps -1..-13%, decaps
     -14..-21%. K4.4 exhaustively settled the barrett8 second-correction
     question (docs/audit/barrett_bound.c; 2nd correction required for
     12675 of 3329^2 products — code was already correct, comment fixed).
     Remaining levers: BLAKE3 XOF tail batching (expand_A 768B = 512
     root8 + 4 single compress; ~17% of op), chacha blocks8 lane
     scheduling (32 live ymm -> spills), sparse-sampler micro-tiling,
     1024/encaps (OpenSSL Keccak A-absorption is its bottleneck, ours is
     BLAKE3 XOF). Ahat precompute is now in the
     hot path (bench: cold 14.7us vs Ahat-hot 9.2us). Montgomery: wide
      layers DONE (K10, see 6c); tails/pointwise DONE (K11, see 6d).
      M4 DSP assembly after C freeze.
 6c. **Perf [K10 SIMD MEASURED 2026-10-18]**: same interleaved A/B
     method (K9 binary vs K10 tree; evidence
     `docs/audit/evidence/k10-simd-bench.log`). K10 = wide NTT layers
     (len 128..8) in 16-bit Montgomery: 16 lanes/ymm, `mont16` REDC
     (probe 1.44 cy/16 coeffs vs ~10 for barrett8), zetas pre-folded
     into the Montgomery domain by `ref/ntt_mont_tables.py`
     (self-checked: REDC vs emulation on 259,922 pairs, mont(a,FWT_M)
     == a*FWT mod q for all a,k; header byte-deterministic), one
     pack16/expand16 per transform (exact, inputs canonical < 2^15).
     NTT dump 64 rounds byte-identical; all KATs byte-exact; strict +
     m4-check + sanitize pass; timing-smoke 0 sign-jumps. Fwd
     0.34-0.38 -> 0.22 us, inv 0.35-0.39 -> 0.24 us. E2E: k=2
     13/10/12 vs OpenSSL 22/15/24; k=3 23/17/19 vs 34/21/32; k=4
     34/25/28 vs 51/28/43 -> RMD-Q ahead in **9 of 9** op/size cells
     (0.51-0.89x). K10 cut K9 by keygen -9..-10%, encaps -15%, decaps
     -17..-18%. Remaining NTT levers: tail kernels (len 4/2) and
     pointwise basemul8 still 32-bit (~3/4 of remaining NTT time);
     BLAKE3 XOF batching; chacha blocks8 lane scheduling.
 6d. **Perf [K11 SIMD MEASURED 2026-10-18]**: same interleaved A/B
     method (K10 binary vs K11 tree; evidence
     `docs/audit/evidence/k11-simd-bench.log`). K11 converts what was
     left to 16-bit Montgomery: tail layers (len 4/2, twin 2x16-coeff
     kernels; len=2 via a self-inverse gather pshufb encoding the K8
     coeff perm [0,1,4,5,2,3,6,7]) and pointwise `basemul16` (two
     mont16 + swaps + 16-bit blend; three R^-1 factors folded back with
     one `fix16` per block via `RMDQ_MONT_R2 = 2^32 mod q`); `inv16_core`
     does the final NINV128 scaling as a Montgomery pass
     (`RMDQ_NINV128_M`); drivers are pack16 -> kernels -> expand16. The
     32-bit barrett8 chain is fully removed. Generator self-checks PASS;
     stage-by-stage differential harness + 64-round NTT dump byte-
     identical; all KATs byte-exact; strict + m4-check + sanitize pass;
     timing-smoke 0 sign-jumps. Pointwise probe ~27 -> ~14-15 cy/16
     coeffs; fwd 0.21-0.22 -> 0.125-0.139 us, inv 0.25-0.27 -> 0.12 us.
     E2E: k=2 12/8/11 vs OpenSSL 22/15/24; k=3 20/13/14 vs 34/21/33;
     k=4 29/19/20 vs 51/28/44 -> ahead in **9 of 9** op/size cells
     (0.44-0.67x). [Re-pinned 2026-10-18, same protocol, after the K12.1
     decaps fix: k=2 12/8/10, k=3 19/13/17, k=4 27/19/22 us vs OpenSSL
     0.43-0.68x, 9 of 9; harness now committed, evidence
     docs/audit/evidence/k12-e2e-repin.log.] [K15 re-pin, same protocol,
     after the Track 5 levers: k=2 10.3/8.0/10.2, k=3 17.3/13.1/16.3,
     k=4 25.5/19.1/22.7 us vs OpenSSL 0.43-0.66x, 9 of 9; evidence
     docs/audit/evidence/k15-e2e-repin.log.] [K15c re-pin, same protocol,
     after the idiv removal + declass rewrites: k=2 10.2/8.0/10.5,
     k=3 17.1/13.1/16.4, k=4 25.0/18.9/22.8 us vs OpenSSL 0.45-0.66x,
     9 of 9; appended to the same evidence log.]
     K11 cut K10 by keygen -10..-15%, encaps -20..-24%,
     decaps -23..-27% (per-cell minima; 512 keygen/decaps cells were
     bimodal this session). Also fixed (caught by run_all during K11):
     the K10 dependency-only rule `ntt_avx2.c: ntt_tables_mont.h` was
     the Makefile's first rule -> it became the default goal and plain
     `make` built nothing; the header is now an explicit prerequisite of
     all 13 AVX2 NTT consumer targets (touch-verified). Remaining NTT
     levers: BLAKE3 XOF batching; chacha blocks8 lane scheduling;
     possible pack16/expand16 fold into the first/last layer.
 6e. **Perf [K15 SIMD MEASURED 2026-10-18]**: Track 5 opens. BLAKE3
     XOF tail batching: `rmdq_blake3_root8_tail_avx2` stores 1..8 of the
     8 computed output blocks (root8 is now a wrapper), and `b3_xof2`
     batches 256..511-byte tails (4..7 whole blocks) instead of serial
     single compressions — the 784-byte sig4 `expand_a4` squeeze runs
     512 + 256 + one single (was 512 + 5 singles). Probe (interleaved,
     taskset -c 2, 5 rounds): median 607.2 -> 471.3 ns/squeeze (-22.4%,
     1.29x); sig4 sign k=2 non-regressed (new <= base every round,
     within session noise). KATs byte-exact, primitives_test OK,
     run_all ALL_OK, timing-smoke 0 sign-jumps; KEM path untouched
     (expand_A = clean 512 B root8). Evidence
     `docs/audit/evidence/k15-simd-bench.log`. ChaCha20 16-block twin
     (lever 2): `rmdq_chacha20_blocks16_avx2`, two interleaved 8-lane
     streams with state re-derived for the feed-forward (kills the
     dependency-bound ~1.1 ops/cycle of the 8-block kernel); 217.0 vs
     265.2 ns/512 B (-18.2% per byte) interleaved medians, all paths
     byte-exact vs the Python oracle (8000-case dump; 1024/1025/1500/
     2048 spot shapes), KEM-768 keygen 11.5->11.2 us (~2%; encaps/
     decaps unchanged — their streams are <768 B), run_all ALL_OK.
     Rejected on measurement: 8-block register rescheduling (no gain);
     pack16/expand16 fold evaluated (20 ns of the 146 ns fwd NTT —
     sub-1% e2e ceiling, parked). Sparse sampler (lever 3): XOR-biased
     keys + 4-way batched rank sweep in `rmdq_sample_sparse_ct`
     (2631->2102 ns/call w=64; KEM-768 keygen cbd=1 11.2->10.0 us,
     cbd=0 decaps 24.1->21.5 us; 200k-case differential byte-identical,
     same fixed access schedule). Remaining Track 5 levers: deeper
     ChaCha re-layout (4-block diagonal) or sorting-network rank —
     both large rewrites, only if profiling ever re-justifies them.
7. **Fixed across rounds**: SHAKE multi-block squeeze overflow, k=2 matrix
   flatten bug, NTT inv layer-order + sort-direction bugs, KAT prefix-length
   bug, kem256 e1 weight transcription, kem256 undersized K buffers
   (-Warray-bounds), Sig linear-term defect (homogeneous-quad restriction),
   KAT generators hardcoding params instead of emitting `p.*` (caught by
   wt=192 alignment; `tests/test_kat_meta.py` guards required fields);
   kem_fo tamper buffers sized for n=16 but indexed by runtime n
   (-Wstringop-overflow at -O3; harness now load-guards n==16).
