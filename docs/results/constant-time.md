# Results: Constant-time posture and hygiene

> No formal timing proof exists (out of scope v0). What follows is measured.

## Timing inventory (`docs/04-ct-audit.md`)

| Component | Shape | Status |
|-----------|-------|--------|
| NTT butterflies (CT twins) | Masked adds/subs, Barrett-only | Branch-free; 0 sign-jumps |
| Basemul / accumulation | Barrett + masked | Branch-free |
| CBD sampling | Fixed loops, bit ops | Fixed-shape |
| Pack/unpack, sym suite (BLAKE3/ChaCha20) | Fixed loops | Fixed-shape |
| Schoolbook mul/matvec (default) | Zero-skips | Variable-time (speed path) |
| Sparse sampler (production) | Fixed-schedule rank count over 16-bit stream keys | Branch-free, fixed access pattern; no rejection loop |
| Sparse sampler (legacy FY) | Rejection loop on secret stream | Variable-time; retained for historical KATs / offense probes only |
| Python reference | Everything | Variable-time by design |
| Toy fallbacks (`%`, `if`) | Data-dependent | Toy-only, documented |

## Phase-1 finding (K2): variable-time sampler is on the production secret path

The earlier framing ("CBD is the fixed-shape option") does not hold:

- `rmdq_sample_sparse_rb` (c/rmdq.c:250) branches on the secret-derived stream:
  the rejection `do { ... } while (b >= bound)` loop, the `cnt > w` gate, and
  secret-indexed `sel[j]` accesses. It also cycles the stream (`used % rblen`)
  with **no termination bound** — a constant rejecting stream wedges it
  (observed live during `sample_probe` bring-up; for the K2-era
  SHAKE-derived streams the wedge event was ~2^-512 per call, and it
  disappears entirely under the fixed-schedule replacement).
- Callers (c/rmdq_api.c): keygen `s` at :78 uses it in **every** flavor
  (CBD does not cover `s`); sparse flavor additionally uses it for `e` (:91),
  `r` (:131), `e1` (:144), `e2` (:155) — i.e. encaps and, via FO
  re-encryption, decaps (CCA-relevant). Suspended sig paths :611/:623.
- `kem256.c` CBD mode exempts `r/e1/e2` (:315-332), but `kem256.c` has no
  keygen; the production keygen (`rmdq_kem_keygen`, rmdq_api.c) cannot avoid
  the sampler in any mode, and `RMDQ_NO_LEGACY` (which retires the sampler
  only for the encaps-side KAT binary; the API layer is not built with it)
  does not change that.
- Doc mismatch to fix in K2.3: c/rmdq.h:59-63 describes the sampler as
  insertion-sort "test-only" while the body is Fisher-Yates on a production
  path.

### Measured evidence (`c/sample_probe`, gcc -O2 -mavx2, rdtsc+lfence)

n=256, q=3329, eta=2, w=128, 512 B streams:

```
P1 20000 random streams: consumed bytes min=404 max=473
   consumed [400,425): n=3359  mean_cycles=4767
   consumed [425,450): n=15859 mean_cycles=5104
   consumed [450,475): n=782   mean_cycles=5545
P2 no-FY(v=0) consumed=256 mean=1910 min=1897
P2 FY-no-rej  consumed=384 mean=3446 min=3421
P2 FY-rej     consumed=426 mean=3645 min=3561
P2 random     consumed=425 mean=3726 min=3644
```

~13 cycles per extra stream byte; ~1.9x between FY-off and FY-on input
classes; cycle spread within one random distribution ~20%. Host-specific
numbers; the shape (data-dependent runtime) is the finding.

### Resolution (K2.3, implemented)

Fixed-schedule selection implemented as rank counting (simpler to audit
than a sorting network): positions are ranked by the total order on
`(key16, position)`; `rank_p` counts keys smaller via an unsigned-borrow
sum over all `n2` padded positions; keep `rank < w`. Fixed `3n`-byte
consumption, no rejection loop, no secret-indexed stores. Uniform w-subset
exactly (exchangeability of i.i.d. keys, index tiebreak); output
distribution bit-identical to the Python reference; the shipped value law
`v = (b mod (2 eta + 1)) - eta` -- with its exact moments and the
unavoidable modulo bias of any fixed-schedule odd-alphabet sampler -- is
documented in `docs/15-joint-hardness.md` and pinned in
`tests/test_estimator_pins.py`; non-termination corner removed.

- `c/rmdq.c::rmdq_sample_sparse_ct` + `ref/rmdq_toy.py::sample_sparse_poly_ct`
  are the production pair; all callers switched (rmdq_api.c keygen/encaps/
  decaps/sig, kem256.c sparse, kem_fo.c, trial_kem.c); all KATs regenerated,
  C/Python byte-identical (full gate).
- Stream contract: `3n` bytes = `n` value bytes + `2n` little-endian 16-bit
  key bytes; padding for non-power-of-two `n` uses sentinel keys ranked
  last.
- Legacy FY twin retained only for historical KATs/offense probes; compiled
  out under `RMDQ_NO_LEGACY`; `make no-legacy-test` now also verifies the
  sparse KATs (the old `SKIP ... exit 2` is gone).
- Branch-freedom: objdump shows 8 signed jumps in the function, all
  loop-control on public counters (`n2`, `p`, vector remainder); the rank
  accumulation is auto-vectorized (`vpaddd`/`vpcmpeqd`), no data-dependent
  branch or secret-indexed store. K15 re-pin after the 4-way batched rank
  sweep: 28 signed jumps (unrolled remainders included), every one
  loop/remainder control on public `n`/`n2`; the `v<0` canonicalization
  compiles to `cmovs`; no secret-dependent branch or index. K15b (no
  division on secret bytes): value modulo is a public-D multiply-shift
  (`rmdq_val_mod`), the `v %= q` reduction is skipped whenever `q > eta`
  (all deployed sets -- proven no-op there); the 6 remaining `idiv` sites
  and 42 jumps sit behind public conditions only (`q <= eta` corner and
  the D-switch default). Evidence `docs/audit/evidence/k15-sampler-ct.log`.
- Measured (`c/sample_probe` P3, same host): 20000 random streams, cycles
  mean=6616 min=6469, 19605/20000 within 10% of min (tail = preemption),
  vs the legacy sampler's ~1.9x class spread and ~13 cycles/byte trend.
  K15/K15b out-of-band runs are load-sensitive; the reliable comparison
  is the in-process interleaved A/B (same stream per trial, rdtscp, 4000
  trials): 5281 -> 4942 cycles median per n=256 call, **-6.4%**, outputs
  byte-identical on all trials (evidence above; K15a ambient P3 was
  4925/4668, K15b ambient 5094/4875 on a heavier box).
- dudect-lite (`c/sample_probe` P4, interleaved Welch t, N=100000/class):
  legacy FY control (no-FY vs FY-with-rejections classes) t = -247.34
  (1.88x mean shift -- proves test sensitivity), CT rank sampler
  t = -0.16 (|t| < 4.5: no detectable difference; K15 re-pins t = -0.08,
  -0.84).
- CBMC 6.8.0 functional harnesses (`--unwind 80 --bounds-check
  --pointer-check`, rmdq.c linked): `docs/audit/cbmc_sampler.c` -- 0 of 779
  failed (n=16: output range, `w>=n` identity/mask-never-fires);
  `docs/audit/cbmc_sampler_weight.c` -- 0 of 794 failed (n in {4,5},
  incl. the non-power-of-two padding sentinel at n=5: range, weight <= w,
  determinism). Split into two files because combining the properties
  makes the propositional reduction explode (documented in the headers).
- valgrind `--error-exitcode=1`: kem256 sparse KAT, kem256 cbd KAT, kem_fo
  sparse KAT -- 0 errors. `make sanitize` (ASan+UBSan suite) -- clean.
- Gate hole found while wiring this: `c/Makefile` had a missing newline
  that made `no-legacy-test` a nonexistent target, and `run_all.sh` piped
  `make` through `grep FAIL`, so build failures of `ct-test`/
  `no-legacy-test` were silently swallowed (both had been broken since the
  AVX2 source split). Fixed: Makefile newline + `$(AVX2SRC)` in those
  targets; `run_all.sh` now fails on the make exit status too. Both targets
  run green now.

## Automated checks

- `make timing-smoke`: objdump scan — 0 sign-jumps in all 4 CT functions;
  reference twin still shows its jump (proves sensitivity).
- `make ct-test`: all KATs rebuilt branch-free, byte-identical outputs.
- `make strict`: strict-C90 + `-Wconversion -Wpedantic` clean across the
  suite (rmdq.c and, since K5, blake3.c/chacha20.c; the fips202 C99
  `uint64_t` exception retired with the swap).
- `make analyze`: GCC analyzer silent.
- ASan + UBSan: clean on all KAT binaries. valgrind: 0 errors
  (selftest, kem_fo, kem256).
- K8 SIMD paths (NTT tail kernels, compress/decompress, CBD eta=2,
  pack/unpack specializations): data-independent — no secret-indexed
  loads/stores, no data branches in the kernels; `timing-smoke` still 0
  sign-jumps, all KATs byte-exact under `make ct-test`. The compressor's
  canonical-input pre-scan is defensive only: every call site reduces
  mod q first (post-NTT/Bat/CBD values), so its outcome is constant in
  every production execution; out-of-invariant inputs take the scalar
  path, which reduces mod q.
- K9 `barrett8` rewrite (all four products via `vpmaddwd`, exact 15-bit
  split): data-independent like the K4-vetted version it replaces — the
  split, shifts and two masked corrections are branch-free and
  secret-independent; fixed-latency SIMD ops only; `timing-smoke` still
  0 sign-jumps and all `ct-test` KATs byte-exact.
- K10 wide-layer 16-bit Montgomery `mont16`: constant-time by
  construction — only `vpmullw`/`vpmulhw`/`vpsubw`/`vpsraw`/`vpand`/
  `vpaddw` on all lanes, no data-dependent branches, no memory access
  indexed by values; `pack16`/`expand16` run once per transform and are
  lane-wise saturating converts that never saturate on canonical inputs
  (< 2^15); zeta tables are public constants. All `ct-test` KATs
  byte-exact, `timing-smoke` still 0 sign-jumps.
- K11 tails + pointwise (`basemul16`/`fix16`, len 4/2 kernels): same
  argument — the whole transform is now Montgomery lane arithmetic
  (`vpmullw`/`vpmulhw` + masked `vpand` corrections + 16-bit blends and
  shuffles with constant control bytes); the len=2 gather is a `pshufb`
  with a fixed table, `NINV128` scaling is one Montgomery pass; no
  secret-indexed loads/stores or data branches anywhere; the 32-bit
  `barrett8` path is gone. `timing-smoke` 0 sign-jumps on all kernels,
  all `ct-test` KATs byte-exact.

### API-level probe (K12, `make api-ct-smoke`)

`c/api_ct.c` runs three interleaved paired probes over the frozen API
(k=2, sparse, comp=1; rdtsc+lfence, warmup, N pairs/class). The gate is
the paired t on per-iteration differences (slow frequency/thermal drift
cancels within a pair); the unpaired Welch t and per-quartile window t
are printed as drift diagnostics:

- keygen: seedS all-0x00 vs all-0xFF — local N=20,000: paired t = -0.38
- encaps: message all-0x00 vs all-0xFF — paired t = -7.16
- decaps: valid ct vs ct[0]^=1 (implicit reject) — paired t = 2.49

N=20,000 runs inside `run_all.sh`; the CI `clang` job runs N=100,000.
The tripwire fails when any |paired t| > 50 (above dudect's |t| > 10
"suspicious" line, to absorb loaded CI hosts). A pass means "no signal
visible from the API at this sample size" — detection, never a proof.
`-m32` AVX2=0 builds report the same shape.

The probe earned its place at K12.1: at N=100,000 it caught a
reproducible decaps validity-timing signal (clang paired t = 57–87 with
windows 22–46 in all four quartiles; gcc 12–17) caused by the
short-circuiting wire compare and the `ok`-branched key derivation in
`rmdq_kem_decaps`. Both are now branchless (full-length compare; both
candidate keys derived, mask-selected), outputs byte-identical; all
probes ≤ 5 afterwards. Evidence:
`docs/audit/evidence/k12-decaps-validity-timing.log`. Residual: a small
(~0.1%), sign-inconsistent encaps paired difference (gcc) below the
tripwire, monitored by this probe.

## Declassification barrier (K15, closes docs/04 item 4)

`make declass-test` (`c/rmdq_declass.h` + `docs/audit/declass_kem.c`)
marks keygen seeds, the encaps message, and decaps `sk` undefined with
Valgrind client requests and runs the whole KEM API under memcheck, in
both the AVX2 and portable builds. Any secret-dependent conditional
branch or cmov inside the library makes valgrind exit 99. Both builds
are clean: **zero secret-dependent branches/cmovs** in keygen, encaps,
and decaps (encaps `ct` is marked defined before decaps = public wire
input; decaps validity bits feed only branch-free masking, as the
harness itself XORs the returns without branching).

Fixes made to reach zero (all KAT byte-identical):
- `rmdq_compress`: the canonicality pre-scan had a data-dependent
  `break` and branch; now a branchless full scan with one documented
  declassification -- the predicate is a public invariant of the call
  graph (every in-tree caller passes canonical coefficients).
- `encaps_uv` and the decaps message extraction: ternaries/`if(t>=Q)`
  and `(d0<d1)?0:1` lowered to cmovs by GCC; rewritten as pure
  arithmetic (unsigned shift sign-extraction, mask adds).
- `barrett_u32`: `(r >= Q ? 1UL : 0UL)` was lowered to cmov; now
  shift-extracted masks (re-proved in WP, see formal-core.md).

Wired into `run_all.sh` / CI (`verify` job). Scope note: the harness
covers the KEM API; `sign` is variable-time by design (rejection loop),
and sig keygen's nonce retry is documented. Evidence:
`docs/audit/evidence/k15-declass.log`.

## Costs

CT penalty 1.07–1.12× at n=256 (fresh `./c/bench`, 2026-10-18). The CT-NTT
is counterintuitively as fast as the branching twin because the inverse
table killed its `pow()` calls.

## Accepted residuals

Formal object-level proof (HOL-Light style), power/EM/fault analysis,
`>>31` shift semantics portability note, single-thread-only statics.
32-bit widths are runtime-exercised by the `portable-32bit` CI job
(x86-32); ARM32/M4 remains compile-and-size only.
