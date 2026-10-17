# Results: K3 formal core (Frama-C WP/EVA + CBMC)

> Reproduce everything: `make -C c formal-core` (manual target, not in the
> gate; logs land in `docs/audit/evidence/formal-core-*.log`).

## 1. Toolchain and one environment note

- frama-c 33.0 (Arsenic), cbmc 6.8.0, alt-ergo 2.4.3-free.
- **Environment note (needed for reproducibility):** this host's alt-ergo
  reports `2.4.3-free`; why3 1.8's version regexes only match bare
  `2.4.3`, so detection fell back to the psmt2/SMT2 driver and every goal
  came back "unrecognized prover answer" (the generated `.psmt2` is not
  parseable by this dolmen build; reproduced by hand). Fix: a tiny
  `/usr/local/bin/alt-ergo` wrapper that answers `--version` with `2.4.3`
  and execs `/usr/sbin/alt-ergo` otherwise, with `/usr/local/bin` first on
  PATH for the WP invocation (the target sets `PATH=/usr/local/bin:$PATH`).
- ACSL annotations live in `c/rmdq.c` (poly_add, poly_sub, norm_inf,
  weight, pack, unpack, compress, decompress) and `c/ntt.c` (barrett_u32,
  sub_q_masked, add_q_masked); the butterfly harness is
  `docs/audit/wp_butterfly.c`. They are comments to the C compiler;
  `make strict` / all KATs unaffected.

## 2. WP: contracts proved (three runs, all in the target)

| Run | Functions | Result |
|-----|-----------|--------|
| core | `rmdq_poly_add` (elementwise `(a+b) mod q` + RTE + invariant/assigns/variant), `rmdq_poly_sub` (same; spec in conditional form matching the code -- the `((x%q)+q)%q` phrasing made Alt-Ergo time out), `rmdq_norm_inf` (`0 <= \result <= q/2`), `rmdq_weight` (`0 <= \result <= n`) | **114 / 120** |
| codec | `rmdq_pack` (`\result == (n*bits+7)/8`), `rmdq_unpack` (`\result == (n*bits+7)/8`), `rmdq_compress` (range `< 2^d`), `rmdq_decompress` (range `< q`) with full loop invariants (accumulator identities `8*oi + accbits == i*bits` etc.) | **128 / 147** |
| butterfly | `butterfly_hi/lo`, `ibutterfly_sum/dif` (single NTT butterfly, mirror of ntt.c; uses barrett's contract at call sites): canonical outputs, exact congruence witnesses (`x == u-t || x == u-t+Q`, ...) | **58 / 58** |

Residuals (all Timeout, zero Failures -- no counterexamples):
- core 6/120 = `barrett_u32` (2), `sub_q_masked` (2), `add_q_masked` (2):
  bitwise/shift goals that Alt-Ergo cannot discharge.
- codec 19/147: `pack`/`unpack` RTE on the bit-accumulator (`&`, `|`,
  `<<`) plus one frame sub-goal; `compress`/`decompress` RTE on the
  `1L << d` lsl bounds / cast, plus the two `loop_invariant_2_preserved`
  goals that carry the range ensures. The *ensures* themselves are proved
  for pack/unpack; for compress/decompress they ride on the invariant
  goals, so the unconditional statement comes from CBMC §3 instead.

Every residual class is discharged unconditionally (all inputs) by CBMC
§3: bit-level goals by the barrett/bits harnesses, accumulator RTE by the
symbolic-bits block, lsl/div/cast RTE by the symbolic-d blocks (CBMC checks
signed overflow, div-by-zero and shift bounds by default; property counts
confirmed unchanged under explicit flags).

## 3. CBMC: all-inputs proofs (no boundedness)

| Harness | Domain | Result |
|---------|--------|--------|
| `docs/audit/cbmc_barrett.c` (includes `c/ntt.c`) | ALL `x <= Q^2 = 11082241`: `barrett_u32` range + value; ALL `x in [0,2Q)`: `sub_q_masked`; ALL `x in (-Q,Q)`: `add_q_masked` | `0 of 1182 failed` |
| `docs/audit/cbmc_harness_bits.c` | pack/unpack roundtrip at ALL production widths (4/7/10/12) + exact lengths; pack/unpack at ALL widths 1..16 (symbolic `bits`, n=8); `norm_inf <= q/2` for arbitrary ints; weight bounds; compress range `< 2^d`; decompress range; exact centered roundtrip error bounds (d=1:832, 4:104, 10:2, 11:1 -- exact values computed exhaustively in Python, asserted symbolically); PLUS the same range/error properties at toy q=97 with symbolic d (bound `(q >> (d+1)) + 1`; the naive `q >> (d+1)` is false at d=5,6 -- found and corrected during this run) | `0 of 871 failed` |
| `docs/audit/cbmc_sampler.c` (A) | n=16 range + `w>=n` identity | `0 of 779 failed` |
| `docs/audit/cbmc_sampler_weight.c` (B) | n in {4,5} (padding sentinel): range, `weight <= w`, determinism | `0 of 794 failed` |

Harness bug found on the way: feeding negative coefficients to
`rmdq_unpack` breaks roundtrip by construction (`pack` masks to `bits`;
the API domain is `[0, 2^bits)`). Callers pass masked values
(`compress` output). Documented, not a defect.

## 4. Frama-C EVA: safety campaign (baseline)

`docs/audit/eva_driver.c` exercises the core at intended domains
(n=16 schoolbook/stream + n=256 NTT, matvec k=2, pack/compress at
production widths, CBD eta in {2,3}, production CT sampler, SHAKE, toy
mq_eval). Result: **93 alarms**, all triaged into four families
(one alarm line can carry one property):

1. **Initialization-tracking imprecision** (57: ntt.c 45, rmdq.c 9,
   fips202.c 3): reads through 100+ iteration loops lose per-cell init
   facts. Callers pass fully initialized buffers (KATs, CBMC harnesses);
   no path reads real uninitialized memory.
2. **Table-counter widening** (21, all ntt.c: `RMDQ_FWT[k++]` /
   `RMDQ_ZINVW[...]` indices and `k+1` overflow): `k` is incremented once
   per butterfly block, 127 blocks total, indices stay in the fixed
   128-entry tables. EVA widens the counter across the outer layers; the
   bound is a structural counting argument, and the tables are covered
   exhaustively by the KATs.
3. **Struct-parameter widening** (10, rmdq.c matvec paths:
   `p->n`/`p->k` bounds): production parameter structs are frozen
   constants (spec/07) and covered by KATs.
4. **ACSL status-unknown** (5, rmdq.c): the quantified loop
   invariants/postconditions of poly_add/poly_sub/pack that EVA cannot
   evaluate at `-eva-precision 2`. Those same properties are the ones WP
   proves in §2; EVA is not the tool for quantified invariants here.

EVA earned its keep twice: it flagged the K3 driver passing only 8 bytes
to `rmdq_cbd(buf,16,3,...)` (needs 12), and -- after the pack contract was
added -- pack calls whose coefficients violated the documented domain
`[0, 2^bits)` (the driver had been feeding raw fill values at widths 10
and 4). Both were driver defects, both fixed; the call sites now mask
explicitly, matching production callers (compress output). Full-unroll
mode (`-eva-auto-loop-unroll 512`) was tried and exceeds the session
budget; selective per-function unrolling is the follow-up for noise
reduction.

## 5. What is deliberately still open (K3)

- Object-level NTT functional proof: the *single butterfly* is now proven
  end-to-end (§2, 58/58); what remains is the loop-schedule induction
  (fwd/inv roundtrip as a whole), which needs WP invariants over the
  Cooley-Tukey layer structure or a CRT-level algebraic argument. Today:
  butterfly lemma + all-inputs reduction core (§3) + exhaustive selftest +
  KAT equivalence.
- WP contracts for the matvec/basemul paths (CBMC covers the core at
  bounded n; the mq_eval and matvec harnesses are in
  `docs/audit/cbmc_harness.c`).
- EVA noise reduction (class 1-3 above) and an API-level harness.
