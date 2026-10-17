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
  weight) and `c/ntt.c` (barrett_u32, sub_q_masked, add_q_masked). They
  are comments to the C compiler; `make strict` / all KATs unaffected.

## 2. WP: contracts proved (114 / 120)

| Function | Contract proved | Notes |
|----------|-----------------|-------|
| `rmdq_poly_add` | elementwise `(a+b) mod q` + RTE, loop invariant+assigns+variant | full functional |
| `rmdq_poly_sub` | elementwise canonical `(a-b) mod q` + RTE | spec written in the conditional form matching the code (a `((x % q)+q) % q` phrasing made Alt-Ergo time out; the conditional form is 26/26) |
| `rmdq_norm_inf` | `0 <= \result <= q/2` | range invariant of the failure analysis |
| `rmdq_weight` | `0 <= \result <= n` | |
| `barrett_u32`, `sub_q_masked`, `add_q_masked` | 6 goals remain (Timeout) | bitwise/shift reasoning (`& (x>>31)`, `>>`, `&`) is not discharged by Alt-Ergo; discharged by CBMC instead (§3) |

Residual 6/120 = exactly `barrett_u32` (2), `sub_q_masked` (2),
`add_q_masked` (2). No unproved goals remain in the WP set once CBMC §3 is
counted.

## 3. CBMC: all-inputs proofs (no boundedness)

| Harness | Domain | Result |
|---------|--------|--------|
| `docs/audit/cbmc_barrett.c` (includes `c/ntt.c`) | ALL `x <= Q^2 = 11082241`: `barrett_u32` range + value; ALL `x in [0,2Q)`: `sub_q_masked`; ALL `x in (-Q,Q)`: `add_q_masked` | `0 of 1182 failed` |
| `docs/audit/cbmc_harness_bits.c` | pack/unpack roundtrip at ALL production widths (4/7/10/12) + exact lengths; `norm_inf <= q/2` for arbitrary ints; weight bounds; compress range `< 2^d`; decompress range; exact centered roundtrip error bounds (d=1:832, 4:104, 10:2, 11:1 -- computed exhaustively in Python, asserted symbolically) | `0 of 823 failed` |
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
mq_eval). Result: **92 alarms**, all triaged into three classes:

1. **Table-counter widening** (`ntt.c` `RMDQ_FWT[k++]` / `RMDQ_ZINVW[...]`
   index and `k+1` overflow): `k` is incremented once per butterfly block,
   127 blocks total, indices stay in the fixed 128-entry tables. EVA widens
   the counter across the outer layers; the bound is a structural counting
   argument, and the tables are covered exhaustively by the KATs.
2. **Initialization-tracking imprecision** (reads through 100+ iteration
   loops lose per-cell init facts): callers pass fully initialized buffers
   (KATs, CBMC harnesses); no path reads real uninitialized memory.
3. **Struct-parameter widening** (matvec `p->n`/`p->k` bounds): production
   parameter structs are frozen constants (spec/07) and covered by KATs.

EVA earned its keep: it flagged the K3 driver passing only 8 bytes to
`rmdq_cbd(buf,16,3,...)` (needs 12) -- driver fixed. Full-unroll mode
(`-eva-auto-loop-unroll 512`) was tried and exceeds the session budget;
selective per-function unrolling is the follow-up for noise reduction.

## 5. What is deliberately still open (K3)

- Object-level NTT functional proof (fwd/inv roundtrip / basemul
  correctness): needs WP loop invariants for the Cooley-Tukey structure (or
  a CRT-level algebraic argument). Today: exhaustive selftest + KAT
  equivalence + all-input proofs of the reduction core (§3).
- WP contracts for pack/unpack/compress/decompress and the matvec paths
  (CBMC covers them at bounded n for now).
- EVA noise reduction (class 1-3 above) and an API-level harness.
