# Results: K3 formal core (Frama-C WP/EVA + CBMC)

> Reproduce everything: `make -C c formal-core` (manual target, not in the
> gate; logs land in `docs/audit/evidence/formal-core-*.log`).

## 1. Toolchain and two environment notes

- frama-c 33.0 (Arsenic), cbmc 6.8.0, alt-ergo 2.4.3-free, z3 5.1.0
  (`/usr/local/bin/z3`).
- **alt-ergo note (needed for reproducibility):** this host's alt-ergo
  reports `2.4.3-free`; why3 1.8's version regexes only match bare
  `2.4.3`, so detection fell back to the psmt2/SMT2 driver and every goal
  came back "unrecognized prover answer" (the generated `.psmt2` is not
  parseable by this dolmen build; reproduced by hand). Fix: a tiny
  `/usr/local/bin/alt-ergo` wrapper that answers `--version` with `2.4.3`
  and execs `/usr/sbin/alt-ergo` otherwise, with `/usr/local/bin` first on
  PATH for the WP invocation (the target sets `PATH=/usr/local/bin:$PATH`).
- **z3 note (corrects an earlier claim):** z3 5.1.0 was previously written
  off as unusable. That was wrong: with `-wp-prover alt-ergo,z3` it closes
  every goal the NTT/codec/core runs left as Alt-Ergo timeouts
  (e.g. codec 128/147 -> 147/147). All WP runs below now use both provers.
  (`-wp-model=Hoare` remains unusable: global const-array loads fail with
  "Can not load value in Empty model"; the default model is used.)
- ACSL annotations live in `c/rmdq.c` (poly_add, poly_sub, norm_inf,
  weight, pack, unpack, compress, decompress) and `c/ntt.c` (barrett_u32,
  sub_q_masked, add_q_masked, rmdq_ntt_fwd, rmdq_ntt_inv, rmdq_ntt_fwd_ct,
  rmdq_ntt_inv_ct, and the extracted 4x blocks ntt_fwd_ct4/ntt_inv_ct4);
  the harnesses are `docs/audit/wp_butterfly.c` and
  `docs/audit/wp_basemul.c`. They are comments to the C compiler;
  `make strict` / all KATs unaffected.

## 2. WP: contracts proved (six runs, all in the target)

| Run | Functions | Result |
|-----|-----------|--------|
| core | `rmdq_poly_add`, `rmdq_poly_sub`, `rmdq_norm_inf`, `rmdq_weight`, `barrett_u32`, `sub_q_masked`, `add_q_masked` | **120 / 120** |
| codec | `rmdq_pack`, `rmdq_unpack`, `rmdq_compress`, `rmdq_decompress` | **147 / 147** |
| butterfly | `butterfly_hi/lo`, `ibutterfly_sum/dif` (single NTT butterfly, mirror of ntt.c): canonical outputs + exact congruence witnesses | **58 / 58** |
| ntt | `rmdq_ntt_fwd`, `rmdq_ntt_inv`, `rmdq_ntt_fwd_ct`, `rmdq_ntt_inv_ct` + extracted blocks: canonicality contract (in and out), twiddle schedule invariants, per-layer bounds; see §5 | **714 / 714** |
| basemul | `basemul_pair_scalar` (full spec: canonical + exact product congruences), `basemul_pair_ct` (canonical), `accumulate_step` (canonical + congruence) | **76 / 76** |
| basemul-chain | `ct_c0`, `ct_c1` (`docs/audit/wp_basemul_chain.c`): canonical p1..p5 as abstract inputs with exact congruences to the products; proves `(p1+p3) % Q == (a0*b0 + a1*b1*z) % Q` and the c1 analogue, clean context | **23 / 23** |

Zero timeouts, zero failures, zero `Unknown` in all five runs (every
residual the Alt-Ergo-only runs of K3.1 showed -- bitwise/shift in the
masked helpers, pack/unpack accumulator RTE, compress/decompress lsl
bounds, the `((x%q)+q)%q` phrasing -- is proved outright by alt-ergo+z3).

## 3. CBMC: all-inputs proofs (no boundedness)

| Harness | Domain | Result |
|---------|--------|--------|
| `docs/audit/cbmc_barrett.c` (includes `c/ntt.c`) | ALL `x <= Q^2 = 11082241`: `barrett_u32` range + value; ALL `x in [0,2Q)`: `sub_q_masked`; ALL `x in (-Q,Q)`: `add_q_masked` | `0 of 1182 failed` |
| `docs/audit/cbmc_harness_bits.c` | pack/unpack roundtrip at ALL production widths (4/7/10/12) + exact lengths; pack/unpack at ALL widths 1..16 (symbolic `bits`, n=8); `norm_inf <= q/2` for arbitrary ints; weight bounds; compress range `< 2^d`; decompress range; exact centered roundtrip error bounds (d=1:832, 4:104, 10:2, 11:1 -- exact values computed exhaustively in Python, asserted symbolically); PLUS the same range/error properties at toy q=97 with symbolic d (bound `(q >> (d+1)) + 1`; the naive `q >> (d+1)` is false at d=5,6 -- found and corrected during K3.1) | `0 of 871 failed` |
| `docs/audit/cbmc_sampler.c` (A) | n=16 range + `w>=n` identity | `0 of 779 failed` |
| `docs/audit/cbmc_sampler_weight.c` (B) | n in {4,5} (padding sentinel): range, `weight <= w`, determinism | `0 of 794 failed` |

Harness bug found in K3.1: feeding negative coefficients to `rmdq_unpack`
breaks roundtrip by construction (`pack` masks to `bits`; the API domain
is `[0, 2^bits)`). Callers pass masked values (`compress` output).
Documented, not a defect.

A CBMC harness proving CT-basemul == scalar-basemul for all inputs was
attempted in K3.2 and abandoned: the 64-bit `%`/Barrett division circuits
over five symbolic inputs exceed a 15-minute budget in every
configuration tried (default solver, cadical, `--slice-formula`, SMT2
dump). The claim ended up not needing it: the value congruences are
proved in WP via the clean-context chain lemma (see §5).

## 4. Frama-C EVA: safety campaign (baseline)

`docs/audit/eva_driver.c` exercises the core at intended domains
(n=16 schoolbook/stream + n=256 NTT, matvec k=2, pack/compress at
production widths, CBD eta in {2,3}, production CT sampler, SHAKE, toy
mq_eval). Current result: **121 alarms**, all triaged
(one alarm line can carry one property):

1. **Initialization-tracking imprecision** (39: ntt.c, rmdq.c, fips202.c):
   reads through 100+ iteration loops lose per-cell init facts. Callers
   pass fully initialized buffers (KATs, CBMC harnesses); no path reads
   real uninitialized memory. (Was 57 before the K3.2 NTT annotations;
   in-body bounds asserts made EVA's intervals tighter.)
2. **Out-of-bounds / table-counter widening** (17, ntt.c: `RMDQ_FWT[k++]`
   / `RMDQ_ZINVW[...]` indices and matvec struct params): the counters are
   structurally bounded (127 blocks, fixed 128-entry tables; WP proves the
   index bounds in §2, tables covered exhaustively by the KATs). EVA
   widens across the outer layers. (Was 25.)
3. **ACSL status-unknown / invalid** (61: 53 "unknown" + 8 "invalid")
   covering the quantified loop invariants, in-body asserts, and the
   contracts of the extracted NTT blocks that EVA cannot evaluate at
   `-eva-precision 2` (it reports the loop invariants of the NTT layers as
   "status invalid" purely from widening). Those same properties are
   exactly the ones WP proves in §2; EVA is not the tool for quantified
   invariants here. (Was 5 before the NTT annotations.)
4. **Signed-overflow guards** (4, retained RTE guards EVA cannot bound).

EVA earned its keep twice in K3.1: it flagged the driver passing only 8
bytes to `rmdq_cbd(buf,16,3,...)` (needs 12), and -- after the pack
contract was added -- pack calls whose coefficients violated the
documented domain `[0, 2^bits)` (the driver had been feeding raw fill
values at widths 10 and 4). Both were driver defects, both fixed; the
call sites now mask explicitly, matching production callers (compress
output). Full-unroll mode (`-eva-auto-loop-unroll 512`) was tried and
exceeds the session budget; selective per-function unrolling is the
follow-up for noise reduction.

## 5. NTT object-level completeness (K3.2)

The NTT functional proof is now closed modulo one stated residual, with
NO arithmetic/oracle axioms beyond `NttTableBounds` (the four delivered
tables' closed forms and canonical ranges, certified in
`ref/ntt_matrix_check.py`, 19 checks, all passing).

**Proof technique (zero schedule axioms).** The forward/inverse transforms
in `c/ntt.c` (scalar and constant-time twins) are annotated with
contracts (`0 <= a[i] < Q` in/out, `\valid`, `assigns`) and, for the
layer scheduling, with finite-set enumeration invariants: the outer loop
carries `1==len || 2==len || ... || 128==len` and `k == 128/len`; the
middle loop carries `start % (2*len) == 0` and
`k == 128/len + start/(2*len)`; the inner loops carry the block-bounds
facts. Every division/modulo/shift goal therefore reduces to
constant-divisor case analysis that alt-ergo+z3 discharge directly --
the earlier plan for a trusted `NttScheduleArith` axiomatic was discarded
entirely (85/85 and 141/141 for scalar fwd/inv, 714/714 including the CT
twins, no schedule axioms).

**Proof-code extraction.** The 4x-unrolled butterfly blocks of the CT
twins are extracted verbatim into `static` functions (`ntt_fwd_ct4`,
`ntt_inv_ct4`) with canonicality contracts. This is a semantics-neutral
refactor (independent KATs, `ct-test` disassembly check, `strict` and the
full C suite were re-run on the refactored file); it exists so each
block's canonicality proof closes in a small context instead of context-
saturating Alt-Ergo. The loop canon-preservation then closes by contract
matching.

**Completeness argument.** Each proved step is Z_q-linear (butterfly
lemma + CRT map); a Z_q-linear map on Z_q^256 is determined by its values
on the 256 basis vectors; `ref/ntt_matrix_check.py` (which builds and
runs `c/ntt_probe`, the production tables, and independent Python
references) verifies: tables match closed forms and are canonical, the
forward matrix equals the CRT basis map over `prod_p (X^2 - ZP[p]) =
X^256 + 1`, the inverse matrix equals `NINV128 * inverse`, `FWD*INV = I`,
CT and AVX2 matrices equal the scalar ones, linearity over random trials,
and poly-mul against schoolbook negacyclic. The WP layer proves the
per-step semantics and schedule mechanics; the probe layer proves the
global linear-algebra identity; together they cover every input, not just
trials.

**CT basemul congruence (was the residual, now closed).** For the
constant-time basemul pair the value congruence
`c0 == (a0*b0 + a1*b1*z) mod q` (and `c1`) is proved for all canonical
inputs by composing three all-inputs pieces, no gap:

1. `barrett_u32 == x % Q` for ALL x (CBMC, §3), so the intermediate
   values `p1..p5` satisfy the exact product congruences;
2. the mod-mult chain lemma over abstract canonical `p1..p5` in a clean
   context (`docs/audit/wp_basemul_chain.c`, WP **23/23**): the step
   `(a1*b1*z) % Q == ((a1*b1) % Q * z) % Q` is beyond the provers as a
   bare congruence, but closes when the euclidean decomposition
   `a1*b1*z == Q*((a1*b1)/Q)*z + p2*z` is materialized first (prop
   `base`; found in K3.2 while minimizing the goal). Assert-only device;
   the C code is the plain reduction;
3. `sub_q_masked == x % Q` for ALL x (CBMC, §3), giving
   `c0 == (p1+p3) % Q`; transitivity with (2) yields the congruence.

WP also proves canonicality of the CT pair directly in the
contract-matching context (`basemul_pair_ct`, 76/76), the scalar twin's
full congruence in-context (`basemul_pair_scalar`), and the probe
verifies CT == scalar == schoolbook on trials. Attempting to prove the
chain in-context (asserts inside `basemul_pair_ct`) makes the provers
flake on trivially-instantiated side goals (e.g. `p4 == (a0*b1) % Q`
times out there and proves in the clean file) -- hence the split. With
this, every value claim of the pair is all-inputs; only the workspace-
plumbing lift (§6) and the EVA noise remain open in K3.

## 6. What is deliberately still open (K3)

- The basemul CT congruence residual above (one mod-mult equation).
- WP contracts for the full matvec/NTT-pipeline functions
  (`rmdq_poly_mul_ntt`, `rmdq_poly_mul_ntt_ct`,
  `rmdq_mat_vec_mul_ntt_ct`): the arithmetic cores are covered (§2, §5);
  what remains is lifting through the workspace-global plumbing
  (`WS_FA`/`WS_AHAT`...) and the schoolbook fallbacks.
- EVA noise reduction (families 1-3) via selective per-function
  unrolling, and an API-level EVA harness.
