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
  weight, pack, unpack, compress, decompress) and `c/ntt.c` (all of it:
  barrett_u32, sub_q_masked, add_q_masked, the extracted 4x blocks
  ntt_fwd_ct4/ntt_inv_ct4, the four transforms, and the pipeline
  entry points rmdq_poly_mul_ntt[_ct], rmdq_mat_vec_mul_ntt[_ct],
  rmdq_mat_vec_mul_ahat, rmdq_ntt_batch_fwd);
  the harnesses are `docs/audit/wp_butterfly.c` and
  `docs/audit/wp_basemul.c`. They are comments to the C compiler;
  `make strict` / all KATs unaffected.

## 2. WP: contracts proved (six runs, all in the target)

| Run | Functions | Result |
|-----|-----------|--------|
| core | `rmdq_poly_add`, `rmdq_poly_sub`, `rmdq_norm_inf`, `rmdq_weight`, `barrett_u32`, `sub_q_masked`, `add_q_masked` | **118 / 118** |
| codec | `rmdq_pack`, `rmdq_unpack`, `rmdq_compress`, `rmdq_decompress` | **209 / 209** |
| butterfly | `butterfly_hi/lo`, `ibutterfly_sum/dif` (single NTT butterfly, mirror of ntt.c): canonical outputs + exact congruence witnesses | **58 / 58** |
| ntt | ENTIRE `c/ntt.c`: helpers (`barrett_u32`, masked twins, extracted 4x blocks), `rmdq_ntt_fwd/inv` + CT twins, and the pipeline (`rmdq_poly_mul_ntt`, `rmdq_poly_mul_ntt_ct`, `rmdq_mat_vec_mul_ntt`, `rmdq_mat_vec_mul_ntt_ct`, `rmdq_mat_vec_mul_ahat`, `rmdq_ntt_batch_fwd`): canonicality contracts (in and out) + schedule invariants + workspace `assigns`; production-config scope (toy fallbacks dead under preconditions); see §5 | **1975 / 1975** |
| basemul | `basemul_pair_scalar` (full spec: canonical + exact product congruences), `basemul_pair_ct` (canonical), `accumulate_step` (canonical + congruence) | **76 / 76** |
| basemul-chain | `ct_c0`, `ct_c1` (`docs/audit/wp_basemul_chain.c`): canonical p1..p5 as abstract inputs with exact congruences to the products; proves `(p1+p3) % Q == (a0*b0 + a1*b1*z) % Q` and the c1 analogue, clean context | **23 / 23** |

Zero timeouts, zero failures, zero `Unknown` in all six runs (every
residual the Alt-Ergo-only runs of K3.1 showed -- bitwise/shift in the
masked helpers, pack/unpack accumulator RTE, compress/decompress lsl
bounds, the `((x%q)+q)%q` phrasing -- is proved outright by alt-ergo+z3).

K15 re-run (2026-10-19): after the K8 fast paths, the codec dispatcher
`ensures` goals inlined every helper body and exceeded SMT patience
(2 timeouts on post-K8 sources -- reproduced identically on unmodified
HEAD, i.e. stale evidence, not a regression). Fixed by giving each
scalar codec helper (pack/unpack at 12/10/4/3 bits) a length contract
plus loop invariants; the dispatcher now closes by arithmetic alone.
All six logs above were regenerated on the K15 sources (codec 147 -> 209
goals, all proved; core 120 -> 118 and ntt 1979 -> 1975 goal counts moved
with the barrett mask rewrite in `make declass-test`, see
`docs/audit/evidence/k15-declass.log`).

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
production widths, CBD eta in {2,3}, production CT sampler, BLAKE3-XOF +
PRF stream, toy mq_eval). Current result (refreshed at K5.5 after the
primitive suite swap): **90% of statements reached** (1307/1449; earlier
runs were silently truncated at a driver defect), **48 alarm**
instances in the summary (36 uninitialized reads, 8 invalid memory
accesses, 4 integer overflows) / 155 alarm lines — ZERO alarms come from
blake3.c/chacha20.c (the K5 block-fill uses memcpy/memset so EVA tracks
full initialization; the pre-K5 campaign over fips202.c had 51 instances
at 1249/1366) — all triaged:

1. **Initialization-tracking imprecision** (36 summary instances:
   rmdq.c, ntt.c): reads through 100+ iteration loops lose per-cell init
   facts; some are the driver's own output buffers copied around.
   Callers pass fully initialized buffers (KATs, CBMC harnesses); no
   path reads real uninitialized memory.
2. **Out-of-bounds / table-counter widening** (10 alarm lines: ntt.c
   `RMDQ_FWT[k++]` / `RMDQ_ZINVW[...]` indices): counters structurally
   bounded (127 blocks, fixed 128-entry tables; WP proves the index
   bounds in §2, tables covered exhaustively by the KATs). One loop
   invariant (`ntt.c:530 uj1`) flips to "invalid, stopping propagation"
   from widening; the WP proof of the same invariant is in §2.
3. **ACSL status-unknown** (96 alarm lines: quantified loop invariants,
   in-body asserts, quantified call preconditions) that EVA cannot
   evaluate at `-eva-precision 2`. Those same properties are exactly the
   ones WP proves in §2; EVA is not the tool for quantified invariants
   here.
4. **Signed-overflow guards** (4 alarm lines, retained RTE guards EVA
   cannot bound; the corresponding RTE properties are proved by WP).

EVA earned its keep FOUR times: it flagged the driver passing only 8
bytes to `rmdq_cbd(buf,16,3,...)` (needs 12); pack calls whose
coefficients violated the documented domain `[0, 2^bits)` (raw fill
values at widths 10 and 4 -- the driver now masks explicitly, matching
production callers); and, once the K3.3 pipeline contracts existed,
undersized driver buffers `A`/`Ahat` (512 for a k=2 matvec, needs 1024)
and `out` (256, needs 512) -- the latter had silently truncated the
analysis at 80% coverage. All four were driver defects, all fixed. The
headline number moved 93 -> 121 -> 51+status-noise across the phase, not
because the code changed but because the analysis progressively stopped
being truncated and the annotations gave EVA sharper intervals. The
Makefile summary now prints the summary count (`N alarms generated`) plus
the raw alarm-line count for continuity. Full-unroll mode
(`-eva-auto-loop-unroll 512`) was tried and exceeds the session budget;
selective per-function unrolling is the follow-up for noise reduction.

## 5. NTT object-level completeness (K3.2)

The NTT functional proof is closed (residuals included: the basemul CT
congruence was the last one and is proved below), with NO
arithmetic/oracle axioms beyond `NttTableBounds` (the four delivered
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
times out there and proves in the clean file) -- hence the split.

**Pipeline lift (K3.3).** The public entry points of `c/ntt.c`
(`rmdq_poly_mul_ntt[_ct]`, `rmdq_mat_vec_mul_ntt[_ct]`,
`rmdq_mat_vec_mul_ahat`, `rmdq_ntt_batch_fwd`) now carry canonicality
contracts over the global scratch workspace (`ntt_ws` slices), with the
production-config precondition (`n==256 && q==Q`, `1 <= k <= RMDQ_MAXK`)
under which the toy fallbacks are dead code. The proofs thread the
canonicality invariant through the copy/transform/basemul/accumulate/
inverse/copy pipeline via prefix-quantified loop invariants (Ahat/shat
fill, per-row accumulation with `(-Q,Q)`-signed or `[0,2Q)`-masked state
depending on the twin, final normalize), and discharge the call contracts
of the proved transforms. The value claims (`out == A x s mod q`,
`out == a * b mod (X^256+1)`) follow by composition of the all-inputs
pieces: the transforms are Z_q-linear (matrix identity, probe), the
pointwise steps are proved canonical + congruent (basemul chain,
accumulate), and the loops are index-wise. Whole-file run: 1979/1979,
six-timeout-free. What remains open in K3 is the EVA noise (§4, §6).

## 6. What is deliberately still open (K3)

- Toy-parameter fallbacks (`n != 256 || q != Q` in ntt.c, the schoolbook
  streams): out of the WP scope by design (dead under the production
  preconditions); covered by the KATs. A toy-config WP run is possible
  but has no production path.
- EVA noise reduction (families 1-3) via selective per-function
  unrolling, and an API-level EVA harness (above the core functions).
- KEM/signature API-level ACSL (rmdq_api.c, kem_fo.c): function
  contracts over the whole scheme are K4+ scope; the core is closed.
