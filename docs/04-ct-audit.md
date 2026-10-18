# CT Audit (v0 — variable-time inventory + hardening plan)

> **Historical document (v0, September 2026).** The inventory and plan
> below record the starting state; every HIGH item was resolved in
> K2.3/K2.4 and constant-time has been the default since K4.2. Suite and
> size references below are as-of v0 (Keccak era). Current posture and
> evidence: `docs/results/constant-time.md`.

## Inventory (c/rmdq.c, c/kem_fo.c sample_poly)

| Site | Leak | Severity |
|------|------|----------|
| `poly_mul[_stream]`: `if (a[i]==0) continue`, `if (b[j]==0) continue` | zero-skip branches + early cache timing on sparse secrets | HIGH — sparsity pattern leaks support |
| `mat_vec_mul_stream`: same skips propagated | same | HIGH |
| `kem_fo sample_poly`: `rb[i]%(2*eta+1)` is fine, but sparsify `sorted by rb` + `if (cnt>w)` + `keep` set | leaks weight + positions via timing | HIGH |
| `norm_inf/weight`: loops fixed n, no secret branch (comparisons only) | timing-safe shape, value leaks via return (by design — public checks) | LOW |
| `mq_eval`: `if (vj==-1)` on PUBLIC P structure | public, safe | OK |
| `pack/unpack`: fixed loops, shifts/masks only | safe shape | OK |
| Keccak: fixed 24 rounds, fixed loops | safe | OK |
| Python ref: everything variable-time (dict/set/sorted/random) | — | HIGH (prototype only) |

## Hardening plan (deferred to C v1, tracked)

1. Drop zero-skips: always execute `sum += a*b` with `a*b==0` naturally (cost: ~4x toy slowdown, required for prod). Gate with `RMDQ_CT=1` build flag.
2. Replace rejection/sort sparsify with verifiedCivil CBD + constant-time weight check (like mlkem-native `cbd.c` + `VALGRIND_MAKE_MEM_DEFINED` barriers against KyberSlash-style compiler folds). Toy sparse sampler stays test-only. [RESOLVED DIFFERENTLY, K2.3: CBD cannot cover `s` (the load-bearing sparse secret); implemented a fixed-schedule rank-count sparse sampler instead, branch-free, on all production paths -- see Phase-1 finding below.]
3. `sample_poly` selection: constant-time conditional moves (`cmov`) instead of `keep` branches. [SUPERSEDED, K2.3: rank-count selection needs no scatter/moves at all; mask only.]
4. Add `ct_test`: build with `-fsanitize` + valgrind `VALGRIND_MAKE_MEM_DEFINED` declassification harness (as mlkem-native does) — deferred until v1 sampler lands. [PARTIAL, K2.4: for the new sampler -- objdump sign-jump audit (public-counter branches only), dudect-lite Welch t (control t=-247, sampler t=-0.16), CBMC functional harnesses A/B (0 of 779 / 0 of 794 failed), valgrind + ASan/UBSan clean; the ML-KEM-style declassification barriers remain open for the full API.] [EXTENDED, K12: `make api-ct-smoke` adds an API-level dudect-lite paired t tripwire (keygen/encaps/decaps classes) to the gate; the declassification-barrier build remains open. K12.1: the probe earned its keep at N=100,000 — it caught a real decaps validity-timing signal (short-circuiting wire compare + `ok`-branched key derivation, clang paired t=57-87 over all quartiles); both paths are now branchless with KATs byte-exact, and probes sit at |t| <= 5. Evidence: `docs/audit/evidence/k12-decaps-validity-timing.log`.]
   [CLOSED, K15: `make declass-test` -- mlkem-native-style valgrind declassification harness (`c/rmdq_declass.h` + `docs/audit/declass_kem.c`): keygen seeds, encaps message and decaps sk are marked undefined and the KEM API runs under memcheck in AVX2 and portable builds; zero secret-dependent branches/cmovs remain. Fixes to reach zero: branchless full-scan canonicality guard in `rmdq_compress` (declassified, public call-graph invariant), branchless arithmetic in `encaps_uv` and the decaps `mrec` extraction, shift-extracted masks in `barrett_u32` (ternaries lowered to cmovs by GCC). Wired into `run_all.sh`; evidence `docs/audit/evidence/k15-declass.log`. Scope: KEM API; sign stays variable-time by design (rejection loop), sig keygen nonce retry documented.]
5. Python stays non-CT forever; C is the hardened path.

## What changed this phase (CBD sampling)

* FO encrypt randomness (`r`, `e1`, `e2`) + keygen error `e` now have a CBD
  path (`cbd=True`): dense CBD(eta) via `cbd_poly`/`rmdq_cbd`, fixed-shape
  loops, bit-identical C/Python (`kat_fo_cbd16.json` green in `kem_fo`).
  C n=256 encaps (`kem256.c`) samples via CBD (128B rb) or legacy sparse
  (512B rb) per KAT flag; both cross-checked byte-exact with full decaps.
* `sample_poly` legacy branch (kept for old KATs only): now a thin wrapper
  over shared stable-sort `rmdq_sample_sparse_rb` (proven == Python via
  ctypes at n=16 AND n=256).
  Sparse secrets `s` stay sparse (load-bearing for the RMD-Q assumption);
  dense errors only widen the MLWE margin (failure rate re-measured: 0/6
  FO failures at n=256 for w=32/64).
* Legacy sparse sampler kept for old KATs (corrected: it is *not* test-only —
  see Phase-1 finding below; `rmdq_api.c` keygen samples `s` through it in
  every flavor).
* **Retired (this round):** `-DRMDQ_NO_LEGACY` compiles out
  `rmdq_sample_sparse_rb` and both sparse FO branches; `make no-legacy-test`
  proves the hardened-only build passes everything (selftest, CBD FO, Sig
  verify incl. masking-y recompute, CBD KEM256, pack, CBD, Barrett).
  Sparse KATs exit 2 with `SKIP legacy sparse sampling (retired)`.
* Remaining variable-time sampling: Sig masking `y` (v0/v1 Python) and C
  `sample_poly` legacy branch (kept for old KATs); n=256 C encaps
  (512B-rb sampling generalization) is next.
  (Corrected in the Phase-1 finding below: the sampler is on the production
  secret path, not merely a legacy/test artifact.)

## Phase-1 finding (K2, 2026-10-17): the "fixed-shape option" does not cover the scheme's secret

Verified in code, with measured timing evidence (details:
`docs/results/constant-time.md`, harness: `c/sample_probe.c`):

* Hardening-plan item 2 above ("prod path = dense CBD, toy sparse sampler
  stays test-only") is contradicted by the frozen scheme: sparse `s`
  (w=128/160 per poly) is the load-bearing secret (P1 joint-hardness), and
  `rmdq_kem_keygen` samples it with the variable-time sampler in **both**
  flavors (c/rmdq_api.c:78). There is no production keygen that avoids it;
  `kem256.c` has no keygen, and `RMDQ_NO_LEGACY` is not applied to the API
  layer.
* Sparse flavor additionally exposes `e` (:91), `r` (:131), `e1` (:144),
  `e2` (:155) — encaps and FO decaps re-encryption (CCA-relevant timing).
* Measured (c/sample_probe): ~13 cycles per consumed stream byte; ~1.9x
  between FY-off/FY-on input classes; consumed bytes 404-473 on random
  streams (min-max spread ~20% runtime within one distribution).
* The rejection loop is unbounded on adversarial streams (cycles
  `used % rblen`); a constant rejecting stream wedges it (hit during harness
  bring-up; ~2^-512 per call for SHAKE streams, removed entirely by the fix).
* RESOLVED (K2.3): `rmdq_sample_sparse_ct` (fixed-schedule rank count over
  16-bit keys) + Python twin `sample_sparse_poly_ct`; production callers
  all switched; KATs regenerated; no branches, no secret-indexed stores,
  no rejection; identical output distribution. Evidence and gate-hole fix
  (ct-test/no-legacy were silently skipped by run_all.sh for a missing
  Makefile newline): docs/results/constant-time.md (Resolution section).
* Doc fixed: c/rmdq.h now marks the FY sampler legacy/variable-time and
  documents the production CT sampler; rmdq.c block comments match.

* `rmdq_poly_mul_ct` + `rmdq_mat_vec_mul_ct` landed (56B frames), `RMDQ_MUL`/`RMDQ_MATVEC` dispatch macros, `make ct-test` builds all KATs branch-free — outputs byte-identical (`ct-test` passes same vectors). Cost 1.15-1.17x (`c/bench`).
* `rmdq_cbd` (Kyber-style, fixed loops, 48B frame) landed with selftest vectors (0x03→2, 0x0C→15 mod 17, all-ones→0). Sparse sort-sparsify stays test-only; prod path = dense CBD.
* Callers switched to `_stream` (same outputs, 37-38x less stack).
* Packing wired into FO KAT + packed-decaps path (7-bit roundtrip + unpack→decrypt match) — pack/unpack loops are fixed-count, CT-safe shape.
* Core size (Os): rmdq 2.6KB + fips202 1.3KB = ~3.9KB crypto. No malloc/float. rmdq.c strict-C90+Wconversion+fanalyzer clean; fips202.c needs C99 uint64 lanes (standard Keccak practice, M4-OK). No arm-gcc/ASan-runtime/valgrind on host — M4+dynamic validation static-only until toolchains available.
