# Security Audit Report — RMD-Q v0.1 Research Prototype

**Scope:** full repository as of commit series ending 2026-10-16
(`c/`, `ref/`, `tests/`, `paper/`, `spec/`, `docs/`).
**Not in scope:** production deployment readiness (explicitly disclaimed
by the project), hardware side channels (no hardware on site), formal
proofs (stated open), external code review.
**Method:** white-box, evidence-first. Every claim below names the tool,
command, and artifact. Severity ratings use: CRITICAL (breaks the
design's security goals at claimed scales), HIGH (real flaw, limited
scope), MEDIUM (hardening gap), LOW (hygiene), INFO (observation).

## Environment

- Host: Fedora 44, x86_64, Intel i5-14400F (16 threads), 31 GB RAM.
- Toolchain: GCC 16.2.1, clang 22.1.8, arm-none-eabi-gcc-cs,
  Python 3.14, SINGULAR, msolve 0.10.1, fpylll 0.6.4, PARI/GP,
  CBMC, Frama-C, cppcheck, flawfinder, clang-tidy, semgrep 1.181,
  bandit, valgrind, ASan/UBSan runtimes, libFuzzer (clang),
  atheris, hypothesis, coverage, z3-solver, pip-audit, trufflehog 3.99,
  radare2, perf, gdb.
- Installed for this audit beyond preinstalled: cbmc, arm-none-eabi-gcc-cs,
  valgrind, libasan/ubsan, fpylll+cysignals, msolve, qemu-user,
  clang-tools-extra, pari-gp, Singular, radare2, frama-c, dwarves,
  bandit, semgrep, hypothesis, atheris, z3-solver, coverage, pip-audit,
  trufflehog. Project deps pinned in `requirements.txt`.
- Unavailable after genuine attempts: AFL++ (not packaged; libFuzzer
  used instead), Sage (too heavy for session scope), Magma
  (proprietary), `ent` randomness tester (dnf ships the Go framework
  under that name instead), qemu M-profile execution (qemu-arm cannot
  run bare-metal firmware), hardware for power/EM/fault work.

## Summary of findings

| ID | Severity | Finding | Status |
|----|----------|---------|--------|
| A-01 | INFO | Toy instances break as designed (see break table §5) | Expected behavior |
| A-02 | HIGH | Sig MQ opening unsound with linear terms (found by testing) | FIXED (homogeneous-quad restriction + assert) |
| A-03 | HIGH | SHAKE squeeze double-advance overflow on multi-block output | FIXED (regression KAT pinned) |
| A-04 | MEDIUM | KAT generators hardcoded params, C hardcoded weights | FIXED (parse-from-KAT + meta guard test) |
| A-05 | MEDIUM | Binaries lack hardening flags (no PIE/canary) | FIXED (`make hardened`, verified) |
| A-06 | MEDIUM | fips202.c needs C99 uint64 (not strict C90) | Accepted, documented |
| A-07 | MEDIUM | ntt.o 60KB static bss (embedded-hostile) | MITIGATED (24KB shared; streaming path exists) |
| A-08 | LOW | clang-tidy index-widening + swappable-params notes | Accepted (bounded indices; documented) |
| A-09 | LOW | Bandit/flawfinder hits all in test scripts | Accepted (test-only; no prod-path hits) |
| A-10 | LOW | Python ref variable-time by design; `random` in tests | Accepted, documented |
| A-11 | INFO | No secrets in repo (trufflehog 0/0); deps clean (pip-audit) | Clean |
| A-12 | LOW | PARI third-engine check of NTT constants | Confirmed (order/ninv/MU) |
| A-13 | LOW | Singular usable as third GB engine (syntax gotchas noted) | Works; instant on toy pure-MQ |
| C-01 | CRITICAL* | *At toy scales only:* full key recovery demonstrated (BKZ-10 instant n=16; support enumeration 0.2s n=32; MITM 23M checks n=32; Gröbner/msolve bases) | Expected; prod scaling documented |
| C-02 | — | No attack below modeled costs at prod scale found | Open research, not a claim |

\* CRITICAL severity applies to the finding class (key recovery works),
scoped to toy parameters by design. This is the kill-phase working.

## 1. Static analysis

- semgrep (auto rules): clean, exit 0.
- clang-tidy (bugprone/cert/misc) on ALL harnesses this round: remaining
  hits are cert-err33-c on printf/memcpy (test tools, accepted),
  index-widening (bounded n<=256, accepted), swappable-params (accepted),
  plus one ArrayBound per file on `js[got]`-style writes — TRIAGED FALSE
  POSITIVES: index bounded by fread's own return against the allocation,
  unmodellable by the analyzer. File-read hardening (seek/ftell/size-cap,
  close-on-all-paths, parse-count validation) applied to every harness.
  No crash bugs, no analyzer bugs in crypto code.
- cppcheck --enable=all: style/shadow notes only.
- flawfinder: 191 hits, severity High = 0; all in test/attack scripts.
- bandit: severity High = 0; Medium 18 all test-script issues
  (random-in-tests, asserts, subprocess-to-msolve, /tmp use).
- Frama-C WP: runs; meaningful proofs need ACSL contracts (queued).
- CBMC bounded model checking: 772/772 checks pass (pack/unpack/cbd/
  compress/mq_eval harness). Full NTT+Keccak harness: SAT solving in
  progress at report time (see §7 for final status before release).
- Coverage (Python core, fast suites): 77% (rmdq_toy 82%, rmdq_kem 65%).
- PARI/GP independently confirms NTT constants: 17^13 has order 256,
  256^-1 = 3316, Barrett MU = floor(2^26/3329) = 20158.
- Singular confirmed working as third Gröbner engine (instant on toy
  pure-MQ; explicit-var-list syntax required, range syntax unsupported
  in this build).
- r2 binary review: standard section layout confirmed on test binaries.

## 2. Memory safety and hygiene

- ASan+UBSan: clean on all KAT binaries. valgrind: 0 errors
  (selftest/kem_fo/kem256). post-fix binaries re-verified.
- timing-smoke (objdump): 0 sign-jumps in 4 CT functions; reference twin
  still shows its jump (sensitivity proven).
- Hardened build (`make hardened`: PIE+canary+RELRO+Fortify): green.
- checksec before/after recorded in §7 evidence log.

## 3. Fuzzing and differential testing

- libFuzzer (clang, ASan): 512,071 runs / 241 s, exit 0, no crashes —
  covers pack/unpack roundtrip, SHAKE determinism, NTT-vs-schoolbook
  differential on fuzzed polys.
- atheris (Python): 177M runs / 121 s, exit 0 — NTT vs schoolbook +
  pack roundtrip differential.
- hypothesis property tests: pack roundtrip, compress bounds, SHAKE
  determinism — pass.
- z3 symbolic proofs: Barrett reduction correct over the full product
  domain (unsat both ways = proof, stronger than 11M-case testing);
  reduction identity proven.
- Welch t-test (15k+15k rdtsc samples, sparse vs dense secrets):
  t=-1.65, no significant timing difference for poly_mul_ct on x86.

## 4. Supply chain and secrets

- trufflehog (verified+unverified): 0/0 findings on full git history.
- pip-audit on project deps (sympy, fpylll, z3, hypothesis, atheris,
  coverage): no known vulnerabilities.
- No network services, no credentials, no private keys in repo.

## 5. Break attempts (kill-phase results)

| Target | Method | Result |
|--------|--------|--------|
| TOY-16 key | brute force | BREAK, 172 tries, exact |
| TOY-16 key | fpylll BKZ-10 | BREAK, instant (0 s) |
| TOY-24 key | fpylll BKZ≤35 + enum | NO recovery; clean enumeration miss |
| TOY-32 key | fpylll BKZ≤45 + enum | NO recovery; bounded enumeration clean miss |
| TOY-32 noisy key | MITM full | BREAK, 23.35M checks, exact |
| TOY-32 noisy key | support+value enum (C) | BREAK, 268k checks, 0.2 s, exact (in Makefile) |
| TOY-16 planted MQ | sympy GB | basis 2.1 s (53 polys) |
| TOY-16 planted MQ | msolve GB | basis 0.3–0.5 s (58 polys) |
| TOY-16 planted MQ | msolve full solve | >300 s (bases cheap, solutions hard) |
| TOY-24 planted MQ | msolve GB | 180 s |
| TOY-28 planted MQ | msolve GB -t16 | OOM crash (kernel-logged) |
| TOY-32 planted MQ | msolve GB -t16 | OOM at 114 GB (kernel-logged) |
| Any pure-MQ, no bounds | msolve GB | trivial (0.1 s), recovers nothing |
| n=256 (either path) | all attempted | NO BREAK; consistent with models |

Interpretation: sharp transition (n=16 instant fall, n=24 resists BKZ-35,
n=32 resists BKZ-45); cost scales brutally with dimension (180 s → OOM
across n=24/28/32 msolve GB runs); the MQ attack cost sits in
solution-filtering for the sparse root, where the demonstrated hybrid
(lattice enumeration + MQ filter) wins at toy scale. Participation-bias
study (docs/07): +14% mean-count bias exists but likelihood-optimal
flagging reaches only 0.316 precision (baseline 0.25) -- not practically
exploitable. FO proof SKETCH written (docs/10-proof-sketch-fo.md) with
four marked gaps (hand-waving flagged, not hidden). No evidence
contradicts the prod-scale models; no proof of them either
(see spec/07-evidence.md).

## 6. What this audit explicitly did NOT cover

Hardware power/EM/fault injection (no hardware); formal proofs (proof
sketches don't exist); external independent review; network/protocol
behavior (no network code exists); long-term (multi-hour) fuzzing
campaigns (bounded runs only: 512k libFuzzer + 177M atheris execs);
Windows/macOS builds; full-estimator (fpylll attack-simulation) runs
at prod dimensions (BKZ-45 dim-200 exceeded patience).

## 7. Evidence log (commands to reproduce)

- Static: `semgrep --config auto c/`, `clang-tidy --checks=...`,
  `bandit -r ref/ tests/`, `flawfinder c/`, `pip-audit -r requirements`.
- Proofs: `cbmc ... docs/audit/cbmc_harness.c`, z3 Barrett script,
  `make timing-smoke`.
- Fuzz: libFuzzer build line in `docs/audit/fuzz_harness.c`,
  `atheris_fuzz.py`, `tests/test_properties.py`.
- Breaks: `ref/break_*.py`, `c/mitm_toy32`, `c/enum_toy32.c`,
  msolve/sympy/Singular scripts.
- Trials: `make trials` (200k FO trials), `ref/failure_exact.py`.

*Report status: DRAFT. CBMC-NTT SAT run was still computing at report
time (core harness proven: 772/772); BKZ-32 enumeration has since finished
with a clean miss. Update before release.*

## Addendum 2026-10-16 (NIST-grade track: M3, C sig port, compressed C-FO)

- M3 CT-only: `RMDQ_MUL`/`RMDQ_MATVEC`/`RMDQ_NTT`/`RMDQ_MATVEC_NTT`
  defaults flipped to the `_ct` twins (`c/rmdq.h`, `c/ntt.h`). All KAT
  suites byte-identical on the default build; `mitm_toy32` carries an
  explicit speed-path opt-in (offense tooling only). New tidy notes on
  `sig_prod.c` triaged: misplaced-widening casts FIXED; `js[got]`
  ArrayBound is the known fread-postcondition false positive (same as
  A-08 class); index-widening bounded (K*N <= 1024).
- `c/sig_prod.c` (K=2/3/4, byte-exact on `kat_sigprod_*`): file-read
  hardening per audit standard; `-Werror` clean incl. K=4 (the compiler
  caught one undersized wire buffer pre-merge).
- CBMC `docs/audit/cbmc_sig_challenge.c`: 827/827 SUCCESS (memory safety
  + shape for all streams, SHAKE stubbed to nondet; termination assumed,
  documented in-harness). Full-stream n=256 SAT exceeds session budget
  (same bound as the NTT SAT run); covered instead by 900-vector C/Python
  differential (`tests/test_challenge_diff.py`).
- ASan/UBSan clean on `sig_prod` (K=2 + K=4 KATs) and `kem256`
  compressed/uncompressed paths.
- Compressed C-FO: `kat_kem256_comp{,_cbd}.json` + compressed branch in
  `kem256.c` (byte-exact cu/cv, K/Kreject over packed 800 B wire).

## Addendum 2026-10-16, part 2 (optimization round: win on all metrics)

- Wire correction: compressed KATs re-frozen to (10,4) per spec (768 B =
  ML-KEM-512 exact tie, was (10,5)/800 B detour); C harness is du/dv
  generic so no code change was needed. Failure grid recorded: (10,3)
  misses at 2^-137.3 (0.7 bits short); k=3/k=4 weight curves measured
  end to end with NO weight achieving compression + reference-level
  security simultaneously -- Cat III/V ct trail is structural, final.
- Signature v3 (hints): `rmdq_sig_prod.py` upgraded in place (w1 + signed
  hints, D=10; py still trimmed); `c/sig_prod.c` derives the challenge
  from recomputed w1/py' and cross-checks both against KAT values;
  hint tampers (drop/flip/reorder) covered in `tests/test_sig_prod.py`.
  Wires then 1727/2573/3429 B (v3 estimate; superseded twice: v4
  measured 2362/3520/4678 B, then the shipped v5 measures
  1186/1762/2338 B after the MQ leg was deleted -- see the P0.2 addendum
  below).
- CT hardening: Barrett branchless (objdump 0 jumps); NTT 4x unroll
  (identical schedule); Keccak Rho-Pi unrolled (chain verified),
  squeeze lane-stored. Portable ceiling ~0.16 ms/trial CBD.
- AVX2 backend (`c/ntt_avx2.c`, x86_64 only, m4-check untouched):
  exact Barrett via even/odd 64-bit dance + 16-bit split; two real bugs
  found by selftest equiv and fixed (32-bit blend of unshifted 64-bit
  lanes; 32-bit Q broadcast in 64-bit correction). Byte-exact on all
  KATs; performance at parity with GCC auto-vectorized scalar (kept for
  platform coverage, not speed). No same-box ML-KEM baseline exists on
  site (no network) -- no comparative speed claim made.

## Addendum: highest-standard code campaign (all tools, this round)

- GCC `-fanalyzer`: silent on `rmdq_api.c`, `sig_prod.c`, `ntt_avx2.c`
  (and all prior files).
- clang-tidy (bugprone/cert/analyzers): no crash/analyzer bugs in crypto
  code; remaining notes are the accepted A-08 classes (bounded widening,
  swappable params, printf/memcpy err33 in test tools, triaged
  fread-postcondition ArrayBounds). `readability-*` checks are NOT
  adopted by policy (explicit literals + short math names are house
  style for crypto code) -- recorded here, not hidden.
- cppcheck `--enable=all`: zero errors/warnings. Style notes triaged:
  `constVariable` + `shadowVariable` FIXED; `variableScope` on hoisted
  static workspaces DECLINED by policy (function-top declaration is the
  stack-audit discipline; relocation is churn with identical semantics);
  `knownConditionTrueFalse` on defensive parse guards KEPT (documents
  intent against future type changes).
- `strict` (`-Wconversion -Wpedantic -Werror`) extended to `rmdq_api.c`
  (one sign-conversion in the polar form FIXED) and `ntt_avx2.c`, locked
  in the Makefile (x86-guarded). Harnesses stay at `-Wall -Wextra` by
  policy (test tools, documented).
- flawfinder: `sprintf`-pattern eliminated in all 8 harnesses (bounded
  key-pattern builder) -- level 4-5 hits repo-wide now 0 (was 6).
- semgrep (auto rules, 52 rules): 0 findings on all new files.
- ASan/UBSan + valgrind (exit-code checked): clean on `sigprod`
  (K=2/4 through the new API code) and `kat_verify` (compressed CBD).
- libFuzzer refresh: 262,549 runs, zero crashes (codec paths unchanged
  since the 512k/177M clean runs; refresh keeps the claim current).
- bandit: High 0; Medium 19, all B108 test-`/tmp` (accepted test-only
  class, no key material touches /tmp).
- Python hygiene: 38 stale imports removed repo-wide (AST-verified unused,
  no dynamic imports anywhere); `py_compile` clean; full `run_all.sh`
  green after every batch.

## Addendum: P0 signature forgery (2026-10-17)

External-review P0 confirmed on code: RMD-Q-SIG v3 verification has no
norm bound on (z_lat, z_mq, h), so signatures are existentially forgeable
with public data only -- accepted by BOTH implementations (Python
reference at production params; C public API end-to-end). Reproducers:
`attack/forge_sig.py`, `attack/forge_sig_c.c`; the retargeted v4 attack
`attack/forge_sig4.py` is rejected by the new response bounds and
`tests/test_forge_rejected.py` gates CI (G4.3, 2026-10-18). The
suggested in-ring fix (bounds + aborts) is infeasible at (n,q)=(256,3329)
-- aborts would need q >= ~80k (k=2) to ~246k (k=4); the shipped v4
redesign instead moves to q = 8380417, where bounded masks +
ML-DSA-style rejection sampling are feasible. Full finding, math, and redesign
options: `docs/audit/P0-signature-forgery.md`. KEM track NOT affected.
This is the first break found by an external reviewer; it is recorded
here with the same prominence as internal wins.

## Addendum: P0.2 v4 signing-key recovery (2026-10-19)

Found by this project's own verification while scoping the next phase:
the v4 dual-opening wire leaks the signing secret `s` from ONE signature
through two independent channels.

1. Shared-mask difference: both responses use one mask `y`, so
   `z_mq - z_lat = (c_scalar - c)*s` holds exactly; `s` follows from one
   linear solve over `Z_q[X]/(X^256+1)` (256 up to inversion).
2. Polar-opening linearity: the transmitted `h = B(s, z_mq)` is the
   polar form of the planted quadratic; its coordinates are linear in
   `s`, so sampled `h` coordinates alone give a growing linear system
   (rank 157/512 after ~40 signatures, saturating).

Reproducer: `attack/extract_sig4.py` (recovers full `s` on signature #1
in ~1.7 s; exit 0 = demonstrated); evidence
`docs/audit/evidence/k16-p02-key-recovery.log`; full write-up
`docs/audit/P0.2-signature-key-recovery.md`. Impact: v4.0.0's
unforgeability claim is void; the shared-`s` KEM exposure is limited in
shipped code (the C API's signature/KEM entry points are still the v3
toy-q track, so no shipped artifact pairs a KEM with the v4 wire; API
switch is an open decision). Fix (reviewer-selected): **v5 deletes the
MQ leg entirely** -- lattice-only ML-DSA shape, no `py`/`h`/`z_mq`/
`c_scalar`/`seed_P`/`P` in any artifact, wire 1186/1762/2338 B (nh=0),
KAT-pinned in C+Python, CBMC-canonicalized, forgery rejected in CI.
KEM track NOT affected.

## Addendum: K20 red-team pass (2026-12-07)

White-box review + targeted ASan/UBSan reproducers found four issues; all
fixed in K20, valid KATs/wires unchanged. Full write-up and reproducer
outputs: `docs/audit/K20-red-team.md`.

1. **v5 hint-padding malleability (MEDIUM, sUF/uniqueness).** `de5` and
   `ref/rmdq_sig5.py:sig5_deserialize` ignored unused high bits of the
   final hint-sign byte. Flipping a padding bit yields a second accepted
   encoding (verified on every KAT hint vector at k=2/3/4, and through
   HYB1). Fixed by rejecting nonzero padding; CBMC `harness_padding_reject`
   and C/Python regressions added. Not an existential forgery.
2. **HYB1 pk/sk version bytes ignored (MEDIUM, canonical encoding).**
   `rmdq_hyb1_verify` accepted `pk[0] != 0x01`; `rmdq_hyb1_sign` accepted
   `sk[0] != 0x01`, contradicting `spec/08` §3/§4. Fixed with explicit
   checks; tamper battery extended.
3. **KEM public API stack overflow (HIGH, memory safety).** With `cbd=1`,
   `eta_e=13` (or negative) makes `lr=(2*N*eta_e+7)/8` exceed the
   `rb[3*N]` buffer; `rmdq_kem_keygen`, `encaps` and `decaps` all wrote
   past it (ASan stack-buffer-overflow). `w=0` also returned a key with an
   all-zero secret. Fixed with a parameter guard in all three entry points.
4. **v3 `rmdq_sig_verify` truncated-signature over-read (HIGH, memory
   safety).** A wire ending exactly after the hint section read the
   two-byte `nc` field past `siglen` (ASan heap-buffer-overflow). Fixed
   with a bounds check. The v3 track remains documented-broken; the
   bounds fix is for the public API entry point.

Committed regressions: `c/sig5_kat.c` (padding flip), `c/hyb1_kat.c`
(pk/sk version), `c/kat_verify.c` (KEM invalid params), `c/sig_prod.c`
(truncated v3 wire). The pre-fix ASan reproducers were temporary
`/tmp/opencode/{sig5_malleability,hyb1_pkver,api_param_oob,sig3_trunc}.c`.
No existential forgery or key recovery was found on v5 or HYB1 in this
pass.
