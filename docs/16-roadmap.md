# 16 — Roadmap to v0.4

Status: 2026-10-18, from `v0.3.1` (`486e6ab` + K11.6–K11.8). Owner-approved
execution order: **Track 2 → Track 4 → Track 1 → Track 3 → Track 5**, with
signature direction fixed as the **large-q redesign toward production**.

This document is the working plan for everything after the v0.3.1 release.
It records what each track changes, its exit criteria, and the standing
process rules. Claims admitted into `README.md` are only the measured,
verified subset of what lands here.

## Track 2 — Assurance hardening (K12) — COMPLETE (CI green 2026-10-18)

Goal: make the verification perimeter self-checking in CI, on every push,
beyond the single `verify` job.

All five gating jobs green on commit `5c5fe0b` (run 39140963438):
verify, clang, sanitize, papers, portable-32bit. Landed:

- CI jobs (all gating): `clang` (second compiler + large-N API probe),
  `sanitize` (ASan/UBSan + valgrind), `papers` (all three documents build
  from source), `portable-32bit` (`-m32`, portable C path); workflow-level
  `concurrency` guard.
- `c/Makefile`: `AVX2=0` override knob for portable builds.
- `c/api_ct.c` + `make api-ct-smoke`: API-level dudect-lite paired probes
  (keygen seed classes; encaps message classes; decaps valid vs tampered;
  unpaired Welch t and quartile windows printed as drift diagnostics).
  Smoke N=20,000 in `run_all.sh`; N=100,000 in the `clang` job.
  Gross-leakage tripwire only (|paired t| > 50), never a proof.
- `CONTRIBUTING.md` `Releasing` section: tag only after a green run on
  the exact commit (the K11.7 lesson).
- CT scope language updated: `docs/results/constant-time.md` (API-probe
  section), `docs/04-ct-audit.md`, README verification table.

Findings (caught by the first 32-bit battery, all fixed; value-identical
on LP64, byte-exact KATs on both widths):

- `barrett_u32` multiplied in 32-bit `unsigned long` — silent overflow on
  x86-32 and ARM/M4; replaced with an exact split multiply on 32-bit
  widths (single multiply retained under LP64).
- Cubic `a1*b1*z` products overflowed 32-bit `long` in the branching NTT
  twins (`rmdq_poly_mul_ntt`, `rmdq_mat_vec_mul_ntt`,
  `rmdq_mat_vec_mul_ahat`) and in `rmdq_mq_eval`; the signature `h`
  product had the same shape — each now reduces mod q before the
  widening multiply.
- The ARM32/M4 target shares the 32-bit width: the old compile-only
  `m4-check` could not have caught any of these. Footprint numbers stand;
  functional coverage now exists through the `-m32` job (x86-32 runtime;
  ARM32 remains compile-and-size).
- `c/barrett_test.c` now exhaustively checks the shipped static
  `barrett_u32` (previously a copy) and runs under `make test`.

Findings (caught by the API probe at N=100,000, fixed):

- Decaps validity-timing signal (clang paired t = 57–87 across all four
  quartiles; gcc 12–17): `rmdq_kem_decaps` short-circuited the wire
  compare and branched on accept for key derivation. Now branchless
  (full-length compare, both candidate keys derived, mask-selected);
  outputs byte-identical; probes ≤ 5. Evidence:
  `docs/audit/evidence/k12-decaps-validity-timing.log`. This is the
  probe paying for itself — same class of bug the runner's first 53.9
  reading hinted at.

Exit: met — all five jobs green on `main` (run 39140963438); local
64-bit `ALL_OK` + full 32-bit battery green; probe validated on the
runner post-fix (all |paired t| ≤ 1.03 at N=100,000 the clang job).

## Track 4 — Release & archival polish (v0.3.2) — COMPLETE (2026-10-18)

Released: https://github.com/FutureProofsTech/RMD-Q/releases/tag/v0.3.2
(tag on `73f9e2f`, all five CI jobs green on the exact commit; assets:
three paper PDFs, KAT bundle zip, SHA256SUMS). Remaining, both
user-gated: Zenodo integration enablement (then the DOI is wired into
`CITATION.cff`/README/`.zenodo.json`), and the ePrint posting itself
(checklist ready in `docs/13-submission.md`, runs after the DOI).

- Tag `v0.3.2` only after CI is green on the exact commit (process fixed;
  v0.3.1 was tagged before its workflow existed).
- Re-pin the E2E parity numbers under the K11 protocol (the K12.1 decaps
  fix adds one blake3 XOF; cycle-level delta +1.7% gcc / +4.6% clang at
  k=2, below the quick-bench noise — README numbers refreshed here, not
  patched from the quick bench).
- Release assets: the three paper PDFs, KAT bundle zip, `SHA256SUMS`.
- Zenodo: user enables the repository integration, then the DOI is wired
  into `CITATION.cff` and `README.md` (`.zenodo.json` is already in tree).
- Extend `docs/13-submission.md` with the ePrint posting checklist.

## Track 1 — Signature v4 → v5 (large-q redesign; MQ leg removed) (K13+)

Status: **v4 COMPLETE (G4.1–G4.6, 2026-10-18, released as v0.4.0) but
later VOIDED by P0.2** (one-signature key recovery from the dual
opening, `docs/audit/P0.2-signature-key-recovery.md`). **v5 supersedes
it — see K16 below.**
`docs/17-sig-v4-design.md` locks q = 8380417 (ML-DSA's modulus),
γ₁ = 2^17, the dual opening, verifier range-checks (the P0 root cause),
full-width `py` binding, and a calibrated wire: 2362/3520/4678 B + hints
≈ 0.98×/1.06×/1.01× ML-DSA-44/65/87. G4.2 shipped `ref/rmdq_sig4.py`
(byte-exact reference + wire codec), `ref/ntt32_tables_gen.py` →
`c/ntt32_tables.h` (self-checked vs schoolbook), and deterministic
`tests/kat_sig4_*.json` incl. hint vectors. G4.3 shipped the C port
(`c/ntt32.c`, `c/sig4.c`/`.h`, `c/sig4_kat.c`, `c/ntt32_test.c`): KATs
byte-exact at k=2/3/4 (incl. a κ>0 rejection-loop case and hint
vectors), tamper battery rejects, and the retargeted P0 forgery
(`attack/forge_sig4.py`, `tests/test_forge_rejected.py`, now gating)
is rejected by the new z bounds. G4.4 added CBMC 6.8 proofs of the
serializer + range-check foundations (`c/cbmc_sig4.c`, gating in
`run_all.sh` and the CI sanitize job; 1740 checks per harness, 0
failed), a host timing-smoke showing the full verify path is
content-flat (≤0.1% honest-vs-late-fail; public-wire rejects are
documented ~1 µs fast paths), and the M4 footprint (sig4.o 7139 B
text + ~196 KB static scratch, verifier stack 1256 B) — evidence in
`docs/audit/evidence/k13-g44-*.log`. G4.5 re-derived the v4 signature
proof sketch (`docs/14-proof-sketches.md` Section B): responses are now
exact and bounded, extraction recovers `s` cleanly under the new range
checks, and P1 was dissolved (K15e): the MQ response map is onto and the
extractor reads only the lattice halves, so the joint claim is retracted
rather than conditioned.
G4.6 synced README, papers (sec-constructions/analysis/compare/
implementation, whitepaper, yellowpaper), `docs/12/14/15/17`, and the
P0 checklist to v4, and shipped the v0.4.0 release.
No README/paper claims change until v0.4. (Done: v0.4.)

Direction (user decision, 2026-10-18): **large-q redesign toward
production**, not further patching of the q = 3329 mask.

- Large-q ring with fixed-point (RNS-style) arithmetic + bounded
  two-sided masking; q ≳ 80,000 (k=2) to ≳ 246,000 (k=4) for the
  PROBabDilithium-style bounds (`paper/sec-analysis.tex`).
- Scalar 32-bit implementation first — the 16-bit Montgomery path is
  invalid once q > 2^15; AVX2 stays behind the existing dispatch, later.
- Signing remains variable-time by design (rejection sampling, as
  ML-DSA); verification is constant-time. Both documented, neither
  claimed otherwise.
- Size expectation (calibrated at G4.2): ML-DSA-comparable — measured
  2362/3520/4678 B (+3 B per hint) vs ML-DSA-44/65/87's 2420/3309/4627
  B; the "smaller than ML-DSA" README claim stays revised for v4
  (README, whitepaper, `sec-compare.tex`).
- Checkpoint: `docs/17-sig-v4-design.md` (bounds, ring, encodings,
  masking schedule) reviewed by the user **before** any C port.
- Affected-artifacts checklist: `docs/audit/P0-signature-forgery.md`
  (line 135 onward). Shipped only in a v0.4 release.

### K16 — v5: MQ leg removed (P0.2 redesign) — 2026-10-19

**Finding P0.2** (verification while scoping K16): the v4 wire leaks
`s` from ONE signature through two independent channels — the shared
mask (`z_mq − z_lat = (c_scalar − c)·s`, exact linear solve) and the
transmitted polar opening (`h = B(s, z_mq)`, linear in `s`; 157/512
sampled-rank saturation). `attack/extract_sig4.py` recovers the full
secret on signature #1; evidence `k16-p02-key-recovery.log`. Reviewer
decision: **remove the MQ leg (v5)**, not repair.

- K16 core (shipped, commit `858c42f`): `ref/rmdq_sig5.py` (single
  opening, `sig5`-versioned domains, no `py`/`h`/`z_mq`/`c_scalar`/
  `seed_P`/`P`), KATs `tests/kat_sig5_*.json` (main + hint vectors,
  nh = 1), C port `c/sig5.c`/`.h` + `c/sig5_kat.c` byte-exact at
  k = 2/3/4, `tests/test_sig5.py` + `tests/test_forge_rejected5.py`
  gating `run_all.sh`/CI. Wire drops to **1186/1762/2338 B** (nh = 0;
  +3 B at nh = 1) — ≈0.5× ML-DSA-44/65/87; pk 1552/2320/3088 B,
  sk 4624/6928/9232 B. Forge (`attack/forge_sig5.py`) rejected on the
  z-range check.
- K16.5 (shipped, commit `4657f9a`): signature-side gap rows all
  closed — G-B1' (`c/cbmc_sig5.c`, 4 CBMC harnesses incl. `de5`
  canonicality, CI-gated), G-B2' (`ref/renyi_v5.py`: exact Rényi ≤
  0.0028/0.0042/0.0056 bits, acceptance 0.739/0.565/0.393), G-B5
  (`c/gb5_survey.c`: challenge-difference non-invertibility 2.55–3.27e-5
  ≈ 256/q, explicit additive extraction term). Evidence logs
  `k16-cbmc-sig5.log`, `k16-gb2-renyi.log`, `k16-gb5-invertibility.log`.
- K16.6 (in progress): docs/spec/papers/README/CHANGELOG sync to v5
  (this pass); release as v0.5.0 after green CI.
- Open: API-switch decision (`c/rmdq_api.c` sig entry points are still
  the v3 toy-q track; v5 is standalone) — reviewer decision, not done
  silently. KEM track untouched throughout.

### K17 — hybrid hiding-leg memo (design record) — 2026-10-19

Reviewer mandate: "security should come from the unknown, not from
blocking". Memo `docs/18-hybrid-leg-design.md` states R1–R4 (the
constraints our own P0/P0.2/K15e findings impose), Lemma H (checked
degree-d openings linearize after ~n^(d−1)/t signatures), the
absorption/blinding paradox, candidates C1–C4 and kill-tests KT1–KT5.
No candidate approved; exit A/B question superseded by the reviewer's
product decision: standard composite, not a new fused leg.

### K18 — HYB1 composite signature (product) — 2026-10-19

- K18.1 (commit `0469723`): vendored MAYO round-3 (`805d570`),
  unmodified subset + pin file; `make -C c mayo-kat` builds the ref
  tree and reproduces all four NIST KAT sets; wired into `run_all.sh`.
- K18.2 (commit `54dcb86`): `c/hybrid.{h,c}` envelope (labels,
  `0x01 || u16le(len5) || v5_wire || mayo_sig`, both-verify
  fail-closed), byte-exact KATs `tests/kat_hyb1_*.json`, 14-case
  tamper battery (+ sk-version signing check), independent Python
  cross-check, `spec/08` frozen,
  `docs/19` design record. Wire 1653/2446/3305 B; pk 3009/5307/8643 B;
  sk 4649/6961/9273 B.
- K18.3: AVX2 MAYO speed profile (fixed-variant; `test-hyb1-avx2`
  proves byte-identical wires). Hybrid 512: 0.13 ms sign / 0.06 ms
  verify vs 1.77/0.93 portable; evidence `k18-hyb1-timing.log`.
  Product profiles: 512 default, 768 optional, 1024 experimental;
  v5-only fast path retained.
- Open: v0.5.0 tag (user-gated) and `c/rmdq_api.c` switch.

## Track 3 — Cryptanalysis campaigns (K14)

- Planted-MQ distinguishability at n=32 and n=64 (extends the n=16
  toy to regimes with meaningful lattice hardness). DONE locally:
  symmetric infeasibility in both classes, degree-3 XL full row rank
  everywhere, no distinguisher signal; method hazards caught (msolve
  parenthesized-bounds mis-parse, zero-coefficient rejection) and the
  serializers fixed — evidence `docs/audit/evidence/k14-planted-dist.jsonl`,
  write-up in `docs/results/cryptanalysis.md`.
- fpylll BKZ ladder at dim 128/160/192 with recorded β schedules and
  wall budgets. Started locally at bounded budgets
  (`docs/audit/evidence/k14-dual-ladder.jsonl`: dim-128 β=40 reproduces
  1.05x; dim-160/192 β=40 under-converged at 1.22x/1.42x; β=50 killed
  at 240 s); full-budget points run nightly.
- Nightly scheduled CI for full-budget runs (`test_sig256`,
  `mitm_pruned` battery, `grobner_gf`, BKZ ladder), logs attached as
  artifacts (`.github/workflows/nightly.yml`). These stay out of the
  push gate — budgets are hours, not minutes. K14 fix: per-step
  `continue-on-error` had been masking instant failures (the old
  single-instance MITM was also stale — its pre-K5 seed became
  degenerate, "break at 17"); the step now runs an 8-seed × 4M battery
  and a final verdict step reddens the nightly if any campaign step
  failed. Re-baseline: 0 forgeries, degenerate instances flagged
  `artifact`, stalls at best residual 29–33 — evidence
  `docs/audit/evidence/k14-mitm-battery.log`.

## Track 5 — Performance levers (K15, only after tracks above)

- BLAKE3 XOF tail batching. DONE: `rmdq_blake3_root8_tail_avx2` +
  `b3_xof2` 256..511 B tail path; 784 B squeeze median 607->471 ns
  (-22.4%, 1.29x) interleaved probe, sign non-regressed, KAT byte-exact,
  run_all ALL_OK — evidence `docs/audit/evidence/k15-simd-bench.log`.
  KEM path untouched (expand_A = clean 512 B root8).
- ChaCha20 16-block twin (K15 lever 2). DONE: `rmdq_chacha20_blocks16_avx2`
  (two interleaved 8-lane streams, state not kept live across rounds);
  217.0 vs 265.2 ns/512 B (-18.2% per byte) interleaved medians, all
  paths byte-exact vs the Python oracle (8000-case primitives dump +
  1024/1025/1500/2048 spot shapes vs ref model), KEM-768 keygen
  11.5->11.2 us (encaps/decaps unchanged: <768 B streams), run_all OK —
  evidence `docs/audit/evidence/k15-simd-bench.log`.
- Sparse-sampler 4-way batched rank sweep (K15 lever 3). DONE:
  `rmdq_sample_sparse_ct` stores XOR-biased keys and adds an AVX2 path
  sweeping `ck[]` once per four positions (shared loads, four
  accumulators); same fixed access schedule and borrow-count semantics.
  Per call 2631->2102 ns (w=64) / 2367->2102 (w=256); KEM-768 keygen
  cbd=1 11.2->10.0 us, cbd=0 decaps 24.1->21.5 us (-11% each);
  200k-case differential vs the old implementation byte-identical.
- `pack16`/`expand16` fold passes (evaluated: pack+expand = 20 ns of the
  146 ns fwd NTT -> <1% e2e ceiling, parked).
- Every change byte-exact gated and measured interleaved A/B against the
  K11 evidence before adoption; no speculative micro-optimizations.

## Standing process rules

- Claims are measured; README presents the current frozen state; known
  problems live in `docs/` (P0 files, open items), never softened.
- Tag after green only, on the exact commit; pre-release checklist lives
  in `CONTRIBUTING.md`.
- Pushes use a PAT supplied at runtime through the environment — never
  written into `.git/config` or credential stores; rotate after use.
