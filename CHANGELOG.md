# Changelog

Notable changes per release. Dates follow the repository's release tags;
v0.4.0 is the current release.

## Unreleased

- **Security-roadmap hardening (K20.2, 2026-12-07): proof obligations,
  v5 timing probe, and envelope CBMC.**
  - New `docs/security-roadmap.md`: reconciles the G-A1/G-A2 status,
    fixes the earlier “spreadness closed” wording, and states the live
    proof obligations, model work, MAYO options, and side-channel scope.
  - `ref/spreadness.py` no longer claims a G-A1 closure; it reports the
    256-bit coin domain, the empirical collision check, and the open
    status explicitly.
  - New `c/api_ct_sig5.c` paired timing probe: valid vs late-failing v5
    verification is gated; the intentional early `z`-range reject is
    printed but not gated. Wired into `api-ct-smoke`.
  - New `c/cbmc_hyb1.c` (37 checks) proves the HYB1 envelope framing law;
    `c/cbmc_sig5.c` adds a v5 exact-length harness (6 harnesses,
    6,723 checks total). Both are wired into `run_all.sh`.
  - No wire/KAT/size/timing changes; valid KATs unchanged.
- **Documentation (K20.1, 2026-12-07): GitHub README + v0.5 papers.**
  - Rewrote `README.md` as a full GitHub landing page: scope and honest
    corrections, architecture, KEM/v5/HYB1 constructions, parameters,
    performance, assurance, comparison, API, evidence map, and
    limitations.
  - Replaced `paper/whitepaper.tex` and `paper/yellowpaper.tex` with the
    v0.5/K20 editions (rebuilt PDFs included). The white paper is the
    academic overview; the yellow paper is the byte-level formal
    specification. Added `paper/README.md` and marked `paper.tex` as the
    historical v0.3 conference record.
  - Documentation-only: no code, wire, KAT, size, or timing changes.
- **Red-team hardening (K20, 2026-12-07): canonical encodings + API bounds.**
  - v5 hint padding: the unused high bits of the final hint-sign byte are
    now rejected by `c/sig5.c:de5` and `ref/rmdq_sig5.py` (previously a
    padding-bit flip yielded a second accepted wire: sUF/signature-
    uniqueness break, not an existential forgery). The KAT hint vectors
    and all valid wires are unchanged; a CBMC padding harness and C/Python
    regressions were added.
  - HYB1 version bytes: `rmdq_hyb1_verify` now requires `pk[0] == 0x01`;
    `rmdq_hyb1_sign` requires `sk[0] == 0x01` (`spec/08` §6/§7 updated;
    tamper battery 14 cases + signing check).
  - KEM API guard (`rmdq_kem_{keygen,encaps,decaps}`): `k` 2/3/4,
    `cbd` 0/1, `1 <= w <= N`, `1 <= eta_e <= 12`. This closes a public
    stack-buffer-overflow for `cbd=1, eta_e=13` (or negative) and rejects
    `w=0`, which previously produced an all-zero secret key.
  - v3 `rmdq_sig_verify`: bounds-check the `nc` field before reading it
    (truncated signatures previously read two bytes past `siglen`).
  - Valid KATs, wire formats, sizes, and measured timings are unchanged.
    Evidence and reproducer transcripts: `docs/audit/K20-red-team.md`.
- **Project comparison (K19, 2026-12-07): landscape and same-box parity.**
  - New `docs/20-project-comparison.md`: OpenSSL/BoringSSL/AWS-LC/
    wolfSSL/Botan/liboqs/PQClean/OpenSSH landscape; KEM and signature
    tables; adoption stage separated from quality.
  - Same-box OpenSSL 3.5.9 ML-DSA-44/65/87 and SLH-DSA-SHA2-128s
    measurements (`docs/audit/evidence/k19-signature-parity.log`);
    README links the analysis and corrects the signature category labels.
  - No code, wire, KAT, or product-profile changes; HYB1-512 default and
    v5-only fast path unchanged.
- **Hybrid signature HYB1 + MAYO round-3 (K18, 2026-10-19): composite
  product path (v5 leg unchanged).**
  - Vendored MAYO-C round3 (pin `805d570`, Apache-2.0, unmodified
    subset; `third_party/mayo/UPSTREAM`). `make -C c mayo-kat`
    reproduces all four official NIST KAT sets; `mayo-avx2-kat` passes
    MAYO-1/3/5 on the AVX2 build.
  - `c/hybrid.{h,c}`: version `0x01 || u16le(len5) || v5_wire ||
    mayo_sig`, labeled legs (`RMDQ-HYB1-LAT-v1` / `-MQ-v1`), both legs
    verified fail-closed, exact-length law. Levels 0/1/2 = k 2/3/4 ×
    MAYO_1/3/5. Wire **1653/2446/3305 B**, pk 3009/5307/8643 B, sk
    4649/6961/9273 B.
  - Byte-exact KATs (`tests/kat_hyb1_*.json`), 13-case tamper battery
    at K18.2 (14 after K20), independent Python v5-leg cross-check
    (`tests/test_hyb1.py`);
    normative `spec/08`, design `docs/19`; `mayo-kat` + `test-hyb1`
    wired into `run_all.sh`.
  - AVX2 MAYO profile (fixed-variant; byte-identical KATs): hybrid 512
    at **0.13 ms sign / 0.06 ms verify** (portable ref 1.77/0.93 ms),
    evidence `docs/audit/evidence/k18-hyb1-timing.log`.
  - Product profiles: HYB1-512 default, 768 optional, 1024
    compatibility/experimental; v5-only fast path remains.
- **Finding P0.2 + signature v5 (K16, 2026-10-19): the MQ leg is
  deleted.**
  - P0.2 — one-signature key recovery in v4, found by this project's
    own verification: both responses shared the mask, so
    `z_mq − z_lat = (c_scalar − c)·s` inverts exactly, and the
    transmitted polar opening `h = B(s, z_mq)` is linear in `s` on top
    (sampled `h` coordinates saturate a 157/512-rank system).
    `attack/extract_sig4.py` recovers the full secret from signature #1
    (~1.7 s). Write-up `docs/audit/P0.2-signature-key-recovery.md`;
    evidence `docs/audit/evidence/k16-p02-key-recovery.log`.
  - v5 (shipped on main; v0.4.0 remains the last tagged release):
    lattice-only ML-DSA shape, `q = 8380417`, `γ₁ = 2^17`, one mask per
    attempt, hints for the `HighBits` rounding, `sig5`-versioned domain
    tags; no `py`/`h`/`z_mq`/`c_scalar`/`seed_P`/`P` in any artifact
    (schema-asserted). Wire **1186 / 1762 / 2338 B** (nh = 0; +3 B at
    nh = 1; ≈0.49×/0.53×/0.51× ML-DSA-44/65/87); `pk`
    1552/2320/3088 B; `sk` 4624/6928/9232 B. `ref/rmdq_sig5.py` +
    `c/sig5.c`/`sig5.h`/`sig5_kat.c` byte-exact KATs
    (`tests/kat_sig5_*.json`), `tests/test_sig5.py`,
    `attack/forge_sig5.py` rejected on the z-range check
    (`tests/test_forge_rejected5.py`); v3/v4 tracks stay as
    documented-broken regression corpora.
  - K16.5 closes every signature-side proof gap: CBMC serializer
    canonicality + bounds (`c/cbmc_sig5.c`, 4 harnesses incl. "any
    accepted wire reserializes byte-identically"; CI-gated), exact
    rejection-sampling Rényi constants (`ref/renyi_v5.py`: log₂ R2 ≤
    0.0028/0.0042/0.0056 bits; acceptance 0.739/0.565/0.393), and the
    challenge-difference non-invertibility survey
    (`c/gb5_survey.c`: 2.55–3.27e-5 ≈ 256/q ≈ 2^-15.0, carried as an
    explicit additive extraction term in `docs/14` §B). Evidence logs
    `k16-cbmc-sig5.log`, `k16-gb2-renyi.log`, `k16-gb5-invertibility.log`.
  - Docs/spec/papers/README synced to v5; `docs/14` §B re-derived;
    `docs/17` §13 is the v5 contract. Open decision, stated not hidden:
    switching `c/rmdq_api.c`'s signature entry points (still the v3
    toy-q track) to v5.
- Security closing (K15b/K15c, byte-exact; all gates green):
  - Sampler idiv removal: the production sparse sampler's two `idiv` per
    coefficient (a provable `% q` no-op for deployed q, plus
    `% (2*eta+1)`, div-by-non-constant) replaced by public-divisor
    multiply-shift magics (`rmdq_val_mod`, D ∈ {3,5,7}); interleaved A/B
    −6.4% median cycles/call, pooled-repin KEM keygen −1..−2% e2e; disassembly now
    shows zero executed idivs on deployed parameters.
  - Exact shipped-value law: the model used `uniform in {-eta..eta}`,
    but modulated secret bytes give counts (52,51,51,51,51) at eta=2
    (E[v] = −2/256, E[v²] = 514/256); `ref/hybrid_attack.py`,
    `ref/joint_hybrid.py`, `ref/estimate_security.py` now use the exact
    law (centered variance, 205/52 value-guess factor); pins unchanged
    (2^115 / 2^207 / 2^304). Impossibility note added to
    docs/15 (fixed-schedule byte modulation cannot be exactly uniform
    over an odd alphabet). `tests/test_estimator_pins.py` was orphaned
    (never run); now wired into run_all.sh with new law pins.
  - Valgrind declassification barrier (`make declass-test`, closes
    docs/04 item 4): KEM API clean in AVX2 and portable builds with
    secret inputs marked undefined — zero secret-dependent
    branches/cmovs. Required branchless rewrites in `rmdq_compress`
    (declassified canonicality guard), `encaps_uv`, decaps message
    extraction, and shift-extracted masks in `barrett_u32`.
  - WP evidence regenerated on current sources: codec 209/209 (per-helper
    contracts after K8 fast paths; the committed 147/147 log was stale),
    core 118/118, ntt 1975/1975, zero timeouts; CBMC 4/4 successful.
- Claim surgery (K15e, closes P1 — docs/14 §B item 4): **P1
  dissolved, not assumed.** The v4 MQ response map
  `(z_mq, h) -> P(z_mq) - c_scalar*h` is onto (`h` free per equation,
  `z_mq = 0` legal), so the verifier re-derives an attacker-controlled
  value rather than checking a witness; no proof step reads the MQ
  halves, and the extractor recovers exact `s` from the lattice halves
  alone. The joint signature claim is **retracted** (not conditioned):
  security reduces to the lattice leg + standard ingredients
  (fixed-weight-secret MLWE search, ROM forking, hash binding, Rényi
  ZK per G-B2'). Planted-P key indistinguishability (G-B3') reduced to
  named standard assumptions (sparse-MQ/PoSSo solving or search MLWE)
  with the k14 diagnostics. Reproduce: `python3 ref/p1_closure.py`,
  gated by `tests/test_p1_closure.py` (run_all.sh); evidence
  `docs/audit/evidence/k15-p1-closure.log`. Docs/02/04/06/11/12/13/14/
  15/16/17, `spec/06`, papers, README synced.
- Performance (Track 5, all byte-exact and same-box measured): BLAKE3
  XOF tail batching (784 B sig4 squeeze 607→471 ns, −22%); ChaCha20
  16-block 2×8 interleaved kernel (217 vs 265 ns/512 B, −18% per byte;
  KEM-768 keygen −2%); sparse-sampler 4-way batched rank sweep
  (2631→2102 ns/call; KEM-768 keygen −11%, sparse-e decaps −11%).
  KEM re-pin vs OpenSSL 3.5.9: 9/9 cells ahead at 0.45–0.66×.
- Cryptanalysis (Track 3): MITM-pruned harness re-baselined as an 8-seed
  × 4M battery with artifact/forgery separation (0 forgeries; the old
  single-instance row had gone stale after the K5 stream swap); nightly
  workflow verdict step now reddens on any masked campaign failure.

## v0.4.0 — 2026-10-18

Signature redesign (Track 1 of the v0.4 roadmap): the v4 large-q
structure is implemented, KAT-pinned, machine-checked, and documented.
The v3 existential forgery (P0, found by this project's own review
process) is fixed at the root cause, and the retargeted attack is
rejected in CI. The KEM is unchanged — every v0.3.2 number stands.

### Added

- v4 signature design (`docs/17-sig-v4-design.md`): large-q dual
  opening (`q = 8380417`), one shared mask per attempt, verifier
  range-checks both responses **first**, full-width `py` binding. Wire
  **2362 / 3520 / 4678 B** (≈3 B/hint) ≈ **0.98× / 1.06× / 1.01×**
  ML-DSA-44/65/87; `pk` 2240 / 3176 / 4448 B; `sk` 5312 / 7784 /
  10592 B.
- Independent Python reference (`ref/rmdq_sig4.py`) + deterministic KAT
  generators; byte-exact C port (`c/ntt32.c`, `c/sig4.c`) with harness
  `c/sig4_kat.c`; KATs at k=2/3/4 including hint vectors and a κ>0
  rejection-loop case; `tests/test_sig4.py`.
- Retargeted forgery regression: `attack/forge_sig4.py` +
  `tests/test_forge_rejected.py` (forged signatures must be rejected on
  the new response bounds; tampered honest signatures on the second
  bound) — gating in `run_all.sh` and CI; valgrind spot check for the
  sig4 harness.
- CBMC 6.8 harnesses (`c/cbmc_sig4.c`): `pack_z18` roundtrip,
  `unpack_tri4`, range-check foundations, z18 domain — 4 harnesses ×
  1,740 checks, 0 failed (representative-symbolic scope documented in
  `docs/audit/evidence/k13-g44-cbmc.log`); gating in CI.
- Host timing smoke (`c/sig4_timing.c`): verification content-flat
  (honest vs late-fail ±0.09% at ~37.3 µs), public-wire early rejects
  ~1 µs; signing variable-time 45–103 µs (documented design property,
  ML-DSA-style rejection loop).
- M4 footprint (`make -C c m4-check` extended): `sig4.o` 7,139 B text +
  200,948 B static scratch (KMAX=4); stacks verify 1,256 B / keygen
  1,352 B / sign 2,368 B; evidence
  `docs/audit/evidence/k13-g44-m4-size.log`.
- `docs/14-proof-sketches.md` §B: v4 re-derivation with exact
  extraction identities; **P1 (planted-MQ response unforgeability)
  stated and named open**; disjunctive joint claim; refreshed gap table.

### Changed

- README, papers, `docs/12-sig-production.md`, `docs/15`, `docs/16`,
  `docs/17` §6/§7/§9/§10, and the P0 record synced to v4: sizes
  ML-DSA-**comparable** (the v3 "smaller than ML-DSA at every level"
  claim is retracted), "suspended" status replaced by the redesign
  summary with the P1 caveat stated wherever the joint claim appears.

### Fixed

- v3 signature structure: existential forgery from public data only
  (no response bounds; single-byte `py` binding) — fixed by v4's
  response range checks and full-width binding; the attack is kept as
  a permanent regression test.

## v0.3.2 — 2026-10-18

Assurance hardening after v0.3.1: the verification perimeter now covers a
second compiler, sanitizers + valgrind, the papers build, 32-bit portable
builds, and an API-level constant-time tripwire — which found a real
decaps validity-timing leak, fixed here.

### Added

- CI jobs (all gating): `clang` (full C battery + large-N API probe),
  `sanitize` (ASan/UBSan + valgrind spot checks), `papers` (all three
  documents build from source, halt on error), `portable-32bit`
  (`CC="gcc -m32" AVX2=0`, full C battery incl. `strict`); workflow-level
  `concurrency` guard.
- `make api-ct-smoke` (`c/api_ct.c`): interleaved paired t-tests over the
  frozen API (keygen seed classes, encaps message classes, decaps
  valid-vs-tampered); the unpaired Welch t and per-quartile window t are
  printed as drift diagnostics. Runs at N=20,000 in `run_all.sh`,
  N=100,000 in CI; gross-leakage tripwire only (fails at |paired t| > 50),
  documented as detection, not proof.
- `c/Makefile` `AVX2=0` override: forces the portable C path on x86_64
  (32-bit builds, CI).
- `CONTRIBUTING.md` "Releasing" section: tag only after a green run on
  the exact commit.
- `docs/16-roadmap.md`: the approved v0.4 plan (tracks 2 → 4 → 1 → 3 → 5,
  large-q signature redesign direction).

### Changed

- E2E parity numbers re-pinned under the K11 protocol after the K12.1
  fix (harness now committed at `docs/audit/parity_repin.c`; evidence
  `docs/audit/evidence/k12-e2e-repin.log`): KEM k=2 **12 / 8 / 10 µs**,
  k=3 **19 / 13 / 17 µs**, k=4 **27 / 19 / 22 µs**; still 9 of 9
  operation/size cells ahead of OpenSSL 3.5.9 ML-KEM (**0.43×–0.68×**).
  The K12.1 extra XOF is visible as +1.5–2.3 µs in k=3/k=4 decaps.

### Fixed

- Decaps validity timing (found by the K12 API probe at N=100,000;
  clang paired t = 57–87 across all four quartiles): `rmdq_kem_decaps`
  short-circuited the wire comparison at the first mismatching byte and
  branched on the accept flag for key derivation, a measurable
  valid-vs-implicit-reject timing difference (~0.5–1%). Both are now
  branchless — full-length compare and mask-selected key output, both
  candidate keys always derived. Outputs byte-identical (all 12 KEM KAT
  vectors pass); probes drop to |paired t| ≤ 5. Evidence:
  `docs/audit/evidence/k12-decaps-validity-timing.log`.
- 32-bit portability (x86-32 and ARM/M4, where `long` is 32 bits) —
  found by the first `portable-32bit` battery, all value-identical on
  LP64 and byte-exact on both widths:
  - `barrett_u32` computed `x*MU` in 32-bit `unsigned long` (silent
    overflow); now an exact split multiply on 32-bit widths, single
    multiply on LP64.
  - Cubic `a1*b1*z` products in the branching NTT twins
    (`rmdq_poly_mul_ntt`, `rmdq_mat_vec_mul_ntt`,
    `rmdq_mat_vec_mul_ahat`) reduced mod q before the widening multiply.
  - `rmdq_mq_eval` cubic term (`c*s_i*s_j`) reduced before the widening
    multiply.
  - Signature `h` (polar-form) accumulation split with pre-reduced
    16-bit products.
- `c/barrett_test.c` exhaustively checks the shipped static
  `barrett_u32` (previously a standalone copy) and now runs under
  `make test` on both widths.

## v0.3.1 — 2026-10-18

SIMD and finalization revision of the v0.3 line (the K8–K11 work rounds
plus the documentation consolidation).

### Added

- GitHub Actions CI (`.github/workflows/run-all.yml`) running the full
  `run_all.sh` gate on every push and pull request; CI badge in the README.
- `Dockerfile` (pinned Ubuntu 24.04 base, GCC + `gcc-arm-none-eabi` +
  Python deps) for one-command containerized verification.
- `CONTRIBUTING.md` (evidence rules, byte-exactness discipline, frozen
  parameters), `SECURITY.md` (private disclosure via GitHub advisories or
  the project email), `CITATION.cff`, `.zenodo.json` (archival metadata),
  and issue templates including a structured "Break attempt" form.
- `paper/` de-jargonized: internal milestone codes removed from all three
  documents (now descriptive terms only).

### Changed

- AVX2 backend extended and retimed: shared-transform encaps/decaps
  (K8), `vpmaddwd` Barrett8 plus ChaCha20 tail kernel (K9), 16-bit
  Montgomery wide NTT layers with pre-folded zetas (K10), and 16-bit tail
  layers plus `basemul16` (K11) — the entire transform is now 16-bit
  Montgomery and the 32-bit `barrett8` chain is gone. NTT forward
  1.10 → 0.13 µs and inverse 1.05 → 0.12 µs across the rounds; KEM E2E
  12 / 8 / 11 µs at k=2.
- Head-to-head KEM comparison vs OpenSSL 3.5.9 ML-KEM as shipped: ahead in
  **9 of 9** operation/size cells (0.44–0.67×).
- Stack-frame claims corrected from fresh `-fstack-usage` on the M4 build:
  streaming path ≤ 64 B (batch schoolbook 2,096 B), BLAKE3 ≤ 312 B,
  NTT matrix-vector locals ≤ 1,104 B. Core footprint 7,456 B text /
  24,656 B bss (raw objects 9,468 B).
- README rewritten to final state: current highlights, KEM parity table,
  performance, verification, quick start, API; historical deltas moved to
  this changelog.
- Papers fact-reconciled with the shipped state (core size 7,456 B; API
  secret-key definition; signature track marked suspended throughout) and
  given a formal-style pass; all three PDFs rebuilt.

### Notes

- All known-answer tests byte-exact across every round; `run_all.sh` ends
  in `ALL_OK`, fresh-clone verified at the K11 revision; the tagged
  release re-verifies the same gate.

## v0.3 — October 2026

The NIST-grade track.

### Added

- Frozen Category I/III/V parameter sets (RMD-Q-512/768/1024) with the
  measured wire rule: (10,4)/(12,3)/(12,4) → 768/1248/1664-byte
  ciphertexts (Category I ties ML-KEM-512 exactly).
- KEM at all three sets in C and Python, byte-exact against each other,
  sparse and CBD flavors, compressed wire end to end, implicit rejection
  on every path.
- Exact decrypt-failure analysis by convolution (2^-184.9 / 2^-192.7 /
  2^-205.3 per KEM) plus 300k zero-failure C trials.
- Constant-time-by-default build; measured CT penalty 1.04–1.17×; timing
  smoke tests and Welch t-test.
- Public API (`c/rmdq_api.c`) and a blind KAT bundle (12/12 production
  vectors provable through the API alone).
- Cryptanalysis program: kill-phase attack log, dual-BKZ/hybrid/XL/BKW/
  quantum-walk estimates with regression pins, challenge instances L1–L4.
- Audit report (`docs/audit/REPORT.md`) with CBMC/Frama-C/static/dynamic
  tooling results; findings A-01–A-10 and the kill-phase records.
- Papers: research paper, whitepaper, and yellowpaper.

### Findings

- **Signature track suspended.** The production signature construction is
  existentially forgeable as specified (no norm bound on the response);
  confirmed on both implementations and documented in
  `docs/audit/P0-signature-forgery.md`. The KEM is unaffected; signature
  tables are retained as the redesign record.

## v0.1 — September 2026

Initial design release: the RMD-Q assumption (noisy module-lattice
relation plus planted homogeneous-quadratic constraint over one sparse
secret), toy KEM and signature v1 with Python reference and first C
implementation, kill-phase attacks on the toy scales, and the first
specification under `spec/`.
