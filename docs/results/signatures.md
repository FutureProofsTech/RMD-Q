# Results: Signatures (v5 shipped; v4/v3 P0.2/P0 records below)

> v1/v2/v3/v4 below are the toy/broken-record lineage. The shipped
> production track is **v5** (`ref/rmdq_sig5.py`, `c/sig5.c`,
> `docs/17-sig-v4-design.md` §13), with the **HYB1** composite as the
> v0.5.0 product path. No security level is claimed until
> plan M6; the joint claim is retracted (K15e: P1 dissolved — MQ leg
> carried no soundness; `docs/14-proof-sketches.md` §B, re-derived for
> v5 with every signature-side gap row closed in K16.5). The v3 track
> was forged (`docs/audit/P0-signature-forgery.md`); the v4 track
> leaked its signing key from one signature
> (`docs/audit/P0.2-signature-key-recovery.md`) — both kept as
> regression records.

## HYB1 hybrid (v0.5.0 pending, 2026-10-19) — v5 + MAYO round-3 composite

| Check | Result |
|-------|--------|
| Wire (level 0/1/2) | **1653 / 2446 / 3305 B** (nh=0; max 2741 / 4078 / 5481 B) |
| pk / sk | 3009 / 5307 / 8643 B · 4649 / 6961 / 9273 B |
| Envelope | `0x01 \|\| u16le(len5) \|\| v5_wire \|\| mayo_sig`; labeled legs (`RMDQ-HYB1-LAT-v1`, `RMDQ-HYB1-MQ-v1`); both-verify fail-closed; exact-length law (`spec/08`) |
| KATs byte-exact (ref + AVX2 builds) | Pass, 3/3 levels (`tests/kat_hyb1_*.json`, `c/hyb1_kat.c`); re-sign determinism; divergent-DRBG divergence verifies; 14/14 tamper rejects + sk-version signing rejection |
| MAYO upstream conformance | 4/4 official NIST KAT sets (`mayo-kat`); AVX2 build passes MAYO-1/3/5 (`mayo-avx2-kat`) |
| Independent cross-check | Python ref re-verifies the v5 leg over the LAT label only; rejects MQ label / bare msg / msg+1 (`tests/test_hyb1.py`) |
| Timing, level 512 (i5-14400F) | portable ref **1.77 ms sign / 0.93 ms verify**; AVX2 MAYO **0.127 ms / 0.064 ms** (`k18-hyb1-timing.log`) |
| Timing, level 768 | portable ref 4.34 / 2.00 ms; AVX2 0.341 / 0.132 ms |
| Security story | EUF-CMA if either leg stands (RFC 9955-style composite); P0.2 channels structurally absent (independent keys/randomness); caveats: MAYO is round-3, no formal composite proof, conformance ≠ cryptanalysis |
| Product profiles | HYB1-512 default; 768 optional; 1024 compatibility/experimental only; v5-only 0.05 ms / 1186 B fast path retained |

## v5 (shipped, 2026-10-19) — MQ leg removed (P0.2 redesign)

| Check | Result |
|-------|--------|
| Wire k=2/3/4 (C, frozen serializer) | **1186 / 1762 / 2338 B** base (nh=0; +5 B at nh=1) — ≈0.49×/0.53×/0.51× ML-DSA (2420/3309/4627 B) |
| pk / sk | 1552 / 2320 / 3088 B · 4624 / 6928 / 9232 B |
| Wire fields | `(c̃, z, hints)` only — no `py`, `h`, `z_mq`, `c_scalar`, `seed_P`, `P` (schema asserts in `tests/test_sig5.py`) |
| KATs byte-exact C⟷Python (main + hint vectors) | Pass (`c/sig5_kat.c`, `tests/kat_sig5_*.json`, `make -C c test-sig5`) |
| P0-shape forgery | Rejected (`"z range"`); `tests/test_forge_rejected5.py` gates `run_all.sh`/CI |
| CBMC serializer canonicality + bounds | 5 harnesses, 0 failed incl. `de5` canonicality + hint-padding rejection (`c/cbmc_sig5.c`, `make -C c cbmc-sig5`) |
| Rényi ZK constants (exact) | log₂ R2 ≤ 0.0028/0.0042/0.0056 bits; acceptance 0.739/0.565/0.393 (`ref/renyi_v5.py`) |
| Challenge-difference invertibility | 2.55–3.27e-5 ≈ 256/q ≈ 2^-15.0; explicit additive extraction term (`k16-gb5-invertibility.log`) |
| Proof status | §B re-derived for v5; P1 vacuous (leg deleted); G-B1'/G-B2'/G-B5 closed (K16.5) |

## v4 (broken record, 2026-10-18 — superseded by v5)

| Check | Result |
|-------|--------|
| Wire k=2/3/4 (C, frozen serializer) | 2362 / 3520 / 4678 B base (+≈3 B/hint) — ML-DSA-comparable (0.98×/1.06×/1.01×) |
| pk / sk | 2240 / 3176 / 4448 B · 5312 / 7784 / 10592 B |
| KATs byte-exact C⟷Python (incl. hint + κ>0 vectors) | Pass (`c/sig4_kat.c`, `tests/kat_sig4_*.json`) |
| Retargeted P0 forgery | Rejected (`"z_lat range"`); `tests/test_forge_rejected.py` gates `run_all.sh`/CI |
| CBMC serializer/bounds foundations | 4×1740 checks, 0 failed (`c/cbmc_sig4.c`) |
| Verify timing shape | Content-flat ≤0.09% honest-vs-late-fail at 37.3 µs (host); sign 45–103 µs variable-time by design |
| M4 footprint | `sig4.o` 7,139 B text + ~196 KB static scratch; verify stack 1,256 B |
| Proof status | v4 extraction re-derived (lattice-only); **P1 dissolved** (K15e), joint claim retracted |

## v2/v3: historical record (2026-10-16/17)

| Check | Result |
|-------|--------|
| Toy sign/verify + tamper (MQ/binding/mu) | Pass (`tests/test_sig_prod.py`) |
| n=256 k=2 planted-key sign/verify (tau=39) | Pass, 0.02 s sign / 0.02 s verify |
| Deterministic repeat + hedged rerandomize | Pass |
| Lattice-slack tamper reject at q=3329 | Pass |
| Residual: max \|\|c·e\|\| = 36 vs slack 312 | 8.7x margin, asserted in-test |
| KATs at all three sets (tau 39/49/60) | Pass (`kat_sigprod_{512,768,1024}.json`) |
| Wire k=2/k=3/k=4 (v3 hints, C serializer) | then 2158 / 3208 / 4275 B — v3 record only (broken, P0); v4 numbers above |
| Hint tampers (drop/flip/reorder) | Rejected (`tests/test_sig_prod.py`) |
| C sign+verify port byte-exact, every field (K=2/3/4) | Pass (`c/sig_prod.c`, `make test-sigprod`) |
| Challenge sampler differential (900 vectors) | Pass (`tests/test_challenge_diff.py`) |
| CBMC challenge sampler (memory safety + shape; termination excluded, `--no-unwinding-assertions`) | 3,531/3,531 (`docs/audit/cbmc_sig_challenge.c`) |

## v1 (toy mechanism, retained for calibration)

| Check | Result |
|-------|--------|
| Toy sign/verify + tamper reject (n=16, scalar challenge) | Pass (`tests/test_kem_sig.py`) |
| v1 dual opening + challenge binding + MQ check (n=16) | Pass, Python + C byte-exact (`kat_sigv1_16.json`) |
| Masking-`y` recompute in C | Byte-exact (`c/sig_v1`) |
| n=256 planted-key roundtrip (nightly, ~10 min) | Pass (`tests/test_sig256.py`) |

## Key finding (found by testing)

The MQ opening identity `P(z) = P(y) + c·h` is **false** for systems with
linear parts (leftover `c²·P_quad(s)` defect). Toy sparsity masked it (both
parts vanished independently by luck). Consequence: all MQ is
homogeneous-quadratic by design; the opening asserts `vj != -1`.
Documented in `spec/02-problem.md`, `spec/05-signature.md`.

## Sizes (unpacked, conjectured) — historical, v1-era

k=2: sig ≈ 1.7–2.0 KB (dual openings unoptimized). Packing the signature
wire format is open work.

## Explicitly unspecified — historical, v1-era (superseded by v4)

Prod challenge `(tau, gamma1, beta)` with size analysis, hedged policy,
rejection-rate analysis, n=256 C code, zero-knowledge property, and any
security claim. See `spec/07-evidence.md` row N5.
