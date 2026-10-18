# Results: Signatures (v4 shipped; v2/v3 P0 record below)

> v1/v2/v3 below are the toy/broken-record lineage. The shipped
> production track is **v4** (`ref/rmdq_sig4.py`, `c/sig4.c`,
> `docs/17-sig-v4-design.md`; KAT/wire/perf rows in `docs/12` and the
> tables below where marked v4). No security level is claimed until
> plan M6; the joint claim is retracted (K15e: P1 dissolved — MQ leg
> carries no soundness; lattice-only extraction;
> `docs/14-proof-sketches.md` §B). The v3 track was forged
> (`docs/audit/P0-signature-forgery.md`) and is kept as the regression
> record.

## v4 (shipped, 2026-10-18)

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
