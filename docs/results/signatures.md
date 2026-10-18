# Results: Signatures (v2 production track)

> v1 remains the toy mechanism below; v2 (`ref/rmdq_sig_prod.py`) is the
> production track. No security level is claimed until plan M6.
> See `spec/05-signature.md`, `docs/12-sig-production.md`. The track is
> suspended after the found P0 forgery
> (`docs/audit/P0-signature-forgery.md`); the results below are kept as
> the redesign record.

## v2: what exists and passes (2026-10-16)

| Check | Result |
|-------|--------|
| Toy sign/verify + tamper (MQ/binding/mu) | Pass (`tests/test_sig_prod.py`) |
| n=256 k=2 planted-key sign/verify (tau=39) | Pass, 0.02 s sign / 0.02 s verify |
| Deterministic repeat + hedged rerandomize | Pass |
| Lattice-slack tamper reject at q=3329 | Pass |
| Residual: max \|\|c·e\|\| = 36 vs slack 312 | 8.7x margin, asserted in-test |
| KATs at all three sets (tau 39/49/60) | Pass (`kat_sigprod_{512,768,1024}.json`) |
| Wire k=2/k=3/k=4 (v3 hints, shipped C serializer) | 2158 / 3208 / 4275 B — ahead of ML-DSA-44/65/87 (2420/3309/4627 B); 2-bit w1 projection 1727/2573/3429 B |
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

## Sizes (unpacked, conjectured)

k=2: sig ≈ 1.7–2.0 KB (dual openings unoptimized). Packing the signature
wire format is open work.

## Explicitly unspecified

Prod challenge `(tau, gamma1, beta)` with size analysis, hedged policy,
rejection-rate analysis, n=256 C code, zero-knowledge property, and any
security claim. See `spec/07-evidence.md` row N5.
