# Results: Kill-phase cryptanalysis log

Methodology: every attack is tried at calibrated toy scale first — it must
either break the toy (proving the methodology bites) or stall with measured
scaling. Reproduce: scripts in `ref/break_*.py`, `ref/grobner_*.py`,
`ref/msolve_*.py`, `c/mitm_toy32` (`make mitm-test`).

## Outcomes table

| Attack | Scale | Result |
|--------|-------|--------|
| Brute force, sparse space | TOY-16 | **Break, 172 tries**, exact key |
| MITM, noiseless | TOY-32 | **Break, 117 probes** (proves noise essential) |
| MITM full, noisy | TOY-32 | **Break, 23.35M checks** exact key in C |
| MITM pruned | TOY-32 noisy | Stalls (best residual 33/400k — need ≤2) |
| Hill-climb | TOY-32 noisy | Stalls at residual ~38–42 |
| LLL+Babai | TOY-16 | Misses exact key; MQ filter correctly rejects |
| Pure-Python LLL hybrid | TOY-32 | Stalls (documents need for real BKZ) |
| Gröbner (sympy) | TOY-16 planted | Basis 2.1s/53 polys; **full solve >300s** |
| msolve basis | planted n=16 / n=24 | 0.3–0.5s / 180s |
| msolve basis | planted n=28 | **>1200s unfinished** (bounded) |
| msolve basis | planted n=32 | **OOM at 114GB on 16 cores** (kernel-logged) |
| Pure-MQ, no bounds | any scale | Trivial GB (0.1s), recovers nothing (positive-dim) |
| Joint lattice-enum + MQ filter | TOY-16 | **Exact recovery, 299 nodes** (vs 147k brute space) |
| Gröbner+field-eq slice | TOY-16 | Exact key in ~2s (unique solution) |

## Structural findings

1. **Bases cheap, solutions hard**: with field equations the GB is trivial
   but the variety is enormous — MQ cost sits in solution-filtering for the
   sparse root, where the hybrid demonstrably wins at toy scale.
2. **Hardness sits where theory says**: bounds force zero-dimensionality
   and drive the blowup (0.5s → 180s → >1200s → OOM across n=16/24/28/32).
3. **No planted non-genericity** measurable at n=16 (planted ≡ random).
4. **Bardet bounds uninformative** for this shape (15/27/past-80 predicted
   vs 2–4 observed) — empirical scaling is the evidence.
5. Lattice-only candidates correctly rejected by MQ filter in every run
   (jointness works as designed at toy scale).

## Dual-attack cross-check at production q (P3, ref/dual_full_check.py)

Closes the queued fpylll full-attack item at the production modulus.
Dual lattice {(v,w): v = A^T w mod q}, q=3329, N=64, sparse s
(fixed weight W=32, values {-2..2}, RMS 1.0), e uniform {-2..2}^N.

| Quantity | Model (GSA + Gaussian) | Measured/exact |
|----------|------------------------|----------------|
| Shortest dual vector L | 284 (delta_40^128 * q^0.5) | **299 (1.05x)** after BKZ-40, max_loops=8, 120s, dim 128 |
| Advantage eps | 2^-0.2 | **2^-0.3** exact characteristic (|Phi_s|=0.923, |Phi_e|=0.854) |

Findings: (1) BKZ at beta=40 on dim 128 reaches the GSA prediction within
5% at production q (2 loops under-converged at 1.9x; 8 loops converge —
loop count, not beta, was the gap); (2) the estimator's Gaussian
advantage matches the exact sparse/uniform characteristic-function
advantage within 0.1 bit. G-A2 first-cut evidence: the sparse secret
enters the dual only through |Phi_s|, computed exactly from the true
sampler (0.923 here); it holds up the model's RMS-matched Gaussian
assumption at this scale, i.e. no attacker lift from sparsity visible.
Dim-192/256 runs
are bounded attempts (tens of minutes+); G6K is not installed in this
environment (documented, not run).

## BKW and quantum walks (P3, analysis-level)

Not run in this environment; status recorded honestly so reviewers know
what exists:

- **BKW.** No BKW implementation in-repo. The standard scaling (bucket
  elimination with modulus switching) makes BKW competitive for small
  moduli / binary secrets and far behind lattice attacks at q=3329 with
  per-coefficient RMS noise ~1; the fixed-weight secret only changes the
  guessing term. Marked TO-PIN: exact published BKW constants for
  q=3329 were not fetched (no network); until pinned, treat BKW as
  unmodeled margin, same standing as G-A2.
- **Quantum walks.** Covered in model only: the paranoid and quantum
  Core-SVP columns (0.2075/0.265 beta exponents) bound Grover-type
  speedups on sieve and on hybrid guessing; no dedicated quantum-walk
  analyzer exists. Same status as the classical derivation: directional.

Both items are honest gaps in coverage, listed in docs/14 (G-A2 class),
not silent omissions.
