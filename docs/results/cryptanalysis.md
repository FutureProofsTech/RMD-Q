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
| MITM pruned battery | TOY-32 noisy | 0 forgeries in 16×400k (8/16 instances degenerate: secret lies inside the wt≤3/half enumeration — flagged `artifact`, e.g. seed 0 at position 17; 8 stall, best residual 30–33 — need ≤2). Re-baselined K14; the pre-K5 "stalls 33/400k" row was one stale instance |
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

## BKW, pinned (K7) --- `ref/bkw_estimate.py`, evidence `k7-bkw.log`

Constants pinned from ACFFP (eprint 2012/636, DCC 2015: a =
ceil(log2(1/(2 alpha)^2)), b = n_lwe/a, cost ~= ((q^b-1)/2)(a(a-1)/2)(n+1)
+ lower order, samples a*q^b/2) and the PKC 2014 lazy-modulus-switching
variant for small secrets.

| set | n_lwe | a | b | BKW cost | samples needed | lattice leg |
|-----|-------|---|---|----------|----------------|-------------|
| RMD-Q-512 | 512 | 21 | 24 | 2^296.7 | 2^284.2 | 2^115 |
| RMD-Q-768 | 768 | 21 | 36 | 2^437.7 | 2^424.6 | 2^207 |
| RMD-Q-1024 | 1024 | 21 | 48 | 2^578.5 | 2^565.0 | 2^304 |

Modulus switching cannot help the attacker here: p_naive = min(q,
(sigma_s/sigma_e)*sqrt(n/12)*q) = q at every set (secret RMS ~ noise RMS).
Sensitivity: even halving the q-exponent (far beyond published coded-BKW
gains at this modulus) leaves 2^156/2^227/2^298 --- at/above the lattice
legs at I/III and still above 2^256 at V. Conservative caveat: the theorem
assumes unlimited samples; the public key supplies only n_lwe direct
samples and module-multiplication amplification inflates noise, so this
over-states the attacker. Status: CLOSED at analysis level (no
implementation; direction pinned).

## Quantum attacks, pinned (K7) --- evidence `k7-estimator.log` + literature

- **Quantum sieving via quantum walks**: Chailloux--Loyer (arXiv
  2105.05608) give 2^{0.2570 d} under QRAM (classical memory
  2^{0.2075 d}), improving Laarhoven 2^{0.2653 d}. Estimator now reports
  a `qw(QRAM)` column: 2^101/2^182/2^268 at the frozen sets; the 0.265
  column stays the primary number (conservative).
- **Quantum combinatorial key search on ternary LWE**: Li (Information
  2025) quantum-walk LSH reaches ~S^0.225 concrete (from S^0.25
  classical), lattice attacks still ahead for most parameter sets.
  Envelope on our search spaces (log2 S = 1019/1688/2252):
  S^0.225 = 2^229/2^380/2^507 --- far above both legs, and the ternary
  analysis is not proven for 5-valued entries. Directional, pinned.
- **Polynomial-time quantum LWE**: Chen (eprint 2024/555) claimed it;
  the Step-9 bug was found within days and the claim withdrawn (April
  18, 2024 update); the September 2025 repair attempt (Zhang,
  arXiv:2509.12341) was rebutted in eprint 2025/1945. No such algorithm
  is known; tracked so reviewers see the item, not a gap.

Residual (kept open): no BKW/quantum-walk implementations in-repo
(analysis-level, like the sieve models); larger-scale regularity study
(N3a).

## Planted-MQ distinguishability at n=32/64 (K14) --- evidence `k14-planted-dist.jsonl`

Track 3 extends the n=16 toy result (finding 3 above) into regimes with
meaningful lattice hardness: the msolve dreg protocol at identical shape
(`ulimit -v` hard caps; ref/k14_planted_dist.py), plus an exact
degree-3 XL Macaulay rank invariant (pure Python, GF(q)), planted-RMD-Q
vs uniform-random twins, 2 trials per class per size:

| instance (q,t,m) | class | pure MQ | + cubic bounds (12 GB cap, 120 s) | XL rank3 |
|---|---|---|---|---|
| n=32 (97,3,6) | planted | 0.02 s | 74 s -> realloc (cap hit) | 99/99 |
| n=32 (97,3,6) | random | 0.02 s | 24 s -> realloc (cap hit) | 99/99 |
| n=64 (193,4,8) | planted | 0.02-0.05 s | killed at 120 s budget | 260/260 |
| n=64 (193,4,8) | random | 0.02-0.05 s | killed at 120 s budget | 260/260 |

Findings:
1. No planted non-genericity measurable at n=32/64 under this battery:
   solver behavior is symmetric class-for-class (both classes hit the
   memory/budget wall; neither completes), and the degree-3 XL matrix
   attains exact full row rank in every instance of both classes --- no
   low-degree rank-defect distinguisher.
2. Bardet d_reg for the bounded systems is 27 (n=32) / 53 (n=64), far
   outside any local budget; the symmetric infeasibility is the
   bounds-driven blowup (finding 2 above) extended to n=32/64.
3. Method hazards caught during K14 (documented because they silently
   trivialize results): msolve 0.10.1 mis-parses parenthesized products
   (`x*(x - 1)*(x + 1)` keeps only the last factor -> instant bogus GB);
   bound polynomials are now emitted in expanded power form by
   ref/dreg_study.py. msolve also rejects zero coefficients (support
   draws can be 0 mod q, ref/msolve_toy.py + k14 serializer filter them).
   Prior n=16/24/28/32 evidence already used the safe power form.

## fpylll BKZ ladder dim 128/160/192 (K14) --- evidence `k14-dual-ladder.jsonl`

Bounded local run (240 s/point, 8 loops, per-point clean kill via
`timeout -s KILL`; full-budget points run in the nightly workflow). Same
dual-lattice protocol as the dim-128 section above:

| dim (N) | beta | status | wall | L_meas/L_pred | eps_gauss | |Phi_s||Phi_e| |
|---|---|---|---|---|---|---|
| 128 (64) | 40 | done | 113 s | 1.05x | 2^-0.2 | 2^-0.3 |
| 128 (64) | 50 | killed at 240 s | - | - | - | - |
| 160 (80) | 40 | done | 190 s | 1.215x | 2^-0.7 | 2^-1.0 |
| 160 (80) | 50 | killed at 240 s | - | - | - | - |
| 192 (96) | 40 | done | 239 s | 1.424x | 2^-2.1 | 2^-3.1 |
| 192 (96) | 50 | killed at 240 s | - | - | - | - |

Interpretation: at fixed beta=40 / 8 loops, GSA convergence degrades with
dimension (1.05x -> 1.22x -> 1.42x) --- BKZ-40 is increasingly
under-converged relative to delta(40), so these points bound the measured
side honestly but do not validate the model at dim 160/192. That is what
the nightly 3600 s points (beta up to 70) are for. Where completed, the
exact |Phi_s|*|Phi_e| advantage tracks the Gaussian estimate within ~1 bit
(2^-0.2/2^-0.3, 2^-0.7/2^-1.0, 2^-2.1/2^-3.1) --- G-A2 holds where
measured.
