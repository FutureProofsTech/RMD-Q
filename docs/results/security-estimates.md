# Results: Security estimates (models, NOT claims)

> No NIST category is claimed. All numbers directional with stated
> tolerances. Reproduce: `python3 ref/estimate_security.py`,
> `python3 ref/hybrid_attack.py`, `python3 ref/joint_hybrid.py`,
> `python3 ref/joint_hardness.py`, `python3 ref/bkw_estimate.py`,
> `python3 ref/hints_variants.py`.

## Dual-BKZ lattice leg (Core-SVP proxy)

| Instance | Classical | Quantum | Reference |
|----------|-----------|---------|-----------|
| ML-KEM-512 (same model) | 2^115 | 2^104 | published 2^118/2^107 (**-3 bits**) |
| ML-KEM-768 (same model) | 2^203 | 2^184 | published 2^183/2^165 (**+20/+19**) |
| ML-KEM-1024 (same model) | 2^298 | 2^271 | published 2^256/2^230 (**+42/+41**) |
| RMD-Q-512 (k=2, W=256) | 2^115 | 2^104 | corrected: **2^118/2^107** |
| RMD-Q-768 (k=3, W=480) | 2^207 | 2^188 | corrected: **2^187/2^169** |
| RMD-Q-1024 (k=4, W=640) | 2^304 | 2^276 | corrected: **2^262/2^235** |

Deviations are measured per-N on same-N references against published
Core-SVP (Kyber round-3 spec tables); the model direction is conservative
at N=512 and optimistic at N=768/1024, so the corrected absolutes
subtract the measured deviation (residual uncertainty ~few bits). The
sparse secret costs +14/+19 model bits at k=3/4, already inside the raw
numbers. fpylll BKZ-constant check agrees within 0.3% (conservative
direction); full dual-attack cross-check at production q done at dim 128
(`ref/dual_full_check.py`): L_meas/L_pred=1.05, exact characteristic
advantage within 0.1 bit of the model; dim 192/256 bounded attempts,
G6K not installed. K7 quantum-walk column (`k7-estimator.log`):
QRAM sieving $2^{0.2570\beta}$ gives 2^101/2^182/2^268 (3-8 bits under
the primary quantum column, which stays 0.265 as the headline; Laarhoven
0.2653 superseded by Chailloux-Loyer 2105.05608). See
[cryptanalysis](cryptanalysis.md).

## Hybrid guessing + hints

- Position+value guessing optimum: **g=0 at all densities** (guessing
  uneconomical at 25% density); enumeration validated empirically
  (`tests/test_hybrid.py`).
- Weight lever: wt=256 closes the 5-bit gap at ~zero size cost
  (production KATs aligned to w=128/poly).
- Perfect-hints curve (frozen W, K7, `k7-hints-variants.log`): k=2
  2^115→2^105 (h=32)→2^85 (h=96) classical; k=3 2^207→2^195→2^173;
  k=4 2^304→2^292→2^267 (≈10-12 bits per 32 coordinates).
- Zero-hints (coords known zero; weight kept) are weaker at every h.
- **Exact-support knowledge collapses security** (dense small-value
  attack on W known positions): 2^42/2^113/2^170 classical at k=2/3/4.
  Side-channel budgets must protect the support first, values second.
- MQ planting is a free verifier (pass q^-t = 2^-94/-117/-140), not a
  candidate generator: no search-power lift.
- BKW pinned (ACFFP 2012/636 + PKC 2014; `ref/bkw_estimate.py`):
  2^296.7/2^437.7/2^578.5 classical, samples/storage 2^284/2^425/2^565;
  eager modulus switching p_naive ≥ q at every set; exponent-halving
  sensitivity 2^156/2^227/2^298).

## Joint lattice+MQ (round 2)

XL with field equations (attacker-favorable counting) infeasible at prod
scale at every degree ≤ 14. Exact counting (`ref/joint_hardness.py`,
docs/15): `(A,b)` pins the secret to a **single** in-class solution with
2^-3786 / 2^-5521 / 2^-7361 expected alternatives, so the planted
constraint removes no attack surface; the KEM has t=0 (no MQ system at
all). RMD-Q = fixed-weight-secret MLWE + auxiliary planted structure;
the joint-hardness multiplier is **not claimed**. Planted-structure-
specific attacks unmodeled: THE open cryptanalytic question. See
[cryptanalysis](cryptanalysis.md) for the empirical side.
