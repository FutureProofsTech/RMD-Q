# Results: Security estimates (models, NOT claims)

> No NIST category is claimed. All numbers directional with stated
> tolerances. Reproduce: `python3 ref/estimate_security.py`,
> `python3 ref/hybrid_attack.py`, `python3 ref/joint_hybrid.py`,
> `python3 ref/joint_hardness.py`.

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
G6K not installed. See [cryptanalysis](cryptanalysis.md).

## Hybrid guessing + hints

- Position+value guessing optimum: **g=0 at all densities** (guessing
  uneconomical at 25% density); enumeration validated empirically
  (`tests/test_hybrid.py`).
- Weight lever: wt=256 closes the 5-bit gap at ~zero size cost
  (production KATs aligned to w=128/poly).
- Perfect-hints curve: ≈10 bits lost per 32 leaked coordinates
  (h=128 → 2^71 classical). Sizes the side-channel requirements.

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
