# RMD-Q public challenges

Goal: break the shipped assumption at increasing sizes. Two tracks per
level, matching the repo's monster: lattice = recover the sparse secret
`s` from `(A, b = A*s + e)` (negacyclic convolution; `A` is one ring
element); mq = find the sparse vanishing point of the
planted homogeneous-quadratic system `P` (prod shape: 8 equations,
12 terms). The published parts fully specify each instance; solution-side
seeds derive from a maintainer salt that is **not** in this repository,
so answers cannot be regenerated from the public code.

Answers are not stored; each instance publishes only
`sha256(pack2(solution))`. Verify a claimed solution with:

    python3 challenges/verify.py challenges/lattice-L1.json solution.json
    python3 challenges/verify.py challenges/mq-L1.json solution.json

(solution.json: {"s": [coeffs...]} or {"x": [coeffs...]} with coeffs
mod q.) The script checks class membership (values in {-2..2}, support
bound), the defining property (A*s+e=b with e in class / P(x)=0), and the
published hash.

| Level | N | Lattice | sha256 | MQ | sha256 |
|-------|---|---------|--------|----|--------|
| L1 | 32 | `lattice-L1.json` | `ab82a8abe40c646fe5b8b32fc4aac4debe3ee870c60983c64994677b7e0866e7` | `mq-L1.json` | `c5f7c29591c92b26608f5d151069a8c4d458597ba8c21775eda14faf0349cdce` |
| L2 | 48 | `lattice-L2.json` | `e66048e0f5d6622ff4dbc722c09f391af05f8805612f1eb6695e15f3313c479c` | `mq-L2.json` | `32376c5c7ee9e58c5d03832b83a102a80fcde370169d497f63192c3667fd79af` |
| L3 | 64 | `lattice-L3.json` | `bbbd521f31cdf7658ff7dc955dba3aeb323eefd33fa8ab22bef51a8f6105611d` | `mq-L3.json` | `2d8d1384aa6bc042b280054ba3a6da714efa873c5b7886878a9911e90db6b563` |
| L4 | 96 | `lattice-L4.json` | `15104ab59796098c2c8859b33c9b29a0c87a717856ff40fb6d19c60a5a68093c` | `mq-L4.json` | `366b99162564f1d8ad05bc8f32b5703989692314d02042eb770fa9533cd5d51b` |

Expected difficulty: L1/L2 are within reach of the repository's own
tooling (`ref/break_*.py`) and are warm-ups; L3/L4 are designed to
resist included budgets and scale toward the production parameter class.
Attack scripts are in `attack/` and `ref/`; if the assumption falls, we
want to know first. Bounty: maintainers' call (PENDING at v0.1 tag).

Maintainer regeneration: `RMDQ_CHAL_SALT=<salt> python3 challenges/gen.py`
(byte-identical rebuild of instances and hashes).
