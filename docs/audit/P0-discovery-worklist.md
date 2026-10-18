# RMD-Q: required work (ordered by priority)

## P0. Verify a possible signature forgery (do this first)

Hypothesis, from reading Section 5.2 / Fig. 4 of the paper (not yet tested on code):
the verifier recomputes w' = A·z_lat − c·b and checks use_hints(w') == w1, but there
is no visible norm bound on z_lat (or z_mq). With a uniform mask y over Z_q, a bound
is impossible, so z_lat can be chosen freely.

Forgery attempt (no secret key, public data only):
1. Pick random w, py. Compute w1 exactly as the signer does (high bits + hints).
2. Derive c, cs = H(mu, w1, py) the same way the signer does.
3. Solve A·z_lat = w + c·b over R_q (A is k x k; invert in the NTT domain).
4. Pick random z_mq. Solve for h from the MQ identity
   P(z_mq) = py + cs·h  (use the exact relation implemented in the code).
5. Run the public verify() on (w1, hints, c, z_lat, z_mq, h).

Deliverable: a script (e.g. attack/forge_sig.py) plus a regression test.

If verify() ACCEPTS:
- The scheme is broken as specified. Add norm checks on z_lat and z_mq
  (masking range gamma, rejection sampling / Fiat-Shamir with aborts).
- Drop the "zero aborts" claim and recompute signature sizes and the
  ML-DSA comparison table.
- Re-derive special soundness (eq. 8) with a norm bound on z - z' (SIS-type).
- Regenerate all signature KATs; add a test that the forged signature is rejected.

If verify() REJECTS:
- Find the check that rejects it, document it in Section 5.2 and in the proof
  sketch (it is missing from the paper), and add it to the soundness argument.

## P1. Resolve the "joint hardness" claim

**Resolved (K15e, 2026-10-19): dissolved, not assumed** — the MQ
response map `(z_mq, h) -> P(z_mq) - c_scalar*h` is onto (`h` free per
equation), verification re-derives rather than checks, no proof step
reads the MQ halves, and the joint claim is retracted. See
docs/14 §B item 4; evidence
`docs/audit/evidence/k15-p1-closure.log` (`ref/p1_closure.py`,
`tests/test_p1_closure.py`). The bullets below are the historical
worklist.

- Compute, at production parameters, whether (A, b) already determine the sparse
  secret s uniquely (expected number of sparse-short solutions vs. the noise bound).
- If yes, the MQ constraint P(s)=0 is redundant information for the attacker and
  inequality (2) (Adv_RMD-Q << min(...)) cannot hold. Then either:
  (a) restate the assumption honestly as sparse-secret MLWE + an auxiliary planted
      constraint, or
  (b) prove what the MQ leg buys functionally (it appears to buy nothing in the
      KEM games, see Sec. 8.1).
- Model P(s)=0 as side information in the lattice attack (hint-aware primal/dual,
  MQ-filtered enumeration) and estimate the bit loss. Test it on mid-size
  instances with real BKZ/G6K (fpylll), not pure-Python LLL.
- Evaluate sparse-secret-specific attacks: combinatorial/MITM, hybrid
  lattice-MITM, and compare with the weight/density used (w=128/160 per poly).

## P2. Fix numbers and wording

- Section 9.1 states "published FIPS values", but the lattice-leg rows for
  ML-KEM-768/1024 are outputs of the authors' model. Replace with published
  Core-SVP values from the Kyber specification (check them against the spec
  tables, not memory) or label the rows "model output".
- The 20-bit optimism noted at N=768 must also be quantified at N=1024; restate
  absolute security for RMD-Q-768/1024 after correcting for it.
- Show how the ~250/430/670 B secret key is derived; Sec. 7.4 wire format
  (pack12(s) || pkhash || sigma || pk) appears to give ML-KEM-sized keys.
  Same for pk = seedA || seedP || pack12(b) = 800 B (state seed sizes).
- Remove the inconsistency between the README ("ePrint submission") and the
  paper ("not a submission").
- Use "cross-checked" instead of "verified" in the title, or specify exactly what
  is formally verified (implementation properties, not security).

## P3. Close the open gaps listed in Section 11

- G-A2: reduction or evidence for sparse-secret MLWE at the exact (eta, w).
- G-A3: planted-MQ indistinguishability (test at n >> 16; n=16 has no power).
- G-B1 / G-B2: hinted special soundness with a noise bound; ZK simulator with
  hint-leakage bound.
- fpylll/G6K full-attack cross-check; BKW and quantum-walk analyses.

## P4. Prepare for external review

- Tag a release (e.g. v0.1) with the hash of the paper and spec.
- List 3-5 explicit questions for reviewers (forgery check, MQ-as-hint,
  sparse-secret attacks, planted-MQ distinguishers).
- Publish challenge instances of increasing size (larger than toy), with a
  small bounty.
- Post to IACR ePrint (if not done), pqc-forum, and contact researchers working
  on MQ and lattice hybrids directly.
