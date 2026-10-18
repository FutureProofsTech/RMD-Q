# P0 finding: RMD-Q-SIG v3 is existentially forgeable (no norm bound)

**Status: CONFIRMED on code (Python reference + C production API), break
open. Signature production track redesigned: v4 shipped in v0.4.0 with
the forgery rejected in CI; v3 entry points retained as the regression
corpus.**

**Update 2026-10-18 (K13/G4.3):** the v4 redesign (docs/17) is
implemented in `ref/rmdq_sig4.py` + `c/sig4.c`; the same public-data
forgery retargeted to v4 (`attack/forge_sig4.py`) is now REJECTED by
the new response bounds, and `tests/test_forge_rejected.py` passes
(rejects) and gates CI. v3 entry points are retained as the permanent
regression corpus.
**Update 2026-10-18 (G4.6):** README, papers, docs/12/14/15/17 synced to
v4; "ML-DSA-comparable" replaces the retracted "smaller than ML-DSA"
claim; the joint claim is stated conditioned on P1 (docs/14 §B).
**Update 2026-10-19 (K15e):** that conditioning is withdrawn — the MQ
response map is onto (verification re-derives, it does not check), so P1
is dissolved and the joint claim is retracted; the extractor reads only
the lattice halves (docs/14 §B item 4; ref/p1_closure.py;
tests/test_p1_closure.py).

Date: 2026-10-17. Origin: external review note (docs/audit/P0-discovery-worklist.md, P0).
Reviewers: apply the same scrutiny to the redesign before trusting it.

## Verdict

`sig_verify_prod` (ref/rmdq_sig_prod.py) and `rmdq_sig_verify`
(c/rmdq_api.c, lines ~840-985) accept a forged signature built from public
data only. No secret key, no nonce, no lattice or MQ work beyond one
dense linear solve over R_q. Both implementations return ACCEPT.

Reproduce:

```
python3 attack/forge_sig.py        # production k=2 -> FORGERY ACCEPTED (0.4s)
python3 attack/forge_sig.py --toy  # toy regression size
gcc -O2 -std=c90 -Ic attack/forge_sig_c.c c/rmdq.c c/ntt.c c/blake3.c c/chacha20.c \
    -o attack/forge_sig_c && ./attack/forge_sig_c   # C API -> verify == 1
```

Observed: forged z_lat has infinity norm up to 1664 (= every residue is
legal), zero hints, MQ target arbitrary. There is no check the forged
values violate.

## The construction (why it works)

Order matters; all quantities come from public data:

1. Pick `w1` in {0,1,2,3}^(k*n) and MQ target `T` in Z_q^t arbitrarily.
2. Derive the challenge `c` (c_poly, c_scalar) = H(mu, w1, T) exactly as
   the verifier will re-derive it.
3. Pick `z_mq` arbitrarily; set `h := (P(z_mq) - T) / c_scalar` (mod q).
   The verifier's MQ leg then computes `py' = P(z_mq) - c_scalar*h = T`.
4. Set `w' := 1024 * w1` (so `high(w') = w1` exactly; empty hints), and
   solve `A * z_lat = w' + c*b` over R_q. A is k x k and invertible with
   overwhelming probability, so this is one linear solve (attack tool uses
   dense Gaussian elimination; NTT-domain inversion works too).
5. Emit the wire `(w1, hints=[], c, z_lat, z_mq, h)` and call verify.

Every verifier check is satisfied by construction: hint canonicality
(empty list), w1 range, x1 recovery (`use_hints` on exact high bits),
MQ identity (by choice of h), challenge re-derivation (c derived from the
same w1, T). The verifier has exactly zero constraints that could reject
this: no norm bound on z_lat, z_mq, or h.

Root cause: the v3 "hint-compressed commitment" compresses w to 2-bit
high bits + hints, but the verification equation `w' = A*z_lat - c*b` is
solvable for ANY target w' because A is an invertible linear map and the
response z_lat is unconstrained. The one-time-pad masking
(z = y + c*s with y uniform mod q) was designed for perfect ZK and
silently removed the single constraint that makes a Fiat-Shamir response
unforgeable: a bound on the response. (v1 sent full w and checked both a
z bound and a w-slack; the v3 compression to w1+hints is where soundness
was lost.)

## Why the obvious fix (bounds + aborts) does not work in this ring

Dilithium-style FS-with-aborts needs per-signature acceptance
~O(1), i.e. per-coefficient rejection `beta/gamma <= 1/(k*n)` where
`beta = max||c*s||_inf = tau*eta` and `gamma` is the mask range. But
`gamma < q/2 = 1664` (no-wrap), while `k*n*beta` is:

| set | tau | beta | need gamma >= k*n*beta | q needed | actual q/2 | accept/coeff | log2(accept) | trials |
|-----|-----|------|------------------------|----------|------------|--------------|--------------|--------|
| k=2 | 39 | 78 | 39,936 | >= ~79,872 | 1,664 | 0.9508 | -37.2 | ~1.6e11 |
| k=3 | 49 | 98 | 75,264 | >= ~150,528 | 1,664 | 0.9374 | -71.6 | ~3.5e21 |
| k=4 | 60 | 120 | 122,880 | >= ~245,760 | 1,664 | 0.9223 | -119.5 | ~9.3e35 |

Acceptance was computed at the maximal no-wrap mask range
`gamma = q/2 - beta`. Conclusions:

- Rejection sampling is infeasible by 60+ bits (k=2) to 115+ bits (k=4).
  The ring modulus q = 3329 is ~24x too small for aborts at these
  weights; ML-DSA uses q = 2^23 for exactly this reason.
- Zero-abort bounded masking (mask range ~q, no rejection) leaks: the
  response support shifts by `c*s` (|.| <= beta) inside a window of
  ~0.95*q, giving a statistical-distance leak of ~24/45/74 bits
  (k=2/3/4) per signature -- trivially distinguishable.
- Gaussian/smudging variants need sigma >= ~12*||c*s||_2 ~ 2^14+, i.e.
  flooding width far beyond q. Infeasible.

So the signature construction is not repairable inside the (n,q) =
(256,3329) ring: bounded responses cannot coexist with efficient signing
at these secret/challenge weights. This is a parameter-level dead end,
not a coding bug.

## Secondary findings

1. **The MQ leg is vacuous for unforgeability as implemented.** `py` is
   not on the wire; the verifier DERIVES `py' = P(z_mq) - c_scalar*h`
   from attacker-chosen `z_mq, h`. The forgery picks `T` freely, so P
   never constrains anything. This is empirical support for the P1
   question ("what does the MQ leg buy?"): in the current signature
   design, nothing, forgeries exist regardless of P. The KEM-side
   planted-MQ question (P1) remains the substantive one.
2. **py is bound into the challenge only via its low byte**:
   `_serialize_poly([v])` = `bytes([v & 0xFF])` (Python) and
   `(unsigned char)(py[i] & 0xFF)` (C). Only 8 of 12 bits bind. Harmless
   for this break (T is free anyway) but must be fixed in any redesign.
3. **C wire size does not match the published estimate.** The signed
   wire encodes w1 and c byte-per-coefficient (not the estimated 2/9-bit
   packing): a zero-hint forgery is 2143 bytes at k=2, and honest
   signatures were already larger than the 1727 B "estimate" printed by
   sig_size_bytes. The comparison table (1727/2573/3429 B) is an
   estimate, not the C wire. Resolved by the v4 redesign: the published
   sizes are now the frozen C serializer's measured sizes (docs/17).
4. **Honest roundtrips and KATs cannot detect this.** Signing self-checks
   pass; KATs verify honestly. The break is forgery-specific; the
   regression test below is the detector.

## Scope

- KEM (rmdq_kem_*) is NOT affected by this finding: no response values,
  no norms, FO/implicit rejection unchanged. KEM KATs and proofs stand.
- The v1-style signature (full w + z bound, toy scale) is not broken by
  THIS construction; its parameters were never production-grade anyway.

## Redesign options (recorded for the next round)

- **(A) Move signatures to a large-q ring** (q ~ 2^23, n = 256, as in
  ML-DSA): bounded masks + aborts become feasible (need
  gamma >= k*n*tau*eta; q = 2^23 supports tau ~< 120 comfortably). Cost:
  new NTT constants/tables, new parameters, all new KATs, revised
  proofs, and the P1 question must be re-answered for the joint story.
- **(B) Retract signature production claims; ship KEM-only** until (A)
  or equivalent is done. Smallest honest step; keeps every unaffected
  artifact intact.
- **(C) Exact-Gaussian (Falcon-style) sampling** at large n: highest
  engineering risk (floating-point Gaussian sampler), not recommended
  as a first step.

## Affected artifacts (checklist for the redesign round)

- [x] attack/forge_sig.py, attack/forge_sig_c.c (this round)
- [x] attack/forge_sig4.py (v4 retarget, rejected at G4.3 by the z bounds)
- [x] tests/test_forge_rejected.py (v4: passes/rejects; wired into run_all.sh at G4.3)
- [x] README sig tables/claims (v4 numbers; ML-DSA-comparable; done at G4.6)
- [x] papers (constructions/analysis sections + comparison tables — G4.6)
- [x] docs/14-proof-sketches.md: Section B re-derived for v4 (G4.5; exact
      extraction under the new bounds; P1 named as the open assumption)
- [x] docs/12-sig-production.md (v4 status section at G4.6)
- [x] KATs: v4 vectors tests/kat_sig4_{512,768,1024}.json (v3 vectors retained as corpus)
- [x] v4 signature module c/sig4.c/.h + wire (py full-width binding in ctilde);
      v3 rmdq_api sig entry points retained as the permanent broken corpus
      (v4 API is rmdq_sig4_*)
