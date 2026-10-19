# 19 — Hybrid signature HYB1 (K18): RMD-Q-SIG v5 + MAYO round-3 composite

> **STATUS (2026-10-19): IMPLEMENTED (K18.2).** `c/hybrid.c` composes the
> shipped K16 v5 lattice signature with the vendored MAYO round-3 library
> (`third_party/mayo`, upstream pin in `third_party/mayo/UPSTREAM`).
> Normative wire: `spec/08-hybrid-signature.md`. Evidence:
> `make -C c mayo-kat` (official NIST KATs, all four sets),
> `make -C c test-hyb1` (byte-exact KATs + 13-case tamper battery),
> `tests/test_hyb1.py` (independent Python re-verification of the v5 leg
> over the frozen label), gates wired into `run_all.sh` / CI.
> **No new hardness assumption is claimed**: this is a sequential
> composite of two mature-keying legs.

## 1. Why composite (and not the K17 fused leg)

The K17 memo (`docs/18`) mapped "randomized hiding leg" designs. Every
fused candidate collided with one of our own findings: P0 (`verify` must
check, never derive), P0.2a (one mask, one image), P0.2b (no
public-data affine opening), K15e (decorative legs). A **composite**
envelope sidesteps all four *by construction*: the legs do not share
state, so there is nothing to cancel, linearize, or absorb.

This is also the direction the ecosystem converged on for migration-era
hybrids: RFC 9955 (Hybrid Signature Spectrums), the LAMPS
`draft-ietf-lamps-pq-composite-sigs` series (concatenate, verify both,
EUF-CMA if at least one component is EUF-CMA), and the X-Wing combiner
proof discipline for KEMs. No bespoke theory; envelope rules only.

## 2. Construction

- **Legs.** Lattice: RMD-Q-SIG v5 (`c/sig5.c`, byte-frozen by
  `tests/kat_sig5_*.json`). MQ: MAYO round-3 compact API
  (`mayo_keypair_compact` / `mayo_sign_signature` / `mayo_verify`).
- **Parameter mapping.** level 0/1/2 ↔ (k=2, MAYO_1), (k=3, MAYO_3),
  (k=4, MAYO_5). MAYO_2 is deliberately unused (wedge-style differential
  attacks noted against MAYO2 in the round-3 literature; MAYO_1/3/5 are
  the sets we can bind to upstream KATs, and the envelope does not need
  the middle set).
- **Labels.** Each leg signs a domain-separated message:
  `"RMDQ-HYB1-LAT-v1" || msg` and `"RMDQ-HYB1-MQ-v1" || msg`. The label
  is inside both hashes, so a valid signature for one leg/label never
  verifies for the other and a v5/KEM transcript can never be replayed
  as a hybrid transcript. `tests/test_hyb1.py` asserts the MQ label and
  bare `msg` both fail against the embedded v5 wire.
- **Envelope.** `sig = 0x01 || u16le(len5) || v5_wire || mayo_sig`;
  `pk = 0x01 || v5_pk || mayo_cpk`; `sk = 0x01 || v5_sk || mayo_csk`.
  Exact-length verification only (`siglen == 3 + len5 + PARAM_sig_bytes`);
  any mismatch, wrong version byte, or either-leg failure ⇒ reject.
- **Sizes (bytes).**

  | level | k | MAYO | pk | sk | sig (nh=0) | sig max |
  |------:|--:|:-----|----:|----:|-----------:|--------:|
  | 512   | 2 | MAYO_1 | 3009 | 4649 | 1653 | 2741 |
  | 768   | 3 | MAYO_3 | 5307 | 6961 | 2446 | 4078 |
  | 1024  | 4 | MAYO_5 | 8643 | 9273 | 3305 | 5481 |

  (sig max = 3 + v5 max + MAYO sig; v5 wire is variable by hint count.
  For scale: Crystals-Dilithium3 pk/sk/sig ≈ 1952/4000/3293.)
- **Message cap.** `RMDQ_SIG5_MAXMSG − 16` (4080 by default) because the
  longest label is the binding constraint; the cap is identical for both
  legs so the envelope never has a leg-specific edge case.
- **Randomness.** v5 signing is optionally randomized (`rnd` argument);
  default is deterministic from `mu` (K16 line). MAYO consumes its
  library CSPRNG (system source in production; NIST AES-CTR DRBG in the
  vendored test build, re-seeded per KAT vector for reproducibility).
  Both legs are independent by construction — P0.2a cannot reappear.

## 3. Security argument (and its caveats)

- **Composition.** If either component is EUF-CMA, the sequential
  composite is EUF-CMA (standard two-signature combiner; RFC 9955 §2 and
  the composite-sigs draft formalize the same claim for TLS/PKI use).
  Our envelope is the "nesting-free" variant: no pre-hash of the other
  signature, both legs see the same labeled message.
- **P0/P0.2 regressions are structurally excluded.** No shared mask
  (separate keys, separate randomness), no derived value in verification
  (each leg checks its own transcript), no affine opening (v5 has no `h`
  channel — the K16 schema assertions pin that; MAYO's wire exposes
  nothing affine in either secret).
- **Honest caveats.**
  1. MAYO is a NIST additional-signature **round-3 candidate**, not a
     standard. If its security estimate moves, the *composite* stays
     sound exactly as long as the v5 leg stands — that is the point.
  2. We rely on upstream for MAYO side of the bar: the vendored library
     passes its own official KATs unmodified (`mayo-kat`), which pins
     implementation conformance, not cryptanalysis.
  3. The v5 leg's own security evidence is K16 (`spec/07`,
     `ref/renyi_v5.py`, CBMC serializers, declassification suite).
  4. This is sequential composition, not a formal proof; the claim is
     the combiner theorem above plus the implementation gates below.

## 4. Evidence chain (what each gate proves)

| gate | proves |
|------|--------|
| `make -C c mayo-kat` | vendored tree unmodified, official KATs pass (4 sets) |
| `make -C c test-hyb1` | keygen/sign byte-exact vs frozen `tests/kat_hyb1_*.json`; re-sign determinism; divergent-DRBG divergence (both verify); KAT-wire verify; 13-case tamper battery rejects (version, len5, v5 head/tail/middle, mq head/salt/tail, truncate/extend, wrong level, msg, pk) |
| `python3 tests/test_hyb1.py` | independent ref-implementation re-verification of the v5 leg over the LAT label (and rejection under MQ label / bare msg); pk/sk/wire framing laws; size table |
| `make -C c strict` | `hybrid.c` clean under `-Wconversion -Wpedantic` (gnu90; documented deviation for `//` in vendored headers) |
| `run_all.sh` | all of the above inside the full battery before any push |

## 5. Operations

- Signing is variable-time (v5 rejection loop, MAYO sampling); the
  envelope adds no new branches beyond length checks.
- Verification is fail-closed and constant-shape per leg (delegated).
- Single-threaded scratch buffers (`lmsg`/`mmsg`), same contract as
  `sig5.c`; callers serialize.
- Production links the non-test `libmayo.a` (system `randombytes`);
  the test scaffolding (`libmayo_test` + NIST DRBG) is confined to the
  KAT binaries.
