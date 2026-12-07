# K20 red-team pass (2026-12-07)

White-box review of the shipped v5/HYB1 paths plus the public KEM/v3 API,
with targeted malformed-input and boundary tests. Four issues were found
and fixed; valid KATs, wire sizes, and timings are unchanged. No
existential forgery or key recovery was found on v5 or HYB1.

Severity is about the affected component, not a claim that every
deployment is exploitable: the v5/HYB1 issues are encoding/canonicality
gaps, and the KEM/v3 issues are public-API memory-safety bugs triggered
by out-of-range parameters or truncated input.

## 1. v5 hint-padding malleability (MEDIUM: sUF / signature uniqueness)

`c/sig5.c:de5` and `ref/rmdq_sig5.py:sig5_deserialize` read the hint
sign bits but ignored the unused high bits of the final sign byte.
Flipping any padding bit produced a different, accepted wire.

Pre-fix Python evidence (all KAT `hint_vectors` have `nh = 1`):

```
k=2 hint#0 nh=1 len=1189 orig=True (ok) last=0x01 flipped=0x81 verify=True
k=2 hint#1 nh=1 len=1189 orig=True (ok) last=0x01 flipped=0x81 verify=True
k=3 hint#0 nh=1 len=1765 orig=True (ok) last=0x01 flipped=0x81 verify=True
k=3 hint#1 nh=1 len=1765 orig=True (ok) last=0x00 flipped=0x80 verify=True
k=4 hint#0 nh=1 len=2341 orig=True (ok) last=0x00 flipped=0x80 verify=True
k=4 hint#1 nh=1 len=2341 orig=True (ok) last=0x01 flipped=0x81 verify=True
```

Pre-fix C/HYB1 evidence:

```
msg#20 nh=1 last=0x01 -> 0x81 verify_orig=1 verify_flipped=1
msg#27 l5=1189 nh=1 v5last=0x00 -> 0x80 verify_orig=1 verify_flipped=1
```

This breaks strong unforgeability / signature uniqueness and the
README's "any accepted wire reserializes byte-identically" claim. It
does **not** yield a signature on a new message or key (EUF-CMA is not
broken by this alone).

Fix: reject nonzero unused padding bits in `de5` and the Python
deserializer. Added `harness_padding_reject` to `c/cbmc_sig5.c`, a
padding tamper in `c/sig5_kat.c`, and a Python regression in
`tests/test_sig5.py`. KAT hint vectors are unchanged.

## 2. HYB1 pk/sk version bytes ignored (MEDIUM: canonical encoding)

`spec/08` says `pk = 0x01 || ...` and `sk = 0x01 || ...`, with no other
encoding valid. The verifier checked only `sig[0]`; the signer did not
check `sk[0]` at all.

Pre-fix evidence:

```
pk[0]=01 verify=1 pk[0]=7f verify=1
sk[0]=7f sign=0 siglen=1653 verify=1
```

Impact: the same key material has 256 accepted pk encodings and a
corrupted sk version byte still signs; applications using the version
byte for domain separation / key identity can be confused. Not a
forgery.

Fix: `rmdq_hyb1_verify` requires `pk[0] == 0x01`;
`rmdq_hyb1_sign` requires `sk[0] == 0x01`. `spec/08` §6/§7 and the
rejection register were updated; `c/hyb1_kat.c` now runs 14 verification
tampers plus the sk-version signing check.

## 3. KEM API stack overflow on out-of-range `eta_e` (HIGH: memory safety)

With `cbd = 1` (CBD error), `rmdq_kem_keygen` computed
`lr = (N*eta_e*2 + 7) / 8` and called `rmdq_prf_stream(rb, lr, ...)`
with `rb[3*N]` (768 B). `eta_e = 13` gives `lr = 832`, overflowing the
stack buffer; negative `eta_e` casts to a huge `unsigned long` and is
worse. The same path is in `encaps_uv`, reached by both encaps and
decaps.

Pre-fix ASan (keygen and decaps):

```
WRITE of size 1 ... rmdq_chacha20_keystream c/chacha20.c:78
  rmdq_prf_stream c/blake3.c:269
  rmdq_kem_keygen c/rmdq_api.c:113
Address ... overflows variable 'rb' [768 B]

WRITE of size 1 ... rmdq_prf_stream
  encaps_uv c/rmdq_api.c:164
  rmdq_kem_decaps c/rmdq_api.c:366
```

Separately, `w = 0` was accepted and produced an all-zero secret `s`
(`rmdq_kem_keygen` returned 0; packed-s nonzero bytes = 0). `w` was not
range-checked. `w > N` silently stopped pruning rather than rejecting.

Fix: a single `kem_params_ok` guard in keygen/encaps/decaps:
`k in {2,3,4}`, `cbd in {0,1}`, `1 <= w <= N`,
`1 <= eta_e <= 12` (the CBD stream budget). Out-of-range returns -1.
`c/kat_verify.c` checks the previously crashing/weak cases.

## 4. v3 signature verifier over-read on truncated input (HIGH: memory safety)

`rmdq_sig_verify` checked `pos + 3*nh` before the hint section but then
read the two-byte `nc` field without checking `pos + 2 <= siglen`. A
wire of exactly `kN + 2` bytes (`nh = 0`) read past the caller's buffer.

Pre-fix ASan:

```
calling v3 verify siglen=514
READ of size 1 ... rmdq_sig_verify c/rmdq_api.c:970
0 bytes after 514-byte region
```

Impact: OOB read / process crash on a truncated signature; the v3 track
is already documented-broken, but this is a public API entry point.

Fix: bounds-check `pos + 2` before reading `nc`. `c/sig_prod.c` adds a
truncated-wire regression.

## Post-fix verification

- `./run_all.sh` -> `ALL_OK` (full default/CT/no-legacy/strict/analyzer/
  Python suites; KATs regenerated unchanged).
- `make -C c cbmc-sig5` -> 6 harnesses, **6,723 checks**, 0 failed,
  including the new hint-padding and exact-length harnesses;
  `make -C c cbmc-hyb1` -> 37 checks, 0 failed.
- `make -C c test-hyb1` -> all levels byte-exact, 14/14 tamper rejects,
  sk-version signing rejected.
- `make -C c test-sig5` -> all levels byte-exact; hint vectors accepted;
  padding flips rejected.
- `make -C c api-ct-smoke` -> KEM paired probes plus the v5 valid-vs-
  late-fail verification probe; the intentional early `z`-range reject
  is printed but not gated.
- `make -C c test-api` / `test-sigprod` -> KEM and v3 KATs pass with the
  new invalid-parameter and truncation regressions.
- Targeted ASan/UBSan reproducers from this pass are clean after the
  fixes (no OOB, no UBSan report).

## What was not found

No existential forgery, no v5/HYB1 key recovery, and no bypass of the
v5 response bound or the HYB1 both-legs rule. The findings above are
canonicality/uniqueness and public-API robustness issues; they should be
reported as such, not as breaks of EUF-CMA.
