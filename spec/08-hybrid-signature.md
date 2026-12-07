# 08 — Hybrid signature HYB1: normative wire format

> Status: **FROZEN (K18.2, 2026-10-19)**. Implementation `c/hybrid.c`
> (`c/hybrid.h`); design record `docs/19-hybrid-mayo-signature.md`.
> Byte-exact vectors: `tests/kat_hyb1_{512,768,1024}.json`
> (regenerate: `make -C c hyb1-gen`; check: `make -C c test-hyb1`).
> Verifiers MUST implement every check in §6 in order; a single failure
> is a rejection. All integers are unsigned; `u16le` is little-endian.

## 1. Parameter sets

| level | k | v5 (w, η_e) | MQ set | MAYO params (n,m,o,k') | pk | sk | sig (nh=0) |
|------:|--:|:-----------:|:-------|:----------------------:|----:|----:|-----------:|
| 0     | 2 | (128, 2)    | MAYO_1 | (88, 80, 8, 10)        | 3009 | 4649 | 1653 |
| 1     | 3 | (160, 2)    | MAYO_3 | (118, 108, 10, 11)     | 5307 | 6961 | 2446 |
| 2     | 4 | (160, 2)    | MAYO_5 | (154, 142, 12, 12)     | 8643 | 9273 | 3305 |

`v5` is RMD-Q-SIG v5 (`spec/05`, K16 frozen). `MAYO` is the upstream
round-3 compact API (`third_party/mayo`, Apache-2.0; pin in
`third_party/mayo/UPSTREAM`). The v5 τ values are the frozen K16 ones
(39/49/60 for k=2/3/4).

## 2. Constants

- `VERSION = 0x01`.
- Labels (raw bytes, no terminator):
  - `LAT = "RMDQ-HYB1-LAT-v1"` — hex `52 4d 44 51 2d 48 59 42 31 2d 4c 41 54 2d 76 31` (16 bytes)
  - `MQ  = "RMDQ-HYB1-MQ-v1"`  — hex `52 4d 44 51 2d 48 59 42 31 2d 4d 51 2d 76 31` (15 bytes)
- `MAXMSG`: the largest message any leg accepts, i.e.
  `min(RMDQ_SIG5_MAXMSG − 16, MAYO limit)`. With the K16 constants this
  is **4080 bytes**. Implementations MUST reject `msglen > MAXMSG` for
  both signing and verification.
- `mayo_sig_bytes(level)` = 464 / 681 / 964 (§1).

## 3. Public key (pk)

```
pk = 0x01 || pk5 || mayopk
```
- `pk5` = v5 public key (`seed_A(16) || pack23(b)`, see `spec/05`):
  1552 / 2320 / 3088 bytes.
- `mayopk` = MAYO compact public key (`PARAM_cpk_bytes`):
  1456 / 2986 / 5554 bytes.

Exact lengths: 3009 / 5307 / 8643. No other encoding is valid.

## 4. Secret key (sk)

```
sk = 0x01 || sk5 || mayosk
```
- `sk5` = v5 secret key: 4624 / 6928 / 9232 bytes.
- `mayosk` = MAYO compact secret key (`PARAM_csk_bytes`): 24 / 32 / 40 bytes.

Exact lengths: 4649 / 6961 / 9273.

## 5. Signature (sig)

```
sig = 0x01 || u16le(len5) || v5_wire || mayo_sig
```
- `v5_wire` = the K16 v5 signature wire over `LAT || msg`
  (`c̃(32) || z(k·576) || u16le(nh) || nh·u16le(pos) || ceil(nh/8)` bytes;
  variable, 1186/1762/2338 at nh=0). The unused high bits of the final
  hint-sign byte MUST be zero; the v5 verifier rejects nonzero padding
  (canonical encoding, K20).
- `len5` = byte length of `v5_wire`; MUST equal `siglen − 3 − mayo_sig_bytes(level)`.
- `mayo_sig` = MAYO detached signature over `MQ || msg`, exactly
  `mayo_sig_bytes(level)` bytes.

`RMDQ_HYB1_SIGLEN_MAX = 3 + v5_siglen_max(k) + mayo_sig_bytes`:
2741 / 4078 / 5481.

## 6. Verification (normative order)

Inputs: `level`, `pk`, `msg`, `sig`. Output: accept only if **all** hold;
any failure ⇒ reject. The order below is normative because it is the
tested order; implementations MAY short-circuit earlier only for checks
that cannot affect the outcome of later ones.

1. `msglen ≤ MAXMSG` (else reject).
2. `siglen ≥ 3 + mayo_sig_bytes(level)` (bound before any indexing).
3. `pk[0] == 0x01` (the pk version byte is part of the encoding).
4. `sig[0] == 0x01`.
5. `len5 = sig[1] + 256·sig[2]`; `siglen == 3 + len5 + mayo_sig_bytes(level)`
   (exact-length law; no trailing data, no truncation).
6. v5 leg: `rmdq_sig5_verify(k, pk5, LAT || msg, sig[3 : 3+len5])` accepts.
7. MAYO leg: `mayo_verify(MAYO_set, MQ || msg, sig[3+len5 : ], mayopk)` accepts
   (`MAYO_OK`).
8. Accept.

Both legs MUST be evaluated and both MUST accept on any conforming
implementation path that returns accept; legs are independent (no shared
state, no cross-leg derived value — the P0.2 rules, `docs/19` §3).

## 7. Signing

1. Reject `msglen > MAXMSG` or `sk[0] != 0x01`.
2. `v5_wire = rmdq_sig5_sign(k, sk5, LAT || msg, rnd)` — `rnd = NULL`
   gives the deterministic K16 derivation; a 32-byte `rnd` randomizes.
3. `mayo_sig = mayo_sign_signature(MAYO_set, MQ || msg, mayosk)` using the
   library CSPRNG.
4. Emit the envelope of §5 with `len5 = len(v5_wire)`.

Determinism contract (test builds only): re-initializing the vendored
NIST AES-CTR DRBG with the KAT's 48-byte `mayo_rng_seed_hex` before
keygen and before signing reproduces the frozen vectors byte-for-byte.
Production consumers use the non-test library (system randomness); v5
`rnd = NULL` reproducibility is unchanged.

## 8. Rejection-case register (frozen by `test-hyb1`)

| # | mutation | rejected by |
|--:|----------|-------------|
| 1 | `pk[0]` version byte flipped | §6.3 |
| 2 | signature version byte flipped | §6.4 |
| 3 | `len5` low byte flipped | §6.5 |
| 4 | first / 5. last / 6. middle byte of `v5_wire` flipped | §6.6 |
| 7 | first / 8. salt / 9. last byte of `mayo_sig` flipped | §6.7 |
| 10 | `siglen − 1` (truncation) | §6.5 |
| 11 | `siglen + 1` (extension) | §6.5 |
| 12 | verify under a different level | §6.2/§6.5 length law |
| 13 | message byte flipped | §6.6 (and §6.7) |
| 14 | non-version `pk` byte flipped | §6.6 (and §6.7) |

Signing rejects `sk[0] != 0x01` (§7.1); the `test-hyb1` harness checks
that case in addition to the 14 verification rejects.

Cross-label rejection (v5 wire verified under `MQ || msg` or bare `msg`)
is pinned by `tests/test_hyb1.py`.

## 9. Build profiles (informative)

Two builds produce the same wire and the same KAT bytes:

- **portable/dynamic (default)**: one binary serves all levels; MAYO ref
  kernels; what `run_all.sh` gates.
- **fixed-variant AVX2**: MAYO's AVX2 shuffle kernels are compile-time
  per parameter set, so a speed binary carries one level and links
  `libmayo_<set>`; `make -C c test-hyb1-avx2` proves byte-identical
  output against the frozen ref KATs, and `mayo-avx2-kat` passes the
  upstream KATs.

Product guidance: level 0 (512) default, level 1 (768) optional, level 2
(1024) compatibility/experimental only. See `docs/19` §5–§6 for measured
numbers and the evidence log.
