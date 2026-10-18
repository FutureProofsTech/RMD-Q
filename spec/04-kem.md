# 04 — Key encapsulation mechanism (FO-KEM over RMD-Q CPA-PKE)

Shape mirrors FIPS 203 (CPA-PKE + Fujisaki-Okamoto => IND-CCA2) with the
RMD-Q relation `(A, b=A*s+e, P(s)=0)` as the trapdoor. The MQ part `P`
participates in keygen (joint key) and domain separation; ciphertexts carry
no MQ opening in v0.1 (documented limitation, not a security argument).

> **K5 mapping:** all hashes/XOF = BLAKE3 (`rmdq_blake3_xof`); all
> stream/PRF squeezes = `rmdq_prf_stream` (ChaCha20 keystream under a
> BLAKE3-derived key). v0.1 used SHAKE128/256; byte layouts and domain
> tags are unchanged and all KATs were regenerated (docs/11, K5 bullet).

## Algorithms

`KeyGen(seeds)`:
1. Expand `A <- BLAKE3-XOF(0x00||"kem-a"||seed_A||i||j)` (512 B/poly).
2. Sample `s <- S(eta,w)^k`; plant `P` around `s` (`plant_mq`, 02);
   sample `e <- CBD(eta_e)` (hardened path; legacy sparse in toy KATs).
3. `b = A*s + e`. `pk = (seed_A, seed_P, b)`,
   `sk = (s, pk_hash, sigma)` with `pk_hash = BLAKE3-XOF(pk_bytes||seeds)`,
   `sigma` = implicit-reject seed. Expanded form stores `b` (768B at k=2).

`Encaps(pk)`:
1. `m <- {0,1\}^256` (32 bytes; toy n<256 uses `(n+7)//8` bytes, tail zero).
2. `coins = rmdq_prf_stream(0x01||"kem-coins"||m||pk_hash)`;
   `r <- CBD(eta)`, `e1,e2 <- CBD(eta_e)` from `coins` (deterministic).
3. `u = A^T*r + e1`, `v = b^T*r + e2 + encode(m)` (NTT path at n=256).
4. `ct = (u, v)` in the per-set wire (frozen K4.1: compressed
   (10,4)/(12,3)/(12,4) for RMD-Q-512/768/1024; `comp=0` raw 12-bit),
   `K = BLAKE3-XOF(0x01||"kem-shared"||m||ct)`.

`Decaps(sk, ct)`:
1. `m' = decode(v - s^T*u)`; re-encrypt with derived coins; byte-compare.
2. Match: `K = BLAKE3-XOF(...m'...||ct)`; mismatch: `K = BLAKE3-XOF("reject"||sigma||ct)`
   (implicit rejection; all intermediate buffers zeroized in C backend --
   audited by inspection only, see 07).

## Correctness condition

`||e^T*r - s^T*e1 + e2||_inf < q/4` per coeff. Exact failure distribution
(K4 sweep, `ref/failure_exact.py comp`): frozen wires 2^-184.9 (10,4),
2^-192.7 (12,3), 2^-205.3 (12,4); uncompressed 2^-910..2^-512. Empirical:
0 failures across the `trial_kem` batches, including the frozen (10,4)
wire (07, failures.md).

## KAT references (all green, cross-checked C/Python byte-exact)

- `tests/kat_toy16.json` — CPA toy (schoolbook).
- `tests/kat_fo16.json` / `kat_fo_cbd16.json` — full FO incl. reject K.
- `tests/kat_kem256.json` / `kat_kem256_cbd.json` — n=256 sparse+CBD:
  expansion, NTT `b`, NTT decrypt, 12-bit pack, encaps recompute, K,
  decaps, reject. C programs: `c/kem_toy`, `c/kem_fo`, `c/kem256`.
- `tests/kat_kem{256,768,1024}_comp[_cbd].json` — compressed wires
  (K4.1 freeze); C `c/ct_kem_fo`. Blind API checks: `c/kat_verify.c`.
