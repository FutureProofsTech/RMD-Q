/* RMD-Q public API, v1 (NIST-style, deterministic/coins-explicit).
 *
 * This is THE submission interface (plan milestone M5): an outsider builds
 * these two files plus the core and verifies the blind KAT bundle without
 * reading any harness. Byte-exact with the Python reference on every KAT
 * (proven by c/kat_verify.c, not asserted).
 *
 * Scope v1: KEM at k=2/3/4 on the frozen wires (512:(10,4), 768/1024:12-bit),
 * sparse or CBD error flavor, t=0 (lattice path; MQ jointness lives in
 * keygen, proven at the Python layer). Signature API queued (C verify exists
 * in c/sig_prod.c; extraction + C signing are the remaining M4 items).
 *
 * Key formats (v1, documented as stable):
 *   pk = seed_A[16] || seed_P[16] || pack12(b, k*256)
 *   sk = pack12(s, k*256) || pk_hash[32] || sigma[32] || pk (full copy:
 *        decaps re-expands A from the embedded seed and reuses b, so no
 *        key material beyond the secrets is ever recomputed wrong)
 *   ct = frozen wire bytes (packed compressed or 12-bit, see rmdq_kem_ctlen)
 * Randomness discipline: caller supplies all coins explicitly (seeds for
 * keygen, 32-byte message for encaps). Deterministic signing-style KEM:
 * same inputs -> same outputs, which is what makes the KATs meaningful.
 * Deployments MUST feed fresh random m per encapsulation.
 */
#ifndef RMDQ_API_H
#define RMDQ_API_H

#define RMDQ_N 256
#define RMDQ_Q 3329
#define RMDQ_SEEDLEN 16
#define RMDQ_MLEN 32
#define RMDQ_KLEN 32

/* byte lengths (k = 2, 3, or 4; flavor-independent).
 * comp=0: 12-bit packed wire ("raw" mechanism mode); comp=1: the frozen
 * per-set compressed wire -- 512 (10,4) 768B, 768 (12,3) 1248B,
 * 1024 (12,4) 1664B (K4 exact-failure sweep, docs/audit/evidence/
 * k4-failure-sweep.log; each the smallest wire clearing 2^-160).
 * KDF binding mirrors Python exactly in both modes: raw binds the
 * low-byte serialization (_ct_bytes), compressed binds packed bytes. */
int rmdq_kem_pklen(int k);
int rmdq_kem_sklen(int k); /* = (k*N*12)/8 + 64 + pklen(k) */
int rmdq_kem_ctlen_mode(int k, int comp);
int rmdq_kem_ctlen(int k); /* frozen default: comp=1 (all sets) */

/* Keygen from explicit seeds. cbd=0: sparse s+e (w for s, n for e);
 * cbd=1: sparse s (w), CBD e (eta_e). t=0 lattice path. Returns 0 ok.
 * Public guard (all three KEM entry points): k in {2,3,4}, cbd in {0,1},
 * 1 <= w <= N, 1 <= eta_e <= 12; out-of-range returns -1. */
int rmdq_kem_keygen(int k, int cbd, int w, int eta_e,
                    const unsigned char seedA[RMDQ_SEEDLEN],
                    const unsigned char seedP[RMDQ_SEEDLEN],
                    const unsigned char seedS[RMDQ_SEEDLEN],
                    unsigned char *pk, unsigned char *sk);

/* Encapsulate to pk with caller message m (MUST be fresh random in
 * production). cbd/w must match the key; comp selects the wire mode.
 * ct/K out. Returns 0 ok, -1 on bad parameters. */
int rmdq_kem_encaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *pk, const unsigned char m[RMDQ_MLEN],
                    unsigned char *ct, unsigned char Ko[RMDQ_KLEN]);

/* Decapsulate. Returns 1 if the ciphertext re-encrypts (valid), 0 if
 * implicitly rejected; K is set in both cases (reject key on 0).
 * Implementations must not branch on the return in production. */
int rmdq_kem_decaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *sk, const unsigned char *ct,
                    unsigned char Ko[RMDQ_KLEN]);

/* ---- Signatures (v3 wire, production track) ----
 * pk = seedA[16] || seedP[16] || pack12(b) || pack12(Pflat triples) || t || m
 *      (Pflat = t*m triples (coeff,vi,vj), each 12-bit packed)
 * sk = pack12(s) || pack12(e) || pk_hash[32] || pk (full copy)
 * sig = w1raw[k*N] || nh[2B le] || hints[3B each: pos le16, sgn 1=+1/0=-1] ||
 *       nc[2B le] || cpos[2B each: pos, sgn01] ||
 *       pack12(z_lat) || pack12(z_mq) || pack12(h) || cscalar[1]
 * NOTE: c positions < 256 fit one byte; hint positions < 1024 need two.
 * Signing is deterministic (mask from mu) with hedged variant via rnd[32]
 * (pass NULL for deterministic). D=10 fixed (matches Python D_HINT).
 * Keygen bounds: k in 1..4, t/m in 1..16, 1 <= w <= 256, 1 <= eta_e <= 12. */
int rmdq_sig_pklen(int k, int t, int m);
int rmdq_sig_sklen(int k, int t, int m);
int rmdq_sig_siglen(int k, int t); /* maximum (hints worst case) */
int rmdq_sig_keygen(int k, int t, int m, int w, int eta_e,
                    const unsigned char seedA[RMDQ_SEEDLEN],
                    const unsigned char seedP[RMDQ_SEEDLEN],
                    const unsigned char seedS[RMDQ_SEEDLEN],
                    unsigned char *pk, unsigned char *sk);
int rmdq_sig_sign(int k, int t, int m, const unsigned char *sk,
                  const unsigned char *msg, int msglen,
                  const unsigned char *rnd_or_null,
                  unsigned char *sig, int *siglen_out);
int rmdq_sig_verify(int k, int t, int m, const unsigned char *pk,
                    const unsigned char *msg, int msglen,
                    const unsigned char *sig, int siglen);

#endif
