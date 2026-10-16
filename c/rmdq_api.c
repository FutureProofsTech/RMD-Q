/* RMD-Q public KEM API (v1). Deterministic, KAT-exact. See rmdq_api.h.
 * All domain separations mirror ref/rmdq_kem.py byte-for-byte (proven by
 * c/kat_verify.c against every KEM KAT, not asserted here).
 */
#include <string.h>
#include "rmdq_api.h"
#include "rmdq.h"
#include "ntt.h"
#include "fips202.h"

#define N RMDQ_N
#define Q RMDQ_Q
#define KMAX 4
#define ETA 2 /* frozen: all v0.2 sets use eta=2 (documented in api.h) */

int rmdq_kem_pklen(int k) { return 2 * RMDQ_SEEDLEN + (k * N * 12) / 8; }
int rmdq_kem_sklen(int k) { return (k * N * 12) / 8 + 64 + rmdq_kem_pklen(k); }
int rmdq_kem_ctlen_mode(int k, int comp) {
    if (comp) {
        if (k != 2) return -1;
        return (k * N * 10 + N * 4) / 8;
    }
    return ((k + 1) * N * 12) / 8;
}
int rmdq_kem_ctlen(int k) { return rmdq_kem_ctlen_mode(k, k == 2 ? 1 : 0); }

static void expand_A(const unsigned char *seedA, int k, int *A) {
    int i, j, t;
    for (i = 0; i < k; i++) {
        for (j = 0; j < k; j++) {
            static const unsigned char tag[6] = {0x00, 'k', 'e', 'm', '-', 'a'};
            unsigned char in[24], out[1024];
            memcpy(in, tag, 6);
            memcpy(in + 6, seedA, 16);
            in[22] = (unsigned char)i;
            in[23] = (unsigned char)j;
            rmdq_shake128(out, 1024, in, 24);
            for (t = 0; t < N; t++) {
                unsigned int wv = (unsigned int)out[2 * t] | ((unsigned int)out[2 * t + 1] << 8);
                A[(i * k + j) * N + t] = (int)(wv % Q);
            }
        }
    }
}

static void pk_hash_of(const int *b, int k, const unsigned char *seedA,
                       const unsigned char *seedP, unsigned char *out) {
    /* _pk_bytes: low bytes of b polys, then seeds (mirrors Python) */
    static unsigned char buf[KMAX * 256 + 32];
    int i;
    for (i = 0; i < k * N; i++) buf[i] = (unsigned char)(b[i] & 0xFF);
    memcpy(buf + k * N, seedA, 16);
    memcpy(buf + k * N + 16, seedP, 16);
    rmdq_shake256(out, 32, buf, (unsigned long)(k * N + 32));
}

int rmdq_kem_keygen(int k, int cbd, int w, int eta_e,
                    const unsigned char seedA[RMDQ_SEEDLEN],
                    const unsigned char seedP[RMDQ_SEEDLEN],
                    const unsigned char seedS[RMDQ_SEEDLEN],
                    unsigned char *pk, unsigned char *sk) {
    static int A[KMAX * KMAX * 256], s[KMAX * 256], e[KMAX * 256], b[KMAX * 256];
    unsigned char pk_hash[32], sigma[32];
    unsigned char rej[15 + 16];
    rmdq_params pp;
    int i, lr;
    if (k < 1 || k > KMAX) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    expand_A(seedA, k, A);
    /* s: sparse, nonce = attempt = 0 (t=0: no MQ loop, matches KATs).
     * Stream input is seed_S(16) + nonce + i = 18 bytes exactly (mirrors
     * Python sample_vec; the 34-byte layout is only for encaps coins). */
    for (i = 0; i < k; i++) {
        unsigned char in[18], rb[512];
        memcpy(in, seedS, 16);
        in[16] = 0; in[17] = (unsigned char)i;
        rmdq_shake128(rb, 512, in, 18);
        rmdq_sample_sparse_rb(rb, 2 * N, N, Q, ETA, w, s + i * N);
    }
    /* e: sparse (w=n, nonce=100) or CBD (nonce=100) */
    lr = (N * eta_e * 2 + 7) / 8;
    for (i = 0; i < k; i++) {
        unsigned char in[18], rb[512];
        memcpy(in, seedS, 16);
        in[16] = 100; in[17] = (unsigned char)i;
        if (cbd) {
            rmdq_shake128(rb, (unsigned long)lr, in, 18);
            rmdq_cbd(rb, N, eta_e, Q, e + i * N);
        } else {
            rmdq_shake128(rb, 512, in, 18);
            rmdq_sample_sparse_rb(rb, 2 * N, N, Q, eta_e, N, e + i * N);
        }
    }
    RMDQ_MATVEC_NTT(A, s, b, &pp);
    for (i = 0; i < k * N; i++) {
        int v = b[i] + e[i];
        if (v >= Q) v -= Q;
        b[i] = v;
    }
    pk_hash_of(b, k, seedA, seedP, pk_hash);
    memcpy(rej, "implicit-reject", 15);
    memcpy(rej + 15, seedS, 16);
    rmdq_shake256(sigma, 32, rej, 31);
    memcpy(pk, seedA, 16);
    memcpy(pk + 16, seedP, 16);
    rmdq_pack(b, k * N, 12, pk + 32);
    rmdq_pack(s, k * N, 12, sk);
    memcpy(sk + (k * N * 12) / 8, pk_hash, 32);
    memcpy(sk + (k * N * 12) / 8 + 32, sigma, 32);
    memcpy(sk + (k * N * 12) / 8 + 64, pk, (size_t)rmdq_kem_pklen(k));
    return 0;
}

/* shared encaps core: coins -> (u, v) uncompressed, caller wires them */
static void encaps_uv(int k, int cbd, int w, int eta_e,
                      const int *A, const int *b, const unsigned char *coins,
                      const unsigned char *m, int *u, int *v) {
    static int r[KMAX * 256], e1[KMAX * 256], e2[256], AT[KMAX * KMAX * 256];
    rmdq_params pp;
    int i, j, kk, lr;
    pp.n = N; pp.q = Q; pp.k = k;
    lr = (N * ETA * 2 + 7) / 8;
    for (kk = 0; kk < k; kk++) {
        unsigned char in[34], rb[512];
        memcpy(in, coins, 32); in[32] = 0; in[33] = (unsigned char)kk;
        if (cbd) {
            rmdq_shake128(rb, (unsigned long)lr, in, 34);
            rmdq_cbd(rb, N, ETA, Q, r + kk * N);
        } else {
            rmdq_shake128(rb, 512, in, 34);
            rmdq_sample_sparse_rb(rb, 2 * N, N, Q, ETA, w, r + kk * N);
        }
    }
    {
        int le = (N * eta_e * 2 + 7) / 8;
        for (kk = 0; kk < k; kk++) {
            unsigned char in[34], rb[512];
            memcpy(in, coins, 32); in[32] = 1; in[33] = (unsigned char)kk;
            if (cbd) {
                rmdq_shake128(rb, (unsigned long)le, in, 34);
                rmdq_cbd(rb, N, eta_e, Q, e1 + kk * N);
            } else {
                rmdq_shake128(rb, 512, in, 34);
                rmdq_sample_sparse_rb(rb, 2 * N, N, Q, eta_e, N, e1 + kk * N);
            }
        }
        {
            unsigned char in[34], rb[512];
            memcpy(in, coins, 32); memcpy(in + 32, "e2", 2);
            if (cbd) {
                rmdq_shake128(rb, (unsigned long)le, in, 34);
                rmdq_cbd(rb, N, eta_e, Q, e2);
            } else {
                rmdq_shake128(rb, 512, in, 34);
                rmdq_sample_sparse_rb(rb, 2 * N, N, Q, eta_e, N, e2);
            }
        }
    }
    for (i = 0; i < k; i++)
        for (j = 0; j < k; j++)
            memcpy(AT + (i * k + j) * N, A + (j * k + i) * N, N * sizeof(int));
    RMDQ_MATVEC_NTT(AT, r, u, &pp);
    for (i = 0; i < k * N; i++) {
        int t = u[i] + e1[i];
        if (t >= Q) t -= Q;
        u[i] = t;
    }
    {
        int acc[256], tmp[256];
        for (i = 0; i < N; i++) acc[i] = 0;
        for (kk = 0; kk < k; kk++) {
            RMDQ_NTT(b + kk * N, r + kk * N, tmp, N, Q);
            for (i = 0; i < N; i++) {
                int t = acc[i] + tmp[i];
                if (t >= Q) t -= Q;
                acc[i] = t;
            }
        }
        for (i = 0; i < N; i++) {
            int bit = (m[(i / 8) % 32] >> (i % 8)) & 1;
            int t = acc[i] + e2[i];
            if (t >= Q) t -= Q;
            t += bit ? Q / 2 : 0;
            if (t >= Q) t -= Q;
            v[i] = t;
        }
    }
}

static int wire_of(int k, int comp, const int *u, const int *v,
                   unsigned char *wire, unsigned char *kdf, int *kdflen) {
    int i, nb;
    if (comp) {
        /* frozen (10,4): KDF binds the packed compressed bytes */
        static int cu[KMAX * 256], cv[256];
        int pub, pvb;
        if (k != 2) return -1;
        for (i = 0; i < k; i++) rmdq_compress(u + i * N, N, 10, Q, cu + i * N);
        rmdq_compress(v, N, 4, Q, cv);
        pub = rmdq_pack(cu, k * N, 10, wire);
        pvb = rmdq_pack(cv, N, 4, wire + pub);
        nb = pub + pvb;
        memcpy(kdf, wire, (size_t)nb);
        *kdflen = nb;
    } else {
        /* raw mode: wire is 12-bit packed, KDF binds low-byte (_ct_bytes) */
        nb = rmdq_pack(u, k * N, 12, wire);
        nb += rmdq_pack(v, N, 12, wire + nb);
        for (i = 0; i < k * N; i++) kdf[i] = (unsigned char)(u[i] & 0xFF);
        for (i = 0; i < N; i++) kdf[k * N + i] = (unsigned char)(v[i] & 0xFF);
        *kdflen = (k + 1) * N;
    }
    return nb;
}

int rmdq_kem_encaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *pk, const unsigned char m[RMDQ_MLEN],
                    unsigned char *ct, unsigned char K[RMDQ_KLEN]) {
    static int A[KMAX * KMAX * 256], b[KMAX * 256], u[KMAX * 256], v[256];
    static unsigned char wire[2048], kdf[2048];
    unsigned char pk_hash[32], coins[32];
    unsigned char in[80];
    static unsigned char kin[2048];
    int i, nb, kdflen;
    rmdq_params pp;
    if (k < 1 || k > KMAX) return -1;
    if (comp && k != 2) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    expand_A(pk, k, A);
    rmdq_unpack(pk + 32, k * N, 12, b);
    for (i = 0; i < k * N; i++) { if (b[i] < 0 || b[i] >= Q) return -1; }
    pk_hash_of(b, k, pk, pk + 16, pk_hash);
    memcpy(in, "\x01kem-coins", 10);
    memcpy(in + 10, m, 32);
    memcpy(in + 42, pk_hash, 32);
    rmdq_shake256(coins, 32, in, 74);
    encaps_uv(k, cbd, w, eta_e, A, b, coins, m, u, v);
    nb = wire_of(k, comp, u, v, wire, kdf, &kdflen);
    if (nb != rmdq_kem_ctlen_mode(k, comp)) return -1;
    memcpy(kin, "\x01kem-shared", 11);
    memcpy(kin + 11, m, 32);
    memcpy(kin + 43, kdf, (size_t)kdflen);
    rmdq_shake256(K, 32, kin, (unsigned long)(43 + kdflen));
    memcpy(ct, wire, (size_t)nb);
    (void)pp;
    (void)i;
    return 0;
}

int rmdq_kem_decaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *sk, const unsigned char *ct,
                    unsigned char K[RMDQ_KLEN]) {
    static int s[KMAX * 256], u[KMAX * 256], v[256], uu[KMAX * 256], vv[256];
    static int A[KMAX * KMAX * 256], b[KMAX * 256];
    static unsigned char wire[2048], wire2[2048], kdf[2048], kdf2[2048];
    unsigned char pk_hash[32], sigma[32], mrec[32], coins[32];
    unsigned char in[80];
    static unsigned char kin[2048];
    const unsigned char *pk;
    rmdq_params pp;
    int i, kk, nb, ok, nb2, kdflen, kdflen2;
    if (k < 1 || k > KMAX) return -1;
    if (comp && k != 2) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    pk = sk + (k * N * 12) / 8 + 64;
    rmdq_unpack(sk, k * N, 12, s);
    memcpy(pk_hash, sk + (k * N * 12) / 8, 32);
    memcpy(sigma, sk + (k * N * 12) / 8 + 32, 32);
    expand_A(pk, k, A);
    rmdq_unpack(pk + 32, k * N, 12, b);
    nb = rmdq_kem_ctlen_mode(k, comp);
    if (nb < 0) return -1;
    memcpy(wire, ct, (size_t)nb);
    /* wire -> (u, v) */
    if (comp) {
        static int cu[KMAX * 256], cv[256];
        int pub = (k * N * 10) / 8;
        rmdq_unpack(wire, k * N, 10, cu);
        rmdq_unpack(wire + pub, N, 4, cv);
        for (kk = 0; kk < k; kk++) rmdq_decompress(cu + kk * N, N, 10, Q, u + kk * N);
        rmdq_decompress(cv, N, 4, Q, v);
        memcpy(kdf, wire, (size_t)nb);
        kdflen = nb;
    } else {
        rmdq_unpack(wire, k * N, 12, u);
        rmdq_unpack(wire + (k * N * 12) / 8, N, 12, v);
        for (i = 0; i < k * N; i++) kdf[i] = (unsigned char)(u[i] & 0xFF);
        for (i = 0; i < N; i++) kdf[k * N + i] = (unsigned char)(v[i] & 0xFF);
        kdflen = (k + 1) * N;
    }
    /* decrypt -> mrec */
    {
        int acc[256], tmp[256], mp[256];
        for (i = 0; i < N; i++) acc[i] = 0;
        for (kk = 0; kk < k; kk++) {
            RMDQ_NTT(s + kk * N, u + kk * N, tmp, N, Q);
            for (i = 0; i < N; i++) {
                int t = acc[i] + tmp[i];
                if (t >= Q) t -= Q;
                acc[i] = t;
            }
        }
        rmdq_poly_sub(v, acc, mp, N, Q);
        for (i = 0; i < 32; i++) mrec[i] = 0;
        for (i = 0; i < N; i++) {
            int c = mp[i];
            int d0 = c <= Q / 2 ? c : Q - c;
            int dd = c - Q / 2;
            int d1 = dd < 0 ? -dd : dd;
            if ((d0 < d1) ? 0 : 1) mrec[(i / 8) % 32] |= (unsigned char)(1 << (i % 8));
        }
    }
    /* re-encrypt check on the wire format */
    memcpy(in, "\x01kem-coins", 10);
    memcpy(in + 10, mrec, 32);
    memcpy(in + 42, pk_hash, 32);
    rmdq_shake256(coins, 32, in, 74);
    encaps_uv(k, cbd, w, eta_e, A, b, coins, mrec, uu, vv);
    nb2 = wire_of(k, comp, uu, vv, wire2, kdf2, &kdflen2);
    ok = (nb2 == nb && kdflen2 == kdflen);
    for (i = 0; i < nb && ok; i++) if (wire2[i] != wire[i]) ok = 0;
    if (ok) {
        memcpy(kin, "\x01kem-shared", 11);
        memcpy(kin + 11, mrec, 32);
        memcpy(kin + 43, kdf, (size_t)kdflen);
        rmdq_shake256(K, 32, kin, (unsigned long)(43 + kdflen));
    } else {
        memcpy(kin, "reject", 6);
        memcpy(kin + 6, sigma, 32);
        memcpy(kin + 38, kdf, (size_t)kdflen);
        rmdq_shake256(K, 32, kin, (unsigned long)(38 + kdflen));
    }
    (void)pp;
    return ok;
}
