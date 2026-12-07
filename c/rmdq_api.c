/* RMD-Q public KEM API (v1). Deterministic, KAT-exact. See rmdq_api.h.
 * All domain separations mirror ref/rmdq_kem.py byte-for-byte (proven by
 * c/kat_verify.c against every KEM KAT, not asserted here).
 */
#include <string.h>
#include "rmdq_api.h"
#include "rmdq.h"
#include "ntt.h"
#include "blake3.h"
#include "chacha20.h"

#define N RMDQ_N
#define Q RMDQ_Q
#define KMAX 4
#define ETA 2 /* frozen: all v0.2 sets use eta=2 (documented in api.h) */

int rmdq_kem_pklen(int k) { return 2 * RMDQ_SEEDLEN + (k * N * 12) / 8; }
int rmdq_kem_sklen(int k) { return (k * N * 12) / 8 + 64 + rmdq_kem_pklen(k); }

/* Frozen per-set compressed wires (K4 sweep, docs/audit/evidence/
 * k4-failure-sweep.log): the smallest exact per-KEM failure >= 2^-160
 * lattice per (k*N*du + N*dv)/8 bytes. 512 was already Pareto-optimal
 * (10,4) = ML-KEM-512 tie; 768/1024 move to (12,3)/(12,4), replacing the
 * (12,12) raw wire: -288B/-256B at 2^-192.7/2^-205.3 exact. */
static int wire_du_dv(int k, int comp, int *du, int *dv) {
    if (comp != 1) return -1;
    if (k == 2) { *du = 10; *dv = 4; return 0; }
    if (k == 3) { *du = 12; *dv = 3; return 0; }
    if (k == 4) { *du = 12; *dv = 4; return 0; }
    return -1;
}

int rmdq_kem_ctlen_mode(int k, int comp) {
    int du, dv;
    if (comp) {
        if (wire_du_dv(k, comp, &du, &dv) != 0) return -1;
        return (k * N * du + N * dv) / 8;
    }
    if (k < 1 || k > 4) return -1;
    return ((k + 1) * N * 12) / 8;
}
int rmdq_kem_ctlen(int k) { return rmdq_kem_ctlen_mode(k, 1); }

/* Public KEM parameter guard.  The frozen sets are k=2/3/4, w=128/160,
 * eta_e=2; these ranges are the safe envelope.  In particular the CBD
 * stream is 2*N*eta_e bits and must fit the 3*N-byte rb[] buffer, so
 * eta_e <= 12.  Before this guard, eta_e=13 (or negative) reached
 * rmdq_prf_stream with an oversized length and overflowed rb[] (K20
 * red-team stack-buffer-overflow). */
static int kem_params_ok(int k, int cbd, int w, int eta_e) {
    if (k < 2 || k > KMAX) return 0;
    if (cbd != 0 && cbd != 1) return 0;
    if (w < 1 || w > N) return 0;
    if (eta_e < 1 || eta_e > 12) return 0;
    return 1;
}

static void expand_A(const unsigned char *seedA, int k, int *A) {
    /* K4.3: the k^2 matrix-entry squeezes are independent and same-length;
     * K5: BLAKE3-XOF replaces SHAKE128 (hash/XOF role). Same input
     * layout and 1024-byte squeeze per entry; byte-exact vs ref model. */
    static const unsigned char tag[6] = {0x00, 'k', 'e', 'm', '-', 'a'};
    int e, nent = k * k, t;
    unsigned char in[4 * 24], out[4 * 512];
    for (e = 0; e < nent; e += 4) {
        int grp = (nent - e < 4) ? (nent - e) : 4, g;
        for (g = 0; g < grp; g++) {
            int idx = e + g;
            memcpy(in + 24 * g, tag, 6);
            memcpy(in + 24 * g + 6, seedA, 16);
            in[24 * g + 22] = (unsigned char)(idx / k);
            in[24 * g + 23] = (unsigned char)(idx % k);
        }
        for (g = 0; g < grp; g++)
            rmdq_blake3_xof(out + 512 * g, 512, in + 24 * g, 24);
        for (g = 0; g < grp; g++) {
            for (t = 0; t < N; t++) {
                unsigned int wv = (unsigned int)out[512 * g + 2 * t] |
                                  ((unsigned int)out[512 * g + 2 * t + 1] << 8);
                A[(e + g) * N + t] = (int)(wv % Q);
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
    rmdq_blake3_xof(out, 32, buf, (unsigned long)(k * N + 32));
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
    if (!kem_params_ok(k, cbd, w, eta_e)) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    expand_A(seedA, k, A);
    /* s: sparse, nonce = attempt = 0 (t=0: no MQ loop, matches KATs).
     * Stream input is seed_S(16) + nonce + i = 18 bytes exactly (mirrors
     * Python sample_vec; the 34-byte layout is only for encaps coins). */
    for (i = 0; i < k; i++) {
        unsigned char in[18], rb[3 * N];
        memcpy(in, seedS, 16);
        in[16] = 0; in[17] = (unsigned char)i;
        rmdq_prf_stream(rb, 3 * N, in, 18);
        rmdq_sample_sparse_ct(rb, N, Q, ETA, w, s + i * N);
    }
    /* e: sparse (w=n, nonce=100) or CBD (nonce=100) */
    lr = (N * eta_e * 2 + 7) / 8;
    for (i = 0; i < k; i++) {
        unsigned char in[18], rb[3 * N];
        memcpy(in, seedS, 16);
        in[16] = 100; in[17] = (unsigned char)i;
        if (cbd) {
            rmdq_prf_stream(rb, (unsigned long)lr, in, 18);
            rmdq_cbd(rb, N, eta_e, Q, e + i * N);
        } else {
            rmdq_prf_stream(rb, 3 * N, in, 18);
            rmdq_sample_sparse_ct(rb, N, Q, eta_e, N, e + i * N);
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
    rmdq_blake3_xof(sigma, 32, rej, 31);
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
    static int r[KMAX * 256], e1[KMAX * 256], e2[256];
    int i, kk, lr;
    lr = (N * ETA * 2 + 7) / 8;
    for (kk = 0; kk < k; kk++) {
        unsigned char in[34], rb[3 * N];
        memcpy(in, coins, 32); in[32] = 0; in[33] = (unsigned char)kk;
        if (cbd) {
            rmdq_prf_stream(rb, (unsigned long)lr, in, 34);
            rmdq_cbd(rb, N, ETA, Q, r + kk * N);
        } else {
            rmdq_prf_stream(rb, 3 * N, in, 34);
            rmdq_sample_sparse_ct(rb, N, Q, ETA, w, r + kk * N);
        }
    }
    {
        int le = (N * eta_e * 2 + 7) / 8;
        for (kk = 0; kk < k; kk++) {
            unsigned char in[34], rb[3 * N];
            memcpy(in, coins, 32); in[32] = 1; in[33] = (unsigned char)kk;
            if (cbd) {
                rmdq_prf_stream(rb, (unsigned long)le, in, 34);
                rmdq_cbd(rb, N, eta_e, Q, e1 + kk * N);
            } else {
                rmdq_prf_stream(rb, 3 * N, in, 34);
                rmdq_sample_sparse_ct(rb, N, Q, eta_e, N, e1 + kk * N);
            }
        }
        {
            unsigned char in[34], rb[3 * N];
            memcpy(in, coins, 32); memcpy(in + 32, "e2", 2);
            if (cbd) {
                rmdq_prf_stream(rb, (unsigned long)le, in, 34);
                rmdq_cbd(rb, N, eta_e, Q, e2);
            } else {
                rmdq_prf_stream(rb, 3 * N, in, 34);
                rmdq_sample_sparse_ct(rb, N, Q, eta_e, N, e2);
            }
        }
    }
#ifdef __AVX2__
    /* K8: rhat once; u = A^T r and v = b^T r with a single v-inverse. */
    rmdq_encaps_uv_avx2(A, b, r, k, u, v);
#else
    {
        static int AT[KMAX * KMAX * 256];
        rmdq_params pp;
        int j, acc[256], tmp[256];
        pp.n = N; pp.q = Q; pp.k = k;
        for (i = 0; i < k; i++)
            for (j = 0; j < k; j++)
                memcpy(AT + (i * k + j) * N, A + (j * k + i) * N, N * sizeof(int));
        RMDQ_MATVEC_NTT(AT, r, u, &pp);
        for (i = 0; i < N; i++) acc[i] = 0;
        for (kk = 0; kk < k; kk++) {
            RMDQ_NTT(b + kk * N, r + kk * N, tmp, N, Q);
            for (i = 0; i < N; i++) {
                int dd = acc[i] + tmp[i] - Q;
                acc[i] = dd + (Q & (dd >> 31));
            }
        }
        for (i = 0; i < N; i++) v[i] = acc[i];
    }
#endif
    for (i = 0; i < k * N; i++) {
        int dd = u[i] + e1[i] - Q;
        u[i] = dd + (Q & (dd >> 31));
    }
    for (i = 0; i < N; i++) {
        int bit = (m[(i / 8) % 32] >> (i % 8)) & 1;
        int dd, t;
        /* K15 declass: no conditional jumps/cmovs on secret data. */
        dd = v[i] + e2[i] - Q;
        t = dd + (Q & (dd >> 31));
        t += (0 - bit) & (Q / 2);
        dd = t - Q;
        t = dd + (Q & (dd >> 31));
        v[i] = t;
    }
}

static int wire_of(int k, int comp, const int *u, const int *v,
                   unsigned char *wire, unsigned char *kdf, int *kdflen) {
    int i, nb, du, dv;
    if (comp) {
        /* per-set frozen wire: KDF binds the packed compressed bytes */
        static int cu[KMAX * 256], cv[256];
        int pub, pvb;
        if (wire_du_dv(k, comp, &du, &dv) != 0) return -1;
        for (i = 0; i < k; i++) rmdq_compress(u + i * N, N, du, Q, cu + i * N);
        rmdq_compress(v, N, dv, Q, cv);
        pub = rmdq_pack(cu, k * N, du, wire);
        pvb = rmdq_pack(cv, N, dv, wire + pub);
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
                    unsigned char *ct, unsigned char Ko[RMDQ_KLEN]) {
    static int A[KMAX * KMAX * 256], b[KMAX * 256], u[KMAX * 256], v[256];
    static unsigned char wire[2048], kdf[2048];
    unsigned char pk_hash[32], coins[32];
    unsigned char in[80];
    static unsigned char kin[2048];
    int i, nb, kdflen;
    rmdq_params pp;
    if (!kem_params_ok(k, cbd, w, eta_e)) return -1;
    if (comp < 0 || comp > 1) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    expand_A(pk, k, A);
    rmdq_unpack(pk + 32, k * N, 12, b);
    for (i = 0; i < k * N; i++) { if (b[i] < 0 || b[i] >= Q) return -1; }
    pk_hash_of(b, k, pk, pk + 16, pk_hash);
    memcpy(in, "\x01kem-coins", 10);
    memcpy(in + 10, m, 32);
    memcpy(in + 42, pk_hash, 32);
    rmdq_blake3_xof(coins, 32, in, 74);
    encaps_uv(k, cbd, w, eta_e, A, b, coins, m, u, v);
    nb = wire_of(k, comp, u, v, wire, kdf, &kdflen);
    if (nb < 0 || nb != rmdq_kem_ctlen_mode(k, comp)) return -1;
    memcpy(kin, "\x01kem-shared", 11);
    memcpy(kin + 11, m, 32);
    memcpy(kin + 43, kdf, (size_t)kdflen);
    rmdq_blake3_xof(Ko, 32, kin, (unsigned long)(43 + kdflen));
    memcpy(ct, wire, (size_t)nb);
    (void)pp;
    (void)i;
    return 0;
}

int rmdq_kem_decaps(int k, int cbd, int w, int eta_e, int comp,
                    const unsigned char *sk, const unsigned char *ct,
                    unsigned char Ko[RMDQ_KLEN]) {
    static int s[KMAX * 256], u[KMAX * 256], v[256], uu[KMAX * 256], vv[256];
    static int A[KMAX * KMAX * 256], b[KMAX * 256];
    static unsigned char wire[2048], wire2[2048], kdf[2048], kdf2[2048];
    unsigned char pk_hash[32], sigma[32], mrec[32], coins[32];
    unsigned char in[80];
    static unsigned char kin[2048];
    const unsigned char *pk;
    rmdq_params pp;
    int i, kk, nb, ok, nb2, kdflen, kdflen2;
    if (!kem_params_ok(k, cbd, w, eta_e)) return -1;
    if (comp < 0 || comp > 1) return -1;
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
        int du, dv, pub;
        if (wire_du_dv(k, comp, &du, &dv) != 0) return -1;
        pub = (k * N * du) / 8;
        rmdq_unpack(wire, k * N, du, cu);
        rmdq_unpack(wire + pub, N, dv, cv);
        for (kk = 0; kk < k; kk++) rmdq_decompress(cu + kk * N, N, du, Q, u + kk * N);
        rmdq_decompress(cv, N, dv, Q, v);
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
        int acc[256], mp[256];
#ifdef __AVX2__
        /* K8: s^T u with one shared inverse. */
        rmdq_ntt_dot_avx2(s, u, k, acc);
#else
        {
            int tmp[256];
            for (i = 0; i < N; i++) acc[i] = 0;
            for (kk = 0; kk < k; kk++) {
                RMDQ_NTT(s + kk * N, u + kk * N, tmp, N, Q);
                for (i = 0; i < N; i++) {
                    int dd = acc[i] + tmp[i] - Q;
                    acc[i] = dd + (Q & (dd >> 31));
                }
            }
        }
#endif
        rmdq_poly_sub(v, acc, mp, N, Q);
        for (i = 0; i < 32; i++) mrec[i] = 0;
        for (i = 0; i < N; i++) {
            int c = mp[i];
            /* K15 declass: fully branchless centered-bit extraction. */
            int gt = (int)((unsigned)(Q / 2 - c) >> 31); /* 1 iff c > Q/2 */
            int d0 = c + gt * (Q - 2 * c);               /* min(c, Q-c) */
            int dd = c - Q / 2;
            int mneg = (int)((unsigned)dd >> 31);        /* 1 iff dd < 0 */
            int d1 = (dd ^ (0 - mneg)) + mneg;           /* |dd| */
            int blt = (int)((unsigned)(d0 - d1) >> 31);  /* 1 iff d0 < d1 */
            int bit = blt ^ 1;
            mrec[(i / 8) % 32] |= (unsigned char)(bit << (i % 8));
        }
    }
    /* re-encrypt check on the wire format */
    memcpy(in, "\x01kem-coins", 10);
    memcpy(in + 10, mrec, 32);
    memcpy(in + 42, pk_hash, 32);
    rmdq_blake3_xof(coins, 32, in, 74);
    encaps_uv(k, cbd, w, eta_e, A, b, coins, mrec, uu, vv);
    nb2 = wire_of(k, comp, uu, vv, wire2, kdf2, &kdflen2);
    /* K12.1 (found by c/api_ct): full-length compare -- the old
     * short-circuit exited at the first mismatch -- and key selection via
     * mask, no branch on ok. Both candidate keys are always derived, so
     * valid and implicit-reject decapsulations are timing-identical.
     * Outputs are byte-identical to the branched version. */
    ok = (nb2 == nb && kdflen2 == kdflen);
    {
        unsigned int diff = 0U;
        unsigned char mask;
        unsigned char Ko2[32];
        for (i = 0; i < nb; i++)
            diff |= (unsigned int)(wire2[i] ^ wire[i]);
        ok = (ok && diff == 0U);
        memcpy(kin, "\x01kem-shared", 11);
        memcpy(kin + 11, mrec, 32);
        memcpy(kin + 43, kdf, (size_t)kdflen);
        rmdq_blake3_xof(Ko, 32, kin, (unsigned long)(43 + kdflen));
        memcpy(kin, "reject", 6);
        memcpy(kin + 6, sigma, 32);
        memcpy(kin + 38, kdf, (size_t)kdflen);
        rmdq_blake3_xof(Ko2, 32, kin, (unsigned long)(38 + kdflen));
        mask = (unsigned char)(0U - (unsigned int)ok);
        for (i = 0; i < 32; i++)
            Ko[i] = (unsigned char)((Ko[i] & mask) | (Ko2[i] & (unsigned char)~mask));
    }
    (void)pp;
    return ok;
}

/* ================= signatures (v3) ================= */

int rmdq_sig_pklen(int k, int t, int m) {
    return 32 + (k * N * 12) / 8 + (3 * t * m * 12 + 7) / 8 + 2;
}
int rmdq_sig_sklen(int k, int t, int m) {
    return 2 * ((k * N * 12) / 8) + 32 + rmdq_sig_pklen(k, t, m);
}
int rmdq_sig_siglen(int k, int t) {
    return k * N + 2 + k * N * 3 + 2 + 256 * 2 + 2 * ((k * N * 12) / 8)
           + (t * 12) / 8 + 8;
}

static int sig_tau(int k) {
    if (k == 1) return 2;
    if (k == 2) return 39;
    if (k == 3) return 49;
    if (k == 4) return 60;
    return -1;
}

/* sample_poly_challenge mirror of Python: tau distinct positions +/-1.
 * Byte-exact stream discipline: initial shake128(tag+seed, 64); on
 * exhaustion APPEND shake128(fullbuf + [npos, buflen&0xFF], 64).
 * Returns 0 ok, -1 on stream exhaustion (buffer cap). */
int sigprod_sample_challenge(const unsigned char *seed, int tau, int n, int q, int *c) {
    static unsigned char buf[4096];
    int buflen = 64, i = 0, npos = 0, kk;
    int used[256] = {0};
    {
        const unsigned char tag[10] = {0x02,'s','i','g','-','c','p','o','l','y'};
        unsigned char ib[10 + 32];
        memcpy(ib, tag, 10);
        memcpy(ib + 10, seed, 32);
        rmdq_prf_stream(buf, 64, ib, 42);
    }
    for (kk = 0; kk < n; kk++) c[kk] = 0;
    while (npos < tau) {
        int p, s;
        if (i + 2 > buflen) {
            unsigned char *rb;
            if (buflen + 64 > 4096) return -1;
            rb = buf + buflen;
            /* suffix over a temp copy: shake input = buf[0..buflen] + 2 bytes.
             * input length buflen+2 <= 4098: stream via two squeezes is NOT
             * byte-equal to one shake call; use a scratch area instead. */
            {
                static unsigned char scratch[4096 + 2];
                unsigned char ob[64];
                memcpy(scratch, buf, (size_t)buflen);
                scratch[buflen] = (unsigned char)npos;
                scratch[buflen + 1] = (unsigned char)(buflen & 0xFF);
                rmdq_prf_stream(ob, 64, scratch, (unsigned long)buflen + 2);
                memcpy(rb, ob, 64);
            }
            buflen += 64;
            continue;
        }
        p = buf[i] % n;
        s = (buf[i + 1] % 2 == 0) ? 1 : q - 1;
        i += 2;
        if (used[p]) continue;
        used[p] = 1;
        c[p] = s;
        npos++;
    }
    return 0;
}

/* SHAKE-stream RNG mirroring Python ShakeStream exactly:
 * blocks shake128("planted-mqs" + seed16 + le32(counter), 64);
 * randrange(n): k=bitlen(n), take ceil(k/8) bytes masked to k bits,
 * reject (consume onward) while >= n. */
typedef struct {
    unsigned char seed[16];
    unsigned long ctr;
    unsigned char buf[128];
    int len, pos;
} sig_stream;

static void stream_init(sig_stream *st, const unsigned char *seed) {
    memcpy(st->seed, seed, 16);
    st->ctr = 0;
    st->len = 0;
    st->pos = 0;
}

static void stream_refill(sig_stream *st, int need) {
    unsigned char in[11 + 16 + 4];
    while (st->len - st->pos < need) {
        int keep = st->len - st->pos, i;
        for (i = 0; i < keep; i++) st->buf[i] = st->buf[st->pos + i];
        st->len = keep;
        st->pos = 0;
        memcpy(in, "planted-mqs", 11);
        memcpy(in + 11, st->seed, 16);
        in[27] = (unsigned char)(st->ctr & 0xFF);
        in[28] = (unsigned char)((st->ctr >> 8) & 0xFF);
        in[29] = (unsigned char)((st->ctr >> 16) & 0xFF);
        in[30] = (unsigned char)((st->ctr >> 24) & 0xFF);
        rmdq_prf_stream(st->buf + st->len, 64, in, 31);
        st->len += 64;
        st->ctr++;
    }
}

static int stream_bitlen(int n) {
    /* == Python int.bit_length(n): smallest k with 2^k > n */
    int k = 0;
    while ((1 << k) <= n && k < 31) k++;
    return k;
}

static int stream_randrange(sig_stream *st, int n) {
    int k = stream_bitlen(n), nbytes = (k + 7) / 8, b;
    unsigned long v, mask;
    if (n <= 0 || nbytes > 4) return -1;
    mask = (k >= 32) ? 0xFFFFFFFFUL : ((1UL << k) - 1);
    for (;;) {
        stream_refill(st, nbytes);
        v = 0;
        for (b = 0; b < nbytes; b++) v |= (unsigned long)st->buf[st->pos + b] << (8 * b);
        st->pos += nbytes;
        v &= mask;
        if ((long)v < n) return (int)v;
    }
}

static unsigned long modpow(unsigned long base, unsigned long exp, unsigned long mod) {
    unsigned long r = 1;
    base %= mod;
    while (exp) {
        if (exp & 1) r = (r * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return r;
}

/* Plant t equations of m homogeneous-quad terms around s_flat (len kN).
 * triples flat: eq e occupies [e*m*3, (e+1)*m*3). Returns 0 ok. */
static int sig_plant(const unsigned char *seedP, const int *s_flat, int kN,
                     int t, int m, int *triples) {
    sig_stream st;
    int e, i;
    stream_init(&st, seedP);
    for (e = 0; e < t; e++) {
        int sup_vi[16], sup_vj[16], n_try = 0;
        int fix0, fix1, slot, *T = triples + e * m * 3;
        if (m > 16) return -1;
        for (i = 0; i < m - 1; i++) {
            sup_vi[i] = stream_randrange(&st, kN);
            sup_vj[i] = stream_randrange(&st, kN);
            if (sup_vi[i] < 0 || sup_vj[i] < 0) return -1;
        }
        {
            /* choice(nz): collect nonzero positions (kN <= 1024, stack ok) */
            static int nz[1024];
            int nnz = 0, a, b;
            for (i = 0; i < kN; i++) if (s_flat[i] % Q != 0) nz[nnz++] = i;
            if (nnz < 2) return -1;
            a = stream_randrange(&st, nnz);
            b = stream_randrange(&st, nnz);
            if (a < 0 || b < 0) return -1;
            fix0 = nz[a];
            fix1 = nz[b];
        }
        slot = stream_randrange(&st, m);
        if (slot < 0) return -1;
        for (;;) {
            int free_[16], j;
            long rest = 0;
            int allzero = 1;
            n_try++;
            for (i = 0; i < m - 1; i++) {
                free_[i] = stream_randrange(&st, Q);
                if (free_[i] < 0) return -1;
            }
            for (i = 0; i < m - 1; i++) {
                long ev = (long)s_flat[sup_vi[i]] * s_flat[sup_vj[i]] % Q;
                if (ev != 0) allzero = 0;
                rest = (rest + (long)free_[i] * ev) % Q;
            }
            if (allzero) {
                static int zeros[1024];
                int nzero = 0, j0, j1, ipos, cf;
                for (i = 0; i < kN; i++) if (s_flat[i] % Q == 0) zeros[nzero++] = i;
                for (i = 0; i < m - 1; i++) {
                    T[3 * i] = free_[i];
                    T[3 * i + 1] = sup_vi[i];
                    T[3 * i + 2] = sup_vj[i];
                }
                if (nzero > 0) {
                    int r0 = stream_randrange(&st, nzero);
                    if (r0 < 0) return -1;
                    j0 = zeros[r0];
                    j1 = stream_randrange(&st, kN);
                    ipos = stream_randrange(&st, m);
                    cf = stream_randrange(&st, Q);
                    if (j1 < 0 || ipos < 0 || cf < 0) return -1;
                    for (j = m - 1; j > ipos; j--) {
                        T[3 * j] = T[3 * (j - 1)];
                        T[3 * j + 1] = T[3 * (j - 1) + 1];
                        T[3 * j + 2] = T[3 * (j - 1) + 2];
                    }
                    T[3 * ipos] = cf;
                    T[3 * ipos + 1] = j0;
                    T[3 * ipos + 2] = j1;
                } else {
                    /* dense-s fallback (essentially unreachable with sparse
                     * s): insert (0,0,0) at a drawn position, mirroring Python */
                    int ipos0 = stream_randrange(&st, m);
                    if (ipos0 < 0) return -1;
                    for (j = m - 1; j > ipos0; j--) {
                        T[3 * j] = T[3 * (j - 1)];
                        T[3 * j + 1] = T[3 * (j - 1) + 1];
                        T[3 * j + 2] = T[3 * (j - 1) + 2];
                    }
                    T[3 * ipos0] = 0;
                    T[3 * ipos0 + 1] = 0;
                    T[3 * ipos0 + 2] = 0;
                }
                break;
            } else {
                long fev = (long)s_flat[fix0] * s_flat[fix1] % Q;
                long c_fix = (Q - rest) * (long)modpow((unsigned long)fev, Q - 2, Q) % Q;
                if (c_fix != 0 || n_try >= 16) {
                    for (i = 0; i < m - 1; i++) {
                        T[3 * i] = free_[i];
                        T[3 * i + 1] = sup_vi[i];
                        T[3 * i + 2] = sup_vj[i];
                    }
                    for (j = m - 1; j > slot; j--) {
                        T[3 * j] = T[3 * (j - 1)];
                        T[3 * j + 1] = T[3 * (j - 1) + 1];
                        T[3 * j + 2] = T[3 * (j - 1) + 2];
                    }
                    T[3 * slot] = (int)c_fix;
                    T[3 * slot + 1] = fix0;
                    T[3 * slot + 2] = fix1;
                    break;
                }
            }
        }
    }
    return 0;
}

int rmdq_sig_keygen(int k, int t, int m, int w, int eta_e,
                    const unsigned char seedA[RMDQ_SEEDLEN],
                    const unsigned char seedP[RMDQ_SEEDLEN],
                    const unsigned char seedS[RMDQ_SEEDLEN],
                    unsigned char *pk, unsigned char *sk) {
    static int A[KMAX * KMAX * 256], s[KMAX * 256], e[KMAX * 256], b[KMAX * 256];
    static int P[16 * 16 * 3];
    static int off[16], len[16], chk[16];
    unsigned char pk_hash[32];
    unsigned char in[6 + KMAX * 256 + 32];
    rmdq_params pp;
    int i, nonce, kN = k * N;
    if (k < 1 || k > KMAX || t < 1 || t > 16 || m < 1 || m > 16) return -1;
    if ((3 * t * m * 12) % 8) return -1; /* packed-triple alignment */
    if (w <= 0 || w > N || eta_e < 1 || eta_e > 12) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    expand_A(seedA, k, A);
    /* s: first nonce with >= 2 nonzero coords (mirrors Python loop) */
    for (nonce = 0; nonce < 16; nonce++) {
        unsigned char rb[3 * N];
        unsigned char si[18];
        int nnz = 0;
        memcpy(si, seedS, 16);
        si[16] = (unsigned char)nonce; si[17] = 0;
        for (i = 0; i < k; i++) {
            si[17] = (unsigned char)i;
            rmdq_prf_stream(rb, 3 * N, si, 18);
            rmdq_sample_sparse_ct(rb, N, Q, ETA, w, s + i * N);
        }
        for (i = 0; i < kN; i++) if (s[i] % Q != 0) nnz++;
        if (nnz >= 2) break;
    }
    if (nonce >= 16) return -1;
    /* e: sparse weight-n, nonce=1 (mirrors keygen_planted) */
    for (i = 0; i < k; i++) {
        unsigned char rb[3 * N], si[18];
        memcpy(si, seedS, 16);
        si[16] = 1; si[17] = (unsigned char)i;
        rmdq_prf_stream(rb, 3 * N, si, 18);
        rmdq_sample_sparse_ct(rb, N, Q, eta_e, N, e + i * N);
    }
    /* P: stream-planted around s */
    if (sig_plant(seedP, s, kN, t, m, P) != 0) return -1;
    for (i = 0; i < t; i++) { off[i] = i * m  /* term offsets (eval multiplies by 3) */; len[i] = m; }
    rmdq_mq_eval(P, off, len, t, s, kN, Q, chk);
    for (i = 0; i < t; i++) if (chk[i] != 0) return -1; /* planting self-check */
    RMDQ_MATVEC_NTT(A, s, b, &pp);
    for (i = 0; i < kN; i++) {
        int v = b[i] + e[i];
        if (v >= Q) v -= Q;
        b[i] = v;
    }
    /* sig pk_hash: "sig-pk" + b lowbytes + seeds (mirrors _pk_hash) */
    memcpy(in, "sig-pk", 6);
    for (i = 0; i < kN; i++) in[6 + i] = (unsigned char)(b[i] & 0xFF);
    memcpy(in + 6 + kN, seedA, 16);
    memcpy(in + 6 + kN + 16, seedP, 16);
    rmdq_blake3_xof(pk_hash, 32, in, (unsigned long)(6 + kN + 32));
    memcpy(pk, seedA, 16);
    memcpy(pk + 16, seedP, 16);
    rmdq_pack(b, kN, 12, pk + 32);
    /* P triples packed as one 12-bit array (3 ints per term, exact) */
    rmdq_pack(P, 3 * t * m, 12, pk + 32 + (kN * 12) / 8);
    pk[32 + (kN * 12) / 8 + (3 * t * m * 12) / 8] = (unsigned char)t;
    pk[32 + (kN * 12) / 8 + (3 * t * m * 12) / 8 + 1] = (unsigned char)m;
    rmdq_pack(s, kN, 12, sk);
    rmdq_pack(e, kN, 12, sk + (kN * 12) / 8);
    memcpy(sk + 2 * ((kN * 12) / 8), pk_hash, 32);
    memcpy(sk + 2 * ((kN * 12) / 8) + 32, pk, (size_t)rmdq_sig_pklen(k, t, m));
    return 0;
}

/* Parse pk into components. Returns 0 ok, -1 on format error. */
static int sig_parse_pk(const unsigned char *pk, int k, int t, int m,
                        int *b, int *Ptri, unsigned char *seedA,
                        unsigned char *seedP) {
    int kN = k * N, pbytes = (3 * t * m * 12) / 8, i;
    if ((3 * t * m * 12) % 8) return -1;
    memcpy(seedA, pk, 16);
    memcpy(seedP, pk + 16, 16);
    rmdq_unpack(pk + 32, kN, 12, b);
    for (i = 0; i < kN; i++) if (b[i] < 0 || b[i] >= Q) return -1;
    rmdq_unpack(pk + 32 + (kN * 12) / 8, 3 * t * m, 12, Ptri);
    for (i = 0; i < t * m; i++) {
        if (Ptri[3 * i] < 0 || Ptri[3 * i] >= Q) return -1;
        if (Ptri[3 * i + 1] < 0 || Ptri[3 * i + 1] >= kN) return -1;
        if (Ptri[3 * i + 2] < 0 || Ptri[3 * i + 2] >= kN) return -1;
    }
    if (pk[32 + (kN * 12) / 8 + pbytes] != (unsigned char)t) return -1;
    if (pk[32 + (kN * 12) / 8 + pbytes + 1] != (unsigned char)m) return -1;
    (void)pbytes;
    return 0;
}

int rmdq_sig_sign(int k, int t, int m, const unsigned char *sk,
                  const unsigned char *msg, int msglen,
                  const unsigned char *rnd_or_null,
                  unsigned char *sig, int *siglen_out) {
    static int s[KMAX * 256], e[KMAX * 256], b[KMAX * 256];
    static int A[KMAX * KMAX * 256], Ptri[16 * 16 * 3];
    static int y[KMAX * 256], w[KMAX * 256], zlat[KMAX * 256], zmq[KMAX * 256];
    static int py[16], h[16], ce[KMAX * 256], cpoly[256];
    static int off[16], len[16], pz[16];
    static unsigned char seed[32], mkey[41], mbuf[2 * 256 + 16];
    static unsigned char mu[32], cseed[32];
    unsigned char pk_hash[32], seedA[16], seedP[16];
    const unsigned char *pk;
    rmdq_params pp;
    int i, kk, tau, kN = k * N, pos;
    if (k < 1 || k > KMAX || t < 1 || t > 16 || m < 1 || m > 16) return -1;
    if ((3 * t * m * 12) % 8) return -1;
    if (msglen < 0 || msglen > 4096) return -1;
    tau = sig_tau(k);
    if (tau < 0) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    pk = sk + 2 * ((kN * 12) / 8) + 32;
    rmdq_unpack(sk, kN, 12, s);
    rmdq_unpack(sk + (kN * 12) / 8, kN, 12, e);
    memcpy(pk_hash, sk + 2 * ((kN * 12) / 8), 32);
    if (sig_parse_pk(pk, k, t, m, b, Ptri, seedA, seedP) != 0) return -1;
    expand_A(seedA, k, A);
    /* mu + mask seed (deterministic or hedged) */
    {
        unsigned char m2[7 + 32 + 4096];
        memcpy(m2, "\x02sig-mu", 7);
        memcpy(m2 + 7, pk_hash, 32);
        memcpy(m2 + 39, msg, (size_t)msglen);
        rmdq_blake3_xof(mu, 32, m2, (unsigned long)(39 + msglen));
    }
    if (rnd_or_null) {
        unsigned char ri[8 + 32 + 32];
        memcpy(ri, "\x02sig-rnd", 8);
        memcpy(ri + 8, mu, 32);
        memcpy(ri + 40, rnd_or_null, 32);
        rmdq_blake3_xof(seed, 32, ri, 72);
    } else {
        memcpy(seed, mu, 32);
    }
    /* y uniform mod q per poly */
    memcpy(mkey, "\x02sig-mask", 9);
    memcpy(mkey + 9, seed, 32);
    for (kk = 0; kk < k; kk++) {
        unsigned char ib[42];
        memcpy(ib, mkey, 41);
        ib[41] = (unsigned char)kk;
        rmdq_prf_stream(mbuf, (unsigned long)(2 * N + 16), ib, 42);
        for (i = 0; i < N; i++) {
            unsigned int wv = (unsigned int)mbuf[2 * i] | ((unsigned int)mbuf[2 * i + 1] << 8);
            y[kk * N + i] = (int)(wv % Q);
        }
    }
    /* w, py */
    RMDQ_MATVEC_NTT(A, y, w, &pp);
    for (i = 0; i < t; i++) { off[i] = i * m  /* term offsets (eval multiplies by 3) */; len[i] = m; }
    rmdq_mq_eval(Ptri, off, len, t, y, kN, Q, py);
    /* challenge */
    {
        static unsigned char ci[15 + 32 + KMAX * 256 + 16];
        int p2 = 0;
        memcpy(ci, "\x02sig-cpoly-hash", 15);
        p2 = 15;
        memcpy(ci + p2, mu, 32);
        p2 += 32;
        for (i = 0; i < kN; i++) ci[p2++] = (unsigned char)((w[i] >> 10) & 0x03);
        for (i = 0; i < t; i++) ci[p2++] = (unsigned char)(py[i] & 0xFF);
        rmdq_blake3_xof(cseed, 32, ci, (unsigned long)p2);
    }
    if (sigprod_sample_challenge(cseed, tau, N, Q, cpoly) != 0) return -1;
    {
        const unsigned char pre[10] = {0x02, 's', 'i', 'g', '-', 'c', 's', 'c', 'a', 'l'};
        unsigned char ib[42], ob[2];
        int cscalar;
        memcpy(ib, pre, 10);
        memcpy(ib + 10, cseed, 32);
        rmdq_blake3_xof(ob, 2, ib, 42);
        cscalar = (((int)ob[0] | ((int)ob[1] << 8)) % 2) + 1;
        /* z_lat, z_mq */
        for (kk = 0; kk < k; kk++) {
            RMDQ_NTT(cpoly, s + kk * N, ce + kk * N, N, Q);
            for (i = 0; i < N; i++) {
                int v = y[kk * N + i] + ce[kk * N + i];
                if (v >= Q) v -= Q;
                zlat[kk * N + i] = v;
            }
            for (i = 0; i < N; i++) {
                int v = y[kk * N + i] + cscalar * s[kk * N + i];
                zmq[kk * N + i] = v % Q;
            }
        }
        /* h: polar form */
        for (i = 0; i < t; i++) {
            unsigned long acc = 0;
            int j;
            for (j = 0; j < m; j++) {
                int c = Ptri[(i * m + j) * 3], vi = Ptri[(i * m + j) * 3 + 1];
                int vj = Ptri[(i * m + j) * 3 + 2];
                acc += (unsigned long)c *
                       (((unsigned long)y[vi] * (unsigned long)s[vj] % Q)
                        + ((unsigned long)y[vj] * (unsigned long)s[vi] % Q));
            }
            h[i] = (int)(acc % Q);
        }
        /* MQ self-check */
        rmdq_mq_eval(Ptri, off, len, t, zmq, kN, Q, pz);
        for (i = 0; i < t; i++) {
            int want = (py[i] + cscalar * h[i]) % Q;
            if (pz[i] != want) return -1;
        }
        /* ce = c*e for hints */
        for (kk = 0; kk < k; kk++) {
            RMDQ_NTT(cpoly, e + kk * N, ce + kk * N, N, Q);
        }
        /* serialize: w1 raw bytes, hints, c, z's, h */
        pos = 0;
        for (i = 0; i < kN; i++) sig[pos++] = (unsigned char)((w[i] >> 10) & 0x03);
        {
            /* count hints first (need count before writing) */
            int hc = 0, hh;
            static int hpos[KMAX * 256], hsgn[KMAX * 256];
            for (i = 0; i < kN; i++) {
                int h1 = w[i] >> 10;
                int r = (w[i] - ce[i]) % Q;
                if (r < 0) r += Q;
                {
                    int h2 = r >> 10;
                    int d = (h1 - h2) % 4;
                    if (d < 0) d += 4;
                    if (d == 1) { hpos[hc] = i; hsgn[hc] = 1; hc++; }
                    else if (d == 3) { hpos[hc] = i; hsgn[hc] = -1; hc++; }
                    else if (d != 0) return -1;
                }
            }
            /* hints counted above; c positions+signs next (recovery is
             * proven by the verify roundtrip in tests, as in Python) */
            sig[pos++] = (unsigned char)(hc & 0xFF);
            sig[pos++] = (unsigned char)((hc >> 8) & 0xFF);
            for (hh = 0; hh < hc; hh++) {
                sig[pos++] = (unsigned char)(hpos[hh] & 0xFF);
                sig[pos++] = (unsigned char)((hpos[hh] >> 8) & 0xFF);
                sig[pos++] = (unsigned char)(hsgn[hh] == 1 ? 1 : 0);
            }
        }
        {
            /* c positions+signs */
            int nz = 0;
            for (i = 0; i < N; i++) if (cpoly[i]) nz++;
            sig[pos++] = (unsigned char)(nz & 0xFF);
            sig[pos++] = (unsigned char)((nz >> 8) & 0xFF);
            for (i = 0; i < N; i++) if (cpoly[i]) {
                sig[pos++] = (unsigned char)i;
                sig[pos++] = (unsigned char)(cpoly[i] == 1 ? 1 : 0);
            }
        }
        rmdq_pack(zlat, kN, 12, sig + pos);
        pos += (kN * 12) / 8;
        rmdq_pack(zmq, kN, 12, sig + pos);
        pos += (kN * 12) / 8;
        rmdq_pack(h, t, 12, sig + pos);
        pos += (t * 12 + 7) / 8;
        /* cscalar appended (1 byte) */
        sig[pos++] = (unsigned char)cscalar;
        *siglen_out = pos;
    }
    (void)pp;
    return 0;
}

int rmdq_sig_verify(int k, int t, int m, const unsigned char *pk,
                    const unsigned char *msg, int msglen,
                    const unsigned char *sig, int siglen) {
    static int A[KMAX * KMAX * 256], b[KMAX * 256];
    static int Ptri[16 * 16 * 3];
    static int zlat[KMAX * 256], zmq[KMAX * 256], h[16];
    static int w1[KMAX * 256], cpoly[256], cpoly2[256];
    static int Az[KMAX * 256], cb[KMAX * 256], w1rec[KMAX * 256];
    static int pz[16], py[16], off[16], len[16];
    static unsigned char seedA[16], seedP[16];
    static unsigned char mu2[32], cseed[32];
    static int hh_pos[KMAX * 256], hh_sgn[KMAX * 256];
    unsigned char pk_hash[32];
    unsigned char in[6 + KMAX * 256 + 32];
    rmdq_params pp;
    int i, kk, tau, kN = k * N, pos = 0, nh, nc, cscalar, ok = 1;
    if (k < 1 || k > KMAX || t < 1 || t > 16 || m < 1 || m > 16) return -1;
    if ((3 * t * m * 12) % 8) return -1;
    if (msglen < 0 || msglen > 4096 || siglen <= 0) return -1;
    tau = sig_tau(k);
    if (tau < 0) return -1;
    pp.n = N; pp.q = Q; pp.k = k;
    if (sig_parse_pk(pk, k, t, m, b, Ptri, seedA, seedP) != 0) return -1;
    expand_A(seedA, k, A);
    /* pk_hash (sig convention) + mu */
    memcpy(in, "sig-pk", 6);
    for (i = 0; i < kN; i++) in[6 + i] = (unsigned char)(b[i] & 0xFF);
    memcpy(in + 6 + kN, seedA, 16);
    memcpy(in + 6 + kN + 16, seedP, 16);
    rmdq_blake3_xof(pk_hash, 32, in, (unsigned long)(6 + kN + 32));
    {
        unsigned char m2[7 + 32 + 4096];
        memcpy(m2, "\x02sig-mu", 7);
        memcpy(m2 + 7, pk_hash, 32);
        memcpy(m2 + 39, msg, (size_t)msglen);
        rmdq_blake3_xof(mu2, 32, m2, (unsigned long)(39 + msglen));
    }
    /* parse wire with bounds */
    if (pos + kN > siglen) return -1;
    for (i = 0; i < kN; i++) {
        w1[i] = sig[pos++];
        if (w1[i] > 3) return -1;
    }
    if (pos + 2 > siglen) return -1;
    nh = sig[pos] | (sig[pos + 1] << 8);
    pos += 2;
    if (nh < 0 || nh > kN) return -1;
    if (pos + 3 * nh > siglen) return -1;
    {
        int prev = -1;
        for (i = 0; i < nh; i++) {
            int p = sig[pos] | (sig[pos + 1] << 8), sgn = sig[pos + 2];
            if (p <= prev || p < 0 || p >= kN || (sgn != 0 && sgn != 1)) return -1;
            prev = p;
            hh_pos[i] = p;
            hh_sgn[i] = sgn ? 1 : -1;
            pos += 3;
        }
    }
    if (pos + 2 > siglen) return -1;
    nc = sig[pos] | (sig[pos + 1] << 8);
    pos += 2;
    if (nc != tau) return -1;
    if (pos + 2 * nc > siglen) return -1;
    for (i = 0; i < N; i++) cpoly[i] = 0;
    {
        int seen[256] = {0};
        for (i = 0; i < nc; i++) {
            int p = sig[pos], sg = sig[pos + 1];
            if (p < 0 || p >= N || (sg != 0 && sg != 1) || seen[p]) return -1;
            seen[p] = 1;
            cpoly[p] = sg ? 1 : Q - 1;
            pos += 2;
        }
    }
    {
        int zbytes = (kN * 12) / 8, hbytes = (t * 12 + 7) / 8;
        if (pos + 2 * zbytes + hbytes + 1 != siglen) return -1;
        rmdq_unpack(sig + pos, kN, 12, zlat);
        pos += zbytes;
        rmdq_unpack(sig + pos, kN, 12, zmq);
        pos += zbytes;
        rmdq_unpack(sig + pos, t, 12, h);
        pos += hbytes;
        cscalar = sig[pos++];
        if (cscalar != 1 && cscalar != 2) return -1;
    }
    for (i = 0; i < t; i++) { off[i] = i * m  /* term offsets (eval multiplies by 3) */; len[i] = m; }
    /* lattice leg: w' then w1 recovery via hints (re-walk wire) */
    RMDQ_MATVEC_NTT(A, zlat, Az, &pp);
    for (kk = 0; kk < k; kk++) {
        RMDQ_NTT(cpoly, b + kk * N, cb + kk * N, N, Q);
    }
    for (i = 0; i < kN; i++) {
        int v = Az[i] - cb[i];
        if (v < 0) v += Q;
        Az[i] = v;
        w1rec[i] = v >> 10;
    }
    for (i = 0; i < nh; i++) {
        w1rec[hh_pos[i]] = (w1rec[hh_pos[i]] + hh_sgn[i]) % 4;
        if (w1rec[hh_pos[i]] < 0) w1rec[hh_pos[i]] += 4;
    }
    for (i = 0; i < kN; i++) if (w1rec[i] != w1[i]) ok = 0;
    if (!ok) return 0;
    /* MQ leg */
    rmdq_mq_eval(Ptri, off, len, t, zmq, kN, Q, pz);
    for (i = 0; i < t; i++) {
        int v = pz[i] - cscalar * h[i];
        v %= Q;
        if (v < 0) v += Q;
        py[i] = v;
    }
    /* challenge from (mu2, w1, py) */
    {
        static unsigned char ci[15 + 32 + KMAX * 256 + 16];
        int p2 = 0;
        memcpy(ci, "\x02sig-cpoly-hash", 15);
        p2 = 15;
        memcpy(ci + p2, mu2, 32);
        p2 += 32;
        for (i = 0; i < kN; i++) ci[p2++] = (unsigned char)(w1[i] & 0x03);
        for (i = 0; i < t; i++) ci[p2++] = (unsigned char)(py[i] & 0xFF);
        rmdq_blake3_xof(cseed, 32, ci, (unsigned long)p2);
    }
    if (sigprod_sample_challenge(cseed, tau, N, Q, cpoly2) != 0) return -1;
    for (i = 0; i < N; i++) if (cpoly2[i] != cpoly[i]) return 0;
    {
        const unsigned char pre[10] = {0x02, 's', 'i', 'g', '-', 'c', 's', 'c', 'a', 'l'};
        unsigned char ib[42], ob[2];
        int cs2;
        memcpy(ib, pre, 10);
        memcpy(ib + 10, cseed, 32);
        rmdq_blake3_xof(ob, 2, ib, 42);
        cs2 = (((int)ob[0] | ((int)ob[1] << 8)) % 2) + 1;
        if (cs2 != cscalar) return 0;
    }
    return 1;
}
