/* [P0] C-side end-to-end signature forgery (companion to forge_sig.py).
 *
 * Builds a valid signature for an arbitrary message with PUBLIC data only
 * (pk = seedA || seedP || pack12(b) || pack12(P)), then runs the public
 * rmdq_sig_verify() on it. Same construction as attack/forge_sig.py:
 *
 *   1. choose w1 in {0..3}^(k*N) and MQ target T freely
 *   2. c = H(mu, w1, T) exactly as the verifier re-derives it
 *   3. h := (P(z_mq) - T) / c_scalar  for arbitrary z_mq
 *   4. solve A*z_lat = 1024*w1 + c*b over R_q (dense Gaussian elimination,
 *      no norm bound exists in the verifier)
 *   5. wire-encode (w1, no hints, c, z_lat, z_mq, h) and call verify
 *
 * Exit 0 = forgery accepted (break reproduced), 1 = rejected.
 * Build: gcc -O2 -std=c90 -I c attack/forge_sig_c.c c/rmdq.c c/ntt.c \
 *        c/blake3.c c/chacha20.c -o attack/forge_sig_c
 */
#include <stdio.h>
#include <string.h>
#include "../c/rmdq_api.c"

#define FORGE_KN (4 * 256)

static int mod_pow(int a, int e, int q) {
    long r = 1, b = a % q;
    while (e > 0) {
        if (e & 1) r = (r * b) % q;
        b = (b * b) % q;
        e >>= 1;
    }
    return (int)r;
}

static void det_stream(unsigned char *out, int len, const char *tag, int ctr) {
    unsigned char in[64];
    int tl = (int)strlen(tag);
    memcpy(in, tag, (size_t)tl);
    in[tl] = (unsigned char)(ctr & 0xFF);
    rmdq_prf_stream(out, (unsigned long)len, in, (unsigned long)(tl + 1));
}

int main(void) {
    int k = 2, t = 8, m = 12, w = 128, eta_e = 2;
    const unsigned char seedA[16] = "P256-A-00000000";
    const unsigned char seedP[16] = "P256-P-00000000";
    const unsigned char seedS[16] = "P256-S-00000000";
    const unsigned char msg[] = "RMD-Q P0 forgery target message";
    static unsigned char pk[8192], sk[8192], sig[8192];
    static int A[16 * 256], b[4 * 256], Ptri[16 * 16 * 3];
    static int w1[4 * 256], zmq[4 * 256], h[16], off[16], len[16];
    static int cpoly[256], pz[16], T[16], rhs[4 * 256], zlat[4 * 256];
    static int M[FORGE_KN * FORGE_KN];
    static unsigned char seedA2[16], seedP2[16], mu[32], pk_hash[32];
    static unsigned char cseed[32], bufr[2 * 4 * 256];
    static unsigned char in[6 + 4 * 256 + 32];
    int kN = k * N, tau, i, j, row, col, pos, siglen, inv, cscalar, ret;
    int msglen = (int)sizeof(msg) - 1;

    if (rmdq_sig_keygen(k, t, m, w, eta_e, seedA, seedP, seedS, pk, sk) != 0) {
        printf("keygen failed\n");
        return 2;
    }
    if (sig_parse_pk(pk, k, t, m, b, Ptri, seedA2, seedP2) != 0) {
        printf("pk parse failed\n");
        return 2;
    }
    expand_A(seedA2, k, A);

    /* pk_hash and mu exactly as rmdq_sig_verify computes them */
    memcpy(in, "sig-pk", 6);
    for (i = 0; i < kN; i++) in[6 + i] = (unsigned char)(b[i] & 0xFF);
    memcpy(in + 6 + kN, seedA2, 16);
    memcpy(in + 6 + kN + 16, seedP2, 16);
    rmdq_blake3_xof(pk_hash, 32, in, (unsigned long)(6 + kN + 32));
    {
        static unsigned char m2[7 + 32 + sizeof(msg)];
        memcpy(m2, "\x02sig-mu", 7);
        memcpy(m2 + 7, pk_hash, 32);
        memcpy(m2 + 39, msg, sizeof(msg) - 1);
        rmdq_blake3_xof(mu, 32, m2, (unsigned long)(39 + msglen));
    }

    /* 1. attacker-chosen w1, z_mq, T from a deterministic stream */
    det_stream(bufr, 2 * kN + 4 * t, "P0-forge-c", 7);
    for (i = 0; i < kN; i++) w1[i] = bufr[i] & 0x03;
    for (i = 0; i < kN; i++)
        zmq[i] = (((int)bufr[kN + 2 * i] | ((int)bufr[kN + 2 * i + 1] << 8)) % Q);
    for (i = 0; i < t; i++)
        T[i] = (((int)bufr[2 * kN + 2 * i] | ((int)bufr[2 * kN + 2 * i + 1] << 8)) % Q);

    tau = sig_tau(k);
    {
        static unsigned char ci[15 + 32 + 4 * 256 + 16];
        int p2 = 0;
        memcpy(ci, "\x02sig-cpoly-hash", 15);
        p2 = 15;
        memcpy(ci + p2, mu, 32);
        p2 += 32;
        for (i = 0; i < kN; i++) ci[p2++] = (unsigned char)w1[i];
        for (i = 0; i < t; i++) ci[p2++] = (unsigned char)(T[i] & 0xFF);
        rmdq_blake3_xof(cseed, 32, ci, (unsigned long)p2);
    }
    if (sigprod_sample_challenge(cseed, tau, N, Q, cpoly) != 0) {
        printf("challenge sampling failed\n");
        return 2;
    }
    {
        const unsigned char pre[10] = {0x02, 's', 'i', 'g', '-', 'c', 's', 'c', 'a', 'l'};
        unsigned char ib[42], ob[2];
        memcpy(ib, pre, 10);
        memcpy(ib + 10, cseed, 32);
        rmdq_blake3_xof(ob, 2, ib, 42);
        cscalar = (((int)ob[0] | ((int)ob[1] << 8)) % 2) + 1;
    }

    /* 3. h := (P(z_mq) - T) / c_scalar */
    for (i = 0; i < t; i++) { off[i] = i * m; len[i] = m; }
    rmdq_mq_eval(Ptri, off, len, t, zmq, kN, Q, pz);
    inv = mod_pow(cscalar, Q - 2, Q);
    for (i = 0; i < t; i++) {
        int v = (pz[i] - T[i]) % Q;
        if (v < 0) v += Q;
        h[i] = (int)(((long)v * inv) % Q);
    }

    /* 4. solve A*z_lat = 1024*w1 + c*b by dense Gaussian elimination */
    for (i = 0; i < k; i++) {
        static int tmp[256];
        RMDQ_NTT(cpoly, b + i * N, tmp, N, Q);
        for (j = 0; j < N; j++) {
            int v = (1024 * w1[i * N + j] + tmp[j]) % Q;
            rhs[i * N + j] = v;
        }
    }
    for (i = 0; i < k; i++)
        for (j = 0; j < N; j++)
            for (row = 0; row < k; row++)
                for (col = 0; col < N; col++) {
                    int src = ((j - col) % N + N) % N;
                    int c0 = (j >= col) ? 1 : -1;
                    int v = (c0 * A[(i * k + row) * N + src]) % Q;
                    if (v < 0) v += Q;
                    M[(i * N + j) * kN + (row * N + col)] = v;
                }
    for (i = 0; i < kN; i++) M[i * kN + i] = (M[i * kN + i] + 0) % Q;
    for (col = 0; col < kN; col++) {
        int piv = -1;
        for (row = col; row < kN; row++)
            if (M[row * kN + col] != 0) { piv = row; break; }
        if (piv < 0) { printf("singular system\n"); return 2; }
        if (piv != col) {
            for (j = 0; j < kN; j++) {
                int v = M[col * kN + j];
                M[col * kN + j] = M[piv * kN + j];
                M[piv * kN + j] = v;
            }
            {
                int v = rhs[col];
                rhs[col] = rhs[piv];
                rhs[piv] = v;
            }
        }
        inv = mod_pow(M[col * kN + col], Q - 2, Q);
        for (j = col; j < kN; j++)
            M[col * kN + j] = (int)(((long)M[col * kN + j] * inv) % Q);
        rhs[col] = (int)(((long)rhs[col] * inv) % Q);
        for (row = 0; row < kN; row++) {
            int f;
            if (row == col) continue;
            f = M[row * kN + col];
            if (f == 0) continue;
            for (j = col; j < kN; j++) {
                long v = M[row * kN + j] - (long)f * M[col * kN + j];
                v %= Q;
                if (v < 0) v += Q;
                M[row * kN + j] = (int)v;
            }
            {
                long v = rhs[row] - (long)f * rhs[col];
                v %= Q;
                if (v < 0) v += Q;
                rhs[row] = (int)v;
            }
        }
    }
    for (i = 0; i < kN; i++) zlat[i] = rhs[i];

    /* wire-encode exactly like rmdq_sig_sign (no hints) */
    pos = 0;
    for (i = 0; i < kN; i++) sig[pos++] = (unsigned char)w1[i];
    sig[pos++] = 0;
    sig[pos++] = 0;
    {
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
    sig[pos++] = (unsigned char)cscalar;
    siglen = pos;

    ret = rmdq_sig_verify(k, t, m, pk, msg, msglen, sig, siglen);
    printf("C-side forgery: verify -> %d (sig %d bytes, hints 0, no secret "
           "used)\n", ret, siglen);
    if (ret == 1) {
        printf("RESULT: FORGERY ACCEPTED -- C implementation broken as "
               "specified (P0 confirmed)\n");
        return 0;
    }
    printf("RESULT: forgery rejected -- C verify() holds\n");
    return 1;
}
