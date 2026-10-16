/* RMD-Q-SIG production verify cross-check (tests/kat_sigprod_{512,768,1024}.json).
 * K selectable at compile time: -DK=2/3/4 (default 2). Buffers for KMAX=4.
 * Checks: (1) A expansion + b = A*s+e, (2) mu recompute, (3) w' slack 8*tau,
 * (4) MQ identity P(z_mq) == py + c*h exact, (5) challenge re-derivation
 * (c_poly full compare + c_scalar), (6) c weight/domain.
 * Usage: ./sig_prod ../tests/kat_sigprod_512.json
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rmdq.h"
#include "ntt.h"
#include "fips202.h"

#define N 256
#define Q 3329
#ifndef K
#define K 2
#endif
#define KMAX 4
#define TMAX 16

#ifndef SIGPROD_NO_MAIN
static int extract_ints(const char *js, const char *key, int *out, int maxn) {
    char pat[64];
    const char *p;
    int n = 0;
    sprintf(pat, "\"%s\"", key);
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, '[');
    if (!p) return -1;
    p++;
    while (*p && *p != ']' && n < maxn) {
        while (*p==' '||*p=='\n'||*p=='\r'||*p=='\t'||*p==','||*p=='[') p++;
        if (*p == ']' || *p == 0) break;
        out[n++] = atoi(p);
        if (*p=='-') p++;
        while (*p>='0'&&*p<='9') p++;
    }
    return n;
}
static int extract_hex(const char *js, const char *key, unsigned char *out, int maxn) {
    char pat[64];
    const char *p, *q;
    int n = 0;
    sprintf(pat, "\"%s\"", key);
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    p = strchr(p, '"');
    if (!p) return -1;
    p++;
    q = strchr(p, '"');
    if (!q) return -1;
    while (p + 1 < q && n < maxn) {
        unsigned int v;
        char hb[3] = {p[0], p[1], 0};
        if (sscanf(hb, "%x", &v) != 1) break;
        out[n++] = (unsigned char)v;
        p += 2;
    }
    return n;
}
static int extract_int(const char *js, const char *key) {
    char pat[64];
    const char *p;
    sprintf(pat, "\"%s\"", key);
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    return atoi(p + 1);
}

#endif /* SIGPROD_NO_MAIN helpers+main guard */

/* sample_poly_challenge mirror of Python: tau distinct positions +/-1.
 * Byte-exact stream discipline: initial shake128(tag+seed, 64); on
 * exhaustion APPEND shake128(fullbuf + [npos, buflen&0xFF], 64).
 * Returns 0 ok, -1 on stream exhaustion (buffer cap). */
int sigprod_sample_challenge(const unsigned char *seed, int tau, int n, int q, int *c) {
    static unsigned char buf[4096];
    int buflen = 64, i = 0, npos = 0, kk;
    int used[256] = {0};
    {
        unsigned char tag[10] = {0x02,'s','i','g','-','c','p','o','l','y'};
        unsigned char ib[10 + 32];
        memcpy(ib, tag, 10);
        memcpy(ib + 10, seed, 32);
        rmdq_shake128(buf, 64, ib, 42);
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
                rmdq_shake128(ob, 64, scratch, (unsigned long)buflen + 2);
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

#ifndef SIGPROD_NO_MAIN
int main(int argc, char **argv) {
    FILE *f;
    long len;
    char *js;
    static int A[KMAX*KMAX*N], b[KMAX*N], s[KMAX*N], e[KMAX*N];
    static int w[KMAX*N], w1[KMAX*N], zlat[KMAX*N], zmq[KMAX*N], cb[KMAX*N], Az[KMAX*N];
    static int diff[KMAX*N], cpoly[N], cpoly2[N], hints[2*KMAX*N];
    static int triples[2048], eqoff[TMAX], eqlen[TMAX], py[TMAX], h[TMAX], pz[TMAX];
    static unsigned char seed_A[64], seed_P[64], mu[32], mu_exp[32], msg[256];
    static unsigned char pkhash[32], cseed[32];
    rmdq_params pp;
    int fails = 0, i, j, t, tau, cscalar, nmsg, nhints = 0, D = 10;

    if (argc != 2) { printf("usage: sig_prod kat.json\n"); return 2; }
    f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL open\n"); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); printf("FAIL seek\n"); return 1; }
    len = ftell(f);
    if (len <= 0 || len > (1 << 24)) { fclose(f); printf("FAIL size\n"); return 1; }
    fseek(f, 0, SEEK_SET);
    {
        size_t ulen = (size_t)len, got;
        js = (char *)malloc(ulen + 1);
        if (!js) { fclose(f); return 1; }
        got = fread(js, 1, ulen, f);
        fclose(f);
        if (got != ulen) { free(js); return 1; }
        js[got] = 0;
    }

    if (extract_hex(js, "seed_A_hex", seed_A, 64) != 16) { printf("FAIL seed_A\n"); return 1; }
    extract_hex(js, "seed_P_hex", seed_P, 64);
    if (extract_hex(js, "mu_hex", mu_exp, 32) != 32) { printf("FAIL mu\n"); return 1; }
    nmsg = extract_hex(js, "msg_hex", msg, 256);
    if (nmsg <= 0) { printf("FAIL msg\n"); return 1; }
    tau = extract_int(js, "tau");
    t = extract_int(js, "t");
    if (tau <= 0 || t <= 0 || t > TMAX) { printf("FAIL tau/t\n"); return 1; }
    if (extract_ints(js, "s_flat", s, K*N) != K*N ||
        extract_ints(js, "e_flat", e, K*N) != K*N ||
        extract_ints(js, "b_flat", b, K*N) != K*N ||
        extract_ints(js, "w_flat", w, K*N) != K*N ||
        extract_ints(js, "w1_flat", w1, K*N) != K*N ||
        extract_ints(js, "z_lat_flat", zlat, K*N) != K*N ||
        extract_ints(js, "z_mq_flat", zmq, K*N) != K*N ||
        extract_ints(js, "c_poly", cpoly, N) != N ||
        extract_ints(js, "py", py, t) != t ||
        extract_ints(js, "h", h, t) != t) {
        free(js);
        printf("FAIL parse\n");
        return 1;
    }
    {
        int nt = extract_ints(js, "P_triples", triples, 2048);
        if (nt <= 0 || extract_ints(js, "P_off", eqoff, TMAX) != t ||
            extract_ints(js, "P_len", eqlen, TMAX) != t) {
            free(js);
            printf("FAIL parse P\n");
            return 1;
        }
    }
    cscalar = extract_int(js, "c_scalar");
    nhints = extract_int(js, "nhints");
    D = extract_int(js, "D");
    if (D != 10) { printf("FAIL D (want 10)\n"); return 1; }
    if (nhints < 0 || nhints > K * N) { printf("FAIL nhints\n"); return 1; }
    if (nhints > 0 && extract_ints(js, "hints_flat", hints, 2 * nhints) != 2 * nhints) {
        free(js);
        printf("FAIL parse hints\n");
        return 1;
    }
    free(js);
    if (cscalar != 1 && cscalar != 2) { printf("FAIL c_scalar domain\n"); return 1; }
    {
        int nz = 0;
        for (i = 0; i < N; i++) {
            if (cpoly[i] != 0 && cpoly[i] != 1 && cpoly[i] != Q - 1) {
                printf("FAIL c_poly domain\n");
                return 1;
            }
            if (cpoly[i]) nz++;
        }
        if (nz != tau) { printf("FAIL c weight %d != %d\n", nz, tau); return 1; }
        printf("c weight/domain ok (tau=%d)\n", tau);
    }

    pp.n = N; pp.q = Q; pp.k = K;

    /* 1. expand A + b = A*s+e check */
    for (i = 0; i < K; i++) {
        for (j = 0; j < K; j++) {
            static const unsigned char tag[6] = {0x00,'k','e','m','-', 'a'};
            unsigned char in[24], out[1024];
            int x;
            memcpy(in, tag, 6);
            memcpy(in + 6, seed_A, 16);
            in[22] = (unsigned char)i; in[23] = (unsigned char)j;
            rmdq_shake128(out, 1024, in, 24);
            for (x = 0; x < N; x++) {
                unsigned int wv = (unsigned int)out[2*x] | ((unsigned int)out[2*x+1] << 8);
                A[(i*K+j)*N+x] = (int)(wv % Q);
            }
        }
    }
    RMDQ_MATVEC_NTT(A, s, Az, &pp);
    for (i = 0; i < K*N; i++) {
        int v = Az[i] + e[i];
        if (v >= Q) v -= Q;
        if (v != b[i]) { printf("FAIL b[%d]\n", i); fails++; break; }
    }
    if (!fails) printf("b = A*s+e ok\n");

    /* 2. mu recompute: H("sig-mu" + pk_hash + msg), pk_hash=H("sig-pk"+b+seeds) */
    {
        unsigned char in[38 + KMAX*N];
        unsigned char mi[7 + 32 + 256];
        int blen = 0;
        memcpy(in, "sig-pk", 6);
        for (i = 0; i < K*N; i++) in[6 + i] = (unsigned char)(b[i] & 0xFF);
        blen = 6 + K * N;
        memcpy(in + blen, seed_A, 16);
        memcpy(in + blen + 16, seed_P, 16);
        rmdq_shake256(pkhash, 32, in, (unsigned long)blen + 32);
        memcpy(mi, "\x02sig-mu", 7);
        memcpy(mi + 7, pkhash, 32);
        memcpy(mi + 39, msg, (size_t)nmsg);
        rmdq_shake256(mu, 32, mi, 39UL + (unsigned long)nmsg);
        if (memcmp(mu, mu_exp, 32) != 0) { printf("FAIL mu\n"); fails++; }
        else printf("mu ok\n");
    }

    /* 3. lattice leg: w' = A*z_lat - c*b.
     * (a) v2 regression: ||w'-w|| <= 8*tau against recorded full w.
     * (b) v3 protocol: w1rec = use_hints(hints, w') must equal w1. */
    RMDQ_MATVEC_NTT(A, zlat, Az, &pp);
    for (i = 0; i < K; i++) {
        RMDQ_NTT(cpoly, b + i * N, cb + i * N, N, Q);
    }
    for (i = 0; i < K*N; i++) {
        int v = Az[i] - cb[i];
        if (v < 0) v += Q;
        Az[i] = v;
    }
    {
        int worst = 0;
        for (i = 0; i < K; i++) {
            rmdq_poly_sub(Az + i * N, w + i * N, diff, N, Q);
            j = rmdq_norm_inf(diff, N, Q);
            if (j > worst) worst = j;
        }
        printf("max ||w'-w|| = %d vs slack %d\n", worst, 8 * tau);
        if (worst > 8 * tau) { printf("FAIL wprime slack\n"); fails++; }
        else printf("wprime slack ok\n");
    }
    /* hint canonicality: positions strictly increasing, in range, signs +-1 */
    {
        int prev = -1, hh;
        for (hh = 0; hh < nhints; hh++) {
            int pos = hints[2 * hh], sgn = hints[2 * hh + 1];
            if (pos <= prev || pos < 0 || pos >= K * N || (sgn != 1 && sgn != -1)) {
                printf("FAIL hints canonical at %d\n", hh);
                fails++;
                break;
            }
            prev = pos;
        }
        if (!fails) printf("hints canonical ok (%d hints)\n", nhints);
    }
    /* use_hints: w1rec[i] = high(w'[i]), stepped by hint signs */
    {
        int hh;
        for (i = 0; i < K * N; i++) {
            int v = Az[i] >> D;
            if (v < 0 || v > 3) { printf("FAIL w1 range\n"); fails++; break; }
            diff[i] = v; /* diff as scratch: w1rec flat */
        }
        for (hh = 0; hh < nhints && !fails; hh++) {
            int pos = hints[2 * hh], sgn = hints[2 * hh + 1];
            int v = (diff[pos] + sgn) % 4;
            if (v < 0) v += 4;
            diff[pos] = v;
        }
        for (i = 0; i < K * N && !fails; i++) if (diff[i] != w1[i]) {
            printf("FAIL w1 recovery at %d: got %d want %d\n", i, diff[i], w1[i]);
            fails++;
            break;
        }
        if (!fails) printf("w1 recovery ok\n");
    }

    /* 4. MQ leg: py' = P(z_mq) - c*h exact; must equal recorded py.
     * This equality proves the py-trim: the challenge below is derived
     * from py' (recomputed), never from the KAT value. */
    rmdq_mq_eval(triples, eqoff, eqlen, t, zmq, K * N, Q, pz);
    for (i = 0; i < t; i++) {
        int pyprime = pz[i] - cscalar * h[i];
        pyprime %= Q;
        if (pyprime < 0) pyprime += Q;
        if (pyprime != py[i]) { printf("FAIL MQ eq %d\n", i); fails++; break; }
        pz[i] = pyprime; /* reuse pz as py' for challenge derivation */
    }
    if (!fails) printf("MQ identity ok (py' == py)\n");

    /* 5. challenge re-derivation from (mu, w1rec, py') -- w1 from hints,
     * py' recomputed; KAT w/w1/py only cross-checked, never trusted */
    {
        unsigned char in[47 + KMAX*N + TMAX];
        int pos = 0;
        memcpy(in, "\x02sig-cpoly-hash", 15);
        pos = 15;
        memcpy(in + pos, mu, 32);
        pos += 32;
        for (i = 0; i < K*N; i++) in[pos++] = (unsigned char)(diff[i] & 0x03);
        for (i = 0; i < t; i++) in[pos++] = (unsigned char)(pz[i] & 0xFF);
        rmdq_shake256(cseed, 32, in, (unsigned long)pos);
    }
    if (sigprod_sample_challenge(cseed, tau, N, Q, cpoly2) != 0) {
        printf("FAIL challenge stream\n");
        fails++;
    } else {
        for (i = 0; i < N; i++) if (cpoly2[i] != cpoly[i]) {
            printf("FAIL challenge binding at %d\n", i);
            fails++;
            break;
        }
        if (!fails) printf("challenge binding ok\n");
    }
    {
        unsigned char pre[11] = {0x02,'s','i','g','-','c','s','c','a','l'};
        unsigned char ib[11 + 32], ob[2];
        memcpy(ib, pre, 10);
        memcpy(ib + 10, cseed, 32);
        rmdq_shake256(ob, 2, ib, 42);
        j = ((int)ob[0] | ((int)ob[1] << 8)) % 2 + 1;
        if (j != cscalar) { printf("FAIL c_scalar binding\n"); fails++; }
        else printf("c_scalar binding ok\n");
    }

    if (!fails) printf("C SIG-PROD CROSS-CHECK PASSED (K=%d)\n", K);
    return fails ? 1 : 0;
}
#endif /* SIGPROD_NO_MAIN */
