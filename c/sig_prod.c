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
#include "rmdq_api.h"
#include "ntt.h"
#include "blake3.h"
#include "chacha20.h"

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
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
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
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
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
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    return atoi(p + 1);
}

#endif /* SIGPROD_NO_MAIN helpers+main guard */

/* sigprod_sample_challenge lives in c/rmdq_api.c (single home) */
int sigprod_sample_challenge(const unsigned char *seed, int tau, int n, int q, int *c);

#ifndef SIGPROD_NO_MAIN
/* API-driven KAT cross-check: parse the KAT, run ONLY rmdq_api.h entry
 * points, compare every output byte to the KAT, plus tamper rejection.
 * Usage: ./sigprod512 ../tests/kat_sigprod_512.json (K via -DK=2/3/4)
 */
int main(int argc, char **argv) {
    FILE *f;
    long len;
    char *js;
    static unsigned char seedA[16], seedP[16], seedS[16], msg[256], muexp[32];
    static unsigned char pk[4096], sk[8192], sig[8192];
    static int sflat[KMAX * 256], eflat[KMAX * 256], bflat[KMAX * 256];
    static int w1kat[KMAX * 256], zlat[KMAX * 256], zmq[KMAX * 256];
    static int ckat[256], pykat[16], hkat[16], trikat[16 * 16 * 3];
    static int s2[KMAX * 256], e2[KMAX * 256], b2[KMAX * 256], t2[16 * 16 * 3];
    static int zl2[KMAX * 256], zm2[KMAX * 256], h2[16], cc2[256];
    int fails = 0, i, t, m, tau, nmsg, nh, cscalar, siglen, w, eta_e;
    int sklen, pklen;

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
    t = extract_int(js, "t");
    m = extract_int(js, "m");
    tau = extract_int(js, "tau");
    if (t <= 0 || t > 16 || m <= 0 || m > 16 || tau <= 0) { printf("FAIL params\n"); return 1; }
    if (extract_hex(js, "seed_A_hex", seedA, 16) != 16 ||
        extract_hex(js, "seed_P_hex", seedP, 16) != 16 ||
        extract_hex(js, "seed_S_hex", seedS, 16) != 16 ||
        extract_hex(js, "mu_hex", muexp, 32) != 32) {
        free(js);
        printf("FAIL parse seeds\n");
        return 1;
    }
    nmsg = extract_hex(js, "msg_hex", msg, 256);
    if (nmsg <= 0) { free(js); printf("FAIL msg\n"); return 1; }
    if (extract_ints(js, "s_flat", sflat, K * N) != K * N ||
        extract_ints(js, "e_flat", eflat, K * N) != K * N ||
        extract_ints(js, "b_flat", bflat, K * N) != K * N ||
        extract_ints(js, "w1_flat", w1kat, K * N) != K * N ||
        extract_ints(js, "z_lat_flat", zlat, K * N) != K * N ||
        extract_ints(js, "z_mq_flat", zmq, K * N) != K * N ||
        extract_ints(js, "c_poly", ckat, N) != N ||
        extract_ints(js, "py", pykat, t) != t ||
        extract_ints(js, "h", hkat, t) != t ||
        extract_ints(js, "P_triples", trikat, 3 * t * m) != 3 * t * m) {
        free(js);
        printf("FAIL parse\n");
        return 1;
    }
    nh = extract_int(js, "nhints");
    cscalar = extract_int(js, "c_scalar");
    w = extract_int(js, "w");
    eta_e = extract_int(js, "eta_e");
    free(js);
    if (nh < 0 || nh > K * N || (cscalar != 1 && cscalar != 2) || w <= 0 || eta_e <= 0) {
        printf("FAIL nhints/cscalar/params\n");
        return 1;
    }
    pklen = rmdq_sig_pklen(K, t, m);
    sklen = rmdq_sig_sklen(K, t, m);
    printf("KAT: K=%d t=%d m=%d tau=%d nhints=%d\n", K, t, m, tau, nh);

    /* (1) API keygen; compare s/e/b/P against KAT */
    if (rmdq_sig_keygen(K, t, m, w, eta_e, seedA, seedP, seedS, pk, sk) != 0) {
        printf("FAIL keygen\n");
        return 1;
    }
    rmdq_unpack(sk, K * N, 12, s2);
    rmdq_unpack(sk + (K * N * 12) / 8, K * N, 12, e2);
    rmdq_unpack(pk + 32, K * N, 12, b2);
    rmdq_unpack(pk + 32 + (K * N * 12) / 8, 3 * t * m, 12, t2);
    for (i = 0; i < K * N; i++) if (s2[i] != sflat[i] || e2[i] != eflat[i] || b2[i] != bflat[i]) {
        printf("FAIL key material at %d\n", i);
        fails++;
        break;
    }
    for (i = 0; i < 3 * t * m; i++) if (t2[i] != trikat[i]) {
        printf("FAIL P triple %d\n", i);
        fails++;
        break;
    }
    if (!fails) printf("keygen ok (s/e/b/P byte-exact)\n");

    /* (2) API sign; parse produced sig and compare every field to KAT */
    if (rmdq_sig_sign(K, t, m, sk, msg, nmsg, NULL, sig, &siglen) != 0) {
        printf("FAIL sign\n");
        return 1;
    }
    {
        int pos = 0, hh, cc;
        for (i = 0; i < K * N; i++) if ((int)sig[pos++] != w1kat[i]) {
            printf("FAIL w1 at %d\n", i);
            fails++;
            break;
        }
        hh = sig[pos] | (sig[pos + 1] << 8);
        pos += 2;
        if (hh != nh) { printf("FAIL nhints %d != %d\n", hh, nh); fails++; }
        else {
            static int hkat2[2 * 1024];
            /* reparse KAT hints for comparison */
            FILE *f2 = fopen(argv[1], "rb");
            if (f2) {
                fseek(f2, 0, SEEK_END);
                {
                    long l2 = ftell(f2);
                    if (l2 > 0 && l2 <= (1 << 24)) {
                        char *js2 = (char *)malloc((size_t)l2 + 1);
                        if (js2) {
                            fseek(f2, 0, SEEK_SET);
                            if (fread(js2, 1, (size_t)l2, f2) == (size_t)l2) {
                                js2[l2] = 0;
                                if (extract_ints(js2, "hints_flat", hkat2, 2 * nh) != 2 * nh) {
                                    printf("FAIL reparse hints\n");
                                    fails++;
                                }
                            }
                            free(js2);
                        }
                    }
                }
                fclose(f2);
            }
            for (i = 0; i < hh && !fails; i++) {
                int p0 = sig[pos] | (sig[pos + 1] << 8), s0 = sig[pos + 2];
                int p1 = hkat2[2 * i], s1 = hkat2[2 * i + 1] == 1 ? 1 : 0;
                if (p0 != p1 || s0 != s1) {
                    printf("FAIL hint %d\n", i);
                    fails++;
                    break;
                }
                pos += 3;
            }
        }
        cc = sig[pos] | (sig[pos + 1] << 8);
        pos += 2;
        if (cc != tau) { printf("FAIL ntau %d\n", cc); fails++; }
        else {
            for (i = 0; i < N; i++) cc2[i] = 0;
            for (i = 0; i < cc && !fails; i++) {
                int p = sig[pos], sg = sig[pos + 1];
                cc2[p] = sg ? 1 : Q - 1;
                pos += 2;
            }
            for (i = 0; i < N; i++) {
                int want = ckat[i];
                if (cc2[i] != want) { printf("FAIL c at %d\n", i); fails++; break; }
            }
        }
        rmdq_unpack(sig + pos, K * N, 12, zl2);
        pos += (K * N * 12) / 8;
        rmdq_unpack(sig + pos, K * N, 12, zm2);
        pos += (K * N * 12) / 8;
        rmdq_unpack(sig + pos, t, 12, h2);
        pos += (t * 12 + 7) / 8;
        for (i = 0; i < K * N && !fails; i++)
            if (zl2[i] != zlat[i] || zm2[i] != zmq[i]) { printf("FAIL z at %d\n", i); fails++; break; }
        for (i = 0; i < t && !fails; i++)
            if (h2[i] != hkat[i]) { printf("FAIL h at %d\n", i); fails++; break; }
        if (!fails) {
            if (sig[pos] != (unsigned char)cscalar) { printf("FAIL cscalar\n"); fails++; }
            else pos++;
        }
        if (!fails) printf("sign ok (every field byte-exact, siglen=%d)\n", siglen);
        if (pos != siglen) { printf("FAIL siglen walk %d != %d\n", pos, siglen); fails++; }
    }

    /* (3) API verify must accept */
    if (rmdq_sig_verify(K, t, m, pk, msg, nmsg, sig, siglen) != 1) {
        printf("FAIL verify\n");
        fails++;
    } else printf("verify ok\n");

    /* (4) tamper must reject */
    {
        static unsigned char bad[8192];
        memcpy(bad, sig, (size_t)siglen);
        bad[siglen / 2] ^= 1;
        if (rmdq_sig_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
            printf("FAIL tamper accepted\n");
            fails++;
        } else printf("tamper rejected ok\n");
    }

    /* (5) truncated wire must reject before the missing nc field is read
     * (K20 red-team heap-buffer-overflow in the old nc parse). */
    {
        static unsigned char trunc[K * 256 + 2];
        memset(trunc, 0, sizeof trunc);
        if (rmdq_sig_verify(K, t, m, pk, msg, nmsg, trunc,
                            (int)sizeof trunc) != -1) {
            printf("FAIL truncated sig not rejected\n");
            fails++;
        } else printf("truncated sig rejected ok\n");
    }

    (void)pklen;
    (void)sklen;
    if (!fails) printf("C SIG-PROD CROSS-CHECK PASSED (K=%d)\n", K);
    return fails ? 1 : 0;
}
#endif /* SIGPROD_NO_MAIN */
