/* RMD-Q-SIG v4 verification timing-smoke driver (gate G4.4).
 *
 * Measures rmdq_sig4_verify on four crafted wire classes:
 *   A: the honest KAT signature            -> must accept
 *   B: A with c-tilde[0] flipped           -> full path, fails only the
 *      final aggregate challenge compare (the CT-shaped path)
 *   C: A with z_lat[0] pushed out of the  -> public-wire early reject
 *      response range
 *   D: A with the hint count destroyed     -> public-wire early reject
 *
 * Claim under test: A and B (both reaching every secret-independent
 * branch; everything in verify is public anyway) are separated only by
 * noise: |median(A) - median(B)| <= 10% of median(A). C/D may be fast
 * (public wire structure, documented). Sign is variable-time by design
 * (rejection sampling, like ML-DSA); its timing spread is printed for
 * the record, not asserted.
 *
 * Usage: ./sig4_timing ../tests/kat_sig4_512.json   (host tool, not CI:
 * runner jitter makes the 10% band meaningless there.)
 */
#define _POSIX_C_SOURCE 199309L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "sig4.h"

#define MAXWIRE 8192
#define MAXMSG 512
#define NITER 3000
#define NSIGN 300

static char *load_file(const char *path) {
    FILE *f = fopen(path, "rb");
    long sz;
    char *buf;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = (char *)malloc((size_t)sz + 1);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)sz, f) != (size_t)sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[sz] = 0;
    fclose(f);
    return buf;
}

static int extract_hex(const char *js, const char *key, unsigned char *out,
                       int maxn) {
    char pat[64];
    const char *p, *q;
    int n = 0;
    size_t kl = strlen(key);
    if (kl + 3 > sizeof pat) return -1;
    pat[0] = '"';
    memcpy(pat + 1, key, kl);
    pat[1 + kl] = '"';
    pat[2 + kl] = 0;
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
    size_t kl = strlen(key);
    if (kl + 3 > sizeof pat) return -1;
    pat[0] = '"';
    memcpy(pat + 1, key, kl);
    pat[1 + kl] = '"';
    pat[2 + kl] = 0;
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    return (int)strtol(p + 1, NULL, 10);
}

static long now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000000000L + ts.tv_nsec;
}

static int cmp_long(const void *a, const void *b) {
    long x = *(const long *)a, y = *(const long *)b;
    return x < y ? -1 : x > y;
}

static long median(long *v, int n) {
    qsort(v, (size_t)n, sizeof(long), cmp_long);
    return v[n / 2];
}

int main(int argc, char **argv) {
    const int K = 2, t = 8, m = 12;
    unsigned char pk[8192], sk[16384], msg[MAXMSG];
    unsigned char seedA[16], seedP[16], seedS[16];
    unsigned char wireA[MAXWIRE], wireB[MAXWIRE], wireC[MAXWIRE],
        wireD[MAXWIRE];
    char *js;
    int w, eta, pklen, sklen, nmsg, wlen;
    long *ta, *tb, *tc, *td, *ts;
    long ma, mb, mc, md;
    int i, r;

    if (argc != 2) {
        printf("usage: sig4_timing kat_sig4_*.json\n");
        return 2;
    }
    js = load_file(argv[1]);
    if (!js) { printf("FAIL: cannot read %s\n", argv[1]); return 2; }

    nmsg = extract_hex(js, "msg_hex", msg, MAXMSG);
    wlen = extract_hex(js, "sig_wire_hex", wireA, MAXWIRE);
    w = extract_int(js, "w");
    eta = extract_int(js, "eta_e");
    if (extract_hex(js, "seed_A_hex", seedA, 16) != 16 ||
        extract_hex(js, "seed_P_hex", seedP, 16) != 16 ||
        extract_hex(js, "seed_S_hex", seedS, 16) != 16) {
        printf("FAIL: seed fields missing\n");
        return 2;
    }
    free(js);
    if (nmsg < 0 || wlen < 0 || w < 0 || eta < 0) {
        printf("FAIL: KAT fields missing\n");
        return 2;
    }

    pklen = rmdq_sig4_pklen(K, t, m);
    sklen = rmdq_sig4_sklen(K, t, m);
    if (pklen > (int)sizeof pk || sklen > (int)sizeof sk) return 2;
    if (rmdq_sig4_keygen(K, t, m, w, eta, seedA, seedP, seedS, pk, sk) != 0) {
        printf("FAIL: keygen failed\n");
        return 1;
    }

    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireA, wlen) != 1) {
        printf("FAIL: honest KAT signature does not verify\n");
        return 1;
    }

    memcpy(wireB, wireA, (size_t)wlen);
    wireB[0] ^= 0x01; /* different c-tilde: same code path to the end */

    memcpy(wireC, wireA, (size_t)wlen);
    /* z_lat[0] wire bytes: offset 32 + 3t; u0 = 2^18 - 1 -> cent 131071
     * (= gamma1 - 1 > gamma1 - beta_lat) stays inside the 18-bit field
     * but exceeds the response bound. */
    {
        int off = 32 + 3 * t;
        wireC[off] = 0xFF;
        wireC[off + 1] = 0xFF;
        wireC[off + 2] = (unsigned char)((wireC[off + 2] & 0xFC) | 0x03);
    }

    memcpy(wireD, wireA, (size_t)wlen);
    {
        int nh_off = 32 + 3 * t + 2 * (K * 576);
        wireD[nh_off] = 0xFF;
        wireD[nh_off + 1] = 0xFF;
    }

    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireB, wlen) != 0 ||
        rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireC, wlen) != 0 ||
        rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireD, wlen) != 0) {
        printf("FAIL: crafted wires should be rejected\n");
        return 1;
    }

    ta = (long *)malloc(sizeof(long) * NITER);
    tb = (long *)malloc(sizeof(long) * NITER);
    tc = (long *)malloc(sizeof(long) * NITER);
    td = (long *)malloc(sizeof(long) * NITER);
    ts = (long *)malloc(sizeof(long) * NSIGN);
    if (!ta || !tb || !tc || !td || !ts) return 2;

    for (i = 0; i < 200; i++)
        r = rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireA, wlen);
    for (i = 0; i < NITER; i++) {
        long s = now_ns();
        r = rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireA, wlen);
        ta[i] = now_ns() - s;
        s = now_ns();
        r = rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireB, wlen);
        tb[i] = now_ns() - s;
        s = now_ns();
        r = rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireC, wlen);
        tc[i] = now_ns() - s;
        s = now_ns();
        r = rmdq_sig4_verify(K, t, m, pk, msg, nmsg, wireD, wlen);
        td[i] = now_ns() - s;
    }
    (void)r;
    ma = median(ta, NITER);
    mb = median(tb, NITER);
    mc = median(tc, NITER);
    md = median(td, NITER);

    printf("class A (honest accept)        median %8ld ns\n", ma);
    printf("class B (c~ flip, late fail)   median %8ld ns  (A vs B: %+ld ns, %.2f%%)\n",
           mb, mb - ma, 100.0 * (double)(mb - ma) / (double)ma);
    printf("class C (z_lat range, early)   median %8ld ns\n", mc);
    printf("class D (hint count, early)    median %8ld ns\n", md);

    for (i = 0; i < NSIGN; i++) {
        unsigned char out[MAXWIRE];
        int olen = 0;
        long s = now_ns();
        r = rmdq_sig4_sign(K, t, m, sk, msg, nmsg, NULL, out, &olen);
        ts[i] = now_ns() - s;
        if (r != 0) { printf("FAIL: sign error\n"); return 1; }
    }
    qsort(ts, (size_t)NSIGN, sizeof(long), cmp_long);
    printf("sign (variable-time by design) min %ld ns  med %ld ns  max %ld ns\n",
           ts[0], ts[NSIGN / 2], ts[NSIGN - 1]);
    printf("                     p95 %ld ns  p99 %ld ns\n",
           ts[(int)(NSIGN * 0.95)], ts[(int)(NSIGN * 0.99)]);

    if (labs(mb - ma) > ma / 10) {
        printf("TIMING-SMOKE FAIL: A vs B medians differ by more than 10%%\n");
        return 1;
    }
    printf("TIMING-SMOKE PASS: A vs B within noise; C/D are public early rejects\n");
    return 0;
}
