/* API-level timing probe for the v5 verifier (dudect-lite).
 *
 * Two classes are measured:
 *   late  : valid signature vs the same signature with c_tilde flipped.
 *           Both pass the z range check and execute the full verify path;
 *           the gate is the paired t on this comparison.
 *   early : valid signature vs a z out-of-range wire.  The early reject is
 *           intentional (range-check-first), so the timing difference is
 *           printed but not gated.
 *
 * This is a software tripwire, not a proof and not a hardware side-channel
 * claim.  It complements ct-test, declass-test, and the CBMC serializer
 * harnesses.
 *
 * Build: make api_ct_sig5      Run: ./api_ct_sig5 [N]  (default 20000/class)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "sig5.h"

#define K 2
#define W 128
#define ETA_E 2
#define MSGLEN 8
#define T_MAX 50.0

static unsigned long long rdtsc(void) {
    unsigned int lo, hi;
    __asm__ __volatile__("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

static unsigned char pk[8192], sk[16384];
static unsigned char sig[8192], sig_late[8192], sig_early[8192];
static unsigned char msg[MSGLEN];
static int siglen;

static void probe_late(int cls) {
    (void)rmdq_sig5_verify(K, pk, msg, MSGLEN,
                           cls ? sig_late : sig, siglen);
}

static void probe_early(int cls) {
    (void)rmdq_sig5_verify(K, pk, msg, MSGLEN,
                           cls ? sig_early : sig, siglen);
}

static int gross;

static double dudect_pair(const char *label, void (*fn)(int), int n, int gate) {
    double s1 = 0, s2 = 0, q1 = 0, q2 = 0;
    double pd = 0, pq = 0;
    double sd = 0, sq = 0;
    double wt[4] = {0, 0, 0, 0};
    double m1, m2, v1, v2, tu, md, vd, td, wm, wv;
    int w = n / 4 > 0 ? n / 4 : 1;
    int cnt = 0, wi = 0, i;

    fn(0); fn(1);
    for (i = 0; i < n; i++) {
        unsigned long long t0, t1, d;
        double a, b, dd;
        t0 = rdtsc(); fn(0); t1 = rdtsc(); d = t1 - t0;
        a = (double)d;
        s1 += a; q1 += a * a;
        t0 = rdtsc(); fn(1); t1 = rdtsc(); d = t1 - t0;
        b = (double)d;
        s2 += b; q2 += b * b;
        dd = a - b;
        pd += dd; pq += dd * dd;
        sd += dd; sq += dd * dd; cnt++;
        if ((cnt == w && wi < 3) || i == n - 1) {
            wm = sd / cnt;
            wv = sq / cnt - wm * wm;
            wt[wi] = wm / sqrt((wv > 0 ? wv : 0) / cnt + 1e-12);
            wi++; sd = 0; sq = 0; cnt = 0;
        }
    }
    m1 = s1 / n; m2 = s2 / n;
    v1 = q1 / n - m1 * m1;
    v2 = q2 / n - m2 * m2;
    tu = (m1 - m2) / sqrt((v1 + v2) / n + 1e-12);
    md = pd / n;
    vd = pq / n - md * md;
    td = md / sqrt((vd > 0 ? vd : 0) / n + 1e-12);
    printf("%-14s mean1=%9.0f mean2=%9.0f t=%8.2f paired=%8.2f win:",
           label, m1, m2, tu, td);
    for (i = 0; i < 4; i++) printf(" %7.1f", wt[i]);
    printf("\n");
    if (gate && fabs(td) > T_MAX) gross = 1;
    return td;
}

int main(int argc, char **argv) {
    int n = 20000;
    int i;

    if (argc > 2) { printf("usage: api_ct_sig5 [N]\n"); return 2; }
    if (argc == 2) {
        n = atoi(argv[1]);
        if (n < 100) { printf("FAIL n\n"); return 2; }
    }
    {
        static unsigned char seedA[16], seedS[16];
        for (i = 0; i < 16; i++) {
            seedA[i] = (unsigned char)(0x30 + i);
            seedS[i] = (unsigned char)(0x60 + i);
        }
        for (i = 0; i < MSGLEN; i++) msg[i] = (unsigned char)(0xA0 + i);
        if (rmdq_sig5_keygen(K, W, ETA_E, seedA, seedS, pk, sk) != 0) {
            printf("FAIL keygen setup\n"); return 1;
        }
    }
    if (rmdq_sig5_sign(K, sk, msg, MSGLEN, NULL, sig, &siglen) != 0) {
        printf("FAIL sign setup\n"); return 1;
    }
    memcpy(sig_late, sig, (size_t)siglen);
    sig_late[0] ^= 1; /* c_tilde flip: late challenge-binding failure */
    memcpy(sig_early, sig, (size_t)siglen);
    /* First packed z coefficient -> u = 0, centered -gamma1 (out of range). */
    sig_early[32] = 0;
    sig_early[33] = 0;
    sig_early[34] &= (unsigned char)~0x03;

    printf("api_ct_sig5: k=%d w=%d eta_e=%d siglen=%d N=%d/class\n",
           K, W, ETA_E, siglen, n);
    dudect_pair("verify late", probe_late, n, 1);
    dudect_pair("verify early", probe_early, n, 0);

    if (gross) {
        printf("SIG5-CT SMOKE FAIL (|paired t| > %.0f on late-fail)\n", T_MAX);
        return 1;
    }
    printf("SIG5-CT SMOKE OK (late-fail |paired t| <= %.0f; tripwire, not a proof)\n",
           T_MAX);
    return 0;
}
