/* Phase-1 K12 evidence: API-level constant-time probe (dudect-lite).
 *
 * Complements the existing evidence chain: sample_probe.c audits the
 * sampler, ntt_probe.c the transform; this file audits the frozen public
 * API (c/rmdq_api.c + core) at k=2, sparse, comp=1 -- the wiring the KATs
 * and deployments use. Three interleaved Welch t-tests, each with two
 * secret-dependent classes:
 *   keygen : seedS all-0x00 vs all-0xFF (other seeds fixed)
 *   encaps : message m all-0x00 vs all-0xFF
 *   decaps : valid ct vs same ct with ct[0] ^= 1 (implicit reject path)
 *
 * Interpretation (same discipline as docs/results/constant-time.md):
 * this is a tripwire, not a proof. A pass means "no timing signal visible
 * from the API at this sample size"; it does not upgrade any proof claim.
 * The audited code paths remain covered by ct-test, the formal core
 * (docs/results/formal-core.md) and the sampler evidence.
 *
 * Build: make api_ct      Run: ./api_ct [N]     (default N=20000/class)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "rmdq_api.h"

#define K 2
#define W 128
#define ETA_E 2
#define COMP 1
#define NBUF 2048

/* Gross-leakage tripwire: |t| above this fails the run (smoke level).
 * dudect practice treats |t| > 10 as suspicious; 50 leaves headroom for
 * loaded CI hosts while still catching order-of-magnitude shapes. */
#define T_MAX 50.0

static unsigned long long rdtsc(void) {
    unsigned int lo, hi;
    __asm__ __volatile__("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

static unsigned char pk[NBUF], sk[NBUF], ct[NBUF], ctbad[NBUF];
static unsigned char cts[NBUF], Kout[32];
static unsigned char seedA[16], seedP[16], seedS0[16], seedS1[16];
static unsigned char m0[32], m1[32];
static unsigned char pks[NBUF], sks[NBUF];

static void probe_keygen(int cls) {
    (void)rmdq_kem_keygen(K, 0, W, ETA_E, seedA, seedP,
                          cls ? seedS1 : seedS0, pks, sks);
}

static void probe_encaps(int cls) {
    (void)rmdq_kem_encaps(K, 0, W, ETA_E, COMP, pk,
                          cls ? m1 : m0, cts, Kout);
}

static void probe_decaps(int cls) {
    (void)rmdq_kem_decaps(K, 0, W, ETA_E, COMP, sk,
                          cls ? ctbad : ct, Kout);
}

typedef void (*probe_fn)(int cls);

static int gross;

static void dudect_pair(const char *label, probe_fn fn, int n) {
    double s1 = 0, s2 = 0, q1 = 0, q2 = 0;
    double m1, m2, v1, v2, t;
    int i;
    fn(0); fn(1);
    for (i = 0; i < n; i++) {
        unsigned long long t0, t1, d;
        t0 = rdtsc(); fn(0); t1 = rdtsc(); d = t1 - t0;
        s1 += (double)d; q1 += (double)d * (double)d;
        t0 = rdtsc(); fn(1); t1 = rdtsc(); d = t1 - t0;
        s2 += (double)d; q2 += (double)d * (double)d;
    }
    m1 = s1 / n; m2 = s2 / n;
    v1 = q1 / n - m1 * m1;
    v2 = q2 / n - m2 * m2;
    t = (m1 - m2) / sqrt((v1 + v2) / n + 1e-12);
    printf("%-14s mean1=%9.0f mean2=%9.0f t=%9.2f\n", label, m1, m2, t);
    if (fabs(t) > T_MAX) gross = 1;
}

int main(int argc, char **argv) {
    int n = 20000;
    int i;

    if (argc > 2) { printf("usage: api_ct [N]\n"); return 2; }
    if (argc == 2) {
        n = atoi(argv[1]);
        if (n < 100) { printf("FAIL n\n"); return 2; }
    }

    for (i = 0; i < 16; i++) {
        seedA[i] = (unsigned char)(0x10 + i);
        seedP[i] = (unsigned char)(0x20 + i);
        seedS0[i] = 0x00;
        seedS1[i] = 0xFF;
    }
    for (i = 0; i < 32; i++) { m0[i] = 0x00; m1[i] = 0xFF; }

    if (rmdq_kem_keygen(K, 0, W, ETA_E, seedA, seedP, seedS0, pk, sk) != 0) {
        printf("FAIL keygen setup\n");
        return 1;
    }
    if (rmdq_kem_encaps(K, 0, W, ETA_E, COMP, pk, m0, ct, Kout) != 0) {
        printf("FAIL encaps setup\n");
        return 1;
    }
    memcpy(ctbad, ct, (size_t)rmdq_kem_ctlen_mode(K, COMP));
    ctbad[0] ^= 1;

    printf("api_ct: k=%d sparse w=%d eta_e=%d comp=%d N=%d/class\n",
           K, W, ETA_E, COMP, n);
    dudect_pair("keygen seeds", probe_keygen, n);
    dudect_pair("encaps msg", probe_encaps, n);
    dudect_pair("decaps ct", probe_decaps, n);

    if (gross) {
        printf("API-CT SMOKE FAIL (|t| > %.0f on some probe)\n", T_MAX);
        return 1;
    }
    printf("API-CT SMOKE OK (all |t| <= %.0f; tripwire, not a proof)\n",
           T_MAX);
    return 0;
}
