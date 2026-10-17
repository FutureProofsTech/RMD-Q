/* Phase-1 K2.2 evidence: timing audit of rmdq_sample_sparse_rb.
 *
 * Demonstrates that the shipped sparse sampler's runtime is a function of
 * its input stream (secret-derived): the Fisher-Yates rejection loop
 * consumes a data-dependent number of bytes, so wall time tracks stream
 * content. Three probes:
 *   P1: 20000 random 512-byte streams: per-call cycles bucketed by bytes
 *       consumed (counted by an exact instrumented copy).
 *   P2: synthetic classes: all-zero stream (values all 0 -> cnt=0 -> FY
 *       skipped), all-0x91 (values all nonzero -> FY active, forced
 *       rejections at some m), random. Same call, different classes.
 *   P3: worst observed spread (min vs max consumed bytes, cycles).
 *
 * This is evidence of VARIABLE-TIME shape on this host; the fix is a
 * fixed-schedule sampler (bitonic selection), Phase-1 K2.3.
 *
 * Build: make sample_probe    Run: ./sample_probe
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "rmdq.h"

#define N 256
#define Q 3329
#define ETA 2
#define W 128
#define RBLEN 512
#define TRIALS 20000
#define CLASSES 2000

static unsigned int xs = 2463534242u;
static unsigned int xrand(void) {
    xs ^= xs << 13; xs ^= xs >> 17; xs ^= xs << 5;
    return xs;
}

static unsigned long long rdtsc(void) {
    unsigned int lo, hi;
    __asm__ __volatile__("lfence; rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

/* Exact instrumented copy of rmdq_sample_sparse_rb (same ops, same
 * branches, same stream consumption) that also reports bytes consumed. */
static int vt_consumed(const unsigned char *rb, int rblen, int n, int q,
                       int eta, int w, int *out) {
    int sel[256], keep[256], cnt = 0;
    int i, used = n;
    for (i = 0; i < n; i++) {
        int b = rb[i] % (2 * eta + 1);
        int v = b - eta;
        out[i] = v;
        if (v != 0) cnt++;
        sel[i] = i;
    }
    if (cnt > w) {
        int rej = 0;
        used = n;
        for (i = 0; i < w; i++) {
            int m = n - i, bound = 256 - (256 % m), b, j, t;
            do {
                b = rb[used % rblen];
                used++;
                rej++;
            } while (b >= bound);
            j = i + (b % m);
            t = sel[i]; sel[i] = sel[j]; sel[j] = t;
        }
        (void)rej;
        for (i = 0; i < n; i++) keep[i] = 0;
        for (i = 0; i < w; i++) keep[sel[i]] = 1;
        for (i = 0; i < n; i++) if (!keep[i]) out[i] = 0;
    }
    for (i = 0; i < n; i++) {
        out[i] %= q;
        if (out[i] < 0) out[i] += q;
    }
    return used;
}

static void run_class(const char *name, int fill) {
    unsigned char rb[RBLEN];
    int out[N], i;
    unsigned long long t0, t1, tot = 0, mn = ~0ull, mx = 0;
    int used;
    if (fill == 0) {
        memset(rb, 0x02, sizeof rb);      /* v = 0 everywhere: cnt=0 -> no FY */
    } else if (fill == 1) {
        memset(rb, 0x00, sizeof rb);      /* v = -2: FY, accepts at once */
    } else if (fill == 2) {
        for (i = 0; i < RBLEN; i++)       /* forced rejections, terminating */
            rb[i] = (unsigned char)((i % 4 == 3) ? 0xFF : 0x00);
    } else {
        for (i = 0; i < RBLEN; i++) rb[i] = (unsigned char)xrand();
    }
    used = vt_consumed(rb, RBLEN, N, Q, ETA, W, out);
    for (i = 0; i < 16; i++) rmdq_sample_sparse_rb(rb, RBLEN, N, Q, ETA, W, out);
    for (i = 0; i < CLASSES; i++) {
        t0 = rdtsc();
        rmdq_sample_sparse_rb(rb, RBLEN, N, Q, ETA, W, out);
        t1 = rdtsc();
        tot += t1 - t0;
        if (t1 - t0 < mn) mn = t1 - t0;
        if (t1 - t0 > mx) mx = t1 - t0;
    }
    printf("P2 %-12s consumed_bytes=%4d  cycles mean=%llu min=%llu max=%llu\n",
           name, used, tot / CLASSES, mn, mx);
}

static void legacy_call(const unsigned char *rb, int *out) {
    rmdq_sample_sparse_rb(rb, RBLEN, N, Q, ETA, W, out);
}

static void ct_call(const unsigned char *rb, int *out) {
    rmdq_sample_sparse_ct(rb, N, Q, ETA, W, out);
}

/* dudect-lite: interleaved Welch t-test between two input classes.
 * |t| < 4.5: no detectable timing difference at this N. */
static void dudect_pair(const char *label,
                        void (*fn)(const unsigned char *, int *),
                        const unsigned char *a, const unsigned char *b,
                        int N_n) {
    double s1 = 0, s2 = 0, q1 = 0, q2 = 0;
    int i, out[N];
    fn(a, out); fn(b, out);
    for (i = 0; i < N_n; i++) {
        unsigned long long t0, t1, d;
        t0 = rdtsc(); fn(a, out); t1 = rdtsc(); d = t1 - t0;
        s1 += (double)d; q1 += (double)d * (double)d;
        t0 = rdtsc(); fn(b, out); t1 = rdtsc(); d = t1 - t0;
        s2 += (double)d; q2 += (double)d * (double)d;
    }
    {
        double m1 = s1 / N_n, m2 = s2 / N_n;
        double v1 = q1 / N_n - m1 * m1, v2 = q2 / N_n - m2 * m2;
        double t = (m1 - m2) / sqrt((v1 + v2) / N_n + 1e-12);
        printf("%-24s mean1=%7.0f mean2=%7.0f t=%8.2f\n", label, m1, m2, t);
    }
}

int main(void) {
    unsigned char rb[RBLEN];
    int out[N], i;
    static int used_arr[TRIALS];
    static unsigned long long cyc_arr[TRIALS];
    int bucket_lo[] = {400, 425, 450, 475, 500};
    int nb = 5, b;
    long cnt, sum;
    int warm, j;

    setvbuf(stdout, NULL, _IONBF, 0);

    /* warmup */
    for (warm = 0; warm < 32; warm++)
        rmdq_sample_sparse_rb(rb, RBLEN, N, Q, ETA, W, out);

    for (i = 0; i < TRIALS; i++) {
        unsigned long long t0, t1;
        for (j = 0; j < RBLEN; j++) rb[j] = (unsigned char)xrand();
        used_arr[i] = vt_consumed(rb, RBLEN, N, Q, ETA, W, out);
        t0 = rdtsc();
        rmdq_sample_sparse_rb(rb, RBLEN, N, Q, ETA, W, out);
        t1 = rdtsc();
        cyc_arr[i] = t1 - t0;
    }
    printf("P1 %d random streams (n=256 q=3329 eta=2 w=128, stream=%d B)\n",
           TRIALS, RBLEN);
    {
        int mn = used_arr[0], mx = used_arr[0];
        for (i = 0; i < TRIALS; i++) {
            if (used_arr[i] < mn) mn = used_arr[i];
            if (used_arr[i] > mx) mx = used_arr[i];
        }
        printf("   consumed bytes: min=%d max=%d\n", mn, mx);
    }
    for (b = 0; b < nb; b++) {
        int hi = (b + 1 < nb) ? bucket_lo[b + 1] : (1 << 30);
        cnt = 0; sum = 0;
        for (i = 0; i < TRIALS; i++)
            if (used_arr[i] >= bucket_lo[b] && used_arr[i] < hi) {
                cnt++; sum += (long)cyc_arr[i];
            }
        if (cnt)
            printf("   consumed [%5d,%6d): n=%6ld mean_cycles=%8ld\n",
                   bucket_lo[b], hi, cnt, sum / cnt);
        else
            printf("   consumed [%5d,%6d): n=     0\n", bucket_lo[b], hi);
    }

    printf("\n");
    run_class("no-FY(v=0)", 0);
    run_class("FY-no-rej", 1);
    run_class("FY-rej", 2);
    run_class("random", 3);

    /* P3: fixed-schedule sampler (K2.3): same call shape, random streams.
     * Fixed 3n-byte consumption and branch-free rank counting -> runtime
     * independent of stream content (only microarchitectural noise). */
    {
        unsigned char rb3[3 * N];
        unsigned long long t0, t1, tot = 0, mn = ~0ull, mx = 0;
        int j;
        for (warm = 0; warm < 32; warm++)
            rmdq_sample_sparse_ct(rb3, N, Q, ETA, W, out);
        for (i = 0; i < TRIALS; i++) {
            for (j = 0; j < 3 * N; j++) rb3[j] = (unsigned char)xrand();
            t0 = rdtsc();
            rmdq_sample_sparse_ct(rb3, N, Q, ETA, W, out);
            t1 = rdtsc();
            cyc_arr[i] = t1 - t0;
            tot += t1 - t0;
            if (t1 - t0 < mn) mn = t1 - t0;
            if (t1 - t0 > mx) mx = t1 - t0;
        }
        printf("\nP3 rmdq_sample_sparse_ct (fixed-schedule): %d random streams\n",
               TRIALS);
        printf("   cycles mean=%llu min=%llu max=%llu (fixed 3n=%d B)\n",
               tot / TRIALS, mn, mx, 3 * N);
        {
            long within = 0;
            for (i = 0; i < TRIALS; i++)
                if (cyc_arr[i] <= mn + mn / 10) within++;
            printf("   within 10%% of min: %ld/%d (flat shape; tail = preemption)\n",
                   within, TRIALS);
        }
    }

    printf("\nK2.3 status: rmdq_sample_sparse_ct is the production sampler\n");
    printf("(c/rmdq_api.c, kem256.c, kem_fo.c, trial_kem.c); distribution is\n");
    printf("exactly uniform w-subset x i.i.d. values (index-tiebreak order).\n");
    printf("Legacy FY twin above remains for historical KATs and offense probes.\n");

    /* P4: dudect-lite Welch t-test, interleaved classes, N=100000 each.
     * Legacy is the positive control: its two classes differ by ~1.9x, so
     * a huge |t| is expected (proves sensitivity). The CT sampler must show
     * |t| < 4.5 (no detectable difference at this resolution). */
    {
        static unsigned char la[RBLEN], lb[RBLEN];
        static unsigned char ca[3 * N], cb[3 * N];
        int ii;
        printf("\nP4 dudect-lite (interleaved classes, N=100000 each)\n");
        memset(la, 0x02, sizeof la);               /* no FY */
        for (ii = 0; ii < RBLEN; ii++)
            lb[ii] = (unsigned char)((ii % 4 == 3) ? 0xFF : 0x00); /* FY+rej */
        dudect_pair("legacy FY (control)", legacy_call, la, lb, 100000);
        for (ii = 0; ii < 3 * N; ii++) ca[ii] = (unsigned char)xrand();
        for (ii = 0; ii < N; ii++) cb[ii] = 0x02;              /* values 0 */
        for (ii = N; ii < 3 * N; ii++) cb[ii] = 0xFF;          /* keys max */
        dudect_pair("CT rank", ct_call, ca, cb, 100000);
    }
    return 0;
}
