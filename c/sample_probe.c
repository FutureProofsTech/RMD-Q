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

    printf("\nFix direction (K2.3): replace FY on a secret stream with a\n");
    printf("fixed-schedule selection (bitonic sort of (key16,value) pairs,\n");
    printf("keep first w) -- no branches, no secret-indexed accesses, with\n");
    printf("a quantified per-draw fallback bound.\n");
    return 0;
}
