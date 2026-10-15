/* Timing harness: cycle counts of poly_mul_ct on two secret classes.
 * Compares sparse-secret vs dense-secret timing distributions (Welch t-test
 * done in analysis script). Uses x86 rdtsc; pin with taskset for stability.
 * Build: gcc -O2 -o /tmp/timing timing_welch.c ../c/rmdq.c ../c/ntt.c
 * NOTE: measures host x86 only; M4 cycle behavior differs (documented).
 */
#include <stdio.h>
#include <stdint.h>
#include <x86intrin.h>
#include "rmdq.h"
#include "ntt.h"

static unsigned long long seed = 0x12345;
static unsigned rnd(void) {
    seed = seed * 1103515245u + 12345u;
    return (seed >> 8) & 0xFFFFu;
}

int main(int argc, char **argv) {
    int cls = (argc > 1) ? atoi(argv[1]) : 0;
    int iters = (argc > 2) ? atoi(argv[2]) : 20000;
    static int a[256], b[256], o[256];
    int i, r;
    for (i = 0; i < 256; i++) {
        a[i] = (int)(rnd() % 3329);
        if (cls == 0 && (i % 4)) b[i] = 0;          /* sparse class */
        else b[i] = (int)(rnd() % 3329);            /* dense class */
    }
    for (r = 0; r < 2000; r++) rmdq_poly_mul_ct(a, b, o, 256, 3329); /* warmup */
    for (r = 0; r < iters; r++) {
        for (i = 0; i < 256; i++) {
            a[i] = (int)(rnd() % 3329);
            if (cls == 0 && (i % 4)) b[i] = 0;
            else b[i] = (int)(rnd() % 3329);
        }
        {
            unsigned long long t0 = __rdtsc();
            rmdq_poly_mul_ct(a, b, o, 256, 3329);
            unsigned long long t1 = __rdtsc();
            printf("%llu\n", t1 - t0);
        }
    }
    /* checksum against dead-code elimination */
    {
        long s = 0;
        for (i = 0; i < 256; i++) s += o[i];
        fprintf(stderr, "sum=%ld\n", s);
    }
    return 0;
}
