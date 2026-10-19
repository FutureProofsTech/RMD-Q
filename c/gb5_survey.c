/* G-B5 survey (K16.5): non-invertibility rate of challenge differences
 * for v5 extraction. a = c - c' for independent tau-sparse +-1 challenges
 * over R_q, q = 8380417 = 512*16368+1 (X^256+1 fully splits): a is
 * non-invertible iff some forward-NTT slot of a is 0. Prints the joint
 * rate and the slot-0 (single-root) rate.
 * Usage: ./gb5_survey [tau] [ntrials] */
#include <stdio.h>
#include <stdlib.h>
#include "ntt32.h"

#define Q 8380417UL
#define N 256

static unsigned long long rng_state = 0x9b5ull;

static unsigned long long rng_next(void) {
    unsigned long long x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static void build_diff(unsigned long *d, int tau) {
    int perm[N], i, j, t;
    for (i = 0; i < N; i++) perm[i] = i;
    for (i = 0; i < N; i++) d[i] = 0;
    for (i = 0; i < tau; i++) {
        unsigned long long r = rng_next();
        j = i + (int)(r % (unsigned long long)(N - i));
        t = perm[i];
        perm[i] = perm[j];
        perm[j] = t;
        d[perm[i]] = (r >> 32) & 1 ? 1UL : Q - 1UL;
    }
    for (i = 0; i < N; i++) perm[i] = i;
    for (i = 0; i < tau; i++) {
        unsigned long long r = rng_next();
        j = i + (int)(r % (unsigned long long)(N - i));
        t = perm[i];
        perm[i] = perm[j];
        perm[j] = t;
        if ((r >> 32) & 1)
            d[perm[i]] = (d[perm[i]] + Q - 1UL) % Q;
        else
            d[perm[i]] = (d[perm[i]] + 1UL) % Q;
    }
}

int main(int argc, char **argv) {
    int tau = argc > 1 ? atoi(argv[1]) : 39;
    long ntrials = argc > 2 ? atol(argv[2]) : (1L << 24);
    unsigned long d[N];
    long i, noninv = 0, slot0 = 0;
    if (tau < 1 || tau > 128 || ntrials < 1) {
        printf("usage: gb5_survey [tau] [ntrials]\n");
        return 2;
    }
    for (i = 0; i < ntrials; i++) {
        int j, any = 0;
        build_diff(d, tau);
        rmdq32_ntt(d);
        if (d[0] == 0) slot0++;
        for (j = 0; j < N; j++)
            if (d[j] == 0) { any = 1; break; }
        if (any) noninv++;
        if ((i & 0xFFFFF) == 0xFFFFF)
            printf("  ... %ld/%ld, noninv=%ld slot0=%ld\n",
                   i + 1, ntrials, noninv, slot0);
    }
    printf("tau=%d trials=%ld noninv=%ld rate=%.6g (256/q=%.6g) "
           "slot0=%ld rate=%.6g (1/q=%.6g)\n",
           tau, ntrials, noninv, (double)noninv / (double)ntrials,
           256.0 / (double)Q, slot0, (double)slot0 / (double)ntrials,
           1.0 / (double)Q);
    return 0;
}
