/* Standalone self-test for c/ntt32.c (independent of the Python
 * generator): REDC32 vs modpow reference on boundary + random pairs,
 * polymul vs schoolbook negacyclic, NTT/INTT roundtrip. Deterministic
 * xorshift PRNG; no external inputs. Exit 0 = all pass. */
#include <stdio.h>
#include "ntt32.h"

#define Q32 8380417UL
#define N 256

static unsigned long long rng_state = 20261018ULL;

static unsigned long long xorshift(void) {
    rng_state ^= rng_state << 13;
    rng_state ^= rng_state >> 7;
    rng_state ^= rng_state << 17;
    return rng_state;
}

static unsigned long rnd_q(void) {
    return (unsigned long)(xorshift() % (unsigned long long)Q32);
}

static unsigned long modpow(unsigned long b, unsigned long e) {
    unsigned long long r = 1, x = b;
    while (e) {
        if (e & 1) r = r * x % Q32;
        x = x * x % Q32;
        e >>= 1;
    }
    return (unsigned long)r;
}

static unsigned long ref_redc(unsigned long a, unsigned long b) {
    unsigned long long rinv = modpow(2, (Q32 - 1) - 32); /* 2^-32 mod q */
    unsigned long long t = (unsigned long long)a * b % Q32;
    return (unsigned long)(t * rinv % Q32);
}

static int schoolbook(unsigned long *res, const unsigned long *a,
                      const unsigned long *b) {
    static unsigned long long tmp[2 * N];
    int i, j;
    for (i = 0; i < 2 * N; i++) tmp[i] = 0;
    for (i = 0; i < N; i++)
        for (j = 0; j < N; j++)
            tmp[i + j] = (tmp[i + j] +
                          (unsigned long long)a[i] * b[j]) % Q32;
    for (i = 0; i < N; i++)
        res[i] = (unsigned long)((tmp[i] + Q32 - tmp[i + N]) % Q32);
    return 0;
}

int main(void) {
    static unsigned long a[N], b[N], c[N], ref[N], rt[N];
    unsigned long edge[8];
    int fails = 0, i, trial;

    edge[0] = 0; edge[1] = 1; edge[2] = 2; edge[3] = Q32 - 1;
    edge[4] = Q32 - 2; edge[5] = 4190208; edge[6] = 4190209;
    edge[7] = (1UL << 23) - 1;
    for (i = 0; i < 8; i++) {
        int j;
        for (j = 0; j < 8; j++) {
            unsigned long got = rmdq32_redc(edge[i], edge[j]);
            unsigned long want = ref_redc(edge[i], edge[j]);
            if (got != want) {
                printf("FAIL redc edge (%lu,%lu): %lu != %lu\n",
                       edge[i], edge[j], got, want);
                fails++;
            }
        }
    }
    for (trial = 0; trial < 50000; trial++) {
        unsigned long x = rnd_q(), y = rnd_q();
        if (rmdq32_redc(x, y) != ref_redc(x, y)) {
            printf("FAIL redc random trial %d\n", trial);
            fails++;
            break;
        }
    }
    if (!fails) printf("redc32 ok (64 edge + 50000 random pairs)\n");

    for (trial = 0; trial < 30; trial++) {
        for (i = 0; i < N; i++) {
            a[i] = rnd_q();
            b[i] = rnd_q();
        }
        for (i = 0; i < N; i++) rt[i] = a[i];
        rmdq32_ntt(rt);
        rmdq32_intt(rt);
        for (i = 0; i < N; i++) {
            if (rt[i] != a[i]) {
                printf("FAIL roundtrip trial %d at %d\n", trial, i);
                fails++;
                break;
            }
        }
        rmdq32_polymul(c, a, b);
        schoolbook(ref, a, b);
        for (i = 0; i < N; i++) {
            if (c[i] != ref[i]) {
                printf("FAIL polymul trial %d at %d\n", trial, i);
                fails++;
                break;
            }
        }
        if (fails) break;
    }
    if (!fails) printf("polymul == schoolbook + roundtrip ok (30 trials)\n");

    if (fails) {
        printf("NTT32 SELFTEST FAILED\n");
        return 1;
    }
    printf("NTT32 SELFTEST PASSED\n");
    return 0;
}
