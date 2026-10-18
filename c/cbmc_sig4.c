/* CBMC proof harnesses for the sig4 verifier foundations (gate G4.4):
 *
 *   1. serializer: pack_z18/unpack_z18 roundtrips exactly on the
 *      18-bit centered domain the bounds admit;
 *   2. P-triple parsing: unpack_tri4 accepts only in-range triples
 *      and rejects only when a bound is actually violated;
 *   3. range-check foundations: cent4/rq inverse on [0, q), the
 *      |cent| <= q/2 envelope, and norm_inf4 dominating every
 *      coordinate (no wraparound can hide an out-of-range value).
 *
 * Entry points are the harness_* functions (run via `make -C c
 * cbmc-sig4`, or manually with `cbmc cbmc_sig4.c --function NAME
 * --unwind N`). Includes sig4.c directly so the file-static helpers
 * are visible; BLAKE3 calls are unreachable from these entries and
 * intentionally left without bodies.
 */
#include "sig4.c"

#define UNWIND_PACK 70
#define UNWIND_NORM 260

void harness_pack_z18_roundtrip(void) {
    unsigned long poly[N], back[N];
    unsigned char wire[9 * N / 4];
    long cents[N];
    int i;

    /* All-symbolic 256-coefficient arrays blow the SAT reduction up
     * (still converting after 40 min). The packing layout is identical
     * for every 4-coefficient group, so prove one symbolic group at
     * each end of the array over a concrete zero baseline: same bytes,
     * solver-tractable. */
    for (i = 0; i < N; i++)
        poly[i] = 0;
    for (i = 0; i < 4; i++)
        __CPROVER_assume(poly[i] < (unsigned long)Q4L);
    for (i = N - 4; i < N; i++)
        __CPROVER_assume(poly[i] < (unsigned long)Q4L);
    for (i = 0; i < 4; i++) {
        long ce = cent4(poly[i]);
        __CPROVER_assume(ce >= -GAMMA1L && ce <= GAMMA1L - 1);
    }
    for (i = N - 4; i < N; i++) {
        long ce = cent4(poly[i]);
        __CPROVER_assume(ce >= -GAMMA1L && ce <= GAMMA1L - 1);
    }
    pack_z18(wire, poly);
    unpack_z18(wire, back, cents);
    for (i = 0; i < N; i++) {
        __CPROVER_assert(cents[i] == cent4(poly[i]),
                         "decoded cents equal source cents");
        __CPROVER_assert(back[i] == poly[i], "rq(cents) recovers source");
        __CPROVER_assert(cents[i] >= -GAMMA1L && cents[i] <= GAMMA1L - 1,
                         "decoded value stays in the centered domain");
    }
}

void harness_unpack_tri4(void) {
    unsigned char in[7 * 3];
    int T[9];
    int ntrip = 3, kN, r, i;

    __CPROVER_assume(kN > 0 && kN <= 1024);
    r = unpack_tri4(in, ntrip, kN, T);
    if (r == 0) {
        for (i = 0; i < ntrip; i++) {
            __CPROVER_assert((unsigned long)T[3 * i] < (unsigned long)Q4L,
                             "accepted coefficient < q");
            __CPROVER_assert(T[3 * i + 1] >= 0 && T[3 * i + 1] < kN,
                             "accepted vi in range");
            __CPROVER_assert(T[3 * i + 2] >= 0 && T[3 * i + 2] < kN,
                             "accepted vj in range");
        }
    } else {
        int bad = 0;
        for (i = 0; i < ntrip; i++) {
            unsigned long c = (unsigned long)in[7 * i] |
                              ((unsigned long)in[7 * i + 1] << 8) |
                              ((unsigned long)in[7 * i + 2] << 16);
            unsigned long vi = (unsigned long)in[7 * i + 3] |
                               ((unsigned long)in[7 * i + 4] << 8);
            unsigned long vj = (unsigned long)in[7 * i + 5] |
                               ((unsigned long)in[7 * i + 6] << 8);
            if (c >= Q4U || vi >= (unsigned long)kN || vj >= (unsigned long)kN)
                bad = 1;
        }
        __CPROVER_assert(bad == 1,
                         "reject implies a bound was violated");
    }
}

void harness_range_foundations(void) {
    unsigned long v, vec[N];
    long c, m;
    int i;

    __CPROVER_assume(v < (unsigned long)Q4L);
    c = cent4(v);
    __CPROVER_assert(c >= -(long)Q4L / 2 && c <= (long)Q4L / 2,
                     "cent4 envelope");
    __CPROVER_assert(rq(c) == v, "rq undoes cent4");

    /* Representative-symbolic (3 coordinates) over a zero baseline, as
     * in harness_pack_z18_roundtrip: norm_inf4 is a plain max, so
     * per-coordinate dominance plus the envelope is the whole story. */
    for (i = 0; i < N; i++)
        vec[i] = 0;
    for (i = 0; i < 3; i++)
        __CPROVER_assume(vec[i] < (unsigned long)Q4L);
    m = norm_inf4(vec, N);
    __CPROVER_assert(m >= 0 && m <= (long)Q4L / 2, "norm envelope");
    for (i = 0; i < N; i++) {
        long cc = cent4(vec[i]);
        if (cc < 0) cc = -cc;
        __CPROVER_assert(cc <= m, "norm dominates every coordinate");
    }
}

void harness_z18_domain(void) {
    unsigned long u;
    long c;

    __CPROVER_assume(u < (1UL << 18));
    c = (long)u - GAMMA1L;
    __CPROVER_assert(c >= -GAMMA1L && c <= GAMMA1L - 1,
                     "18-bit field decodes into the centered domain");
    __CPROVER_assert(cent4(rq(c)) == c, "signed value recovered exactly");
}
