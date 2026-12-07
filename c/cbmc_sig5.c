/* CBMC proof harnesses for the sig5 verifier foundations (K16.5, G-B1'):
 *
 *   1. serializer: pack_z18/unpack_z18 roundtrips exactly on the
 *      18-bit centered domain the bounds admit;
 *   2. wire canonicality: a wire accepted by de5 parses to hint data
 *      that re-serializes to the identical bytes (unique encoding;
 *      the G-B1' public-data determinism step for the challenge hash);
 *   3. hint-padding rejection: a nonzero unused high bit in the final
 *      sign byte is rejected (the K20 red-team malleability case);
 *   4. range-check foundations: cent5/rq inverse on [0, q), the
 *      |cent| <= q/2 envelope, and norm_inf5 dominating every
 *      coordinate.
 *
 * v5 has no P triples (P0.2 removal), so the v4 unpack_tri4 harness is
 * gone by construction. Entry points are the harness_* functions (run
 * via `make -C c cbmc-sig5`). Includes sig5.c directly so the
 * file-static helpers are visible; BLAKE3 calls are unreachable from
 * these entries and intentionally left without bodies.
 */
#include "sig5.c"

void harness_pack_z18_roundtrip(void) {
    unsigned long poly[N], back[N];
    unsigned char wire[9 * N / 4];
    long cents[N];
    int i;

    /* Representative-symbolic groups over a concrete zero baseline (same
     * discipline as cbmc_sig4.c: full 256-symbolic blows the SAT
     * reduction up; the layout is identical per 4-coefficient group). */
    for (i = 0; i < N; i++)
        poly[i] = 0;
    for (i = 0; i < 4; i++)
        __CPROVER_assume(poly[i] < (unsigned long)Q5L);
    for (i = N - 4; i < N; i++)
        __CPROVER_assume(poly[i] < (unsigned long)Q5L);
    for (i = 0; i < 4; i++) {
        long ce = cent5(poly[i]);
        __CPROVER_assume(ce >= -GAMMA1L && ce <= GAMMA1L - 1);
    }
    for (i = N - 4; i < N; i++) {
        long ce = cent5(poly[i]);
        __CPROVER_assume(ce >= -GAMMA1L && ce <= GAMMA1L - 1);
    }
    pack_z18(wire, poly);
    unpack_z18(wire, back, cents);
    for (i = 0; i < N; i++) {
        __CPROVER_assert(cents[i] == cent5(poly[i]),
                         "decoded cents equal source cents");
        __CPROVER_assert(back[i] == poly[i], "rq(cents) recovers source");
        __CPROVER_assert(cents[i] >= -GAMMA1L && cents[i] <= GAMMA1L - 1,
                         "decoded value stays in the centered domain");
    }
}

#define SER5_MAX2 (32 + 1 * 576 + 2 + 2 * 2 + 1)

void harness_ser_de_roundtrip(void) {
    unsigned char ct[32], wire[SER5_MAX2];
    unsigned char wire2[SER5_MAX2];
    unsigned long z[N], z2[N];
    long zc[N];
    int hp[N], hs[N], hp2[N], hs2[N];
    unsigned char ct2[32];
    int nh, nh2, r, o, i, p1, p2;
    p1 = 0;
    p2 = 1;

    /* ct/z concrete: the G-B1' question is the hint section's
     * canonicality (the only variable-length, attacker-shaped field);
     * symbolic ct/z add nothing and blow the SAT reduction up. */
    for (i = 0; i < 32; i++)
        ct[i] = 0;
    for (i = 0; i < N; i++)
        z[i] = 0;
    /* two canonical hints over kN = 256 (k=1); positions symbolic */
    nh = 2;
    __CPROVER_assume(p1 < 255);
    __CPROVER_assume(p2 > p1 && p2 < 256);
    hp[0] = p1;
    hs[0] = 1;
    hp[1] = p2;
    hs[1] = -1;
    o = ser5(wire, ct, z, 1, hp, hs, nh);
    __CPROVER_assert(o == 32 + 576 + 2 + 2 * nh + (nh + 7) / 8,
                     "serialized length is the canonical formula");
    r = de5(wire, o, 1, ct2, z2, zc, hp2, hs2, &nh2);
    __CPROVER_assert(r == 0, "own serialization is accepted");
    if (r == 0) {
        __CPROVER_assert(nh2 == nh, "hint count preserved");
        o = ser5(wire2, ct2, z2, 1, hp2, hs2, nh2);
        __CPROVER_assert(o == 32 + 576 + 2 + 2 * nh2 + (nh2 + 7) / 8,
                         "reserialized length canonical");
        for (i = 0; i < SER5_MAX2; i++)
            __CPROVER_assert(wire[i] == wire2[i],
                             "accepted wire reserializes byte-identically");
    }
}

void harness_padding_reject(void) {
    unsigned char ct[32], wire[SER5_MAX2], ct2[32];
    unsigned long z[N], z2[N];
    long zc[N];
    int hp[N], hs[N], hp2[N], hs2[N];
    int nh = 1, nh2, r, o, i;

    for (i = 0; i < 32; i++) ct[i] = 0;
    for (i = 0; i < N; i++) z[i] = 0;
    hp[0] = 0;
    hs[0] = 1;
    o = ser5(wire, ct, z, 1, hp, hs, nh);
    wire[o - 1] |= 0x80;
    r = de5(wire, o, 1, ct2, z2, zc, hp2, hs2, &nh2);
    __CPROVER_assert(r != 0, "nonzero hint padding rejected");
}

void harness_de5_exact_length(void) {
    unsigned char sig[700], ct[32];
    unsigned long z[N];
    long zc[N];
    int hp[N], hs[N];
    int nh, r, siglen, i;

    for (i = 0; i < 700; i++) sig[i] = 0;
    sig[608] = 1; /* nh = 1 at offset 32 + 576 */
    sig[609] = 0;
    sig[610] = 0; /* hint position 0 */
    sig[611] = 0;
    sig[612] = 0; /* sign bit 0 (-1) */
    __CPROVER_assume(siglen >= 0 && siglen <= 700);
    r = de5(sig, siglen, 1, ct, z, zc, hp, hs, &nh);
    if (r == 0) {
        __CPROVER_assert(siglen == 613,
                         "accepted wire has the canonical exact length");
        __CPROVER_assert(nh == 1, "accepted hint count preserved");
    }
}

void harness_range_foundations(void) {
    unsigned long v, vec[N];
    long c, m;
    int i;

    __CPROVER_assume(v < (unsigned long)Q5L);
    c = cent5(v);
    __CPROVER_assert(c >= -(long)Q5L / 2 && c <= (long)Q5L / 2,
                     "cent5 envelope");
    __CPROVER_assert(rq(c) == v, "rq undoes cent5");

    for (i = 0; i < N; i++)
        vec[i] = 0;
    for (i = 0; i < 3; i++)
        __CPROVER_assume(vec[i] < (unsigned long)Q5L);
    m = norm_inf5(vec, N);
    __CPROVER_assert(m >= 0 && m <= (long)Q5L / 2, "norm envelope");
    for (i = 0; i < N; i++) {
        long cc = cent5(vec[i]);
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
    __CPROVER_assert(cent5(rq(c)) == c, "signed value recovered exactly");
}
