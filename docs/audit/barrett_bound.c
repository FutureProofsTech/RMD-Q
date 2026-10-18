/* K4.4 exhaustive Barrett-bound check for the AVX2 16-bit-split form
 * (c/ntt_avx2.c barrett8) over all butterfly products v*z, v,z < Q.
 *
 * Build/run (exact command used for evidence/k4-barrett-bound.log):
 *   gcc -O2 docs/audit/barrett_bound.c -o /tmp/barrett_bound && /tmp/barrett_bound
 *
 * Establishes, exhaustively (3329^2 = 11,082,241 products):
 *   (a) split t = (lo16*MU>>26) + (hi16>>16 *MU>>10) never exceeds the true
 *       64-bit t = (p*MU)>>26 and undershoots it by at most 1;
 *   (b) r = p - t*Q < 3Q, so TWO masked corrections always canonicalize;
 *   (c) the second correction is REQUIRED for some products (the K4.2
 *       AVX2 code is correct as written; the earlier "max 1 needed"
 *       comment was inaccurate and was fixed in K4.4). */
#include <stdio.h>

#define Q 3329u
#define MU 20158u

int main(void) {
    unsigned v, z, maxd = 0, fails = 0;
    unsigned long maxr = 0, n1 = 0, n2 = 0, total = 0;
    for (v = 0; v < Q; v++) {
        for (z = 0; z < Q; z++) {
            unsigned long p = (unsigned long)v * z;
            unsigned lo = (unsigned)(p & 0xFFFFu);
            unsigned hi = (unsigned)(p >> 16);
            unsigned ts = ((lo * MU) >> 26) + ((hi * MU) >> 10);
            unsigned t64 = (unsigned)((p * MU) >> 26);
            unsigned long r = p - (unsigned long)ts * Q;
            unsigned long r1, r2;
            if (t64 - ts > maxd) maxd = t64 - ts;
            if (r > maxr) maxr = r;
            if (r >= Q) n1++;
            r1 = (r >= Q) ? r - Q : r;
            if (r1 >= Q) n2++;
            r2 = (r1 >= Q) ? r1 - Q : r1;
            if (r2 >= Q || r2 != (p % Q)) fails++;
            total++;
        }
    }
    printf("products checked        : %lu\n", total);
    printf("max t-deficit (t64 - ts): %u (must be <= 1)\n", maxd);
    printf("max r = p - ts*Q        : %lu (< 3Q = %u)\n", maxr, 3u * Q);
    printf("first correction fires  : %lu\n", n1);
    printf("second correction fires : %lu (REQUIRED)\n", n2);
    printf("canonical-final failures: %u\n", fails);
    return (fails || maxd > 1 || maxr >= 3u * Q) ? 1 : 0;
}
