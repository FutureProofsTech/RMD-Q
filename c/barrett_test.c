/* Exhaustive Barrett check: all x in [0,(Q-1)^2] (the exact zeta*v domain).
 * Includes ntt.c so the shipped static barrett_u32 is tested directly at
 * the host's native long width: the 64-bit branch here, the 32-bit split
 * branch under the -m32 CI job. Slow (~0.5s): separate target.
 * Usage: ./barrett_test
 */
#include <stdio.h>
#include "ntt.c"

#define Q 3329

int main(void) {
    long x, hi = (long)(Q - 1) * (Q - 1);
    for (x = 0; x <= hi; x++) {
        int r = barrett_u32((unsigned long)x);
        if (r != (int)(x % Q)) {
            printf("FAIL x=%ld r=%d exp=%ld\n", x, r, x % Q);
            return 1;
        }
    }
    printf("BARRETT EXHAUSTIVE PASSED (%ld products, shipped code)\n", hi + 1);
    return 0;
}
