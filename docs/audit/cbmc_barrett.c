/* CBMC harness (K3): all-inputs proofs for the three bitwise/shift
 * helpers of c/ntt.c that Alt-Ergo cannot discharge in WP (bit-level
 * reasoning):
 *   - barrett_u32: for ALL x <= Q^2 = 11082241: 0 <= r < 3329 and
 *     r == x mod 3329 (the central NTT reduction);
 *   - sub_q_masked: for ALL x in [0, 2Q): 0 <= r < Q and r == x mod Q;
 *   - add_q_masked: for ALL x in (-Q, Q): 0 <= r < Q and r == x mod Q
 *     (canonical representative).
 * These are the WP residuals of wp_core (see docs/results/formal-core.md).
 *
 * Build/run:
 *   cbmc --bounds-check --pointer-check docs/audit/cbmc_barrett.c
 */
#include <assert.h>
#include "../../c/ntt.c"

unsigned long nondet_ulong(void);
int nondet_int(void);

int main(void) {
    unsigned long x = nondet_ulong();
    __CPROVER_assume(x <= 11082241UL);
    {
        int r = barrett_u32(x);
        __CPROVER_assert(r >= 0 && r < Q, "barrett range");
        __CPROVER_assert((unsigned long)r == x % (unsigned long)Q, "barrett value");
    }
    {
        int a = nondet_int();
        __CPROVER_assume(a >= 0 && a < 2 * Q);
        int r = sub_q_masked(a);
        __CPROVER_assert(r >= 0 && r < Q, "sub_q range");
        __CPROVER_assert(r == a % Q, "sub_q value");
    }
    {
        int b = nondet_int();
        __CPROVER_assume(b > -Q && b < Q);
        int r = add_q_masked(b);
        __CPROVER_assert(r >= 0 && r < Q, "add_q range");
        __CPROVER_assert(r == (b + Q) % Q, "add_q value");
    }
    return 0;
}
