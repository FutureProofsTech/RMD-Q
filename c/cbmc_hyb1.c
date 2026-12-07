/* CBMC harness for the HYB1 envelope framing law.
 *
 * The MAYO/v5 legs are intentionally out of scope here: this proves the
 * pure header checks that every verifier path must pass before touching
 * either leg.  The production code uses the same hyb1_frame_ok helper.
 */
#include "hybrid.h"
#include "hybrid_frame.h"

void harness_hyb1_envelope(void) {
    unsigned char sig[3];
    int siglen, mqlen, l5, ok;

    __CPROVER_assume(siglen >= 0 && siglen <= 4096);
    __CPROVER_assume(mqlen >= 0 && mqlen <= 4096);

    ok = hyb1_frame_ok(sig, siglen, mqlen, &l5);

    if (ok) {
        __CPROVER_assert(siglen == 3 + l5 + mqlen,
                         "accepted envelope obeys exact-length law");
        __CPROVER_assert(sig[0] == RMDQ_HYB1_VERSION,
                         "accepted envelope has version 0x01");
        __CPROVER_assert(l5 >= 0 && l5 <= 65535,
                         "len5 is a u16");
    }

    if (siglen < 3 + mqlen)
        __CPROVER_assert(!ok, "short envelope rejected before indexing");
    if (sig[0] != RMDQ_HYB1_VERSION)
        __CPROVER_assert(!ok, "bad envelope version rejected");
}
