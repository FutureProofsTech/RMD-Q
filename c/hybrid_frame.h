/* HYB1 envelope framing checks shared by the implementation and the CBMC
 * harness.  Pure integer code: no MAYO dependency and no secret data.
 *
 * Wire: sig = 0x01 || u16le(len5) || v5_wire || mayo_sig.
 * The helper validates the version byte, the minimum length bound, the
 * exact-length law, and writes len5 on success.  It deliberately does not
 * look at pk; the caller checks pk[0] separately.
 */
#ifndef RMDQ_HYBRID_FRAME_H
#define RMDQ_HYBRID_FRAME_H

#include "hybrid.h"

static int hyb1_frame_ok(const unsigned char *sig, int siglen, int mqlen,
                         int *l5_out) {
    int l5;
    if (!sig || !l5_out) return 0;
    if (mqlen < 0 || siglen < 3 + mqlen) return 0;
    if (sig[0] != RMDQ_HYB1_VERSION) return 0;
    l5 = (int)sig[1] | ((int)sig[2] << 8);
    if (siglen != 3 + l5 + mqlen) return 0;
    *l5_out = l5;
    return 1;
}

#endif
