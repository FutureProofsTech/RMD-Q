/* K4: Cortex-M4 whole-package footprint probe: production API (KEM +
 * signature, rmdq_api.c) over the shared core, linked with --gc-sections.
 * This is the full deployment number (API layer included); the "crypto
 * core object size" scoreboard row uses m4_probe_core.c (core only).
 *
 * Not executed; sized only. Build via `make -C c m4-check`.
 */
#include "rmdq_api.h"

static unsigned char pk[4096], sk[8192], ct[4096], sig[8192], kk[32];
static unsigned char m[32] = {1};
static unsigned char seedA[16], seedP[16], seedS[16];
static int siglen;

int main(void)
{
    rmdq_kem_keygen(3, 1, 160, 2, seedA, seedP, seedS, pk, sk);
    rmdq_kem_encaps(3, 1, 160, 2, 0, pk, m, ct, kk);
    rmdq_kem_decaps(3, 1, 160, 2, 0, sk, ct, kk);
    rmdq_sig_keygen(3, 10, 12, 160, 2, seedA, seedP, seedS, pk, sk);
    if (rmdq_sig_sign(3, 10, 12, sk, m, 32, 0, sig, &siglen) == 0)
        return rmdq_sig_verify(3, 10, 12, pk, m, 32, sig, siglen) - 1;
    return 1;
}
