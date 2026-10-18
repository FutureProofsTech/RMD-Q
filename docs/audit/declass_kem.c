/* Valgrind declassification harness for the KEM API (K15).
 *
 * Idea (mlkem-native style): mark secret *inputs* undefined and let
 * memcheck track bit-level definedness through the computation. Any
 * conditional branch or memory address inside the library that depends
 * on an undefined (secret-derived) value is a constant-time violation;
 * valgrind -q --error-exitcode=99 then fails the run.
 *
 * Scope: KEM keygen (seeds secret), encaps (message m secret), decaps
 * (sk secret; ct is marked defined = public wire input). Signatures are
 * out of scope for this harness: sign is variable-time by design
 * (rejection loop) and sig keygen retries the sampler nonce; both are
 * documented externally. Verify takes public inputs only.
 *
 * Build/run: make -C c declass-test
 * Evidence: docs/audit/evidence/k15-declass.log */
#ifdef RMDQ_VALGRIND
#include <valgrind/memcheck.h>
#else
#error "build with -DRMDQ_VALGRIND (see make -C c declass-test)"
#endif
#include <stdio.h>
#include <string.h>
#include "rmdq_api.h"

int main(void) {
    static unsigned char pk[8192], sk[16384], ct[8192], ko[64], ko2[64];
    unsigned char seedA[RMDQ_SEEDLEN], seedP[RMDQ_SEEDLEN];
    unsigned char seedS[RMDQ_SEEDLEN], m[RMDQ_MLEN];
    unsigned int acc = 0;
    int i, j, k, cbd;
    for (i = 0; i < RMDQ_SEEDLEN; i++) {
        seedA[i] = (unsigned char)(i * 7 + 1);
        seedP[i] = (unsigned char)(i * 11 + 3);
        seedS[i] = (unsigned char)(i * 13 + 5);
    }
    for (i = 0; i < RMDQ_MLEN; i++) m[i] = (unsigned char)(i * 17 + 9);
    for (k = 2; k <= 3; k++) {
        for (cbd = 0; cbd <= 1; cbd++) {
            for (j = 0; j < 2; j++) {
                int r;
                seedS[0] = (unsigned char)(10 + j);
                /* keygen: all three seeds are secret draws */
                VALGRIND_MAKE_MEM_UNDEFINED(seedA, RMDQ_SEEDLEN);
                VALGRIND_MAKE_MEM_UNDEFINED(seedP, RMDQ_SEEDLEN);
                VALGRIND_MAKE_MEM_UNDEFINED(seedS, RMDQ_SEEDLEN);
                r = rmdq_kem_keygen(k, cbd, 64, 2, seedA, seedP, seedS, pk, sk);
                acc ^= (unsigned int)r;
                VALGRIND_MAKE_MEM_DEFINED(seedA, RMDQ_SEEDLEN);
                VALGRIND_MAKE_MEM_DEFINED(seedP, RMDQ_SEEDLEN);
                VALGRIND_MAKE_MEM_DEFINED(seedS, RMDQ_SEEDLEN);
                VALGRIND_MAKE_MEM_DEFINED(pk, (unsigned)rmdq_kem_pklen(k));
                /* encaps: message m is secret; pk public */
                m[0] = (unsigned char)(20 + j);
                VALGRIND_MAKE_MEM_UNDEFINED(m, RMDQ_MLEN);
                r = rmdq_kem_encaps(k, cbd, 64, 2, 1, pk, m, ct, ko);
                acc ^= (unsigned int)r;
                VALGRIND_MAKE_MEM_DEFINED(m, RMDQ_MLEN);
                /* ct is a public wire input for decaps; sk is secret */
                VALGRIND_MAKE_MEM_DEFINED(ct, (unsigned)rmdq_kem_ctlen_mode(k, 1));
                VALGRIND_MAKE_MEM_UNDEFINED(sk, (unsigned)rmdq_kem_sklen(k));
                r = rmdq_kem_decaps(k, cbd, 64, 2, 1, sk, ct, ko2);
                acc ^= (unsigned int)r;
                VALGRIND_MAKE_MEM_DEFINED(sk, (unsigned)rmdq_kem_sklen(k));
                VALGRIND_MAKE_MEM_DEFINED(ct, (unsigned)rmdq_kem_ctlen_mode(k, 1));
            }
        }
    }
    /* acc mixes the (secret-dependent) decaps validity bits; declassify the
     * aggregate before the exit check: the harness itself must not branch
     * on undefined data (the branch-free XOR above keeps it clean). */
    VALGRIND_MAKE_MEM_DEFINED(&acc, sizeof acc);
    printf("declass harness done (acc=%u)\n", acc);
    return 0;
}
