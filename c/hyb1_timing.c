/* HYB1 hybrid signature timing (K18.3): hybrid vs v5-only vs MAYO-only,
 * per level, on the ref build (hyb1-timing) and the host AVX2 MAYO build
 * (hyb1-timing-avx2). DRBG re-seeded per op to mirror the KAT policy
 * (test lib); CPU time via clock(). Evidence:
 * docs/audit/evidence/k18-hyb1-timing.log. */
#include <stdio.h>
#include <time.h>
#include <string.h>
#include "hybrid.h"
#include "sig5.h"
#include <mayo.h>
#include <randombytes.h>

static double now_ms(void) {
    return 1000.0 * (double)clock() / (double)CLOCKS_PER_SEC;
}

static int v5_w(int k) { return k == 2 ? 128 : 160; }

int main(int argc, char **argv) {
    static const int LID[3] = {RMDQ_HYB1_512, RMDQ_HYB1_768, RMDQ_HYB1_1024};
    const mayo_params_t *MP[3];
    static unsigned char seedA[17] = "TIMING-A-0000000";
    static unsigned char seedS[17] = "TIMING-S-0000000";
    static unsigned char sA5[17] = "TIMING5-A-000000";
    static unsigned char sS5[17] = "TIMING5-S-000000";
    static unsigned char rng[48];
    static unsigned char msg[33] = "timing-message-32-bytes-padding!";
    static unsigned char pk[8700], sk[9400], sig[8192];
    static unsigned char p5[3100], s5[9250], sg5[2800];
    static unsigned char cpk[5600], csk[48], csig[1024];
    int i, l, siglen = 0, l5 = 0;
    size_t csl = 0;
    double t0, t1;
    const int NK = 100, NS = 200, NV = 2000;
#ifdef ENABLE_PARAMS_DYNAMIC
    MP[0] = &MAYO_1; MP[1] = &MAYO_3; MP[2] = &MAYO_5;
#else
    MP[0] = MP[1] = MP[2] = (const mayo_params_t *)0;
#endif
    for (i = 0; i < 48; i++) rng[i] = (unsigned char)i;
    if (argc > 1) printf("== %s ==\n", argv[1]);

#ifdef HYB1_ONLY_LEVEL
    for (l = HYB1_ONLY_LEVEL; l <= HYB1_ONLY_LEVEL; l++) {
#else
    for (l = 0; l < 3; l++) {
#endif
        int lid = LID[l], k = rmdq_hyb1_k(lid);
        const mayo_params_t *mp = MP[l];
        double hk, hs, hv, vk, vs, vv, mk, ms, mv;
        printf("level %d (k=%d, %s)\n", lid == RMDQ_HYB1_512 ? 512 :
               lid == RMDQ_HYB1_768 ? 768 : 1024, k, PARAM_name(mp));

        randombytes_init(rng, NULL, 256);
        t0 = now_ms();
        for (i = 0; i < NK; i++)
            rmdq_hyb1_keygen(lid, seedA, seedS, pk, sk);
        t1 = now_ms();
        hk = (t1 - t0) / NK;

        randombytes_init(rng, NULL, 256);
        rmdq_hyb1_sign(lid, sk, msg, 32, NULL, sig, &siglen);
        t0 = now_ms();
        for (i = 0; i < NS; i++)
            rmdq_hyb1_sign(lid, sk, msg, 32, NULL, sig, &siglen);
        t1 = now_ms();
        hs = (t1 - t0) / NS;

        t0 = now_ms();
        for (i = 0; i < NV; i++)
            rmdq_hyb1_verify(lid, pk, msg, 32, sig, siglen);
        t1 = now_ms();
        hv = (t1 - t0) / NV;

        t0 = now_ms();
        for (i = 0; i < NK; i++)
            rmdq_sig5_keygen(k, v5_w(k), 2, sA5, sS5, p5, s5);
        t1 = now_ms();
        vk = (t1 - t0) / NK;

        rmdq_sig5_sign(k, s5, msg, 32, NULL, sg5, &l5);
        t0 = now_ms();
        for (i = 0; i < NS; i++)
            rmdq_sig5_sign(k, s5, msg, 32, NULL, sg5, &l5);
        t1 = now_ms();
        vs = (t1 - t0) / NS;

        t0 = now_ms();
        for (i = 0; i < NV; i++)
            rmdq_sig5_verify(k, p5, msg, 32, sg5, l5);
        t1 = now_ms();
        vv = (t1 - t0) / NV;

        randombytes_init(rng, NULL, 256);
        t0 = now_ms();
        for (i = 0; i < NK; i++) {
            randombytes_init(rng, NULL, 256);
            mayo_keypair_compact(mp, cpk, csk);
        }
        t1 = now_ms();
        mk = (t1 - t0) / NK;

        randombytes_init(rng, NULL, 256);
        mayo_sign_signature(mp, csig, &csl, msg, 32, csk);
        t0 = now_ms();
        for (i = 0; i < NS; i++) {
            randombytes_init(rng, NULL, 256);
            mayo_sign_signature(mp, csig, &csl, msg, 32, csk);
        }
        t1 = now_ms();
        ms = (t1 - t0) / NS;

        t0 = now_ms();
        for (i = 0; i < NV; i++)
            mayo_verify(mp, msg, 32, csig, cpk);
        t1 = now_ms();
        mv = (t1 - t0) / NV;

        printf("  hybrid : keygen %8.3f ms  sign %8.3f ms  verify %8.4f ms\n",
               hk, hs, hv);
        printf("  v5 only: keygen %8.3f ms  sign %8.3f ms  verify %8.4f ms\n",
               vk, vs, vv);
        printf("  MAYO   : keygen %8.3f ms  sign %8.3f ms  verify %8.4f ms\n",
               mk, ms, mv);
        printf("  sizes  : pk %d  sk %d  sig %d (max %d)\n\n",
               rmdq_hyb1_pklen(lid), rmdq_hyb1_sklen(lid), siglen,
               rmdq_hyb1_siglen_max(lid));
    }
    return 0;
}
