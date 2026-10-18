/* Track-4 parity re-pin: RMD-Q (cbd=1, comp=1, AVX2) vs OpenSSL ML-KEM.
 * Protocol = K11 evidence: reps=3000 per op, taskset -c 2, wall time
 * CLOCK_MONOTONIC, 9 rmdq cells then 9 OpenSSL cells per run, 5 runs,
 * medians pooled externally. Build:
 *   gcc -std=gnu99 -O3 -mavx2 -I c -o parity_repin parity_repin.c \
 *       rmdq_api.c rmdq.c ntt.c ntt_avx2.c blake3_avx2.c chacha20_avx2.c \
 *       blake3.c chacha20.c -lcrypto -lm
 */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <openssl/evp.h>
#include "rmdq_api.h"

#define REPS 3000

static double now(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + 1e-9 * ts.tv_nsec;
}

static unsigned char pk[4096], sk[4096], ct[4096], K[32], m[32];
static unsigned char sA[16], sP[16], sS[16];

static void rmdq_cells(int k, int w, double *o) {
    int i;
    double t0;
    rmdq_kem_keygen(k, 1, w, 2, sA, sP, sS, pk, sk);
    rmdq_kem_encaps(k, 1, w, 2, 1, pk, m, ct, K);
    t0 = now();
    for (i = 0; i < REPS; i++) rmdq_kem_keygen(k, 1, w, 2, sA, sP, sS, pk, sk);
    o[0] = (now() - t0) / REPS * 1e6;
    t0 = now();
    for (i = 0; i < REPS; i++) rmdq_kem_encaps(k, 1, w, 2, 1, pk, m, ct, K);
    o[1] = (now() - t0) / REPS * 1e6;
    t0 = now();
    for (i = 0; i < REPS; i++) rmdq_kem_decaps(k, 1, w, 2, 1, sk, ct, K);
    o[2] = (now() - t0) / REPS * 1e6;
}

static void ossl_cells(const char *alg, double *o) {
    static unsigned char oct[4096], oss[64];
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *kctx, *ectx, *dctx;
    size_t ctlen = 0, sslen = 0;
    int i;
    double t0;
    kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    if (!kctx) { printf("no %s ctx\n", alg); exit(1); }
    if (EVP_PKEY_keygen_init(kctx) <= 0) { printf("kg init fail\n"); exit(1); }
    t0 = now();
    for (i = 0; i < REPS; i++) {
        EVP_PKEY *p = NULL;
        if (EVP_PKEY_generate(kctx, &p) <= 0) { printf("kg fail\n"); exit(1); }
        EVP_PKEY_free(p);
    }
    o[0] = (now() - t0) / REPS * 1e6;
    if (EVP_PKEY_generate(kctx, &pkey) <= 0) { printf("kg fail\n"); exit(1); }
    ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (EVP_PKEY_encapsulate_init(ectx, NULL) <= 0) { printf("en init fail\n"); exit(1); }
    EVP_PKEY_encapsulate(ectx, NULL, &ctlen, NULL, &sslen);
    t0 = now();
    for (i = 0; i < REPS; i++)
        if (EVP_PKEY_encapsulate(ectx, oct, &ctlen, oss, &sslen) <= 0) { printf("en fail\n"); exit(1); }
    o[1] = (now() - t0) / REPS * 1e6;
    dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (EVP_PKEY_decapsulate_init(dctx, NULL) <= 0) { printf("de init fail\n"); exit(1); }
    t0 = now();
    for (i = 0; i < REPS; i++)
        if (EVP_PKEY_decapsulate(dctx, oss, &sslen, oct, ctlen) <= 0) { printf("de fail\n"); exit(1); }
    o[2] = (now() - t0) / REPS * 1e6;
    EVP_PKEY_CTX_free(dctx); EVP_PKEY_CTX_free(ectx); EVP_PKEY_CTX_free(kctx);
    EVP_PKEY_free(pkey);
}

int main(void) {
    static const int ks[3] = {2, 3, 4};
    static const int ws[3] = {128, 160, 160};
    double a[9], b[9];
    int i, j;
    for (i = 0; i < 16; i++) { sA[i] = (unsigned char)(0x10 + i); sP[i] = (unsigned char)(0x20 + i); sS[i] = (unsigned char)(0x30 + i); }
    for (i = 0; i < 32; i++) m[i] = (unsigned char)i;
    printf("# parity re-pin: rmdq cbd=1 comp=1 vs OpenSSL %s, reps=%d\n",
           OpenSSL_version(OPENSSL_VERSION), REPS);
    for (i = 0; i < 3; i++) rmdq_cells(ks[i], ws[i], a + 3 * i);
    for (i = 0; i < 3; i++) ossl_cells(ks[i] == 2 ? "ML-KEM-512" : ks[i] == 3 ? "ML-KEM-768" : "ML-KEM-1024", b + 3 * i);
    printf("rmdq   ");
    for (j = 0; j < 9; j++) printf("%7.2f ", a[j]);
    printf("\nossl   ");
    for (j = 0; j < 9; j++) printf("%7.2f ", b[j]);
    printf("\n");
    return 0;
}
