/* K4: same-box parity benchmark -- RMD-Q (this repo, default AVX2 build) vs
 * OpenSSL 3.5.9 ML-KEM (libcrypto, as-shipped).
 *
 * Measures keygen / encaps / decaps wall time at all three production sets,
 * plus wire sizes, for the docs/11 scoreboard "Speed (portable C)" row.
 * Same box, sequential runs, as-shipped builds (no tuning for either side):
 * this is a comparability measurement, not a claim about other machines.
 *
 * Build (from repo root):
 *   gcc -O3 -mavx2 -I c docs/audit/bench_parity.c c/rmdq_api.c c/rmdq.c \
 *       c/ntt.c c/ntt_avx2.c c/keccak4x_avx2.c c/fips202.c -lcrypto -o /tmp/opencode/bench_parity
 * Run:
 *   /tmp/opencode/bench_parity 300      # reps per op (default 300)
 * Evidence log: docs/audit/evidence/k4-parity-bench.log
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/core_names.h>

#include "rmdq_api.h"

#define MAXREP 2000

static unsigned long long now_ns(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long long)ts.tv_sec * 1000000000ULL +
           (unsigned long long)ts.tv_nsec;
}

static int cmp_ull(const void *a, const void *b)
{
    unsigned long long x = *(const unsigned long long *)a;
    unsigned long long y = *(const unsigned long long *)b;
    return (x > y) - (x < y);
}

static void report(const char *impl, const char *set, const char *op,
                   unsigned long long *s, int n)
{
    double mean = 0.0;
    int i;
    qsort(s, (size_t)n, sizeof(s[0]), cmp_ull);
    for (i = 0; i < n; i++) mean += (double)s[i];
    mean /= (double)n;
    printf("RESULT,%s,%s,%s,mean_us,%.2f\n", impl, set, op, mean / 1000.0);
    printf("RESULT,%s,%s,%s,median_us,%.2f\n", impl, set, op,
           (double)s[n / 2] / 1000.0);
}

static void bench_rmdq(int k, int w, int comp, const char *set, int reps)
{
    static unsigned char pk[2048], sk[8192], ct[4096], kk[32], m[32];
    unsigned char seedA[16], seedP[16], seedS[16];
    unsigned long long t0, s[MAXREP];
    int i, r, cbd = 1, eta_e = 2;

    memset(seedA, (int)(0xA0 + k), 16);
    memset(seedP, (int)(0xB0 + k), 16);
    memset(seedS, (int)(0xC0 + k), 16);
    memset(m, 0x42, 32);

    for (i = 0; i < reps; i++) {
        t0 = now_ns();
        r = rmdq_kem_keygen(k, cbd, w, eta_e, seedA, seedP, seedS, pk, sk);
        s[i] = now_ns() - t0;
        if (r != 0) { printf("FAIL,rmdq,%s,keygen\n", set); return; }
    }
    report("rmdq", set, "keygen", s, reps);

    for (i = 0; i < reps; i++) {
        t0 = now_ns();
        r = rmdq_kem_encaps(k, cbd, w, eta_e, comp, pk, m, ct, kk);
        s[i] = now_ns() - t0;
        if (r != 0) { printf("FAIL,rmdq,%s,encaps\n", set); return; }
    }
    report("rmdq", set, "encaps", s, reps);

    for (i = 0; i < reps; i++) {
        t0 = now_ns();
        r = rmdq_kem_decaps(k, cbd, w, eta_e, comp, sk, ct, kk);
        s[i] = now_ns() - t0;
        if (r != 1) { printf("FAIL,rmdq,%s,decaps(valid=%d)\n", set, r); return; }
    }
    report("rmdq", set, "decaps", s, reps);

    printf("SIZE,rmdq,%s,pk,%d\n", set, rmdq_kem_pklen(k));
    printf("SIZE,rmdq,%s,ct,%d\n", set, rmdq_kem_ctlen_mode(k, comp));
}

static EVP_PKEY *mlkem_keygen(const char *name)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *pkey = NULL;
    if (ctx == NULL) return NULL;
    if (EVP_PKEY_keygen_init(ctx) <= 0 ||
        EVP_PKEY_generate(ctx, &pkey) <= 0) pkey = NULL;
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static void bench_openssl(const char *name, const char *set, int reps)
{
    static unsigned char ct[4096], ss[64], ss2[64];
    unsigned long long t0, s[MAXREP];
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    size_t ctlen, sslen, ss2len, pklen = 0;
    int i;
    unsigned char pkbuf[2048];

    for (i = 0; i < reps; i++) {
        EVP_PKEY *p;
        t0 = now_ns();
        p = mlkem_keygen(name);
        s[i] = now_ns() - t0;
        if (p == NULL) { printf("FAIL,openssl,%s,keygen\n", set); return; }
        if (i == 0) pkey = p; else EVP_PKEY_free(p);
    }
    report("openssl", set, "keygen", s, reps);

    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY,
                                        pkbuf, sizeof pkbuf, &pklen) <= 0)
        printf("NOTE,openssl,%s,pk size unavailable\n", set);

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, NULL) <= 0) {
        printf("FAIL,openssl,%s,encaps_init\n", set);
        return;
    }
    for (i = 0; i < reps; i++) {
        ctlen = sizeof ct; sslen = sizeof ss;
        t0 = now_ns();
        if (EVP_PKEY_encapsulate(ctx, ct, &ctlen, ss, &sslen) <= 0) {
            printf("FAIL,openssl,%s,encaps\n", set);
            return;
        }
        s[i] = now_ns() - t0;
    }
    report("openssl", set, "encaps", s, reps);
    EVP_PKEY_CTX_free(ctx);

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) <= 0) {
        printf("FAIL,openssl,%s,decaps_init\n", set);
        return;
    }
    for (i = 0; i < reps; i++) {
        ss2len = sizeof ss2;
        t0 = now_ns();
        if (EVP_PKEY_decapsulate(ctx, ss2, &ss2len, ct, ctlen) <= 0) {
            printf("FAIL,openssl,%s,decaps\n", set);
            return;
        }
        s[i] = now_ns() - t0;
    }
    report("openssl", set, "decaps", s, reps);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);

    if (sslen != ss2len || memcmp(ss, ss2, sslen) != 0)
        printf("FAIL,openssl,%s,ss mismatch\n", set);
    if (pklen > 0) printf("SIZE,openssl,%s,pk,%lu\n", set, (unsigned long)pklen);
    printf("SIZE,openssl,%s,ct,%lu\n", set, (unsigned long)ctlen);
}

int main(int argc, char **argv)
{
    int reps = (argc > 1) ? atoi(argv[1]) : 300;
    if (reps < 1 || reps > MAXREP) reps = 300;
    printf("# K4 parity bench: RMD-Q (default AVX2 build) vs OpenSSL %s ML-KEM\n",
           OPENSSL_VERSION_TEXT);
    printf("# reps per op: %d; wall time CLOCK_MONOTONIC; single machine\n",
           reps);

    bench_rmdq(2, 128, 1, "512", reps);
    bench_rmdq(3, 160, 0, "768", reps);
    bench_rmdq(4, 160, 0, "1024", reps);

    bench_openssl("ML-KEM-512", "512", reps);
    bench_openssl("ML-KEM-768", "768", reps);
    bench_openssl("ML-KEM-1024", "1024", reps);

    return 0;
}
