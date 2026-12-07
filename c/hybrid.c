/* RMD-Q hybrid signature HYB1 (K18) -- envelope implementation.
 * See c/hybrid.h for the contract, docs/19 for the design record and
 * spec/08 for the normative wire. The v5 leg is the byte-exact K16
 * signature (sig5.c); the MQ leg is the vendored MAYO round-3 library
 * (third_party/mayo, built via `make -C c mayo-build`). This file never
 * touches the internals of either leg: it frames, labels and composes. */
#include <string.h>
#include "hybrid.h"
#include "sig5.h"
#include "mayo.h"

static const unsigned char LBL_LAT[] = "RMDQ-HYB1-LAT-v1";
static const unsigned char LBL_MQ[]  = "RMDQ-HYB1-MQ-v1";

#define LBLLAT ((int)sizeof LBL_LAT - 1)
#define LBLMQ  ((int)sizeof LBL_MQ - 1)

/* MAYO leg build modes. Default: dynamic-parameter library (one binary,
 * runtime level; portable ref kernels). Fixed-variant build: AVX2/GFNI
 * kernels are compile-time per parameter set, so the binary carries
 * exactly one level (RMDQ_HYB1_FIXED_LEVEL) and links libmayo_<set>.
 * In fixed mode PARAM_* expand at compile time and ignore the params
 * pointer, which is therefore NULL. */
#ifdef RMDQ_HYB1_FIXED_MAYO
#define HYB1_MQ(level) ((const mayo_params_t *)0)
#define HYB1_MQ_OK(level) ((level) == RMDQ_HYB1_FIXED_LEVEL)
#else
static const mayo_params_t *hyb1_mq(int level) {
    if (level == RMDQ_HYB1_512) return &MAYO_1;
    if (level == RMDQ_HYB1_768) return &MAYO_3;
    if (level == RMDQ_HYB1_1024) return &MAYO_5;
    return 0;
}
#define HYB1_MQ(level) hyb1_mq(level)
#define HYB1_MQ_OK(level) (hyb1_mq(level) != 0)
#endif

/* frozen v5 interface parameters (same as every K16 KAT line) */
static int hyb1_w(int k) { return k == 2 ? 128 : 160; }
#define HYB1_ETA_E 2

int rmdq_hyb1_k(int level) {
    if (level == RMDQ_HYB1_512) return 2;
    if (level == RMDQ_HYB1_768) return 3;
    if (level == RMDQ_HYB1_1024) return 4;
    return -1;
}

int rmdq_hyb1_pklen(int level) {
    int k = rmdq_hyb1_k(level);
    const mayo_params_t *mp = HYB1_MQ(level);
    (void)mp; /* fixed-variant builds: PARAM_* ignore the pointer */
    if (k < 0 || !HYB1_MQ_OK(level)) return -1;
    return 1 + rmdq_sig5_pklen(k) + (int)PARAM_cpk_bytes(mp);
}

int rmdq_hyb1_sklen(int level) {
    int k = rmdq_hyb1_k(level);
    const mayo_params_t *mp = HYB1_MQ(level);
    (void)mp;
    if (k < 0 || !HYB1_MQ_OK(level)) return -1;
    return 1 + rmdq_sig5_sklen(k) + (int)PARAM_csk_bytes(mp);
}

int rmdq_hyb1_siglen_max(int level) {
    int k = rmdq_hyb1_k(level);
    const mayo_params_t *mp = HYB1_MQ(level);
    (void)mp;
    if (k < 0 || !HYB1_MQ_OK(level)) return -1;
    return 3 + rmdq_sig5_siglen_max(k) + (int)PARAM_sig_bytes(mp);
}

int rmdq_hyb1_keygen(int level,
                     const unsigned char *seedA,
                     const unsigned char *seedS,
                     unsigned char *pk, unsigned char *sk) {
    int k = rmdq_hyb1_k(level), pk5len, sk5len;
    const mayo_params_t *mp = HYB1_MQ(level);
    if (k < 0 || !HYB1_MQ_OK(level) || !seedA || !seedS || !pk || !sk) return -1;
    pk5len = rmdq_sig5_pklen(k);
    sk5len = rmdq_sig5_sklen(k);
    pk[0] = RMDQ_HYB1_VERSION;
    sk[0] = RMDQ_HYB1_VERSION;
    if (rmdq_sig5_keygen(k, hyb1_w(k), HYB1_ETA_E,
                         seedA, seedS, pk + 1, sk + 1) != 0) return -1;
    if (mayo_keypair_compact(mp, pk + 1 + pk5len,
                             sk + 1 + sk5len) != MAYO_OK) return -1;
    return 0;
}

int rmdq_hyb1_sign(int level, const unsigned char *sk,
                   const unsigned char *msg, int msglen,
                   const unsigned char *rnd_or_null,
                   unsigned char *sig, int *siglen_out) {
    static unsigned char lmsg[LBLLAT + RMDQ_SIG5_MAXMSG];
    static unsigned char mmsg[LBLMQ + RMDQ_SIG5_MAXMSG];
    const mayo_params_t *mp = HYB1_MQ(level);
    int k = rmdq_hyb1_k(level), l5 = 0;
    size_t smlen = 0;
    if (k < 0 || !HYB1_MQ_OK(level) || !sk || !msg || !sig || !siglen_out) return -1;
    if (sk[0] != RMDQ_HYB1_VERSION) return -1;
    if (msglen < 0 || msglen > RMDQ_SIG5_MAXMSG - LBLLAT) return -1;
    memcpy(lmsg, LBL_LAT, (size_t)LBLLAT);
    memcpy(lmsg + LBLLAT, msg, (size_t)msglen);
    memcpy(mmsg, LBL_MQ, (size_t)LBLMQ);
    memcpy(mmsg + LBLMQ, msg, (size_t)msglen);
    if (rmdq_sig5_sign(k, sk + 1, lmsg, msglen + LBLLAT, rnd_or_null,
                       sig + 3, &l5) != 0) return -1;
    if (l5 <= 0 || l5 > 65535) return -1;
    sig[0] = RMDQ_HYB1_VERSION;
    sig[1] = (unsigned char)(l5 & 0xFF);
    sig[2] = (unsigned char)((l5 >> 8) & 0xFF);
    if (mayo_sign_signature(mp, sig + 3 + l5, &smlen,
                            mmsg, (size_t)(msglen + LBLMQ),
                            sk + 1 + rmdq_sig5_sklen(k)) != MAYO_OK) {
        return -1;
    }
    if (smlen != (size_t)PARAM_sig_bytes(mp)) return -1;
    *siglen_out = 3 + l5 + (int)smlen;
    return 0;
}

int rmdq_hyb1_verify(int level, const unsigned char *pk,
                     const unsigned char *msg, int msglen,
                     const unsigned char *sig, int siglen) {
    static unsigned char lmsg[LBLLAT + RMDQ_SIG5_MAXMSG];
    static unsigned char mmsg[LBLMQ + RMDQ_SIG5_MAXMSG];
    const mayo_params_t *mp = HYB1_MQ(level);
    int k = rmdq_hyb1_k(level), l5, mqlen;
    if (k < 0 || !HYB1_MQ_OK(level) || !pk || !msg || !sig) return 0;
    if (msglen < 0 || msglen > RMDQ_SIG5_MAXMSG - LBLLAT) return 0;
    mqlen = (int)PARAM_sig_bytes(mp);
    if (siglen < 3 + mqlen) return 0;
    if (pk[0] != RMDQ_HYB1_VERSION) return 0;
    if (sig[0] != RMDQ_HYB1_VERSION) return 0;
    l5 = (int)sig[1] | ((int)sig[2] << 8);
    if (siglen != 3 + l5 + mqlen) return 0;
    memcpy(lmsg, LBL_LAT, (size_t)LBLLAT);
    memcpy(lmsg + LBLLAT, msg, (size_t)msglen);
    memcpy(mmsg, LBL_MQ, (size_t)LBLMQ);
    memcpy(mmsg + LBLMQ, msg, (size_t)msglen);
    if (rmdq_sig5_verify(k, pk + 1, lmsg, msglen + LBLLAT,
                         sig + 3, l5) != 1) return 0;
    if (mayo_verify(mp, mmsg, (size_t)(msglen + LBLMQ),
                    sig + 3 + l5, pk + 1 + rmdq_sig5_pklen(k)) != MAYO_OK) {
        return 0;
    }
    return 1;
}
