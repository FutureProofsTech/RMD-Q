/* RMD-Q hybrid signature HYB1 KAT harness (K18).
 * Compile-time level: -DLEVEL=512/768/1024; builds hyb1_512/768/1024,
 * each checking tests/kat_hyb1_<LEVEL>.json.
 *
 * Determinism policy (test builds only): the vendored MAYO test library
 * (libmayo_test / libmayo_common_test, NIST AES-CTR DRBG randombytes) is
 * re-seeded with the KAT's 48-byte seed immediately before every
 * MAYO-consuming call; the v5 leg is deterministic by construction
 * (rnd = NULL -> seed derived from mu, K16 KAT line). Keygen and sign
 * are therefore byte-reproducible, and the frozen KAT is a tripwire on
 * the whole vendored build plus the envelope framing.
 *
 * Checks: keygen byte-exact, sign wire byte-exact, re-sign determinism,
 * fresh-DRBG-seed divergence (wire differs, still verifies), verify
 * accept (generated + KAT wire), 14-case tamper battery all reject
 * (including the pk version byte), sk-version signing rejection,
 * pk framing split, size report.
 * Usage: ./hyb1_512 ../tests/kat_hyb1_512.json         (check)
 *        ./hyb1_512 ../tests/kat_hyb1_512.json gen     (regenerate) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "hybrid.h"
#include "sig5.h"
#include <mayo.h>
#include <randombytes.h>

#ifndef LEVEL
#define LEVEL 512
#endif
#define XSTR(x) #x
#define STR(x) XSTR(x)

#define MAXMSG 512
#define MAXPK 8704
#define MAXSK 9344
#define MAXWIRE 8192

#if LEVEL == 512
#define SEED_A "HB512-A-00000000"
#define SEED_S "HB512-S-00000000"
#define MAYO_EXPECT "MAYO_1"
#define TAU_EXPECT 39
#define W_EXPECT 128
#elif LEVEL == 768
#define SEED_A "HB768-A-00000000"
#define SEED_S "HB768-S-00000000"
#define MAYO_EXPECT "MAYO_3"
#define TAU_EXPECT 49
#define W_EXPECT 160
#elif LEVEL == 1024
#define SEED_A "HB1024-A-0000000"
#define SEED_S "HB1024-S-0000000"
#define MAYO_EXPECT "MAYO_5"
#define TAU_EXPECT 60
#define W_EXPECT 160
#else
#error "LEVEL must be 512, 768 or 1024"
#endif

static const unsigned char LBL_LAT[] = "RMDQ-HYB1-LAT-v1";
static const unsigned char LBL_MQ[]  = "RMDQ-HYB1-MQ-v1";
static const char MSG[] = "RMD-Q HYB1 KAT message, level " STR(LEVEL);

static int extract_hex(const char *js, const char *key, unsigned char *out,
                       int maxn) {
    char pat[64];
    const char *p, *q;
    int n = 0;
    {
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    p = strchr(p, '"');
    if (!p) return -1;
    p++;
    q = strchr(p, '"');
    if (!q) return -1;
    while (p + 1 < q && n < maxn) {
        unsigned int v;
        char hb[3];
        hb[0] = p[0];
        hb[1] = p[1];
        hb[2] = 0;
        if (sscanf(hb, "%x", &v) != 1) break;
        out[n++] = (unsigned char)v;
        p += 2;
    }
    return n;
}

static int extract_int(const char *js, const char *key) {
    char pat[64];
    const char *p;
    {
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    return atoi(p + 1);
}

static int extract_str(const char *js, const char *key, char *out, int maxn) {
    char pat[64];
    const char *p, *q;
    int n;
    {
        size_t kl = strlen(key);
        if (kl + 3 > sizeof pat) return -1;
        pat[0] = '"';
        memcpy(pat + 1, key, kl);
        pat[1 + kl] = '"';
        pat[2 + kl] = 0;
    }
    p = strstr(js, pat);
    if (!p) return -1;
    p = strchr(p, ':');
    if (!p) return -1;
    p = strchr(p, '"');
    if (!p) return -1;
    p++;
    q = strchr(p, '"');
    if (!q) return -1;
    n = (int)(q - p);
    if (n >= maxn) return -1;
    memcpy(out, p, (size_t)n);
    out[n] = 0;
    return n;
}

static void put_hex(FILE *f, const unsigned char *b, int n) {
    int i;
    for (i = 0; i < n; i++) fprintf(f, "%02x", (unsigned int)b[i]);
}

static void kat_rng_seed(unsigned char out[48]) {
    int i;
    for (i = 0; i < 48; i++) out[i] = (unsigned char)((LEVEL / 256) + i);
}

static int cmp_buf(const char *label, const unsigned char *a, int la,
                   const unsigned char *b, int lb) {
    int i, n = la < lb ? la : lb;
    if (la != lb) {
        printf("FAIL %s length %d != %d\n", label, la, lb);
        return 1;
    }
    for (i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            printf("FAIL %s first diff at byte %d\n", label, i);
            return 1;
        }
    }
    printf("%s ok (%d bytes byte-exact)\n", label, la);
    return 0;
}

static const mayo_params_t *level_mq(void) {
#ifdef ENABLE_PARAMS_DYNAMIC
#if LEVEL == 512
    return &MAYO_1;
#elif LEVEL == 768
    return &MAYO_3;
#else
    return &MAYO_5;
#endif
#else
    return (const mayo_params_t *)0;
#endif
}

static int level_id(void) {
#if LEVEL == 512
    return RMDQ_HYB1_512;
#elif LEVEL == 768
    return RMDQ_HYB1_768;
#else
    return RMDQ_HYB1_1024;
#endif
}

int main(int argc, char **argv) {
    FILE *f;
    long len;
    char *js;
    static unsigned char seedA[17] = SEED_A;
    static unsigned char seedS[17] = SEED_S;
    static unsigned char rng[48], msg[MAXMSG];
    static unsigned char pk[MAXPK], sk[MAXSK];
    static unsigned char gen[MAXWIRE], gen2[MAXWIRE], bad[MAXWIRE + 8];
    static unsigned char katpk[MAXPK], katsk[MAXSK];
    static unsigned char katwire[MAXWIRE], katv5[MAXWIRE], katmq[MAXWIRE];
    static unsigned char katpk5[MAXPK], katmayopk[MAXPK], badpk[MAXPK];
    static unsigned char badsk[MAXSK];
    const mayo_params_t *mp = level_mq();
    (void)mp; /* fixed-variant builds: PARAM_* ignore the pointer */
    int lid = level_id();
    int k = rmdq_hyb1_k(lid);
    int pklen = rmdq_hyb1_pklen(lid);
    int sklen = rmdq_hyb1_sklen(lid);
    int maxwire = rmdq_hyb1_siglen_max(lid);
    int fails = 0, nmsg, genlen = 0, gen2len = 0;
    int katlen, katv5len, katmqlen, katpklen, katsklen;
    int katpk5len, katmayopklen, l5, mqlen;
    int gen_mode = 0;
    char katparam[32];

    if (argc < 2 || argc > 3) {
        printf("usage: hyb1_%d kat.json [gen]\n", LEVEL);
        return 2;
    }
    if (argc == 3 && strcmp(argv[2], "gen") == 0) gen_mode = 1;

    kat_rng_seed(rng);
    nmsg = (int)sizeof MSG - 1;
    if (nmsg > MAXMSG) return 1;
    memcpy(msg, MSG, (size_t)nmsg);
    if (pklen <= 0 || sklen <= 0 || maxwire <= 0 || pklen > MAXPK ||
        sklen > MAXSK || maxwire > MAXWIRE) {
        printf("FAIL size limits\n");
        return 1;
    }

    if (gen_mode) {
        randombytes_init(rng, NULL, 256);
        if (rmdq_hyb1_keygen(lid, seedA, seedS, pk, sk) != 0) {
            printf("FAIL keygen\n");
            return 1;
        }
        randombytes_init(rng, NULL, 256);
        if (rmdq_hyb1_sign(lid, sk, msg, nmsg, NULL, gen, &genlen) != 0) {
            printf("FAIL sign\n");
            return 1;
        }
        l5 = (int)gen[1] | ((int)gen[2] << 8);
        mqlen = genlen - 3 - l5;
        f = fopen(argv[1], "wb");
        if (!f) { printf("FAIL open for write\n"); return 1; }
        fprintf(f, "{\n \"level\": %d,\n", LEVEL);
        fprintf(f, " \"k\": %d, \"tau\": %d, \"w\": %d, \"eta_e\": 2,\n",
                k, TAU_EXPECT, W_EXPECT);
        fprintf(f, " \"lbl_lat_hex\": \"");
        put_hex(f, LBL_LAT, (int)sizeof LBL_LAT - 1);
        fprintf(f, "\",\n \"lbl_mq_hex\": \"");
        put_hex(f, LBL_MQ, (int)sizeof LBL_MQ - 1);
        fprintf(f, "\",\n \"seed_A_hex\": \"");
        put_hex(f, seedA, 16);
        fprintf(f, "\",\n \"seed_S_hex\": \"");
        put_hex(f, seedS, 16);
        fprintf(f, "\",\n \"mayo_param\": \"%s\",\n", PARAM_name(mp));
        fprintf(f, " \"mayo_rng_seed_hex\": \"");
        put_hex(f, rng, 48);
        fprintf(f, "\",\n \"mayo_cpk_bytes\": %d, \"mayo_csk_bytes\": %d, "
                "\"mayo_sig_bytes\": %d,\n",
                (int)PARAM_cpk_bytes(mp), (int)PARAM_csk_bytes(mp),
                (int)PARAM_sig_bytes(mp));
        fprintf(f, " \"msg_hex\": \"");
        put_hex(f, msg, nmsg);
        fprintf(f, "\",\n \"pk_len\": %d, \"sk_len\": %d,\n", pklen, sklen);
        fprintf(f, " \"pk_hex\": \"");
        put_hex(f, pk, pklen);
        fprintf(f, "\",\n \"sk_hex\": \"");
        put_hex(f, sk, sklen);
        fprintf(f, "\",\n \"pk5_hex\": \"");
        put_hex(f, pk + 1, rmdq_sig5_pklen(k));
        fprintf(f, "\",\n \"mayopk_hex\": \"");
        put_hex(f, pk + 1 + rmdq_sig5_pklen(k), (int)PARAM_cpk_bytes(mp));
        fprintf(f, "\",\n \"v5_wire_len\": %d,\n \"v5_wire_hex\": \"", l5);
        put_hex(f, gen + 3, l5);
        fprintf(f, "\",\n \"mq_sig_hex\": \"");
        put_hex(f, gen + 3 + l5, mqlen);
        fprintf(f, "\",\n \"sig_wire_len\": %d,\n \"sig_wire_hex\": \"",
                genlen);
        put_hex(f, gen, genlen);
        fprintf(f, "\"\n}\n");
        fclose(f);
        printf("wrote %s (pk=%d sk=%d sig=%d, v5=%d mq=%d)\n",
               argv[1], pklen, sklen, genlen, l5, mqlen);
        return 0;
    }

    /* ----- check mode ----- */
    f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL open\n"); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 1; }
    len = ftell(f);
    if (len <= 0 || len > (1L << 24)) { fclose(f); return 1; }
    fseek(f, 0, SEEK_SET);
    js = (char *)malloc((size_t)len + 1);
    if (!js) { fclose(f); return 1; }
    if (fread(js, 1, (size_t)len, f) != (size_t)len) {
        fclose(f);
        free(js);
        return 1;
    }
    fclose(f);
    js[len] = 0;

    if (extract_int(js, "level") != LEVEL ||
        extract_int(js, "k") != k ||
        extract_int(js, "tau") != TAU_EXPECT ||
        extract_int(js, "w") != W_EXPECT ||
        extract_int(js, "eta_e") != 2) {
        printf("FAIL level/params fields\n");
        free(js);
        return 1;
    }
    if (extract_str(js, "mayo_param", katparam, sizeof katparam) < 0 ||
        strcmp(katparam, MAYO_EXPECT) != 0 ||
        strcmp(PARAM_name(mp), MAYO_EXPECT) != 0) {
        printf("FAIL mayo param name\n");
        free(js);
        return 1;
    }
    if (extract_hex(js, "lbl_lat_hex", katv5, MAXWIRE) !=
            (int)sizeof LBL_LAT - 1 ||
        memcmp(katv5, LBL_LAT, sizeof LBL_LAT - 1) != 0 ||
        extract_hex(js, "lbl_mq_hex", katmq, MAXWIRE) !=
            (int)sizeof LBL_MQ - 1 ||
        memcmp(katmq, LBL_MQ, sizeof LBL_MQ - 1) != 0) {
        printf("FAIL label pins\n");
        free(js);
        return 1;
    }
    if (extract_hex(js, "seed_A_hex", seedA, 16) != 16 ||
        extract_hex(js, "seed_S_hex", seedS, 16) != 16 ||
        extract_hex(js, "mayo_rng_seed_hex", rng, 48) != 48) {
        printf("FAIL parse seeds\n");
        free(js);
        return 1;
    }
    nmsg = extract_hex(js, "msg_hex", msg, MAXMSG);
    if (nmsg <= 0) { printf("FAIL parse msg\n"); free(js); return 1; }
    if (extract_int(js, "pk_len") != pklen ||
        extract_int(js, "sk_len") != sklen ||
        extract_int(js, "mayo_cpk_bytes") != (int)PARAM_cpk_bytes(mp) ||
        extract_int(js, "mayo_csk_bytes") != (int)PARAM_csk_bytes(mp) ||
        extract_int(js, "mayo_sig_bytes") != (int)PARAM_sig_bytes(mp)) {
        printf("FAIL size law\n");
        free(js);
        return 1;
    }
    katpklen = extract_hex(js, "pk_hex", katpk, MAXPK);
    katsklen = extract_hex(js, "sk_hex", katsk, MAXSK);
    katpk5len = extract_hex(js, "pk5_hex", katpk5, MAXPK);
    katmayopklen = extract_hex(js, "mayopk_hex", katmayopk, MAXPK);
    katlen = extract_hex(js, "sig_wire_hex", katwire, MAXWIRE);
    katv5len = extract_hex(js, "v5_wire_hex", katv5, MAXWIRE);
    katmqlen = extract_hex(js, "mq_sig_hex", katmq, MAXWIRE);
    if (katpklen != pklen || katsklen != sklen ||
        katpk5len != rmdq_sig5_pklen(k) ||
        katmayopklen != (int)PARAM_cpk_bytes(mp) ||
        katlen != extract_int(js, "sig_wire_len") ||
        katv5len != extract_int(js, "v5_wire_len") ||
        katmqlen != (int)PARAM_sig_bytes(mp)) {
        printf("FAIL parse lengths\n");
        free(js);
        return 1;
    }
    printf("KAT: level=%d k=%d mayo=%s pk=%dB sk=%dB sig=%dB (v5=%d mq=%d)\n",
           LEVEL, k, PARAM_name(mp), pklen, sklen, katlen, katv5len, katmqlen);

    if (katwire[0] != RMDQ_HYB1_VERSION) {
        printf("FAIL version byte\n");
        fails++;
    }
    l5 = (int)katwire[1] | ((int)katwire[2] << 8);
    if (l5 != katv5len || memcmp(katwire + 3, katv5, (size_t)l5) != 0 ||
        memcmp(katwire + 3 + l5, katmq, (size_t)katmqlen) != 0) {
        printf("FAIL wire framing\n");
        fails++;
    }
    if (memcmp(katpk + 1, katpk5, (size_t)katpk5len) != 0 ||
        memcmp(katpk + 1 + katpk5len, katmayopk,
               (size_t)katmayopklen) != 0) {
        printf("FAIL pk framing\n");
        fails++;
    }
    if (fails) { free(js); return 1; }

    /* (1) keygen byte-exact */
    randombytes_init(rng, NULL, 256);
    if (rmdq_hyb1_keygen(lid, seedA, seedS, pk, sk) != 0) {
        printf("FAIL keygen\n");
        free(js);
        return 1;
    }
    fails += cmp_buf("keygen pk", pk, pklen, katpk, katpklen);
    fails += cmp_buf("keygen sk", sk, sklen, katsk, katsklen);

    /* (2) sign byte-exact */
    randombytes_init(rng, NULL, 256);
    if (rmdq_hyb1_sign(lid, sk, msg, nmsg, NULL, gen, &genlen) != 0) {
        printf("FAIL sign\n");
        free(js);
        return 1;
    }
    fails += cmp_buf("sign wire", gen, genlen, katwire, katlen);

    /* (3) re-sign determinism (fresh DRBG init => same wire) */
    randombytes_init(rng, NULL, 256);
    if (rmdq_hyb1_sign(lid, sk, msg, nmsg, NULL, gen2, &gen2len) != 0) {
        printf("FAIL re-sign\n");
        free(js);
        return 1;
    }
    fails += cmp_buf("re-sign wire", gen2, gen2len, gen, genlen);

    /* (4) divergent DRBG seed => divergent wire, both verify */
    rng[0] ^= 0x01;
    randombytes_init(rng, NULL, 256);
    if (rmdq_hyb1_sign(lid, sk, msg, nmsg, NULL, gen2, &gen2len) != 0) {
        printf("FAIL divergent sign\n");
        free(js);
        return 1;
    }
    rng[0] ^= 0x01;
    if (gen2len != genlen || memcmp(gen2, gen, (size_t)genlen) == 0) {
        printf("FAIL divergent wire identical\n");
        fails++;
    } else if (rmdq_hyb1_verify(lid, pk, msg, nmsg, gen2, gen2len) != 1) {
        printf("FAIL divergent wire verify\n");
        fails++;
    } else printf("divergent-seed wire ok (differs, verifies)\n");

    /* (5) verify accepts generated + KAT wires */
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, gen, genlen) != 1) {
        printf("FAIL verify (generated)\n");
        fails++;
    } else printf("verify ok (generated)\n");
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, katwire, katlen) != 1) {
        printf("FAIL verify (KAT wire)\n");
        fails++;
    } else printf("verify ok (KAT wire)\n");

    /* (6) signing rejects a wrong sk version byte (sk[0] is not key data) */
    memcpy(badsk, sk, (size_t)sklen);
    badsk[0] ^= 1;
    if (rmdq_hyb1_sign(lid, badsk, msg, nmsg, NULL, gen2, &gen2len) == 0) {
        printf("FAIL sk version accepted\n"); fails++;
    }

    /* (7) tamper battery: 14 rejects */
    memcpy(bad, gen, (size_t)genlen);
    bad[0] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL version flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[1] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL len5 flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[3] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL v5 head flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[3 + l5 - 1] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL v5 tail flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[3 + (l5 >> 1)] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL v5 middle flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[3 + l5] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL mq head flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[3 + l5 + 1] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL mq salt flip accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[genlen - 1] ^= 1;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen) != 0) {
        printf("FAIL mq tail flip accepted\n"); fails++;
    }
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, gen, genlen - 1) != 0) {
        printf("FAIL truncation accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    bad[genlen] = 0;
    if (rmdq_hyb1_verify(lid, pk, msg, nmsg, bad, genlen + 1) != 0) {
        printf("FAIL extension accepted\n"); fails++;
    }
    {
        int wrong = (lid == RMDQ_HYB1_512) ? RMDQ_HYB1_768 : RMDQ_HYB1_512;
        if (rmdq_hyb1_verify(wrong, pk, msg, nmsg, gen, genlen) != 0) {
            printf("FAIL wrong level accepted\n"); fails++;
        }
    }
    {
        static unsigned char msg2[MAXMSG];
        memcpy(msg2, msg, (size_t)nmsg);
        msg2[nmsg - 1] ^= 1;
        if (rmdq_hyb1_verify(lid, pk, msg2, nmsg, gen, genlen) != 0) {
            printf("FAIL message flip accepted\n"); fails++;
        }
    }
    memcpy(badpk, pk, (size_t)pklen);
    badpk[0] ^= 1;
    if (rmdq_hyb1_verify(lid, badpk, msg, nmsg, gen, genlen) != 0) {
        printf("FAIL pk version accepted\n"); fails++;
    }
    memcpy(bad, gen, (size_t)genlen);
    memcpy(badpk, pk, (size_t)pklen);
    badpk[1] ^= 1;
    if (rmdq_hyb1_verify(lid, badpk, msg, nmsg, gen, genlen) != 0) {
        printf("FAIL pk corruption accepted\n"); fails++;
    }
    if (!fails) printf("tamper battery ok (14 rejects)\n");

    /* (8) size report */
    printf("sizes: pk=%dB sk=%dB sig=%dB sig-max=%dB (frame=3B)\n",
           pklen, sklen, genlen, maxwire);
    free(js);
    if (fails) { printf("FAILURES: %d\n", fails); return 1; }
    printf("hyb1_%d KAT PASSED\n", LEVEL);
    return 0;
}
