/* RMD-Q-SIG v4 KAT cross-check (tests/kat_sig4_{512,768,1024}.json).
 * K selectable at compile time: -DK=2/3/4 (default 2).
 * Checks: (1) keygen s/e/b/P byte-exact vs KAT, (2) sign wire byte-exact
 * vs sig_wire_hex (full compare + first-diff report), (3) verify accepts
 * KAT and generated wires, (4) tamper/truncate/extend/length-corruption
 * reject, (5) hint_vectors: re-sign and compare byte-exact.
 * Usage: ./sig4_512 ../tests/kat_sig4_512.json */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "sig4.h"

#ifndef K
#define K 2
#endif
#define N 256
#define KMAX 4
#define MAXWIRE 8192

static int extract_ints(const char *js, const char *key, int *out, int maxn) {
    char pat[64];
    const char *p;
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
    p = strchr(p, '[');
    if (!p) return -1;
    p++;
    while (*p && *p != ']' && n < maxn) {
        while (*p == ' ' || *p == '\n' || *p == '\r' || *p == '\t' ||
               *p == ',' || *p == '[') p++;
        if (*p == ']' || *p == 0) break;
        out[n++] = atoi(p);
        if (*p == '-') p++;
        while (*p >= '0' && *p <= '9') p++;
    }
    return n;
}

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
        char hb[3] = {p[0], p[1], 0};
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

static void unpack23loc(const unsigned char *in, int n, int *v) {
    int i;
    for (i = 0; i < n; i++)
        v[i] = (int)in[3 * i] | ((int)in[3 * i + 1] << 8) |
               ((int)in[3 * i + 2] << 16);
}

static int cmp_wire(const char *label, const unsigned char *a, int la,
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

int main(int argc, char **argv) {
    FILE *f;
    long len;
    char *js;
    static unsigned char seedA[16], seedP[16], seedS[16], msg[512];
    static unsigned char pk[8192], sk[16384], gen[MAXWIRE], bad[MAXWIRE + 8];
    static unsigned char katwire[MAXWIRE], hmsg[512], hwire[MAXWIRE];
    static int sflat[KMAX * N], eflat[KMAX * N], bflat[KMAX * N];
    static int trikat[16 * 16 * 3], s2[KMAX * N], e2[KMAX * N];
    static int b2[KMAX * N], t2[16 * 16 * 3];
    int fails = 0, i, t, m, w, eta_e, nmsg, nh, siglen, glen;
    int k_kat, tau_kat, wl_kat, pklen, sklen, nv, off;

    if (argc != 2) { printf("usage: sig4_kat kat.json\n"); return 2; }
    f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL open\n"); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); printf("FAIL seek\n"); return 1; }
    len = ftell(f);
    if (len <= 0 || len > (1 << 24)) { fclose(f); printf("FAIL size\n"); return 1; }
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

    t = extract_int(js, "t");
    m = extract_int(js, "m");
    w = extract_int(js, "w");
    eta_e = extract_int(js, "eta_e");
    k_kat = extract_int(js, "k");
    tau_kat = extract_int(js, "tau");
    nh = extract_int(js, "nhints");
    wl_kat = extract_int(js, "sig_wire_len");
    if (k_kat != K || t <= 0 || t > 16 || m <= 0 || m > 16 || w <= 0 ||
        eta_e < 1 || wl_kat <= 0 || wl_kat > MAXWIRE) {
        printf("FAIL params\n");
        free(js);
        return 1;
    }
    if (extract_hex(js, "seed_A_hex", seedA, 16) != 16 ||
        extract_hex(js, "seed_P_hex", seedP, 16) != 16 ||
        extract_hex(js, "seed_S_hex", seedS, 16) != 16) {
        printf("FAIL parse seeds\n");
        free(js);
        return 1;
    }
    nmsg = extract_hex(js, "msg_hex", msg, 512);
    if (nmsg <= 0) { printf("FAIL parse msg\n"); free(js); return 1; }
    if (extract_ints(js, "s_flat", sflat, K * N) != K * N ||
        extract_ints(js, "e_flat", eflat, K * N) != K * N ||
        extract_ints(js, "b_flat", bflat, K * N) != K * N ||
        extract_ints(js, "P_triples", trikat, 3 * t * m) != 3 * t * m) {
        printf("FAIL parse key material\n");
        free(js);
        return 1;
    }
    if (extract_hex(js, "sig_wire_hex", katwire, MAXWIRE) != wl_kat) {
        printf("FAIL parse wire\n");
        free(js);
        return 1;
    }
    if (extract_int(js, "kappa") != 0) printf("note: KAT kappa != 0\n");
    pklen = rmdq_sig4_pklen(K, t, m);
    sklen = rmdq_sig4_sklen(K, t, m);
    printf("KAT: K=%d t=%d m=%d tau=%d nhints=%d wire=%dB pk=%d sk=%d\n",
           K, t, m, tau_kat, nh, wl_kat, pklen, sklen);

    /* (1) keygen; compare s/e/b/P byte-exact */
    if (rmdq_sig4_keygen(K, t, m, w, eta_e, seedA, seedP, seedS, pk, sk) != 0) {
        printf("FAIL keygen\n");
        free(js);
        return 1;
    }
    unpack23loc(sk, K * N, s2);
    unpack23loc(sk + 3 * K * N, K * N, e2);
    unpack23loc(pk + 32, K * N, b2);
    for (i = 0; i < K * N && !fails; i++) {
        if (s2[i] != sflat[i]) { printf("FAIL s at %d\n", i); fails++; }
        if (e2[i] != eflat[i]) { printf("FAIL e at %d\n", i); fails++; }
        if (b2[i] != bflat[i]) { printf("FAIL b at %d\n", i); fails++; }
    }
    for (i = 0; i < t * m && !fails; i++) {
        off = 32 + 3 * K * N + 7 * i;
        t2[3 * i] = (int)pk[off] | ((int)pk[off + 1] << 8) |
                    ((int)pk[off + 2] << 16);
        t2[3 * i + 1] = (int)pk[off + 3] | ((int)pk[off + 4] << 8);
        t2[3 * i + 2] = (int)pk[off + 5] | ((int)pk[off + 6] << 8);
        if (t2[3 * i] != trikat[3 * i] ||
            t2[3 * i + 1] != trikat[3 * i + 1] ||
            t2[3 * i + 2] != trikat[3 * i + 2]) {
            printf("FAIL P triple %d\n", i);
            fails++;
        }
    }
    if (!fails) printf("keygen ok (s/e/b/P byte-exact)\n");

    /* (2) sign; wire byte-exact */
    if (rmdq_sig4_sign(K, t, m, sk, msg, nmsg, NULL, gen, &siglen) != 0) {
        printf("FAIL sign\n");
        free(js);
        return 1;
    }
    fails += cmp_wire("sign wire", gen, siglen, katwire, wl_kat);
    {
        const char *dump = getenv("SIG4_DUMP");
        if (dump) {
            FILE *df = fopen(dump, "wb");
            if (df) {
                fwrite(gen, 1, (size_t)siglen, df);
                fclose(df);
            }
        }
    }

    /* (3) verify accepts generated + KAT wires */
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, gen, siglen) != 1) {
        printf("FAIL verify (generated)\n");
        fails++;
    } else printf("verify ok (generated)\n");
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, katwire, wl_kat) != 1) {
        printf("FAIL verify (KAT wire)\n");
        fails++;
    }

    /* (4) tamper battery: all must reject */
    memcpy(bad, gen, (size_t)siglen);
    bad[0] ^= 1;
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
        printf("FAIL ctilde flip accepted\n");
        fails++;
    }
    memcpy(bad, gen, (size_t)siglen);
    bad[32 + 3 * t + 100] ^= 1;
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
        printf("FAIL z flip accepted\n");
        fails++;
    }
    /* z_mq tamper at a variable that occurs in P (trikat[1] = vi of the
     * first term); byte 2*(v0%4)+1 of the packed group lies fully inside
     * the 18-bit field of v0. Unused-variable tampering is a known no-op
     * for planted systems, hence the anchored choice. */
    {
        int v0 = trikat[1];
        if (v0 >= 0 && v0 < K * N) {
            memcpy(bad, gen, (size_t)siglen);
            off = 32 + 3 * t + K * 576 + (v0 / 4) * 9 + 2 * (v0 % 4) + 1;
            bad[off] ^= 1;
            if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
                printf("FAIL z_mq used-var flip accepted\n");
                fails++;
            }
        }
    }
    memcpy(bad, gen, (size_t)siglen);
    bad[siglen - 1] ^= 1;
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
        printf("FAIL tail flip accepted\n");
        fails++;
    }
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, gen, siglen - 1) != 0) {
        printf("FAIL truncation accepted\n");
        fails++;
    }
    memcpy(bad, gen, (size_t)siglen);
    bad[siglen] = 0;
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen + 1) != 0) {
        printf("FAIL extension accepted\n");
        fails++;
    }
    memcpy(bad, gen, (size_t)siglen);
    off = 32 + 3 * t + 2 * K * 576;
    bad[off] = 0xFF;
    bad[off + 1] = 0xFF;
    if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
        printf("FAIL nh corruption accepted\n");
        fails++;
    }
    if (nh >= 2) {
        memcpy(bad, gen, (size_t)siglen);
        bad[off + 2] = gen[off + 4];
        bad[off + 3] = gen[off + 5];
        bad[off + 4] = gen[off + 2];
        bad[off + 5] = gen[off + 3];
        if (rmdq_sig4_verify(K, t, m, pk, msg, nmsg, bad, siglen) != 0) {
            printf("FAIL hint order accepted\n");
            fails++;
        }
    }
    if (!fails) printf("tamper battery rejected\n");

    /* (5) hint_vectors: re-sign with their messages; compare byte-exact */
    {
        const char *reg = strstr(js, "\"hint_vectors\"");
        nv = 0;
        while (reg && nv < 4) {
            int n2 = extract_hex(reg, "msg_hex", hmsg, 512);
            int nw = extract_hex(reg, "sig_wire_hex", hwire, MAXWIRE);
            int wl = extract_int(reg, "sig_wire_len");
            char label[64];
            if (n2 <= 0 || nw <= 0 || wl <= 0) break;
            if (rmdq_sig4_sign(K, t, m, sk, hmsg, n2, NULL, gen, &glen) !=
                0) {
                printf("FAIL hint-vector %d sign\n", nv);
                fails++;
            } else {
                label[0] = 'h';
                label[1] = 'v';
                label[2] = (char)('0' + nv);
                label[3] = 0;
                fails += cmp_wire(label, gen, glen, hwire, wl);
                if (rmdq_sig4_verify(K, t, m, pk, hmsg, n2, gen, glen) != 1) {
                    printf("FAIL hint-vector %d verify\n", nv);
                    fails++;
                }
            }
            nv++;
            reg = strstr(reg, "\"sig_wire_len\"");
            if (reg) reg++;
        }
        if (nv == 0) {
            printf("FAIL no hint_vectors parsed\n");
            fails++;
        } else {
            printf("hint vectors checked: %d\n", nv);
        }
    }

    free(js);
    if (fails) {
        printf("SIG4 KAT CROSS-CHECK FAILED (K=%d, %d failures)\n", K, fails);
        return 1;
    }
    printf("C SIG4 KAT CROSS-CHECK PASSED (K=%d)\n", K);
    return 0;
}
