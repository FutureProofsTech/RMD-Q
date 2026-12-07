/* kat_verify: blind KAT-bundle check THROUGH THE PUBLIC API (milestone M5).
 * Usage: ./kat_verify <kat.json>
 * Reads seeds/message/expected values from the KAT, runs ONLY
 * rmdq_api.h entry points (keygen/encaps/decaps), and checks:
 *   (1) API pk unpacks to KAT b_flat (keygen exactness),
 *   (2) API encaps K == KAT K_hex (encaps exactness),
 *   (3) API decaps K == K_hex with ok=1 (roundtrip),
 *   (4) API tamper (ct[0]^=1) -> ok=0 (reject works),
 *   (5) KAT tamper replication -> K == KAT K_reject_hex (reject exactness).
 * No harness internals are used: this is what an outsider runs.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "rmdq_api.h"
#include "rmdq.h"

#define N 256
#define Q 3329
#define KMAX 4

static int extract_ints(const char *js, const char *key, int *out, int maxn) {
    char pat[64];
    const char *p;
    int n = 0;
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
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
        while (*p==' '||*p=='\n'||*p=='\r'||*p=='\t'||*p==','||*p=='[') p++;
        if (*p == ']' || *p == 0) break;
        out[n++] = atoi(p);
        if (*p=='-') p++;
        while (*p>='0'&&*p<='9') p++;
    }
    return n;
}
static int extract_hex(const char *js, const char *key, unsigned char *out, int maxn) {
    char pat[64];
    const char *p, *q;
    int n = 0;
    {
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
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
        /* bounded key-pattern build (no sprintf): fixed 64B buffer,
         * keys are short literals; overlong keys rejected loudly */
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

int main(int argc, char **argv) {
    FILE *f;
    long len;
    char *js;
    static unsigned char seedA[16], seedP[16], seedS[16], m[32];
    static unsigned char Kexp[32], Krej[32];
    static unsigned char pk[32 + KMAX * 256 * 12 / 8], sk[64 + 32 + KMAX * 256 * 12 / 8 + 32 + KMAX * 256 * 12 / 8];
    static unsigned char ct[2048], K[32], K2[32];
    static int bkat[KMAX * 256], u[KMAX * 256], v[256], cu[KMAX * 256], cv[256];
    static int bp[KMAX * 256];
    int fails = 0, k, cbd, w, eta_e, du = 0, comp = 0, i;

    if (argc != 2) { printf("usage: kat_verify kat.json\n"); return 2; }
    f = fopen(argv[1], "rb");
    if (!f) { printf("FAIL open\n"); return 1; }
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); printf("FAIL seek\n"); return 1; }
    len = ftell(f);
    if (len <= 0 || len > (1 << 24)) { fclose(f); printf("FAIL size\n"); return 1; }
    fseek(f, 0, SEEK_SET);
    {
        size_t ulen = (size_t)len, got;
        js = (char *)malloc(ulen + 1);
        if (!js) { fclose(f); return 1; }
        got = fread(js, 1, ulen, f);
        fclose(f);
        if (got != ulen) { free(js); return 1; }
        js[got] = 0;
    }
    k = extract_int(js, "k");
    w = extract_int(js, "w");
    eta_e = extract_int(js, "eta_e");
    if (k < 2 || k > 4 || w <= 0 || eta_e <= 0) { printf("FAIL params\n"); return 1; }
    {
        int _du = extract_int(js, "du");
        if (_du > 0) { du = _du; comp = 1; }
    }
    cbd = 0;
    {
        /* sampling flag via second scan: "cbd" substring means CBD flavor */
        if (strstr(js, "\"sampling\"") && strstr(js, "\"cbd\"")) cbd = 1;
    }
    if (extract_hex(js, "seed_A_hex", seedA, 16) != 16 ||
        extract_hex(js, "seed_P_hex", seedP, 16) != 16 ||
        extract_hex(js, "seed_S_hex", seedS, 16) != 16 ||
        extract_hex(js, "m_hex", m, 32) != 32 ||
        extract_hex(js, "K_hex", Kexp, 32) != 32 ||
        extract_hex(js, "K_reject_hex", Krej, 32) != 32 ||
        extract_ints(js, "b_flat", bkat, k * N) != k * N) {
        free(js);
        printf("FAIL parse\n");
        return 1;
    }
    if (extract_ints(js, "u_flat", u, k * N) != k * N ||
        extract_ints(js, "v", v, N) != N) {
        free(js);
        printf("FAIL parse ct\n");
        return 1;
    }
    if (du > 0) {
        if (extract_ints(js, "cu_flat", cu, k * N) != k * N ||
            extract_ints(js, "cv", cv, N) != N) {
            free(js);
            printf("FAIL parse comp\n");
            return 1;
        }
    }
    free(js);
    printf("KAT: k=%d %s w=%d eta_e=%d%s\n", k, cbd ? "cbd" : "sparse", w, eta_e,
           du > 0 ? " compressed" : "");

    /* (0) invalid parameters must be rejected, not crash.  eta_e=13 was a
     * stack overflow before the K20 guard; w=0 made a zero secret. */
    if (rmdq_kem_keygen(k, 1, w, 13, seedA, seedP, seedS, pk, sk) == 0) {
        printf("FAIL keygen eta_e=13 accepted\n"); fails++;
    }
    if (rmdq_kem_keygen(k, 0, 0, eta_e, seedA, seedP, seedS, pk, sk) == 0) {
        printf("FAIL keygen w=0 accepted\n"); fails++;
    }
    if (rmdq_kem_keygen(k, 2, w, eta_e, seedA, seedP, seedS, pk, sk) == 0) {
        printf("FAIL keygen cbd=2 accepted\n"); fails++;
    }

    /* (1) keygen through the API; pk must unpack to KAT b */
    if (rmdq_kem_keygen(k, cbd, w, eta_e, seedA, seedP, seedS, pk, sk) != 0) {
        printf("FAIL keygen\n");
        return 1;
    }
    if (memcmp(pk, seedA, 16) != 0 || memcmp(pk + 16, seedP, 16) != 0) {
        printf("FAIL pk seeds\n");
        fails++;
    }
    rmdq_unpack(pk + 32, k * N, 12, bp);
    for (i = 0; i < k * N; i++) if (bp[i] != bkat[i]) {
        printf("FAIL pk b[%d]\n", i);
        fails++;
        break;
    }
    if (!fails) printf("keygen ok (pk byte-exact)\n");

    /* (2) encaps through the API; K must match */
    if (rmdq_kem_encaps(k, cbd, w, eta_e, comp, pk, m, ct, K) != 0) {
        printf("FAIL encaps\n");
        return 1;
    }
    if (memcmp(K, Kexp, 32) != 0) { printf("FAIL K\n"); fails++; }
    else printf("encaps K ok\n");

    /* (3) decaps roundtrip */
    {
        int ok = rmdq_kem_decaps(k, cbd, w, eta_e, comp, sk, ct, K2);
        if (!ok || memcmp(K2, Kexp, 32) != 0) { printf("FAIL decaps\n"); fails++; }
        else printf("decaps ok\n");
    }

    /* (3b) invalid parameters on the encaps/decaps entry points */
    if (rmdq_kem_encaps(k, 1, w, 13, comp, pk, m, ct, K) == 0) {
        printf("FAIL encaps eta_e=13 accepted\n"); fails++;
    }
    if (rmdq_kem_decaps(k, 1, w, 13, comp, sk, ct, K2) != -1) {
        printf("FAIL decaps eta_e=13 not rejected\n"); fails++;
    }

    /* (4) blind tamper -> must reject */
    {
        static unsigned char ctbad[2048];
        int ctl = rmdq_kem_ctlen_mode(k, comp), ok;
        memcpy(ctbad, ct, (size_t)ctl);
        ctbad[0] ^= 1;
        ok = rmdq_kem_decaps(k, cbd, w, eta_e, comp, sk, ctbad, K2);
        if (ok) { printf("FAIL tamper accepted\n"); fails++; }
        else printf("tamper rejected ok\n");
    }

    /* (5) KAT tamper replication -> exact reject key */
    {
        static unsigned char wire[2048], Kro[32];
        int ctl = rmdq_kem_ctlen_mode(k, comp), ok, nb;
        if (du > 0) {
            /* comp KAT tamper: cv[0] = (cv[0]+1) % 2^dv, dv from sizes */
            int dv = (ctl * 8 - k * N * du) / N, pub;
            static int cvb[256];
            if (dv < 1 || dv > 12) { printf("FAIL unexpected du/dv\n"); return 1; }
            memcpy(cvb, cv, sizeof(cvb));
            cvb[0] = (cvb[0] + 1) % (1 << dv);
            pub = rmdq_pack(cu, k * N, du, wire);
            pub += rmdq_pack(cvb, N, dv, wire + pub);
            nb = pub;
        } else {
            /* plain KAT tamper: v[0] = (v[0]+1) % q, re-encode wire */
            static int vb[256];
            memcpy(vb, v, sizeof(vb));
            vb[0] = (vb[0] + 1) % Q;
            nb = rmdq_pack(u, k * N, 12, wire);
            nb += rmdq_pack(vb, N, 12, wire + nb);
        }
        if (nb != ctl) { printf("FAIL wire len\n"); fails++; }
        else {
            ok = rmdq_kem_decaps(k, cbd, w, eta_e, comp, sk, wire, Kro);
            if (ok || memcmp(Kro, Krej, 32) != 0) { printf("FAIL K_reject\n"); fails++; }
            else printf("K_reject ok\n");
        }
    }

    if (!fails) printf("KAT-VERIFY PASSED (%s)\n", argv[1]);
    return fails ? 1 : 0;
}
