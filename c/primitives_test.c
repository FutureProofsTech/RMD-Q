/* K5 primitive tests: canonical vectors + deterministic dump for the
 * byte-exact cross-check against ref/rmdq_primitives.py.
 *   ./primitives_test          canonical vectors only
 *   ./primitives_test N        also print N deterministic BLAKE3/PRF cases
 * Cross-check: python3 tests/check_primitives.py <dump> (see K5.4).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "blake3.h"
#include "chacha20.h"

static int hexcmp(const unsigned char *got, const char *exp, int n) {
    char buf[1024];
    int i;
    for (i = 0; i < n; i++) sprintf(buf + 2 * i, "%02x", got[i]);
    buf[2 * n] = 0;
    return strcmp(buf, exp) == 0;
}

static unsigned long lcg_state = 123456789UL;
static unsigned lcg(void) {
    lcg_state = lcg_state * 1103515245UL + 12345UL;
    return (unsigned)(lcg_state >> 16) & 0x7FFFu;
}

int main(int argc, char **argv) {
    int ok = 1, i;
    unsigned char out[2048], key[32], nonce[12];
    /* BLAKE3 canonical vectors */
    rmdq_blake3(out, (const unsigned char *)"", 0);
    ok &= hexcmp(out, "af1349b9f5f9a1a6a0404dea36dcc949"
                      "9bcb25c9adc112b7cc9a93cae41f3262", 32);
    rmdq_blake3(out, (const unsigned char *)"abc", 3);
    ok &= hexcmp(out, "6437b3ac38465133ffb63b75273a8db5"
                      "48c558465d79db03fd359c6cd5bd9d85", 32);
    /* ChaCha20 RFC 8439 2.3.2 (block 1) */
    for (i = 0; i < 32; i++) key[i] = (unsigned char)i;
    memcpy(nonce, "\x00\x00\x00\x09\x00\x00\x00\x4a\x00\x00\x00\x00", 12);
    rmdq_chacha20_keystream(out, 64, key, nonce, 1u);
    ok &= hexcmp(out, "10f1e7e4d13b5915500fdd1fa32071c4"
                      "c7d1f4c733c068030422aa9ac3d46c4e"
                      "d2826446079faa0914c2d705d98b02a2"
                      "b5129cd1de164eb9cbd083e8a2503c4e", 64);
    if (!ok) {
        printf("VECTORS FAILED\n");
        return 1;
    }
    printf("VECTORS OK\n");
    if (argc > 1) {
        int n = atoi(argv[1]);
        for (i = 0; i < n; i++) {
            unsigned long inlen = lcg() % 1600;
            unsigned long outlen = 1 + lcg() % 1024;
            unsigned long j;
            unsigned char in[1600];
            for (j = 0; j < inlen; j++) in[j] = (unsigned char)lcg();
            rmdq_blake3_xof(out, outlen, in, inlen);
            printf("BLAKE3 %lu ", inlen);
            for (j = 0; j < inlen; j++) printf("%02x", in[j]);
            printf(" %lu ", outlen);
            for (j = 0; j < outlen; j++) printf("%02x", out[j]);
            printf("\n");
            for (j = 0; j < inlen; j++) in[j] = (unsigned char)lcg();
            rmdq_prf_stream(out, outlen, in, inlen);
            printf("PRF %lu ", inlen);
            for (j = 0; j < inlen; j++) printf("%02x", in[j]);
            printf(" %lu ", outlen);
            for (j = 0; j < outlen; j++) printf("%02x", out[j]);
            printf("\n");
        }
    }
    return 0;
}
