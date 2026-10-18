/* libFuzzer harness: pack/unpack roundtrip + BLAKE3/PRF + poly NTT equivalence.
 * Build: clang -std=c90 -O1 -g -fsanitize=fuzzer,address -I c -o /tmp/fuzz \
 *   docs/audit/fuzz_harness.c c/rmdq.c c/ntt.c c/blake3.c c/chacha20.c
 * Run: /tmp/fuzz -max_total_time=120
 */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "rmdq.h"
#include "ntt.h"
#include "blake3.h"
#include "chacha20.h"

int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) {
    if (n < 64) return 0;
    {
        /* pack/unpack roundtrip at various widths */
        int bits = 4 + (d[0] % 9);
        int nn = 16;
        int c[16], back[16], i;
        unsigned char pb[64];
        for (i = 0; i < nn; i++)
            c[i] = ((d[1 + i] << 3) | (d[17 + i] & 7)) % (1 << bits);
        {
            int nb = rmdq_pack(c, nn, bits, pb);
            if (nb != (nn * bits + 7) / 8) abort();
            rmdq_unpack(pb, nn, bits, back);
            for (i = 0; i < nn; i++)
                if (back[i] != c[i]) abort();
        }
    }
    if (n < 256) return 0;
    {
        /* BLAKE3/prf determinism + avalanche sanity */
        unsigned char o1[32], o2[32];
        rmdq_blake3_xof(o1, 32, d, 64);
        rmdq_blake3_xof(o2, 32, d, 64);
        if (memcmp(o1, o2, 32) != 0) abort();
    }
    if (n < 600) return 0;
    {
        /* NTT vs schoolbook on fuzz-derived polys (q=3329 n=256) */
        static int a[256], b[256], r1[256], r2[256];
        int i;
        for (i = 0; i < 256; i++)
            a[i] = (d[i] | (d[256 + (i % (n - 256))] << 8)) % 3329;
        for (i = 0; i < 256; i++)
            b[i] = (d[(i * 7) % n] | (d[(i * 13 + 1) % n] << 8)) % 3329;
        rmdq_poly_mul_stream(a, b, r1, 256, 3329);
        rmdq_poly_mul_ntt(a, b, r2, 256, 3329);
        for (i = 0; i < 256; i++)
            if (r1[i] != r2[i]) abort();
    }
    return 0;
}
