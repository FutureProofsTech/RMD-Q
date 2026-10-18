#!/usr/bin/env python3
"""Byte-exact cross-check of the C K5 primitives against the Python
reference model (ref/rmdq_primitives.py).

Usage:
    c/primitives_test 200 > /tmp/prim_dump.txt
    python3 tests/check_primitives.py /tmp/prim_dump.txt

The Python model itself is validated against the official `blake3`
package and OpenSSL ChaCha20 (see ref/rmdq_primitives.py selftest).
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                '..', 'ref'))
import rmdq_primitives as P  # noqa: E402


def main(path):
    bad = 0
    n = 0
    for line in open(path):
        parts = line.split()
        if not parts or parts[0] not in ('BLAKE3', 'PRF'):
            continue
        kind = parts[0]
        inlen = int(parts[1])
        if inlen:
            inp = bytes.fromhex(parts[2])
            outlen = int(parts[3])
            got = bytes.fromhex(parts[4])
        else:
            # inlen==0 prints an empty hex token, which split() drops
            inp = b''
            outlen = int(parts[2])
            got = bytes.fromhex(parts[3])
        assert len(inp) == inlen and len(got) == outlen, 'dump parse'
        if kind == 'BLAKE3':
            exp = P.blake3(inp, outlen)
        elif kind == 'PRF':
            exp = P.rmdq_prf_stream(inp, outlen)
        else:
            print('unknown kind', kind)
            return 1
        if got != exp:
            print('MISMATCH case %d: %s inlen=%d outlen=%d' %
                  (n, kind, inlen, outlen))
            bad += 1
        n += 1
    print('C<->Python primitives: checked %d cases: %s' %
          (n, 'OK' if not bad else '%d MISMATCHES' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else '/dev/stdin'))
