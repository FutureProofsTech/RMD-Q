"""K5 primitive suite reference model (pure Python, no deps).

BLAKE3 (hash + XOF, unkeyed) and ChaCha20 (RFC 8439 keystream), plus the
RMD-Q PRF-stream construction that replaces the SHAKE stream roles:

    rmdq_prf_stream(in, outlen) = ChaCha20_keystream(
        key = BLAKE3(b"RMDQ-prf" || in, 32), nonce = 0^12, counter = 0)

Validation (python3 ref/rmdq_primitives.py):
  - BLAKE3 vs the official `blake3` package (if installed) and the two
    embedded canonical vectors (empty, "abc")
  - ChaCha20 vs `cryptography` (OpenSSL) and the RFC 8439 2.3.2 vector
The C implementation (c/blake3.c, c/chacha20.c) must match this model
byte for byte (tests/primitives cross-check + KATs).
"""

MASK = 0xFFFFFFFF

IV = [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
      0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

CHUNK_START = 1
CHUNK_END = 2
PARENT = 4
ROOT = 8

PERM = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]


def _rotr(x, n):
    return ((x >> n) | (x << (32 - n))) & MASK


def _g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & MASK
    s[d] = _rotr(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotr(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & MASK
    s[d] = _rotr(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotr(s[b] ^ s[c], 7)


def _round(s, m):
    _g(s, 0, 4, 8, 12, m[0], m[1])
    _g(s, 1, 5, 9, 13, m[2], m[3])
    _g(s, 2, 6, 10, 14, m[4], m[5])
    _g(s, 3, 7, 11, 15, m[6], m[7])
    _g(s, 0, 5, 10, 15, m[8], m[9])
    _g(s, 1, 6, 11, 12, m[10], m[11])
    _g(s, 2, 7, 8, 13, m[12], m[13])
    _g(s, 3, 4, 9, 14, m[14], m[15])


def _compress(cv, block_words, counter, block_len, flags):
    s = cv[:8] + IV[:4] + [counter & MASK, (counter >> 32) & MASK,
                           block_len, flags]
    m = block_words[:]
    for r in range(7):
        _round(s, m)
        if r != 6:
            m = [m[PERM[i]] for i in range(16)]
    out = [0] * 16
    for i in range(8):
        out[i] = s[i] ^ s[i + 8]
        out[i + 8] = s[i + 8] ^ cv[i]
    return out


def _words16(block):
    return [int.from_bytes(block[4 * i:4 * i + 4], 'little')
            for i in range(16)]


def _chunk_node(chunk, chunk_index):
    """Returns (cv_in, last_block_words, last_block_len, last_flags) so the
    chunk can be a leaf root without recomputation."""
    nblocks = max(1, (len(chunk) + 63) // 64)
    cv = IV[:]
    for j in range(nblocks):
        block = chunk[64 * j:64 * (j + 1)]
        bw = _words16(block + b'\x00' * (64 - len(block)))
        flags = (CHUNK_START if j == 0 else 0) | \
                (CHUNK_END if j == nblocks - 1 else 0)
        if j == nblocks - 1:
            return cv, bw, len(block), flags
        cv = _compress(cv, bw, chunk_index, 64, flags)[:8]
    raise AssertionError('unreachable')


def _sub_cv(data, start_chunk, count):
    if count == 1:
        cv_in, bw, blen, flags = _chunk_node(data[start_chunk * 1024:
                                                  (start_chunk + 1) * 1024],
                                             start_chunk)
        return _compress(cv_in, bw, start_chunk, blen, flags)[:8]
    left = 1 << ((count - 1).bit_length() - 1)  # largest pow2 < count
    l = _sub_cv(data, start_chunk, left)
    r = _sub_cv(data, start_chunk + left, count - left)
    return _compress(IV[:], l + r, 0, 64, PARENT)[:8]


def blake3(data, outlen):
    """Unkeyed BLAKE3 in XOF mode, outlen bytes (>= 1)."""
    if outlen < 1:
        raise ValueError('outlen must be >= 1')
    nchunks = max(1, (len(data) + 1023) // 1024)
    if nchunks == 1:
        cv_in, block, blen, flags = _chunk_node(data, 0)
        flags |= ROOT
    else:
        left = 1 << ((nchunks - 1).bit_length() - 1)
        l = _sub_cv(data, 0, left)
        r = _sub_cv(data, left, nchunks - left)
        cv_in, block, blen, flags = IV[:], l + r, 64, PARENT | ROOT
    out = bytearray()
    ob = 0
    while len(out) < outlen:
        words = _compress(cv_in, block, ob, blen, flags)
        out += b''.join(w.to_bytes(4, 'little') for w in words)
        ob += 1
    return bytes(out[:outlen])


# ChaCha20 (RFC 8439)
_SIGMA = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]


def _rotl(x, n):
    return ((x << n) | (x >> (32 - n))) & MASK


def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK
    s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK
    s[b] = _rotl(s[b] ^ s[c], 7)


def chacha20_block(key, counter, nonce12):
    st = _SIGMA + _words16(key)[:8] + [counter & MASK] + \
         [int.from_bytes(nonce12[4 * i:4 * i + 4], 'little') for i in range(3)]
    x = st[:]
    for _ in range(10):
        _qr(x, 0, 4, 8, 12)
        _qr(x, 1, 5, 9, 13)
        _qr(x, 2, 6, 10, 14)
        _qr(x, 3, 7, 11, 15)
        _qr(x, 0, 5, 10, 15)
        _qr(x, 1, 6, 11, 12)
        _qr(x, 2, 7, 8, 13)
        _qr(x, 3, 4, 9, 14)
    return b''.join(((x[i] + st[i]) & MASK).to_bytes(4, 'little')
                    for i in range(16))


def chacha20_keystream(key, nonce12, counter0, outlen):
    out = bytearray()
    c = counter0
    while len(out) < outlen:
        out += chacha20_block(key, c, nonce12)
        c += 1
    return bytes(out[:outlen])


PRF_PREFIX = b'RMDQ-prf'


def rmdq_prf_stream(inp, outlen):
    """RMD-Q PRF stream: ChaCha20 keystream under a BLAKE3-derived key."""
    key = blake3(PRF_PREFIX + inp, 32)
    return chacha20_keystream(key, b'\x00' * 12, 0, outlen)


def _selftest():
    ok = True
    vec = blake3(b'', 32).hex()
    exp = 'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    print('blake3 empty :', 'OK' if vec == exp else 'MISMATCH ' + vec)
    ok &= vec == exp
    vec = blake3(b'abc', 32).hex()
    exp = '6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85'
    print('blake3 abc   :', 'OK' if vec == exp else 'MISMATCH ' + vec)
    ok &= vec == exp
    key = bytes(range(32))
    nonce = bytes.fromhex('000000090000004a00000000')
    blk = chacha20_block(key, 1, nonce)
    exp = ('10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4e'
           'd2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e')
    print('chacha 2.3.2 :', 'OK' if blk.hex() == exp else 'MISMATCH ' + blk.hex())
    ok &= blk.hex() == exp
    try:
        import blake3 as _b3
        import random
        random.seed(1)
        for _ in range(300):
            n = random.randrange(0, 5000)
            ln = random.choice([1, 31, 32, 33, 64, 131, 512, 1024, 2048])
            data = bytes(random.randrange(256) for _ in range(n))
            if _b3.blake3(data).digest(length=ln) != blake3(data, ln):
                print('blake3 vs official: MISMATCH n=%d len=%d' % (n, ln))
                ok = False
                break
        else:
            print('blake3 vs official package: OK (300 random)')
    except ImportError:
        print('blake3 package not installed; official cross-check skipped')
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
        import random
        random.seed(2)
        for _ in range(100):
            k = bytes(random.randrange(256) for _ in range(32))
            n12 = bytes(random.randrange(256) for _ in range(12))
            ln = random.choice([1, 63, 64, 65, 128, 1024])
            enc = Cipher(algorithms.ChaCha20(k, b'\x00' * 4 + n12), None).encryptor()
            ref = enc.update(b'\x00' * ln)
            if ref != chacha20_keystream(k, n12, 0, ln):
                print('chacha vs OpenSSL: MISMATCH len=%d' % ln)
                ok = False
                break
        else:
            print('chacha vs OpenSSL: OK (100 random)')
    except ImportError:
        print('cryptography not installed; OpenSSL cross-check skipped')
    return ok


if __name__ == '__main__':
    import sys
    sys.exit(0 if _selftest() else 1)
