#include "tls.h"

/* ChaCha20-Poly1305 (RFC 8439). */

#define ROL(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define QR(a, b, c, d) \
    a += b; d = ROL(d ^ a, 16); c += d; b = ROL(b ^ c, 12); \
    a += b; d = ROL(d ^ a, 8);  c += d; b = ROL(b ^ c, 7)

static uint32_t rd32(const uint8_t *p) {
    return p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static void wr32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static void chacha_block(const uint8_t key[32], uint32_t counter, const uint8_t nonce[12], uint8_t out[64]) {
    uint32_t s[16] = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 }, x[16];
    for (int i = 0; i < 8; i++) s[4 + i] = rd32(key + 4 * i);
    s[12] = counter;
    for (int i = 0; i < 3; i++) s[13 + i] = rd32(nonce + 4 * i);
    memcpy(x, s, sizeof(x));
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]);  QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]);  QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) wr32(out + 4 * i, x[i] + s[i]);
}

static void chacha_xor(const uint8_t key[32], const uint8_t nonce[12], uint8_t *d, uint32_t len) {
    uint8_t ks[64];
    for (uint32_t c = 1; len; c++) {
        uint32_t n = len < 64 ? len : 64;
        chacha_block(key, c, nonce, ks);
        for (uint32_t i = 0; i < n; i++) d[i] ^= ks[i];
        d += n;
        len -= n;
    }
}

/* Poly1305, cinq morceaux de 26 bits */
struct poly { uint32_t r[5], h[5], pad[4]; };

static void poly_init(struct poly *p, const uint8_t k[32]) {
    memset(p, 0, sizeof(*p));
    p->r[0] = rd32(k) & 0x3ffffff;
    p->r[1] = (rd32(k + 3) >> 2) & 0x3ffff03;
    p->r[2] = (rd32(k + 6) >> 4) & 0x3ffc0ff;
    p->r[3] = (rd32(k + 9) >> 6) & 0x3f03fff;
    p->r[4] = (rd32(k + 12) >> 8) & 0x00fffff;
    for (int i = 0; i < 4; i++) p->pad[i] = rd32(k + 16 + 4 * i);
}

/* Donnees completees par des zeros jusqu'au bloc de 16 octets, comme le veut l'AEAD */
static void poly_update(struct poly *p, const uint8_t *d, uint32_t len) {
    uint32_t *h = p->h, *r = p->r;
    while (len) {
        uint8_t b[16];
        uint32_t n = len < 16 ? len : 16;
        memset(b, 0, 16);
        memcpy(b, d, n);
        d += n;
        len -= n;
        h[0] += rd32(b) & 0x3ffffff;
        h[1] += (rd32(b + 3) >> 2) & 0x3ffffff;
        h[2] += (rd32(b + 6) >> 4) & 0x3ffffff;
        h[3] += (rd32(b + 9) >> 6) & 0x3ffffff;
        h[4] += (rd32(b + 12) >> 8) | 1u << 24;
        uint64_t t[5];
        for (int i = 0; i < 5; i++) {
            t[i] = 0;
            for (int j = 0; j < 5; j++)
                t[i] += (uint64_t)h[j] * (j <= i ? r[i - j] : 5 * r[5 + i - j]);
        }
        uint64_t c = 0;
        for (int i = 0; i < 5; i++) {
            t[i] += c;
            h[i] = (uint32_t)t[i] & 0x3ffffff;
            c = t[i] >> 26;
        }
        h[0] += (uint32_t)c * 5;
        h[1] += h[0] >> 26;
        h[0] &= 0x3ffffff;
    }
}

static void poly_final(struct poly *p, uint8_t tag[16]) {
    uint32_t *h = p->h, g[5], c = 0;
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 5; i++) { h[i] += c; c = h[i] >> 26; h[i] &= 0x3ffffff; }
        c *= 5;
    }
    h[0] += c;
    c = 5;
    for (int i = 0; i < 5; i++) { g[i] = h[i] + c; c = g[i] >> 26; g[i] &= 0x3ffffff; }
    uint32_t mask = 0u - c;                         /* c = 1 si h >= p */
    for (int i = 0; i < 5; i++) h[i] = (h[i] & ~mask) | (g[i] & mask);
    uint32_t w[4] = { h[0] | h[1] << 26, h[1] >> 6 | h[2] << 20, h[2] >> 12 | h[3] << 14, h[3] >> 18 | h[4] << 8 };
    uint64_t f = 0;
    for (int i = 0; i < 4; i++) {
        f += (uint64_t)w[i] + p->pad[i];
        wr32(tag + 4 * i, (uint32_t)f);
        f >>= 32;
    }
}

static void mac(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, uint32_t adlen,
                const uint8_t *data, uint32_t len, uint8_t tag[16]) {
    struct poly p;
    uint8_t k[64], l[16];
    chacha_block(key, 0, nonce, k);
    poly_init(&p, k);
    poly_update(&p, ad, adlen);
    poly_update(&p, data, len);
    memset(l, 0, 16);
    wr32(l, adlen);
    wr32(l + 8, len);
    poly_update(&p, l, 16);
    poly_final(&p, tag);
}

void aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, uint32_t adlen,
               uint8_t *data, uint32_t len, uint8_t tag[16]) {
    chacha_xor(key, nonce, data, len);
    mac(key, nonce, ad, adlen, data, len, tag);
}

/* 1 si le sceau est bon. Rien n'est dechiffre sinon. */
int aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, uint32_t adlen,
              uint8_t *data, uint32_t len, const uint8_t tag[16]) {
    uint8_t t[16], d = 0;
    mac(key, nonce, ad, adlen, data, len, t);
    for (int i = 0; i < 16; i++) d |= t[i] ^ tag[i];
    if (d) return 0;
    chacha_xor(key, nonce, data, len);
    return 1;
}
