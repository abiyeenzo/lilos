#include "tls.h"

/* HMAC-SHA256 (RFC 2104) et HKDF-Expand-Label (RFC 8446, 7.1). */

void hmac_sha256(const uint8_t *key, uint32_t klen, const void *data, uint32_t len, uint8_t out[32]) {
    uint8_t k[64], pad[64], in[32];
    struct sha256 s;
    memset(k, 0, sizeof(k));
    if (klen > 64) sha256(key, klen, k);
    else memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, data, len);
    sha256_final(&s, in);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5C;
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, in, 32);
    sha256_final(&s, out);
}

/* len <= 32 : un seul bloc suffit a TLS 1.3 avec SHA-256 */
void hkdf_label(const uint8_t secret[32], const char *label, const uint8_t *ctx, uint32_t clen,
                uint8_t *out, uint32_t len) {
    uint8_t info[80], block[32];
    uint32_t n = 0, l = strlen(label);
    info[n++] = 0;
    info[n++] = (uint8_t)len;
    info[n++] = (uint8_t)(6 + l);
    memcpy(info + n, "tls13 ", 6); n += 6;
    memcpy(info + n, label, l); n += l;
    info[n++] = (uint8_t)clen;
    if (clen) memcpy(info + n, ctx, clen);
    n += clen;
    info[n++] = 1;
    hmac_sha256(secret, 32, info, n, block);
    memcpy(out, block, len);
}
