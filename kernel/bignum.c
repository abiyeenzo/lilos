#include "tls.h"

/* Grands entiers en mots de 32 bits, petit-boutiste. Ne sert qu'a verifier des
 * signatures : tout est public, le temps de calcul n'a pas a etre constant. */

void bn_read(uint32_t *r, int k, const uint8_t *b, uint32_t len) {
    memset(r, 0, (uint32_t)k * 4);
    for (uint32_t i = 0; i < len && i < (uint32_t)k * 4; i++)
        r[i / 4] |= (uint32_t)b[len - 1 - i] << (8 * (i % 4));
}

void bn_write(uint8_t *b, const uint32_t *a, int k) {
    for (int i = 0; i < 4 * k; i++) b[4 * k - 1 - i] = (uint8_t)(a[i / 4] >> (8 * (i % 4)));
}

int bn_cmp(const uint32_t *a, const uint32_t *b, int k) {
    while (k--) if (a[k] != b[k]) return a[k] < b[k] ? -1 : 1;
    return 0;
}

uint32_t bn_add(uint32_t *r, const uint32_t *a, const uint32_t *b, int k) {
    uint64_t c = 0;
    for (int i = 0; i < k; i++) { c += (uint64_t)a[i] + b[i]; r[i] = (uint32_t)c; c >>= 32; }
    return (uint32_t)c;
}

uint32_t bn_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, int k) {
    uint32_t c = 0;
    for (int i = 0; i < k; i++) {
        uint64_t d = (uint64_t)a[i] - b[i] - c;
        r[i] = (uint32_t)d;
        c = (uint32_t)(d >> 32) & 1;
    }
    return c;
}

/* n impair, sans zero en tete */
int mont_init(struct mont *m, const uint8_t *n, uint32_t len) {
    if (!len || len > BN_MAX * 4 || !n[0] || !(n[len - 1] & 1)) return 0;
    m->k = (int)((len + 3) / 4);
    bn_read(m->n, m->k, n, len);
    if (m->k == 1 && m->n[0] == 1) return 0;
    uint32_t x = 1;
    for (int i = 0; i < 5; i++) x *= 2 - m->n[0] * x;
    m->n0 = 0u - x;
    /* rr = 2^(64k) mod n */
    memset(m->rr, 0, (uint32_t)m->k * 4);
    m->rr[0] = 1;
    for (int i = 0; i < 64 * m->k; i++)
        if (bn_add(m->rr, m->rr, m->rr, m->k) || bn_cmp(m->rr, m->n, m->k) >= 0) bn_sub(m->rr, m->rr, m->n, m->k);
    return 1;
}

/* r = a * b / 2^(32k) mod n, avec a et b < n */
void mont_mul(const struct mont *m, uint32_t *r, const uint32_t *a, const uint32_t *b) {
    uint32_t t[BN_MAX + 2];
    int k = m->k;
    memset(t, 0, (uint32_t)(k + 2) * 4);
    for (int i = 0; i < k; i++) {
        uint64_t c = 0;
        for (int j = 0; j < k; j++) { c += (uint64_t)a[j] * b[i] + t[j]; t[j] = (uint32_t)c; c >>= 32; }
        c += t[k];
        t[k] = (uint32_t)c;
        t[k + 1] = (uint32_t)(c >> 32);
        uint32_t q = t[0] * m->n0;
        c = ((uint64_t)q * m->n[0] + t[0]) >> 32;
        for (int j = 1; j < k; j++) { c += (uint64_t)q * m->n[j] + t[j]; t[j - 1] = (uint32_t)c; c >>= 32; }
        c += t[k];
        t[k - 1] = (uint32_t)c;
        t[k] = t[k + 1] + (uint32_t)(c >> 32);
    }
    if (t[k] || bn_cmp(t, m->n, k) >= 0) bn_sub(r, t, m->n, k);
    else memcpy(r, t, (uint32_t)k * 4);
}
