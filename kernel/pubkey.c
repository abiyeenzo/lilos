#include "tls.h"
#include "curves.h"

/* Verification de signatures RSA (PKCS#1 v1.5 et PSS) et ECDSA (P-256 et P-384). */

/* --- RSA --- */

static const uint8_t DI256[19] = { 0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20 };
static const uint8_t DI384[19] = { 0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30 };

/* em = sig^65537 mod n */
static int rsa_public(const struct pubkey *k, const uint8_t *sig, uint8_t *em) {
    static struct mont m;
    uint32_t s[BN_MAX], x[BN_MAX];
    if (!mont_init(&m, k->n.p, k->n.n)) return 0;
    bn_read(s, m.k, sig, k->n.n);
    if (bn_cmp(s, m.n, m.k) >= 0) return 0;
    mont_mul(&m, x, s, m.rr);
    for (int i = 0; i < 16; i++) mont_mul(&m, x, x, x);
    mont_mul(&m, x, x, s);
    bn_write(em, x, m.k);
    return 1;
}

static int pss_check(uint8_t *em, uint32_t n, const uint8_t hash[32]) {
    uint32_t db = n - 33;
    uint8_t seed[36], mask[32], last[72];
    if (em[n - 1] != 0xBC || (em[0] & 0x80)) return 0;
    memcpy(seed, em + db, 32);
    for (uint32_t i = 0; i < db; i += 32) {
        uint32_t c = i / 32;
        for (int j = 0; j < 4; j++) seed[32 + j] = (uint8_t)(c >> (24 - 8 * j));
        sha256(seed, 36, mask);
        for (uint32_t j = 0; j < 32 && i + j < db; j++) em[i + j] ^= mask[j];
    }
    em[0] &= 0x7F;
    for (uint32_t i = 0; i < db - 33; i++) if (em[i]) return 0;
    if (em[db - 33] != 1) return 0;                 /* sel de 32 octets, impose par TLS 1.3 */
    memset(last, 0, 8);
    memcpy(last + 8, hash, 32);
    memcpy(last + 40, em + db - 32, 32);
    sha256(last, 72, mask);
    return !memcmp(mask, em + db, 32);
}

int rsa_verify(const struct pubkey *k, int pss, int bits, const uint8_t *hash, const uint8_t *sig, uint32_t len) {
    static uint8_t em[BN_MAX * 4];
    uint32_t n = k->n.n, h = (uint32_t)bits / 8;
    if (k->type != KEY_RSA || n < 256 || n > sizeof(em) || (n & 3) || !(k->n.p[0] & 0x80)) return 0;
    if (k->e.n != 3 || k->e.p[0] != 1 || k->e.p[1] || k->e.p[2] != 1) return 0;
    if (len != n || !rsa_public(k, sig, em)) return 0;
    if (pss) return bits == 256 && pss_check(em, n, hash);
    /* le bloc attendu est reconstruit en entier : aucun octet libre pour un faussaire */
    uint32_t t = n - h - 19;
    if (em[0] || em[1] != 1 || em[t - 1]) return 0;
    for (uint32_t i = 2; i < t - 1; i++) if (em[i] != 0xFF) return 0;
    return !memcmp(em + t, bits == 256 ? DI256 : DI384, 19) && !memcmp(em + t + 19, hash, h);
}

/* --- ECDSA --- */

#define EC_MAX 12
typedef uint32_t fe[EC_MAX];
struct point { fe x, y, z; };           /* jacobien, forme de Montgomery ; z = 0 : infini */

static struct mont P, N;

#define MUL(r, a, b) mont_mul(&P, r, a, b)

static void fadd(fe r, const fe a, const fe b) {
    if (bn_add(r, a, b, P.k) || bn_cmp(r, P.n, P.k) >= 0) bn_sub(r, r, P.n, P.k);
}
static void fsub(fe r, const fe a, const fe b) {
    if (bn_sub(r, a, b, P.k)) bn_add(r, r, P.n, P.k);
}
static int zero(const uint32_t *a, int k) {
    uint32_t d = 0;
    for (int i = 0; i < k; i++) d |= a[i];
    return !d;
}

static void dbl(struct point *r, const struct point *a) {
    fe delta, gamma, beta, alpha, t, u;
    MUL(delta, a->z, a->z);
    MUL(gamma, a->y, a->y);
    MUL(beta, a->x, gamma);
    fsub(t, a->x, delta);
    fadd(u, a->x, delta);
    MUL(alpha, t, u);
    fadd(t, alpha, alpha);
    fadd(alpha, t, alpha);
    fadd(t, a->y, a->z);
    MUL(u, t, t);
    fsub(u, u, gamma);
    fsub(r->z, u, delta);
    fadd(beta, beta, beta);
    fadd(beta, beta, beta);                         /* 4 beta */
    MUL(t, alpha, alpha);
    fsub(t, t, beta);
    fsub(r->x, t, beta);
    fsub(t, beta, r->x);
    MUL(u, alpha, t);
    MUL(t, gamma, gamma);
    fadd(t, t, t);
    fadd(t, t, t);
    fadd(t, t, t);
    fsub(r->y, u, t);
}

static void add(struct point *r, const struct point *a, const struct point *b) {
    fe u1, u2, s1, s2, h, hh, hhh, t, za, zb;
    if (zero(a->z, P.k)) { *r = *b; return; }
    if (zero(b->z, P.k)) { *r = *a; return; }
    MUL(za, a->z, a->z);
    MUL(zb, b->z, b->z);
    MUL(u1, a->x, zb);
    MUL(u2, b->x, za);
    MUL(t, zb, b->z);
    MUL(s1, a->y, t);
    MUL(t, za, a->z);
    MUL(s2, b->y, t);
    fsub(h, u2, u1);
    fsub(s2, s2, s1);
    if (zero(h, P.k)) {
        if (zero(s2, P.k)) dbl(r, a);
        else memset(r, 0, sizeof(*r));
        return;
    }
    MUL(hh, h, h);
    MUL(hhh, hh, h);
    MUL(u1, u1, hh);
    MUL(t, a->z, b->z);
    MUL(r->z, t, h);
    MUL(t, s2, s2);
    fsub(t, t, hhh);
    fsub(t, t, u1);
    fsub(r->x, t, u1);
    fsub(t, u1, r->x);
    MUL(t, s2, t);
    MUL(s1, s1, hhh);
    fsub(r->y, t, s1);
}

/* 0 < v < n, sans zero superflu */
static int scalar(struct span *in, fe v) {
    struct span s;
    if (!der_uint(in, &s) || s.n > (uint32_t)N.k * 4) return 0;
    bn_read(v, N.k, s.p, s.n);
    return !zero(v, N.k) && bn_cmp(v, N.n, N.k) < 0;
}

static int load_point(struct point *q, const uint8_t *xy, uint32_t len, const uint8_t *b) {
    fe t, u, one;
    bn_read(q->x, P.k, xy, len);
    bn_read(q->y, P.k, xy + len, len);
    if (bn_cmp(q->x, P.n, P.k) >= 0 || bn_cmp(q->y, P.n, P.k) >= 0) return 0;
    memset(one, 0, sizeof(one));
    one[0] = 1;
    MUL(q->z, one, P.rr);
    MUL(q->x, q->x, P.rr);
    MUL(q->y, q->y, P.rr);
    /* y^2 = x^3 - 3x + b */
    MUL(t, q->x, q->x);
    fsub(t, t, q->z);
    fsub(t, t, q->z);
    fsub(t, t, q->z);
    MUL(t, t, q->x);
    bn_read(u, P.k, b, len);
    MUL(u, u, P.rr);
    fadd(t, t, u);
    MUL(u, q->y, q->y);
    return !bn_cmp(t, u, P.k);
}

int ecdsa_verify(const struct pubkey *key, const uint8_t *hash, uint32_t hlen, const uint8_t *sig, uint32_t len) {
    const struct curve *c = key->type == KEY_P256 ? &p256 : &p384;
    struct span in = { sig, len }, seq;
    struct point t[4], q;
    fe r, s, w, e, u1, u2;
    if (key->type != KEY_P256 && key->type != KEY_P384) return 0;
    if (key->point.n != 2 * c->len + 1 || key->point.p[0] != 4) return 0;
    if (!mont_init(&P, c->p, c->len) || !mont_init(&N, c->n, c->len)) return 0;
    if (!der_next(&in, 0x30, &seq) || in.n || !scalar(&seq, r) || !scalar(&seq, s) || seq.n) return 0;
    if (!load_point(&t[1], c->g, c->len, c->b) || !load_point(&t[2], key->point.p + 1, c->len, c->b)) return 0;
    add(&t[3], &t[1], &t[2]);

    bn_read(e, N.k, hash, hlen < c->len ? hlen : c->len);
    if (bn_cmp(e, N.n, N.k) >= 0) bn_sub(e, e, N.n, N.k);
    /* w = s^(n-2), en forme de Montgomery */
    fe x, ex;
    memset(ex, 0, sizeof(ex));
    ex[0] = 2;
    bn_sub(ex, N.n, ex, N.k);
    mont_mul(&N, x, s, N.rr);
    memcpy(w, x, sizeof(w));
    for (int i = 32 * N.k - 2; i >= 0; i--) {       /* n - 2 commence par un bit a 1 */
        mont_mul(&N, w, w, w);
        if (ex[i / 32] >> (i % 32) & 1) mont_mul(&N, w, w, x);
    }
    mont_mul(&N, u1, e, w);
    mont_mul(&N, u2, r, w);

    memset(&q, 0, sizeof(q));
    for (int i = 32 * N.k - 1; i >= 0; i--) {
        int b = (int)((u1[i / 32] >> (i % 32) & 1) | (u2[i / 32] >> (i % 32) & 1) << 1);
        dbl(&q, &q);
        if (b) add(&q, &q, &t[b]);
    }
    if (zero(q.z, P.k)) return 0;
    /* x(q) mod n == r, sans inversion : r * z^2 == X, ou (r + n) * z^2 == X */
    fe zz, v;
    MUL(zz, q.z, q.z);
    MUL(v, r, P.rr);
    MUL(v, v, zz);
    if (!bn_cmp(v, q.x, P.k)) return 1;
    if (bn_add(r, r, N.n, P.k) || bn_cmp(r, P.n, P.k) >= 0) return 0;
    MUL(v, r, P.rr);
    MUL(v, v, zz);
    return !bn_cmp(v, q.x, P.k);
}
