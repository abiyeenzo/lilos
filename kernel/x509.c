#include "tls.h"
#include "roots.h"

/* Certificats X.509 : lecture DER stricte et construction de la chaine jusqu'a
 * une racine embarquee (release/racines). Tout ce qui n'est pas compris et
 * marque critique fait refuser le certificat. Pas de revocation. */

/* --- DER --- */

static int der_any(struct span *in, uint8_t *tag, struct span *out) {
    const uint8_t *p = in->p;
    uint32_t left = in->n, n;
    if (left < 2) return 0;
    *tag = p[0];
    n = p[1];
    p += 2;
    left -= 2;
    if (n & 0x80) {
        uint32_t c = n & 0x7F;
        if (!c || c > 3 || left < c || !p[0]) return 0;
        for (n = 0; c; c--, left--) n = n << 8 | *p++;
        if (n < 128) return 0;                      /* forme longue inutile */
    }
    if (n > left) return 0;
    out->p = p;
    out->n = n;
    in->p = p + n;
    in->n = left - n;
    return 1;
}

int der_next(struct span *in, uint8_t tag, struct span *out) {
    uint8_t t;
    struct span save = *in;
    if (der_any(in, &t, out) && t == tag) return 1;
    *in = save;
    return 0;
}

/* Entier positif, rendu sans son zero de tete */
int der_uint(struct span *in, struct span *out) {
    if (!der_next(in, 0x02, out) || !out->n || (out->p[0] & 0x80)) return 0;
    if (out->n > 1 && !out->p[0]) {
        if (!(out->p[1] & 0x80)) return 0;
        out->p++;
        out->n--;
    }
    return 1;
}

static int same(const struct span *a, const struct span *b) {
    return a->n == b->n && !memcmp(a->p, b->p, a->n);
}
static int is(const struct span *a, const char *bytes, uint32_t n) {
    return a->n == n && !memcmp(a->p, bytes, n);
}
#define IS(a, s) is(a, s, sizeof(s) - 1)

/* --- champs --- */

static int digits(const uint8_t *p, int n, uint32_t lo, uint32_t hi, uint64_t *v) {
    uint32_t x = 0;
    for (int i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9') return 0;
        x = x * 10 + p[i] - '0';
    }
    if (x < lo || x > hi) return 0;
    *v = *v * (n == 4 ? 10000 : 100) + x;
    return 1;
}

static int read_time(struct span *in, uint64_t *v) {
    struct span t;
    const uint8_t *p;
    *v = 0;
    if (der_next(in, 0x17, &t)) {                   /* UTCTime : AAMMJJHHMMSSZ */
        if (t.n != 13) return 0;
        p = t.p;
        *v = p[0] >= '5' ? 19 : 20;
        if (!digits(p, 2, 0, 99, v)) return 0;
        p += 2;
    } else {
        if (!der_next(in, 0x18, &t) || t.n != 15) return 0;
        p = t.p;
        if (!digits(p, 4, 1950, 9999, v)) return 0;
        p += 4;
    }
    return digits(p, 2, 1, 12, v) && digits(p + 2, 2, 1, 31, v) && digits(p + 4, 2, 0, 23, v) &&
           digits(p + 6, 2, 0, 59, v) && digits(p + 8, 2, 0, 59, v) && p[10] == 'Z';
}

static int read_sigalg(const struct span *alg, struct cert *c) {
    struct span a = *alg, oid, nul;
    if (!der_next(&a, 0x06, &oid)) return 0;
    if (IS(&oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b")) c->sig_hash = 256;
    else if (IS(&oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c")) c->sig_hash = 384;
    else {
        if (IS(&oid, "\x2a\x86\x48\xce\x3d\x04\x03\x02")) c->sig_hash = 256;
        else if (IS(&oid, "\x2a\x86\x48\xce\x3d\x04\x03\x03")) c->sig_hash = 384;
        else return 0;
        c->sig_ecdsa = 1;
        return !a.n;
    }
    return der_next(&a, 0x05, &nul) && !nul.n && !a.n;
}

static int read_key(struct span *in, struct pubkey *k) {
    struct span spki, alg, oid, par, bits, seq;
    if (!der_next(in, 0x30, &spki) || !der_next(&spki, 0x30, &alg) || !der_next(&alg, 0x06, &oid) ||
        !der_next(&spki, 0x03, &bits) || spki.n || bits.n < 2 || bits.p[0]) return 0;
    bits.p++;
    bits.n--;
    if (IS(&oid, "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")) {
        if (!der_next(&alg, 0x05, &par) || par.n || alg.n) return 0;
        k->type = KEY_RSA;
        return der_next(&bits, 0x30, &seq) && !bits.n && der_uint(&seq, &k->n) && der_uint(&seq, &k->e) && !seq.n;
    }
    if (!IS(&oid, "\x2a\x86\x48\xce\x3d\x02\x01") || !der_next(&alg, 0x06, &par) || alg.n) return 0;
    if (IS(&par, "\x2a\x86\x48\xce\x3d\x03\x01\x07")) k->type = KEY_P256;
    else if (IS(&par, "\x2b\x81\x04\x00\x22")) k->type = KEY_P384;
    else return 0;
    k->point = bits;
    return 1;
}

enum { X_BASIC = 1, X_USAGE = 2, X_SAN = 4, X_EKU = 8 };

static int read_ext(struct span *list, struct cert *c) {
    struct span e, oid, crit, val, v, w;
    int seen = 0;
    if (!list->n) return 0;
    while (list->n) {
        int critical = 0, id = 0;
        if (!der_next(list, 0x30, &e) || !der_next(&e, 0x06, &oid)) return 0;
        if (der_next(&e, 0x01, &crit)) {
            if (crit.n != 1 || crit.p[0] != 0xFF) return 0;
            critical = 1;
        }
        if (!der_next(&e, 0x04, &val) || e.n) return 0;
        if (IS(&oid, "\x55\x1d\x13")) id = X_BASIC;
        else if (IS(&oid, "\x55\x1d\x0f")) id = X_USAGE;
        else if (IS(&oid, "\x55\x1d\x11")) id = X_SAN;
        else if (IS(&oid, "\x55\x1d\x25")) id = X_EKU;
        else if (critical || IS(&oid, "\x55\x1d\x1e")) return 0;    /* contraintes de noms : non gerees, donc refusees */
        if (seen & id) return 0;
        seen |= id;
        if (id == X_BASIC) {
            if (!der_next(&val, 0x30, &v) || val.n) return 0;
            if (der_next(&v, 0x01, &w)) {
                if (w.n != 1 || w.p[0] != 0xFF) return 0;
                c->ca = 1;
            }
            if (v.n) {
                if (!c->ca || !der_uint(&v, &w) || w.n != 1 || v.n) return 0;
                c->pathlen = w.p[0];
            }
        } else if (id == X_USAGE) {
            if (!der_next(&val, 0x03, &v) || val.n || v.n < 2 || v.n > 3 || v.p[0] > 7) return 0;
            c->may_sign = v.p[1] >> 7;
            c->may_certify = v.p[1] >> 2 & 1;
        } else if (id == X_SAN) {
            if (!der_next(&val, 0x30, &c->san) || val.n || !c->san.n) return 0;
        } else if (id == X_EKU) {
            if (!der_next(&val, 0x30, &v) || val.n || !v.n) return 0;
            c->server = 0;
            while (v.n) {
                if (!der_next(&v, 0x06, &w)) return 0;
                if (IS(&w, "\x2b\x06\x01\x05\x05\x07\x03\x01")) c->server = 1;
            }
        }
    }
    return 1;
}

int cert_parse(const uint8_t *der, uint32_t len, struct cert *c) {
    struct span in = { der, len }, all, tbs, alg, alg2, v, t, bits;
    memset(c, 0, sizeof(*c));
    c->pathlen = 255;
    c->may_sign = c->may_certify = c->server = 1;   /* sans extension, pas de restriction */
    if (!der_next(&in, 0x30, &all) || in.n) return 0;
    c->tbs.p = all.p;
    if (!der_next(&all, 0x30, &tbs)) return 0;
    c->tbs.n = (uint32_t)(all.p - c->tbs.p);
    if (!der_next(&all, 0x30, &alg) || !der_next(&all, 0x03, &bits) || all.n || bits.n < 2 || bits.p[0]) return 0;
    c->sig.p = bits.p + 1;
    c->sig.n = bits.n - 1;

    if (!der_next(&tbs, 0xA0, &v) || !der_uint(&v, &t) || t.n != 1 || t.p[0] != 2 || v.n) return 0;     /* v3 */
    if (!der_next(&tbs, 0x02, &t) || !t.n || t.n > 21) return 0;
    if (!der_next(&tbs, 0x30, &alg2) || !same(&alg, &alg2) || !read_sigalg(&alg, c)) return 0;
    if (!der_next(&tbs, 0x30, &c->issuer)) return 0;
    if (!der_next(&tbs, 0x30, &v) || !read_time(&v, &c->from) || !read_time(&v, &c->to) || v.n) return 0;
    if (!der_next(&tbs, 0x30, &c->subject) || !read_key(&tbs, &c->key)) return 0;
    der_next(&tbs, 0x81, &t);
    der_next(&tbs, 0x82, &t);
    if (!der_next(&tbs, 0xA3, &v) || tbs.n || !der_next(&v, 0x30, &t) || v.n) return 0;
    return read_ext(&t, c);
}

/* --- nom du serveur --- */

static uint8_t low(uint8_t c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

/* Adresse IPv4 ecrite telle quelle dans l'URL */
static int host_ip(const char *s, uint8_t ip[4]) {
    for (int i = 0; i < 4; i++) {
        uint32_t v = 0;
        const char *d = s;
        for (; *s >= '0' && *s <= '9' && s - d < 3; s++) v = v * 10 + (uint32_t)(*s - '0');
        if (s == d || v > 255 || *s++ != (i < 3 ? '.' : 0)) return 0;
        ip[i] = (uint8_t)v;
    }
    return 1;
}

static int match(const struct span *n, const char *host) {
    const uint8_t *p = n->p;
    uint32_t l = n->n;
    if (l > 2 && p[0] == '*' && p[1] == '.') {      /* « * » remplace un seul morceau, le premier */
        int dots = 0;
        for (uint32_t i = 1; i < l; i++) dots += p[i] == '.';
        while (*host && *host != '.') host++;
        if (dots < 2 || !*host) return 0;
        p++;
        l--;
    }
    if (strlen(host) != l) return 0;
    for (uint32_t i = 0; i < l; i++) if (low(p[i]) != low((uint8_t)host[i])) return 0;
    return l > 0;
}

int cert_host(const struct cert *c, const char *host) {
    struct span l = c->san, n;
    uint8_t tag, ip[4];
    int is_ip = host_ip(host, ip), ok = 0;
    if (!*host || *host == '.') return 0;
    while (l.n) {
        if (!der_any(&l, &tag, &n)) return 0;
        if (tag == 0x87 && is_ip && n.n == 4 && !memcmp(n.p, ip, 4)) ok = 1;
        if (tag == 0x82 && !is_ip && match(&n, host)) ok = 1;
    }
    return ok;
}

/* --- chaine --- */

static int signed_by(const struct cert *c, const struct pubkey *k) {
    uint8_t h[48];
    if (c->sig_hash == 256) sha256(c->tbs.p, c->tbs.n, h);
    else sha384(c->tbs.p, c->tbs.n, h);
    if (c->sig_ecdsa) return ecdsa_verify(k, h, (uint32_t)c->sig_hash / 8, c->sig.p, c->sig.n);
    return rsa_verify(k, 0, c->sig_hash, h, c->sig.p, c->sig.n);
}

static int may_issue(const struct cert *ca, const struct cert *c, int depth, uint64_t now) {
    return same(&ca->subject, &c->issuer) && ca->ca && ca->may_certify && ca->server && ca->pathlen >= depth &&
           now >= ca->from && now <= ca->to;
}

#define CHAIN_MAX 8

/* certs[0] est le serveur, les autres sont des intermediaires dans n'importe
 * quel ordre. 0, ou une erreur TLS_E... */
int cert_chain(const struct span *certs, int n, const char *host, uint64_t now, struct cert *leaf) {
    struct cert cur, ca;
    uint32_t used = 1;
    if (n < 1 || n > CHAIN_MAX || !cert_parse(certs[0].p, certs[0].n, leaf)) return TLS_ECERT;
    if (!cert_host(leaf, host)) return TLS_ENAME;
    if (now < leaf->from || now > leaf->to) return TLS_EDATE;
    if (!leaf->may_sign || !leaf->server) return TLS_ECERT;
    cur = *leaf;
    for (int depth = 0; depth < CHAIN_MAX; depth++) {
        for (uint32_t i = 0; i < sizeof(roots) / sizeof(*roots); i++)
            if (cert_parse(roots[i].p, roots[i].n, &ca) && may_issue(&ca, &cur, depth, now) && signed_by(&cur, &ca.key))
                return 0;
        int i = 1;
        for (; i < n; i++)
            if (!(used >> i & 1) && cert_parse(certs[i].p, certs[i].n, &ca) && may_issue(&ca, &cur, depth, now) &&
                signed_by(&cur, &ca.key)) break;
        if (i >= n) break;
        used |= 1u << i;
        cur = ca;
    }
    return TLS_ECERT;
}
