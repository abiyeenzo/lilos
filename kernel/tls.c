#include "tls.h"

/* Client TLS 1.3 (RFC 8446), reduit a une seule suite : X25519 et
 * ChaCha20-Poly1305 avec SHA-256. Ni reprise de session, ni 0-RTT, ni
 * certificat client, ni version anterieure : rien a negocier a la baisse.
 * Le serveur n'est pas de confiance avant la fin de la poignee de main. */

enum { R_CCS = 20, R_ALERT, R_HS, R_APP };
enum { H_HELLO = 1, H_SERVER_HELLO, H_TICKET = 4, H_EXTENSIONS = 8, H_CERT = 11, H_CERT_VERIFY = 15,
       H_FINISHED = 20, H_KEY_UPDATE = 24 };

/* SHA-256("HelloRetryRequest"), a la place de l'alea du serveur */
static const uint8_t RETRY[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

/* --- lecture bornee --- */

static uint32_t take(struct span *s, int n) {
    uint32_t v = 0;
    if (s->n < (uint32_t)n) { s->p = NULL; s->n = 0; return 0; }
    for (int i = 0; i < n; i++) v = v << 8 | s->p[i];
    s->p += n;
    s->n -= (uint32_t)n;
    return v;
}

/* Bloc precede de sa longueur sur ln octets. s->p devient NULL en cas d'erreur. */
static struct span block(struct span *s, int ln) {
    struct span r = { NULL, 0 };
    uint32_t n = take(s, ln);
    if (!s->p || n > s->n) { s->p = NULL; s->n = 0; return r; }
    r.p = s->p;
    r.n = n;
    s->p += n;
    s->n -= n;
    return r;
}

/* --- enregistrements --- */

static void set_keys(struct tls_keys *k, const uint8_t secret[32]) {
    memmove(k->secret, secret, 32);
    hkdf_label(k->secret, "key", NULL, 0, k->key, 32);
    hkdf_label(k->secret, "iv", NULL, 0, k->iv, 12);
    k->seq = 0;
    k->on = 1;
}

static void update_keys(struct tls_keys *k) {
    uint8_t s[32];
    hkdf_label(k->secret, "traffic upd", NULL, 0, s, 32);
    set_keys(k, s);
}

static void nonce(struct tls_keys *k, uint8_t n[12]) {
    memcpy(n, k->iv, 12);
    for (int i = 0; i < 8; i++) n[11 - i] ^= (uint8_t)(k->seq >> (8 * i));
    k->seq++;
}

static int send_record(struct tls *t, uint8_t type, const uint8_t *d, uint32_t n) {
    uint8_t *o = t->out, iv[12];
    memcpy(o + 5, d, n);
    o[0] = type;
    if (t->tx.on) {
        o[5 + n++] = type;
        o[0] = R_APP;
    }
    uint32_t l = t->tx.on ? n + 16 : n;
    o[1] = 3;
    o[2] = 3;
    o[3] = (uint8_t)(l >> 8);
    o[4] = (uint8_t)l;
    if (t->tx.on) {
        nonce(&t->tx, iv);
        aead_seal(t->tx.key, iv, o, 5, o + 5, n, o + 5 + n);
    }
    return t->io.send(t->io.ctx, o, 5 + l);
}

/* Lit exactement n octets. TLS_ECUT si le flux finit avant. */
static int fill(struct tls *t, uint8_t *p, uint32_t n) {
    while (n) {
        int r = t->io.recv(t->io.ctx, p, n);
        if (r < 0) return r;
        if (!r) return TLS_ECUT;
        p += r;
        n -= (uint32_t)r;
    }
    return 0;
}

/* Prochain enregistrement utile, dechiffre dans rec. Retourne son type. */
static int read_record(struct tls *t, struct span *out) {
    for (;;) {
        uint8_t *r = t->rec, iv[12];
        int e = fill(t, r, 5);
        if (e) return e;
        uint32_t n = (uint32_t)r[3] << 8 | r[4];
        if (r[1] != 3 || r[2] != 3 || !n || n > (t->rx.on ? TLS_RECORD : 16384u)) return TLS_EPROTO;
        if ((e = fill(t, r + 5, n))) return e;
        uint8_t type = r[0], *d = r + 5;
        if (type == R_CCS) {                        /* vestige tolere pendant la poignee de main */
            if (t->open || n != 1 || d[0] != 1 || ++t->ccs > 1) return TLS_EPROTO;
            continue;
        }
        if (t->rx.on) {
            if (type != R_APP || n < 17) return TLS_EPROTO;
            nonce(&t->rx, iv);
            n -= 16;
            if (!aead_open(t->rx.key, iv, r, 5, d, n, d + n)) return TLS_EMAC;
            while (n && !d[n - 1]) n--;             /* bourrage */
            if (!n) return TLS_EPROTO;
            type = d[--n];
            if (n > 16384) return TLS_EPROTO;
        }
        out->p = d;
        out->n = n;
        if (type == R_ALERT) {
            if (n != 2) return TLS_EPROTO;
            if (d[1] == 0 && t->open) { t->closed = 1; return R_ALERT; }
            return TLS_EALERT;
        }
        if (type != R_HS && !(type == R_APP && t->open)) return TLS_EPROTO;
        if (type == R_HS && !n) return TLS_EPROTO;
        return type;
    }
}

/* --- messages de la poignee de main --- */

static int feed_hs(struct tls *t, const struct span *r) {
    if (t->hs_used) {
        memmove(t->hs, t->hs + t->hs_used, t->hs_have - t->hs_used);
        t->hs_have -= t->hs_used;
        t->hs_used = 0;
    }
    if (r->n > TLS_HS_MAX - t->hs_have) return TLS_EPROTO;
    memcpy(t->hs + t->hs_have, r->p, r->n);
    t->hs_have += r->n;
    return 0;
}

/* Message entier deja recu ? raw couvre aussi l'en-tete de 4 octets. */
static int whole(struct tls *t, struct span *raw) {
    const uint8_t *p = t->hs + t->hs_used;
    uint32_t have = t->hs_have - t->hs_used;
    if (have < 4) return 0;
    uint32_t n = 4 + ((uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3]);
    if (n > TLS_HS_MAX) return TLS_EPROTO;
    if (have < n) return 0;
    raw->p = p;
    raw->n = n;
    t->hs_used += n;
    return 1;
}

/* Attend un message precis : l'ordre est impose. body : son contenu. */
static int expect(struct tls *t, uint8_t type, struct span *raw, struct span *body) {
    int r;
    while (!(r = whole(t, raw))) {
        struct span d;
        r = read_record(t, &d);
        if (r < 0) return r;
        if ((r = feed_hs(t, &d))) return r;
    }
    if (r < 0) return r;
    if (raw->p[0] != type) return TLS_EPROTO;
    body->p = raw->p + 4;
    body->n = raw->n - 4;
    return 0;
}

/* Les cles changent : rien ne doit rester de l'ancienne epoque */
static int boundary(const struct tls *t) { return t->hs_used == t->hs_have; }

static void log_hash(const struct tls *t, uint8_t h[32]) {
    struct sha256 s = t->log;
    sha256_final(&s, h);
}

static uint32_t p16(uint8_t *b, uint32_t n, uint32_t v) {
    b[n] = (uint8_t)(v >> 8);
    b[n + 1] = (uint8_t)v;
    return n + 2;
}

static int is_address(const char *h) {
    for (; *h; h++) if (*h != '.' && (*h < '0' || *h > '9')) return 0;
    return 1;
}

static int send_hello(struct tls *t, const char *host, const uint8_t pub[32]) {
    static const uint8_t fixed[] = {
        0, 10, 0, 4, 0, 2, 0, 29,                                       /* groupe : X25519 */
        0, 13, 0, 12, 0, 10, 4, 3, 5, 3, 8, 4, 4, 1, 5, 1,              /* ECDSA P-256 et P-384, RSA-PSS, RSA (certificats) */
        0, 43, 0, 3, 2, 3, 4,                                           /* version : 1.3 seulement */
        0, 51, 0, 38, 0, 36, 0, 29, 0, 32,                              /* cle publique, qui suit */
    };
    uint8_t m[512];
    uint32_t n = 4, l = strlen(host), ext;
    if (l > 200) return TLS_ENAME;
    n = p16(m, n, 0x0303);
    random_bytes(m + n, 32); n += 32;
    m[n++] = 0;                                     /* pas de session */
    n = p16(m, n, 2);
    n = p16(m, n, 0x1303);                          /* ChaCha20-Poly1305, SHA-256 */
    m[n++] = 1;
    m[n++] = 0;
    ext = n;
    n += 2;
    if (!is_address(host)) {
        n = p16(m, n, 0);
        n = p16(m, n, l + 5);
        n = p16(m, n, l + 3);
        m[n++] = 0;
        n = p16(m, n, l);
        memcpy(m + n, host, l);
        n += l;
    }
    memcpy(m + n, fixed, sizeof(fixed)); n += sizeof(fixed);
    memcpy(m + n, pub, 32); n += 32;
    p16(m, ext, n - ext - 2);
    m[0] = H_HELLO;
    m[1] = 0;
    p16(m, 2, n - 4);
    sha256_update(&t->log, m, n);
    return send_record(t, R_HS, m, n);
}

static int server_hello(struct span b, uint8_t peer[32]) {
    int version = 0, share = 0;
    if (take(&b, 2) != 0x0303 || b.n < 32 || !memcmp(b.p, RETRY, 32)) return TLS_EPROTO;
    b.p += 32;
    b.n -= 32;
    if (take(&b, 1) || take(&b, 2) != 0x1303 || take(&b, 1) || !b.p) return TLS_EPROTO;
    struct span e = block(&b, 2);
    if (!b.p || b.n) return TLS_EPROTO;
    while (e.n) {
        uint32_t id = take(&e, 2);
        struct span x = block(&e, 2);
        if (!e.p) return TLS_EPROTO;
        if (id == 43 && !version) {
            if (x.n != 2 || take(&x, 2) != 0x0304) return TLS_EPROTO;
            version = 1;
        } else if (id == 51 && !share) {
            if (x.n != 36 || take(&x, 2) != 29 || take(&x, 2) != 32) return TLS_EPROTO;
            memcpy(peer, x.p, 32);
            share = 1;
        } else return TLS_EPROTO;
    }
    return version && share ? 0 : TLS_EPROTO;
}

static int extensions(struct span b) {
    struct span e = block(&b, 2);
    int seen = 0;
    if (!b.p || b.n) return TLS_EPROTO;
    while (e.n) {
        uint32_t id = take(&e, 2);
        struct span x = block(&e, 2);
        if (!e.p) return TLS_EPROTO;
        int bit = id == 0 ? 1 : id == 10 ? 2 : 0;   /* seules reponses possibles a nos demandes */
        if (!bit || (seen & bit) || (id == 0 && x.n)) return TLS_EPROTO;
        seen |= bit;
    }
    return 0;
}

static int certificate(struct span b, const char *host, uint64_t now, struct cert *leaf) {
    struct span certs[8];
    int n = 0;
    if (take(&b, 1) || !b.p) return TLS_EPROTO;
    struct span l = block(&b, 3);
    if (!b.p || b.n) return TLS_EPROTO;
    while (l.n) {
        struct span c = block(&l, 3);
        block(&l, 2);                               /* extensions : ni OCSP ni SCT demandes */
        if (!l.p || !c.n) return TLS_EPROTO;
        if (n == 8) return TLS_ECERT;
        certs[n++] = c;
    }
    return cert_chain(certs, n, host, now, leaf);
}

static int certificate_verify(struct span b, const struct cert *leaf, const uint8_t hash[32]) {
    static const char what[] = "TLS 1.3, server CertificateVerify";
    uint8_t m[64 + sizeof(what) + 32], h[48];
    uint32_t alg = take(&b, 2);
    struct span sig = block(&b, 2);
    if (!b.p || b.n) return TLS_EPROTO;
    memset(m, 0x20, 64);
    memcpy(m + 64, what, sizeof(what));             /* l'octet nul final fait partie du message */
    memcpy(m + 64 + sizeof(what), hash, 32);
    int ok = 0;
    if (alg == 0x0503 && leaf->key.type == KEY_P384) {
        sha384(m, sizeof(m), h);
        ok = ecdsa_verify(&leaf->key, h, 48, sig.p, sig.n);
    } else {
        sha256(m, sizeof(m), h);
        if (alg == 0x0403 && leaf->key.type == KEY_P256) ok = ecdsa_verify(&leaf->key, h, 32, sig.p, sig.n);
        else if (alg == 0x0804 && leaf->key.type == KEY_RSA) ok = rsa_verify(&leaf->key, 1, 256, h, sig.p, sig.n);
    }
    return ok ? 0 : TLS_ECERT;
}

static void finished(const uint8_t secret[32], const uint8_t hash[32], uint8_t out[32]) {
    uint8_t k[32];
    hkdf_label(secret, "finished", NULL, 0, k, 32);
    hmac_sha256(k, 32, hash, 32, out);
}

static int handshake(struct tls *t, const char *host, uint64_t now) {
    static const uint8_t base[32] = { 9 };
    uint8_t priv[32], pub[32], peer[32], shared[32], h[32], empty[32], s[32], cli[32], srv[32], mac[32], zero[32];
    struct span raw, b;
    struct cert leaf;
    int r;

    if (!random_ready()) return TLS_ERANDOM;
    memset(zero, 0, 32);
    sha256("", 0, empty);
    random_bytes(priv, 32);
    x25519(pub, priv, base);
    if ((r = send_hello(t, host, pub))) return r;
    if ((r = expect(t, H_SERVER_HELLO, &raw, &b)) || (r = server_hello(b, peer))) return r;
    if (!boundary(t)) return TLS_EPROTO;
    sha256_update(&t->log, raw.p, raw.n);
    x25519(shared, priv, peer);
    wipe(priv, 32);
    if (!memcmp(shared, zero, 32)) return TLS_EPROTO;           /* point d'ordre faible */

    hmac_sha256(zero, 32, zero, 32, s);
    hkdf_label(s, "derived", empty, 32, s, 32);
    hmac_sha256(s, 32, shared, 32, s);
    wipe(shared, 32);
    log_hash(t, h);
    hkdf_label(s, "c hs traffic", h, 32, cli, 32);
    hkdf_label(s, "s hs traffic", h, 32, srv, 32);
    set_keys(&t->rx, srv);
    set_keys(&t->tx, cli);
    hkdf_label(s, "derived", empty, 32, s, 32);
    hmac_sha256(s, 32, zero, 32, s);

    if ((r = expect(t, H_EXTENSIONS, &raw, &b)) || (r = extensions(b))) return r;
    sha256_update(&t->log, raw.p, raw.n);
    if ((r = expect(t, H_CERT, &raw, &b))) return r;
    sha256_update(&t->log, raw.p, raw.n);
    /* la cle du serveur doit survivre au message suivant */
    uint8_t *copy = kmalloc(raw.n);
    if (!copy) return TLS_ENOMEM;
    memcpy(copy, b.p, b.n);
    b.p = copy;
    r = certificate(b, host, now, &leaf);
    log_hash(t, h);
    if (!r && !(r = expect(t, H_CERT_VERIFY, &raw, &b))) r = certificate_verify(b, &leaf, h);
    kfree(copy);
    if (r) return r;
    sha256_update(&t->log, raw.p, raw.n);

    log_hash(t, h);
    if ((r = expect(t, H_FINISHED, &raw, &b))) return r;
    finished(srv, h, mac);
    uint8_t d = 0;
    for (int i = 0; b.n == 32 && i < 32; i++) d |= mac[i] ^ b.p[i];
    if (b.n != 32 || d) return TLS_EMAC;
    if (!boundary(t)) return TLS_EPROTO;
    sha256_update(&t->log, raw.p, raw.n);

    log_hash(t, h);
    uint8_t m[36] = { H_FINISHED, 0, 0, 32 };
    finished(cli, h, m + 4);
    if ((r = send_record(t, R_HS, m, 36))) return r;
    hkdf_label(s, "c ap traffic", h, 32, cli, 32);
    hkdf_label(s, "s ap traffic", h, 32, srv, 32);
    set_keys(&t->rx, srv);
    set_keys(&t->tx, cli);
    wipe(s, 32);
    wipe(cli, 32);
    wipe(srv, 32);
    t->open = 1;
    return 0;
}

int tls_open(struct tls *t, const struct tls_io *io, const char *host, uint64_t now) {
    memset(t, 0, sizeof(*t));
    t->io = *io;
    sha256_init(&t->log);
    return handshake(t, host, now);
}

int tls_write(struct tls *t, const void *data, uint32_t len) {
    const uint8_t *p = data;
    int r = 0;
    while (len && !r) {
        uint32_t n = len < 2048 ? len : 2048;
        r = send_record(t, R_APP, p, n);
        p += n;
        len -= n;
    }
    return r;
}

/* Apres la poignee de main : tickets de session ignores, cles renouvelees a la demande */
static int after(struct tls *t, const struct span *d) {
    struct span raw;
    int r = feed_hs(t, d);
    if (r) return r;
    while ((r = whole(t, &raw)) > 0) {
        if (raw.p[0] == H_TICKET) continue;
        if (raw.p[0] != H_KEY_UPDATE || raw.n != 5 || raw.p[4] > 1 || !boundary(t)) return TLS_EPROTO;
        update_keys(&t->rx);
        if (raw.p[4]) {
            static const uint8_t m[5] = { H_KEY_UPDATE, 0, 0, 1, 0 };
            if ((r = send_record(t, R_HS, m, 5))) return r;
            update_keys(&t->tx);
        }
    }
    return r;
}

/* Octets lus, 0 si le serveur a annonce la fin, TLS_ECUT si le flux est coupe sans l'annoncer. */
int tls_read(struct tls *t, uint8_t *out, uint32_t max) {
    int idle = 0;
    while (!t->app_len) {
        struct span d;
        if (t->closed) return 0;
        int r = read_record(t, &d);
        if (r < 0) return r;
        if (r == R_APP) {
            if (t->hs_used != t->hs_have) return TLS_EPROTO;        /* message de service coupe en deux */
            t->app = (uint32_t)(d.p - t->rec);
            t->app_len = d.n;
        } else if (r == R_HS && (r = after(t, &d))) return r;
        if (!t->app_len && ++idle > 32) return TLS_EPROTO;          /* rien que du vide */
    }
    uint32_t n = t->app_len < max ? t->app_len : max;
    memcpy(out, t->rec + t->app, n);
    t->app += n;
    t->app_len -= n;
    return (int)n;
}

void tls_close(struct tls *t) {
    static const uint8_t bye[2] = { 1, 0 };
    if (t->open) send_record(t, R_ALERT, bye, 2);
    wipe(&t->rx, sizeof(t->rx));
    wipe(&t->tx, sizeof(t->tx));
}
