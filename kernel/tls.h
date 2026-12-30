#ifndef TLS_H
#define TLS_H
#include "lilos.h"

/* Briques internes de TLS 1.3 : hachage, chiffrement, signatures, certificats. */

/* --- hkdf.c --- */
void hmac_sha256(const uint8_t *key, uint32_t klen, const void *data, uint32_t len, uint8_t out[32]);
void hkdf_label(const uint8_t secret[32], const char *label, const uint8_t *ctx, uint32_t clen,
                uint8_t *out, uint32_t len);

/* --- aead.c : ChaCha20-Poly1305 (RFC 8439) --- */
void aead_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, uint32_t adlen,
               uint8_t *data, uint32_t len, uint8_t tag[16]);
int  aead_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *ad, uint32_t adlen,
               uint8_t *data, uint32_t len, const uint8_t tag[16]);

/* --- bignum.c : arithmetique modulaire de Montgomery --- */
#define BN_MAX 128                      /* 4096 bits */
struct mont { uint32_t n[BN_MAX], rr[BN_MAX], n0; int k; };
int  mont_init(struct mont *m, const uint8_t *n, uint32_t len);
void mont_mul(const struct mont *m, uint32_t *r, const uint32_t *a, const uint32_t *b);
void bn_read(uint32_t *r, int k, const uint8_t *b, uint32_t len);
void bn_write(uint8_t *b, const uint32_t *a, int k);
int  bn_cmp(const uint32_t *a, const uint32_t *b, int k);
uint32_t bn_add(uint32_t *r, const uint32_t *a, const uint32_t *b, int k);
uint32_t bn_sub(uint32_t *r, const uint32_t *a, const uint32_t *b, int k);

/* --- x509.c --- */
struct span { const uint8_t *p; uint32_t n; };
enum { KEY_RSA = 1, KEY_P256, KEY_P384 };
struct pubkey { int type; struct span n, e, point; };
struct cert {
    struct span tbs, issuer, subject, sig, san;
    struct pubkey key;
    uint64_t from, to;                  /* AAAAMMJJHHMMSS */
    int sig_ecdsa, sig_hash, ca, pathlen, may_sign, may_certify, server;
};
int der_next(struct span *in, uint8_t tag, struct span *out);
int der_uint(struct span *in, struct span *out);
int cert_parse(const uint8_t *der, uint32_t len, struct cert *c);
int cert_host(const struct cert *c, const char *host);
int cert_chain(const struct span *certs, int n, const char *host, uint64_t now, struct cert *leaf);

/* --- pubkey.c --- */
int rsa_verify(const struct pubkey *k, int pss, int bits, const uint8_t *hash, const uint8_t *sig, uint32_t len);
int ecdsa_verify(const struct pubkey *k, const uint8_t *hash, uint32_t hlen, const uint8_t *sig, uint32_t len);

/* --- tls.c --- */
struct tls_io {
    int (*send)(void *ctx, const void *data, uint32_t len);         /* 0 ou erreur */
    int (*recv)(void *ctx, uint8_t *out, uint32_t max);             /* octets, 0 en fin, erreur < 0 */
    void *ctx;
};
struct tls_keys { uint8_t secret[32], key[32], iv[12]; uint64_t seq; int on; };
#define TLS_RECORD (16384 + 256)
#define TLS_HS_MAX 32768
struct tls {
    struct tls_io io;
    struct tls_keys rx, tx;
    struct sha256 log;
    int open, closed, ccs;
    uint32_t app, app_len;              /* donnees dechiffrees pas encore lues */
    uint32_t hs_have, hs_used;
    uint8_t rec[5 + TLS_RECORD], out[5 + 2048 + 17], hs[TLS_HS_MAX];
};
int tls_open(struct tls *t, const struct tls_io *io, const char *host, uint64_t now);
int tls_write(struct tls *t, const void *data, uint32_t len);
int tls_read(struct tls *t, uint8_t *out, uint32_t max);
void tls_close(struct tls *t);
#endif
