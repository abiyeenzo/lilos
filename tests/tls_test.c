/* Client TLS du noyau compile pour l'hote. Pilote par tls_test.py.
 *   vecteurs
 *   chaine <hote> <date> <cert.der>...            code de cert_chain
 *   va <ip> <port> <hote> <date> <chemin> [trace]  GET ; trace : octets recus
 *   rejoue <trace> <hote> <date> <part> <parts>   un octet abime a chaque position
 *   mutations <graine> <cert.der>...                          */
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../kernel/tls.c"

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)

void *kmalloc(size_t n) { return malloc(n); }
void kfree(void *p) { free(p); }
/* alea fixe : le meme echange peut etre rejoue */
void random_bytes(uint8_t *o, int n) { static uint8_t c; for (int i = 0; i < n; i++) o[i] = (uint8_t)(i * 7 + 1); (void)c; }
static int alea = 1, envois;
int random_ready(void) { return alea; }

static uint8_t *lit(const char *nom, uint32_t *n) {
    FILE *f = fopen(nom, "rb");
    if (!f) FAIL("%s illisible", nom);
    uint8_t *b = malloc(1 << 20);
    *n = fread(b, 1, 1 << 20, f);
    fclose(f);
    return realloc(b, *n ? *n : 1);
}
static void hex(const char *s, uint8_t *o) { for (unsigned v; sscanf(s, "%2x", &v) == 1; s += 2) *o++ = v; }
static void egal(const char *nom, const uint8_t *a, const char *h, int n) {
    uint8_t b[256];
    hex(h, b);
    if (memcmp(a, b, n)) FAIL("%s", nom);
}

static void vecteurs(void) {
    uint8_t a[256], b[256], o[256], n[12], ad[12], tag[16];
    hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4", a);     /* RFC 7748, 5.2 */
    hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c", b);
    x25519(o, a, b);
    egal("x25519", o, "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552", 32);
    memset(a, 0, 32); a[0] = 9; memcpy(b, a, 32);
    for (int i = 0; i < 1000; i++) { x25519(o, a, b); memcpy(b, a, 32); memcpy(a, o, 32); }
    egal("x25519 x1000", a, "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51", 32);

    for (int i = 0; i < 32; i++) a[i] = 0x80 + i;                                   /* RFC 8439, 2.8.2 */
    hex("070000004041424344454647", n);
    hex("50515253c0c1c2c3c4c5c6c7", ad);
    char msg[] = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    uint32_t l = strlen(msg);
    memcpy(o, msg, l);
    aead_seal(a, n, ad, 12, o, l, tag);
    egal("chacha20", o, "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116", l);
    egal("poly1305", tag, "1ae10b594f09e26a7e902ecbd0600691", 16);
    tag[3] ^= 1;
    if (aead_open(a, n, ad, 12, o, l, tag)) FAIL("sceau faux accepte");
    tag[3] ^= 1;
    if (!aead_open(a, n, ad, 12, o, l, tag) || memcmp(o, msg, l)) FAIL("dechiffrement");

    hmac_sha256((void *)"Jefe", 4, "what do ya want for nothing?", 28, o);          /* RFC 4231 */
    egal("hmac", o, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843", 32);
    sha384("abc", 3, o);
    egal("sha384", o, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7", 48);
    hex("33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a", a);     /* RFC 8448, 3 */
    sha256("", 0, b);
    hkdf_label(a, "derived", b, 32, o, 32);
    egal("hkdf", o, "6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba", 32);
    puts("vecteurs : ok");
}

/* --- transport --- */
static int sock = -1;
static FILE *trace;
static const uint8_t *rec;
static uint32_t rec_n, rec_pos;

static int s_send(void *c, const void *d, uint32_t n) { envois++; return sock < 0 || write(sock, d, n) == (ssize_t)n ? 0 : TCP_RESET; }
static int s_recv(void *c, uint8_t *o, uint32_t max) {
    if (sock < 0) {
        uint32_t n = rec_n - rec_pos < max ? rec_n - rec_pos : max;
        memcpy(o, rec + rec_pos, n);
        rec_pos += n;
        return n;
    }
    ssize_t n = read(sock, o, max > 7 && rand() % 2 ? 1 + rand() % max : max);
    if (n > 0 && trace) fwrite(o, 1, n, trace);
    return n < 0 ? TCP_RESET : n;
}
static const struct tls_io io = { s_send, s_recv, NULL };

/* Poignee de main, requete, lecture jusqu'a la fin. *total : octets lus. */
static int parcours(const char *hote, uint64_t date, const char *chemin, FILE *vers, uint32_t *total) {
    struct tls *t = malloc(sizeof(*t));
    uint8_t b[700];
    char q[512];
    *total = 0;
    int r = tls_open(t, &io, hote, date);
    if (!r) r = tls_write(t, q, snprintf(q, sizeof(q), "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", chemin, hote));
    while (!r) {
        int n = tls_read(t, b, 1 + rand() % sizeof(b));
        if (n <= 0) { r = n; break; }
        *total += n;
        if (vers) fwrite(b, 1, n, vers);
    }
    tls_close(t);
    free(t);
    return r;
}

static void sans_alea(void) {
    uint32_t total;
    alea = 0;
    if (parcours("a.exemple.test", 0, "/", NULL, &total) != TLS_ERANDOM || envois) FAIL("cle creee sans alea");
    alea = 1;
}

int main(int c, char **v) {
    uint32_t n, total;
    struct cert k;
    if (c > 1 && !strcmp(v[1], "vecteurs")) { vecteurs(); sans_alea(); return 0; }
    if (c > 4 && !strcmp(v[1], "chaine")) {
        struct span s[16];
        for (int i = 4; i < c; i++) { s[i - 4].p = lit(v[i], &n); s[i - 4].n = n; }
        printf("%d\n", cert_chain(s, c - 4, v[2], strtoull(v[3], 0, 10), &k));
        return 0;
    }
    if (c > 6 && !strcmp(v[1], "va")) {
        struct sockaddr_in a = { AF_INET, htons(atoi(v[3])), { inet_addr(v[2]) } };
        sock = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(sock, (void *)&a, sizeof(a))) FAIL("connexion");
        struct timeval d = { 15 };
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &d, sizeof(d));
        if (c > 7) trace = fdopen(open(v[7], O_WRONLY | O_CREAT | O_TRUNC, 0600), "wb");
        int r = parcours(v[4], strtoull(v[5], 0, 10), v[6], stdout, &total);
        if (trace) fclose(trace);
        fprintf(stderr, "%d\n", r);
        return 0;
    }
    if (c > 6 && !strcmp(v[1], "rejoue")) {
        uint8_t *o = lit(v[2], &n);
        uint64_t date = strtoull(v[4], 0, 10);
        uint32_t part = atoi(v[5]), parts = atoi(v[6]);
        rec = o; rec_n = n;
        int r = parcours(v[3], date, "/", NULL, &total);
        uint32_t entier = total;
        if (r || !entier) FAIL("rejeu intact : %d, %u octets", r, total);
        for (uint32_t i = part; i < n; i += parts) {
            o[i] ^= 1 << (i % 8);
            rec_pos = 0;
            if (!parcours(v[3], date, "/", NULL, &total)) FAIL("octet %u abime sans erreur", i);
            o[i] ^= 1 << (i % 8);
        }
        for (uint32_t i = part; i < n; i += parts) {
            rec_n = i; rec_pos = 0;
            if (!parcours(v[3], date, "/", NULL, &total)) FAIL("flux coupe a %u pris pour entier", i);
        }
        printf("rejeu %u/%u : %u octets, tous proteges\n", part + 1, parts, n);
        return 0;
    }
    if (c > 3 && !strcmp(v[1], "mutations")) {
        srand(atoi(v[2]));
        uint32_t bons = 0;
        for (int i = 0; i < 300000; i++) {
            const char *nom = v[3 + rand() % (c - 3)];
            static uint8_t *cache[16]; static uint32_t taille[16];
            int j = 0;
            while (v[3 + j] != nom) j++;
            if (!cache[j]) cache[j] = lit(nom, &taille[j]);
            n = rand() % 8 ? taille[j] : rand() % taille[j];
            uint8_t *m = malloc(n ? n : 1);
            memcpy(m, cache[j], n);
            for (int q = rand() % 3; q >= 0 && n; q--) m[rand() % n] = rand() % 2 ? rand() : "\x00\x7f\x80\x82\x84\xff\x30\x02"[rand() % 8];
            if (cert_parse(m, n, &k)) { bons++; cert_host(&k, "a.exemple.test"); cert_host(&k, "10.0.2.2"); }
            /* une signature deformee ne doit rien lire hors limites */
            if (i % 200 == 0 && cert_parse(cache[j], taille[j], &k)) {
                uint8_t h[48] = { 1 };
                k.sig.n = rand() % (k.sig.n + 1);
                if (ecdsa_verify(&k.key, h, 32, k.sig.p, k.sig.n) || rsa_verify(&k.key, i % 400 == 0, 256, h, k.sig.p, k.sig.n)) FAIL("signature au hasard acceptee");
            }
            /* messages de la poignee de main au hasard */
            struct span b = { m, n };
            uint8_t p[32];
            if (n > 3) { m[0] = 3; m[1] = 3; }
            server_hello(b, p);
            extensions(b);
            struct cert f;
            if (n > 8) { m[0] = 0; m[1] = 0; m[2] = (n - 4) >> 8; m[3] = n - 4; if (!certificate(b, "a", 1, &f)) FAIL("chaine au hasard"); }
            free(m);
        }
        printf("mutations : ok (%u certificats encore lisibles)\n", bons);
        return 0;
    }
    return 2;
}
