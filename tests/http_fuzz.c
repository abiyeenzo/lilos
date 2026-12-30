/* Reponses HTTP valides, hostiles et mutees, decoupees au hasard. ASan veille
 * sur le tampon du corps, alloue a la taille exacte. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lilos.h"

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)

static struct http h;
static uint8_t *corps;

static int lis(const void *r, uint32_t n, uint32_t max) {
    const uint8_t *d = r;
    free(corps);
    corps = malloc(max ? max : 1);
    http_begin(&h, corps, max);
    while (n) {
        uint32_t k = 1 + (uint32_t)rand() % (rand() % 2 ? 7 : 1460);
        if (k > n) k = n;
        uint8_t *bout = malloc(k);
        memcpy(bout, d, k);
        int e = http_feed(&h, bout, k);
        free(bout);
        if (e) return e;
        if (h.got > max) FAIL("corps plus long que le tampon");
        d += k; n -= k;
    }
    return http_finish(&h);
}

static void attend(const char *nom, const char *r, uint32_t max, int e, const char *c) {
    for (int i = 0; i < 50; i++) {
        int x = lis(r, strlen(r), max);
        if (x != e) FAIL("%s : %d au lieu de %d", nom, x, e);
        if (!e && (h.got != strlen(c) || memcmp(corps, c, h.got))) FAIL("%s : corps different", nom);
    }
}

static void adresse(const char *s, int e, const char *hote, int port, const char *chemin) {
    struct http_url u;
    int x = http_parse_url(s, &u);
    if (x != e) FAIL("adresse %s : %d", s, x);
    if (!e && (strcmp(u.host, hote) || u.port != port || strcmp(u.path, chemin))) FAIL("adresse %s mal lue", s);
}

int main(void) {
    static char g[20000];
    srand(1);
    adresse("exemple.test", 0, "exemple.test", 80, "/");
    adresse("http://Exemple.test/a/b?c=d", 0, "exemple.test", 80, "/a/b?c=d");
    adresse("10.0.2.2:8000/x", 0, "10.0.2.2", 8000, "/x");
    const char *faux[] = { "", "http://", "https://", "https:///x", "ftp://a.b/", "a:0/", "a:65536/", "a:/", "a:80x/", "a:99999999999/", "u@a/", "a b/",
                           "a/x y", "a/\r\nHost:", "a/é", "a_b/", "a/#x", "a?x" };
    for (unsigned i = 0; i < sizeof(faux) / sizeof(*faux); i++) adresse(faux[i], HTTP_EURL, "", 0, "");
    memset(g, 'a', 2200); g[2200] = 0; adresse(g, HTTP_EURL, "", 0, "");
    g[1] = '/'; adresse(g, HTTP_EURL, "", 0, "");

    struct http_url u;
    char q[2400];
    struct { const char *de, *vers; int e; const char *hote; int port, tls; const char *chemin; } sauts[] = {
        { "http://a.b/x", "/y?z", 0, "a.b", 80, 0, "/y?z" },
        { "http://a.b/x", "https://c.d/y", 0, "c.d", 443, 1, "/y" },
        { "https://a.b:8443/x", "/y", 0, "a.b", 8443, 1, "/y" },
        { "https://a.b/x", "https://c.d:1/", 0, "c.d", 1, 1, "/" },
        { "https://a.b/x", "http://a.b/x", HTTP_EREDIR }, { "https://a.b/x", "HTTP://a.b/x", HTTP_EREDIR },
        { "http://a.b/x", "//c.d/", HTTP_EREDIR }, { "http://a.b/x", "y", HTTP_EREDIR }, { "http://a.b/x", "", HTTP_EREDIR },
        { "http://a.b/x", "file:///etc", HTTP_EREDIR }, { "http://a.b/x", "/a b", HTTP_EURL }, { "http://a.b/x", "http://u@c/", HTTP_EURL },
    };
    for (unsigned i = 0; i < sizeof(sauts) / sizeof(*sauts); i++) {
        http_parse_url(sauts[i].de, &u);
        int e = http_redirect(sauts[i].vers, &u);
        if (e != sauts[i].e) FAIL("saut vers %s : %d", sauts[i].vers, e);
        if (!e && (strcmp(u.host, sauts[i].hote) || u.port != sauts[i].port || u.tls != sauts[i].tls || strcmp(u.path, sauts[i].chemin)))
            FAIL("saut vers %s mal lu", sauts[i].vers);
    }
    http_parse_url("a.b:8080/x", &u);
    int n = http_request(&u, q, sizeof(q));
    const char *veut = "GET /x HTTP/1.0\r\nHost: a.b:8080\r\nUser-Agent: LilOS\r\nConnection: close\r\n\r\n";
    if (n != (int)strlen(veut) || memcmp(q, veut, n)) FAIL("requete");
    if (http_request(&u, q, 20) != HTTP_EURL) FAIL("requete tronquee acceptee");

#define OK "HTTP/1.0 200 OK\r\n"
    attend("simple", OK "Content-Length: 5\r\n\r\nsalut", 5, 0, "salut");
    attend("sans longueur", OK "X: y\r\n\r\nsalut", 5, 0, "salut");
    attend("fins de ligne LF", "HTTP/1.1 200\ncontent-LENGTH:2 \n\nok", 9, 0, "ok");
    attend("corps vide", OK "Content-Length: 0\r\n\r\n", 0, 0, "");
    attend("longueur repetee", OK "Content-Length: 2\r\nContent-Length: 2\r\n\r\nok", 9, 0, "ok");
    attend("longueurs contraires", OK "Content-Length: 2\r\nContent-Length: 3\r\n\r\nok", 9, HTTP_EBAD, "");
    attend("corps coupe", OK "Content-Length: 9\r\n\r\nsalut", 9, HTTP_ECUT, "");
    attend("corps en trop", OK "Content-Length: 2\r\n\r\nsalut", 9, HTTP_EBAD, "");
    attend("annonce trop grande", OK "Content-Length: 10\r\n\r\n", 9, HTTP_ETOOBIG, "");
    attend("debordement", OK "Content-Length: 4294967298\r\n\r\nok", 9, HTTP_ETOOBIG, "");
    attend("trop long sans annonce", OK "\r\nsalut", 4, HTTP_ETOOBIG, "");
    attend("longueur negative", OK "Content-Length: -1\r\n\r\n", 9, HTTP_EBAD, "");
    attend("longueur vide", OK "Content-Length:\r\n\r\n", 9, HTTP_EBAD, "");
    attend("longueur suivie de texte", OK "Content-Length: 2, 2\r\n\r\nok", 9, HTTP_EBAD, "");
    attend("morceaux", OK "Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", 99, HTTP_EBAD, "");
    attend("redirection", "HTTP/1.0 302 Found\r\nLocation: http://autre/\r\n\r\n", 9, HTTP_EREDIR, "");
    if (strcmp(h.location, "http://autre/")) FAIL("lieu perdu");
    attend("redirection sans lieu", "HTTP/1.0 302 Found\r\nA: b\r\n\r\n", 9, HTTP_EBAD, "");
    attend("redirection a deux lieux", "HTTP/1.0 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n", 9, HTTP_EBAD, "");
    attend("etat 304", "HTTP/1.0 304 x\r\nLocation: /a\r\n\r\n", 9, HTTP_ESTATUS, "");
    attend("absent", "HTTP/1.0 404 Not Found\r\n\r\n", 9, HTTP_ESTATUS, "");
    if (h.status != 404) FAIL("etat 404 perdu");
    attend("etat 000", "HTTP/1.0 000 x\r\n\r\n", 9, HTTP_EBAD, "");
    attend("etat a quatre chiffres", "HTTP/1.0 2000\r\n\r\n", 9, HTTP_EBAD, "");
    attend("autre protocole", "SSH-2.0-OpenSSH_10.0\r\n\r\n", 9, HTTP_EBAD, "");
    attend("en-tete replie", OK "A: b\r\n c\r\n\r\n", 9, HTTP_EBAD, "");
    attend("espace dans le nom", OK "Content-Length : 2\r\n\r\nok", 9, HTTP_EBAD, "");
    attend("sans deux-points", OK "bizarre\r\n\r\n", 9, HTTP_EBAD, "");
    attend("vide", "", 9, HTTP_EBAD, "");
    attend("en-tetes coupes", OK "A: b\r\n", 9, HTTP_EBAD, "");
    if (lis(OK "A: b\0c\r\n\r\n", sizeof(OK "A: b\0c\r\n\r\n") - 1, 9) != HTTP_EBAD) FAIL("octet nul");
    strcpy(g, OK);
    while (strlen(g) < 17000) strcat(g, "A: b\r\n");
    attend("en-tetes sans fin", g, 9, HTTP_EBAD, "");
    memset(g + 17, 'x', 8300); g[8317] = 0;
    attend("ligne demesuree", g, 9, HTTP_EBAD, "");

    static const char *base[] = { OK "Content-Length: 20\r\nServer: x\r\n\r\n01234567890123456789", OK "\r\n0123456789",
                                  "HTTP/1.1 200 OK\nContent-Length:3\n\nabc", "HTTP/1.0 301 M\r\nLocation: /\r\n\r\n" };
    for (int i = 0; i < 400000; i++) {
        const char *b = base[rand() % 4];
        n = strlen(b);
        memcpy(g, b, n);
        for (int k = rand() % 4; k > 0; k--) g[rand() % n] = rand() % 2 ? (char)rand() : "\r\n :0129"[rand() % 8];
        if (rand() % 4 == 0) n = rand() % (n + 1);
        lis(g, n, (uint32_t)rand() % 30);
        g[n ? n - 1 : 0] = 0;
        http_parse_url(g + rand() % (n ? n : 1), &u);
    }
    free(corps);
    printf("http : reponses hostiles refusees, 400000 mutations, aucun crash\n");
    return 0;
}
