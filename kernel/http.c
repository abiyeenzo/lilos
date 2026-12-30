#include "lilos.h"

/* Client HTTP/1.0 : adresses, requete et lecture de la reponse au fil de l'eau.
 * Le serveur est hostile : tout ce qui est ambigu ou demesure est refuse. */

#define HDR_MAX 16384                   /* etat et en-tetes, au total */

static char low(char c) { return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c; }

static int prefix(const char *s, const char *p) {
    while (*p) if (low(*s++) != *p++) return 0;
    return 1;
}

/* Chemin et parametres, sans rien qui puisse couper la requete */
static int read_path(const char *s, struct http_url *u) {
    uint32_t n = 0;
    u->path[n++] = '/';
    if (*s) s++;
    for (; *s; s++) {
        if (*s <= ' ' || *s > '~' || *s == '#' || n + 1 >= sizeof(u->path)) return HTTP_EURL;
        u->path[n++] = *s;
    }
    u->path[n] = 0;
    return 0;
}

/* [http://|https://]hote[:port][/chemin] */
int http_parse_url(const char *s, struct http_url *u) {
    uint32_t n = 0, port = 0;
    u->tls = prefix(s, "https://");
    if (u->tls) s += 8;
    else if (prefix(s, "http://")) s += 7;
    for (; *s && *s != '/' && *s != ':'; s++) {
        char c = low(*s);
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return HTTP_EURL;
        if (n + 1 >= sizeof(u->host)) return HTTP_EURL;
        u->host[n++] = c;
    }
    if (!n) return HTTP_EURL;
    u->host[n] = 0;
    u->port = u->tls ? 443 : 80;
    if (*s == ':') {
        const char *d = ++s;
        for (; *s >= '0' && *s <= '9'; s++) {
            port = port * 10 + (uint32_t)(*s - '0');
            if (port > 65535) return HTTP_EURL;
        }
        if (s == d || !port) return HTTP_EURL;
        u->port = (uint16_t)port;
    }
    if (*s && *s != '/') return HTTP_EURL;
    return read_path(s, u);
}

/* Suit une redirection : adresse complete ou chemin sur le meme serveur.
 * Une connexion chiffree ne redevient jamais du HTTP en clair. */
int http_redirect(const char *to, struct http_url *u) {
    int tls = u->tls;
    if (to[0] == '/' && to[1] != '/') return read_path(to, u);
    if (!prefix(to, "http://") && !prefix(to, "https://")) return HTTP_EREDIR;
    int r = http_parse_url(to, u);
    return r ? r : tls && !u->tls ? HTTP_EREDIR : 0;
}

static uint32_t put(char *out, uint32_t n, uint32_t max, const char *s) {
    while (*s && n < max) out[n++] = *s++;
    return n;
}

int http_request(const struct http_url *u, char *out, uint32_t max) {
    uint32_t n = put(out, 0, max, "GET ");
    n = put(out, n, max, u->path);
    n = put(out, n, max, " HTTP/1.0\r\nHost: ");
    n = put(out, n, max, u->host);
    if (u->port != (u->tls ? 443 : 80)) {
        char d[7];
        int i = 6;
        d[6] = 0;
        for (uint32_t p = u->port; p; p /= 10) d[--i] = (char)('0' + p % 10);
        d[--i] = ':';
        n = put(out, n, max, d + i);
    }
    n = put(out, n, max, "\r\nUser-Agent: LilOS\r\nConnection: close\r\n\r\n");
    return n < max ? (int)n : HTTP_EURL;
}

void http_begin(struct http *h, uint8_t *body, uint32_t max) {
    memset(h, 0, sizeof(*h));
    h->body = body;
    h->max = max;
}

static int content_length(struct http *h, const char *v) {
    uint32_t n = 0;
    const char *d = v;
    for (; *v >= '0' && *v <= '9'; v++) {
        if (n > 100000000u) return HTTP_ETOOBIG;
        n = n * 10 + (uint32_t)(*v - '0');
    }
    if (v == d) return HTTP_EBAD;
    while (*v == ' ' || *v == '\t') v++;
    if (*v || (h->has_len && n != h->length)) return HTTP_EBAD;
    if (n > h->max) return HTTP_ETOOBIG;
    h->has_len = 1;
    h->length = n;
    return 0;
}

static int line(struct http *h) {
    char *l = h->line, *v;
    if (h->n && l[h->n - 1] == '\r') h->n--;
    l[h->n] = 0;
    if (strlen(l) != h->n) return HTTP_EBAD;                        /* octet nul au milieu */

    if (!h->status) {
        if (h->n < 12 || memcmp(l, "HTTP/1.", 7) || (l[7] != '0' && l[7] != '1') || l[8] != ' ') return HTTP_EBAD;
        for (int i = 9; i < 12; i++)
            if (l[i] < '0' || l[i] > '9') return HTTP_EBAD;
        if ((l[12] && l[12] != ' ') || l[9] == '0') return HTTP_EBAD;
        h->status = (l[9] - '0') * 100 + (l[10] - '0') * 10 + l[11] - '0';
        int s = h->status;
        h->redirect = s == 301 || s == 302 || s == 303 || s == 307 || s == 308;
        return s == 200 || h->redirect ? 0 : HTTP_ESTATUS;
    }
    if (!h->n) {
        if (h->redirect) return h->location[0] ? HTTP_EREDIR : HTTP_EBAD;
        h->in_body = 1;
        return 0;
    }
    if (l[0] == ' ' || l[0] == '\t') return HTTP_EBAD;              /* en-tete replie */
    for (v = l; *v && *v != ':'; v++)
        if (*v <= ' ' || *v > '~') return HTTP_EBAD;
    if (!*v || v == l) return HTTP_EBAD;
    *v++ = 0;
    while (*v == ' ' || *v == '\t') v++;
    for (char *c = l; *c; c++) *c = low(*c);
    if (h->redirect) {                              /* seul le nouveau lieu compte */
        if (strcmp(l, "location")) return 0;
        if (h->location[0] || strlen(v) >= sizeof(h->location)) return HTTP_EBAD;
        memcpy(h->location, v, strlen(v) + 1);
        return 0;
    }
    if (!strcmp(l, "content-length")) return content_length(h, v);
    if (!strcmp(l, "transfer-encoding") || !strcmp(l, "content-encoding")) return HTTP_EBAD;
    return 0;
}

int http_feed(struct http *h, const uint8_t *d, uint32_t n) {
    while (n && !h->in_body) {
        if (++h->header > HDR_MAX) return HTTP_EBAD;
        uint8_t c = *d++;
        n--;
        if (c != '\n') {
            if (h->n + 1 >= sizeof(h->line)) return HTTP_EBAD;
            h->line[h->n++] = (char)c;
            continue;
        }
        int r = line(h);
        if (r) return r;
        h->n = 0;
    }
    if (n > (h->has_len ? h->length : h->max) - h->got) return h->has_len ? HTTP_EBAD : HTTP_ETOOBIG;
    memcpy(h->body + h->got, d, n);
    h->got += n;
    return 0;
}

int http_complete(const struct http *h) {
    return h->in_body && h->has_len && h->got == h->length;
}

/* La connexion est finie : la reponse est-elle entiere ? */
int http_finish(const struct http *h) {
    if (!h->in_body) return HTTP_EBAD;
    return h->has_len && h->got != h->length ? HTTP_ECUT : 0;
}
