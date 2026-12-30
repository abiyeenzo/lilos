#include "lilos.h"
#include "tls.h"

/* Operations bloquantes au-dessus de la pile reseau : ping, DNS, DHCP, TCP, HTTP. */

/* Laisse tourner les programmes en arriere-plan pendant l'attente. */
static void idle(void) {
    if (!user_yield()) __asm__ volatile ("hlt");
}

static void wait_ms(uint32_t ms) {
    uint32_t start = timer_ticks(), ticks = (ms * TIMER_HZ + 999) / 1000;
    while ((uint32_t)(timer_ticks() - start) < ticks) {
        net_poll();
        idle();
    }
}

/* Envoie un echo ICMP et attend la reponse. Retourne 0, -1 (delai) ou -2 (pas de carte). */
int net_ping(uint32_t ip, uint32_t timeout_ms, uint32_t *rtt_ms) {
    static uint16_t seq;
    if (!nic_present()) return -2;
    uint16_t id = (uint16_t)(timer_ticks() ^ 0x4C4F), s = ++seq;
    ping_expect(ip, id, s);

    uint32_t t0 = timer_ticks(), limit = (timeout_ms * TIMER_HZ + 999) / 1000;
    uint32_t last_try = 0;
    int sent = 0;
    while ((uint32_t)(timer_ticks() - t0) < limit) {
        net_poll();
        if (ping_received()) {
            *rtt_ms = (uint32_t)(timer_ticks() - t0) * (1000 / TIMER_HZ);
            return 0;
        }
        /* tant que l'adresse MAC du voisin n'est pas connue, on relance toutes les 300 ms */
        if (!sent && (last_try == 0 || (uint32_t)(timer_ticks() - last_try) >= TIMER_HZ * 3 / 10)) {
            last_try = timer_ticks() ? timer_ticks() : 1;
            if (net_icmp_echo(ip, id, s) == 0) { sent = 1; t0 = timer_ticks(); }
        }
        idle();
    }
    return -1;
}

/* --- DNS --- */

static struct { volatile int done; uint32_t ip; uint16_t id, port; const uint8_t *q; uint32_t qlen; } dns;

static uint8_t lower(uint8_t c) { return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c; }

/* La reponse doit reprendre la question posee (nom, type, classe). */
static int same_question(const uint8_t *d, uint32_t n) {
    if (n < dns.qlen) return 0;
    for (uint32_t i = 12; i < dns.qlen; i++)
        if (lower(d[i]) != lower(dns.q[i])) return 0;
    return 1;
}

static void dns_rx(uint32_t src, uint16_t sport, const uint8_t *d, uint32_t n) {
    /* seule la reponse du serveur configure, a la bonne requete, est acceptee */
    if (src != net_dns || sport != 53 || dns.done) return;
    uint32_t ip;
    if (same_question(d, n) && dns_parse_response(d, n, dns.id, &ip)) {
        dns.ip = ip;
        dns.done = 1;
    }
}

static uint32_t entropy(void) {
    uint32_t lo, hi;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    return lo ^ (hi * 2654435761u) ^ (timer_ticks() * 40503u);
}

int net_resolve(const char *name, uint32_t *ip) {
    if (!nic_present()) return -2;
    if (!parse_ip(name, ip)) return 0;               /* deja une adresse */

    uint8_t q[300];
    for (int attempt = 0; attempt < 3; attempt++) {
        uint32_t r = entropy();
        dns.id = (uint16_t)r;
        dns.port = (uint16_t)(49152 + (r >> 16) % 16000);   /* port source aleatoire */
        dns.done = 0;
        int ql = dns_build_query(name, dns.id, q, sizeof(q));
        if (ql < 0) return -3;
        dns.q = q;
        dns.qlen = (uint32_t)ql;
        if (udp_bind(dns.port, dns_rx)) return -4;

        uint32_t t0 = timer_ticks();
        int sent = 0;
        while ((uint32_t)(timer_ticks() - t0) < TIMER_HZ * 2) {
            net_poll();
            if (dns.done) { udp_unbind(dns.port); *ip = dns.ip; return 0; }
            if (!sent && net_send_udp(net_dns, dns.port, 53, q, (uint32_t)ql) == 0) sent = 1;
            else if (!sent) wait_ms(50);              /* ARP en cours */
            idle();
        }
        udp_unbind(dns.port);
    }
    return -1;
}

/* --- DHCP --- */

static struct { volatile int got; uint32_t xid; uint8_t type; struct dhcp_lease l; } dhcp;

static void dhcp_rx(uint32_t src, uint16_t sport, const uint8_t *d, uint32_t n) {
    (void)src;
    if (sport != 67 || dhcp.got) return;
    uint8_t type;
    struct dhcp_lease l;
    if (dhcp_parse(d, n, dhcp.xid, &type, &l)) return;
    dhcp.type = type;
    dhcp.l = l;
    dhcp.got = 1;
}

/* Envoie msg puis attend une reponse du type voulu (ou un NAK) pendant ~2 s.
 * Retourne le type recu, ou 0 au delai. */
static int dhcp_exchange(uint8_t msg, uint8_t want, uint32_t req_ip, uint32_t server) {
    uint8_t pkt[300];
    int len = dhcp_build(pkt, sizeof(pkt), msg, dhcp.xid, req_ip, server);
    if (len < 0) return 0;
    dhcp.got = 0;
    net_send_udp(0xFFFFFFFF, 68, 67, pkt, (uint32_t)len);
    uint32_t t0 = timer_ticks();
    while ((uint32_t)(timer_ticks() - t0) < TIMER_HZ * 2) {
        net_poll();
        if (dhcp.got) {
            if (dhcp.type == want || dhcp.type == DHCP_NAK) return dhcp.type;
            dhcp.got = 0;
        }
        idle();
    }
    return 0;
}

/* Obtient une configuration par DHCP : 0 si appliquee, -1 echec, -2 pas de carte, -4 port occupe.
 * Pendant l'echange l'adresse est 0.0.0.0 ; l'ancienne configuration est restauree en cas d'echec.
 * Pas de renouvellement du bail : relancer la commande avant son expiration. */
int net_dhcp(uint32_t *lease_secs) {
    if (!nic_present()) return -2;
    uint32_t old_ip = net_ip, old_mask = net_mask;
    if (udp_bind(68, dhcp_rx)) return -4;
    net_ip = 0; net_mask = 0;

    int ok = 0;
    struct dhcp_lease offer = {0};
    for (int attempt = 0; attempt < 3 && !ok; attempt++) {
        dhcp.xid = entropy();
        if (dhcp_exchange(DHCP_DISCOVER, DHCP_OFFER, 0, 0) != DHCP_OFFER) continue;
        offer = dhcp.l;
        if (dhcp_exchange(DHCP_REQUEST, DHCP_ACK, offer.ip, offer.server) != DHCP_ACK) continue;
        /* l'ACK doit confirmer l'offre : meme adresse, meme serveur */
        if (dhcp.l.ip != offer.ip || dhcp.l.server != offer.server) continue;
        offer = dhcp.l;
        ok = 1;
    }
    udp_unbind(68);
    if (!ok) { net_ip = old_ip; net_mask = old_mask; return -1; }

    net_ip = offer.ip; net_mask = offer.mask; net_gw = offer.gw;
    if (offer.dns) net_dns = offer.dns;
    net_arp_flush();                                /* les voisins de l'ancien reseau ne valent plus */
    if (lease_secs) *lease_secs = offer.lease;
    return 0;
}

/* --- TCP --- */

static void tcp_step(void) {
    net_poll();
    tcp_tick();
}

int net_tcp_connect(uint32_t ip, uint16_t port) {
    if (!nic_present()) return TCP_NOCARD;
    int r = tcp_open(ip, port);
    if (r) return r;
    while (!(r = tcp_status())) { tcp_step(); idle(); }
    return r < 0 ? r : 0;
}

int net_tcp_send(const void *data, uint32_t len) {
    const uint8_t *p = data;
    while (len || !tcp_idle()) {
        if (tcp_status() != 1) return tcp_status() ? tcp_status() : TCP_RESET;
        uint32_t n = tcp_write(p, len);
        p += n; len -= n;
        tcp_step();
        if (!tcp_idle()) idle();
    }
    return 0;
}

/* Octets lus, 0 en fin de flux, TCP_TIMEOUT si rien n'arrive a temps. */
int net_tcp_recv(uint8_t *out, uint32_t max, uint32_t timeout_ms) {
    uint32_t t0 = timer_ticks(), limit = (timeout_ms * TIMER_HZ + 999) / 1000;
    for (;;) {
        tcp_step();
        uint32_t n = tcp_read(out, max);
        if (n) return (int)n;
        if (tcp_eof()) return 0;
        if (tcp_status() != 1) return tcp_status() ? tcp_status() : TCP_RESET;
        if ((uint32_t)(timer_ticks() - t0) >= limit) return TCP_TIMEOUT;
        idle();
    }
}

/* Ferme proprement, ou coupe si l'autre cote ne suit pas en deux secondes. */
void net_tcp_close(void) {
    uint32_t t0 = timer_ticks();
    tcp_shutdown();
    while (tcp_status() == 1 && (uint32_t)(timer_ticks() - t0) < 2 * TIMER_HZ) { tcp_step(); idle(); }
    tcp_abort();
}

/* --- HTTP --- */

#define HTTP_IDLE   10000               /* ms sans rien recevoir */
#define HTTP_TOTAL  (300u * TIMER_HZ)   /* un serveur trop lent ne bloque pas le shell */

#define HOPS_MAX    5                   /* redirections suivies */

static uint32_t http_start;

static int raw_send(void *ctx, const void *d, uint32_t n) { (void)ctx; return net_tcp_send(d, n); }

static int raw_recv(void *ctx, uint8_t *out, uint32_t max) {
    (void)ctx;
    if (timer_ticks() - http_start > HTTP_TOTAL) return TCP_TIMEOUT;
    return net_tcp_recv(out, max, HTTP_IDLE);
}

static uint64_t today(void) {
    struct rtc_time t;
    rtc_read(&t);
    uint64_t v = t.year;
    v = v * 100 + t.month;
    v = v * 100 + t.day;
    v = v * 100 + t.hour;
    v = v * 100 + t.min;
    return v * 100 + t.sec;
}

static int exchange(struct http *h, const struct http_url *u, struct tls *t) {
    static uint8_t chunk[1460];
    static char req[2400];
    int n = http_request(u, req, sizeof(req)), r;
    if (n < 0) return n;
    r = t ? tls_write(t, req, (uint32_t)n) : net_tcp_send(req, (uint32_t)n);
    while (!r && !http_complete(h)) {
        n = t ? tls_read(t, chunk, sizeof(chunk)) : raw_recv(NULL, chunk, sizeof(chunk));
        if (n < 0) return n;
        r = n ? http_feed(h, chunk, (uint32_t)n) : http_finish(h);
        if (!n) break;
    }
    return r;
}

static int request(struct http *h, const struct http_url *u) {
    static const struct tls_io io = { raw_send, raw_recv, NULL };
    struct tls *t = NULL;
    uint32_t ip;
    int r = net_resolve(u->host, &ip);
    if (r) return r == -2 ? TCP_NOCARD : HTTP_EDNS;
    if (u->tls && !(t = kmalloc(sizeof(*t)))) return TLS_ENOMEM;
    r = net_tcp_connect(ip, u->port);
    if (!r) {
        if (t) r = tls_open(t, &io, u->host, today());
        if (!r) r = exchange(h, u, t);
        if (t) tls_close(t);
        net_tcp_close();
    }
    if (t) kfree(t);
    return r;
}

/* Telecharge url dans buf (max octets). 0, HTTP_E..., TLS_E... ou TCP_... */
int http_get(const char *url, uint8_t *buf, uint32_t max, uint32_t *len, int *status) {
    static struct http h;
    static struct http_url u;
    *len = 0;
    *status = 0;
    http_start = timer_ticks();
    int r = http_parse_url(url, &u);
    for (int hop = 0; !r; hop++) {
        http_begin(&h, buf, max);
        r = request(&h, &u);
        *status = h.status;
        if (r != HTTP_EREDIR || hop == HOPS_MAX) break;
        r = http_redirect(h.location, &u);
    }
    if (!r) *len = h.got;
    return r;
}
