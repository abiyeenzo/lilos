#define _GNU_SOURCE
/* Un serveur qui acquitte un octet toutes les 29 secondes, fenetre d'un octet :
 * la connexion ne tombe jamais, mais la commande doit rendre la main. Verifie
 * aussi que les identifiants DNS viennent du generateur aleatoire. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "net_wire.h"
#include "tls.h"

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)
#define PEER IP4(10, 0, 2, 2)
#define LIMITE 320u                                     /* secondes : 300, plus la fermeture */

static uint32_t now, tirages;
static const uint8_t MAC[6] = { 0x52, 0x54, 0, 0x12, 0x34, 0x56 };
static struct { uint32_t at, len; uint8_t b[64]; } en_route;
static uint32_t rcv;
static uint16_t dns_id, dns_port;

uint32_t timer_ticks(void) { return now; }
void random_bytes(uint8_t *o, int n) { tirages++; while (n--) *o++ = 0xA5; }
int  nic_present(void) { return 1; }
int  user_yield(void) { now++; return 1; }
void rtc_read(struct rtc_time *t) { memset(t, 0, sizeof(*t)); }
void *kmalloc(size_t n) { return malloc(n); }
void kfree(void *p) { free(p); }
int  tls_open(struct tls *t, const struct tls_io *io, const char *h, uint64_t d) { return TLS_EPROTO; }
int  tls_write(struct tls *t, const void *d, uint32_t n) { return TLS_EPROTO; }
int  tls_read(struct tls *t, uint8_t *o, uint32_t n) { return TLS_EPROTO; }
void tls_close(struct tls *t) { }

void net_poll(void) {
    if (!en_route.len || (int32_t)(now - en_route.at) < 0) return;
    uint32_t n = en_route.len;
    en_route.len = 0;
    net_rx(en_route.b, n);
}

int nic_send(const uint8_t *f, uint32_t len) {
    uint8_t *r = en_route.b;
    if (rd16(f + 12) == 0x0800 && f[23] == 17) {
        dns_port = rd16(f + 34);
        dns_id = rd16(f + 42);
        return 0;
    }
    if (rd16(f + 12) == 0x0806) {
        memset(r, 0, 60);
        memcpy(r, MAC, 6); memcpy(r + 6, "\x52\x55\x0a\0\x02\x02", 6); wr16(r + 12, 0x0806);
        memcpy(r + 14, "\0\1\x08\0\6\4\0\2", 8); memcpy(r + 22, r + 6, 6);
        memcpy(r + 28, f + 38, 4); memcpy(r + 32, MAC, 6); wr32(r + 38, net_ip);
        en_route.at = now + 1; en_route.len = 60;
        return 0;
    }
    const uint8_t *g = f + 34;
    uint32_t seq = rd32(g + 4), data = rd16(f + 16) - 20 - (g[12] >> 4) * 4;
    int syn = g[13] & 2;
    if (en_route.len || (!syn && (!data || seq != rcv))) return 0;
    rcv = seq + (syn ? 1 : data);
    memset(r, 0, 54);
    memcpy(r, MAC, 6); memcpy(r + 6, "\x52\x55\x0a\0\x02\x02", 6); wr16(r + 12, 0x0800);
    uint8_t *p = r + 14, *t = r + 34;
    p[0] = 0x45; wr16(p + 2, 40); p[8] = 64; p[9] = 6;
    wr32(p + 12, PEER); wr32(p + 16, net_ip); wr16(p + 10, csum_fin(csum_add(0, p, 20)));
    memcpy(t, g + 2, 2); memcpy(t + 2, g, 2);
    wr32(t + 4, syn ? 1000 : 1001); wr32(t + 8, rcv);
    t[12] = 0x50; t[13] = syn ? 0x12 : 0x10; wr16(t + 14, 1);
    wr16(t + 16, csum_l4(PEER, net_ip, 6, t, 20));
    en_route.at = now + (syn ? 1 : 29 * TIMER_HZ); en_route.len = 54;
    return 0;
}

int main(void) {
    static uint8_t buf[4096];
    uint32_t len, ip;
    int status;
    net_init(MAC);
    int r = http_get("http://10.0.2.2/un/chemin/assez/long/pour/durer", buf, sizeof(buf), &len, &status);
    printf("serveur lent : rendu apres %u s (%d)\n", now / TIMER_HZ, r);
    if (now / TIMER_HZ > LIMITE) FAIL("un serveur lent bloque le shell");
    if (r != TCP_TIMEOUT) FAIL("delai non signale");

    net_dns = PEER;
    tirages = 0;
    net_resolve("exemple.org", &ip);
    if (!dns_port) FAIL("aucune requete DNS");
    if (!tirages || dns_id != 0xA5A5) FAIL("identifiant DNS hors du generateur aleatoire (%04x)", dns_id);
    printf("DNS : identifiant et port tires du generateur aleatoire\n");
    return 0;
}
