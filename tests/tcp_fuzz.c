#define _GNU_SOURCE
/* Le client TCP face a un serveur simule, sur un reseau qui perd, double,
 * melange et abime les trames. Les octets doivent arriver intacts dans les deux
 * sens, et un attaquant qui devine le quadruplet ne doit rien pouvoir faire. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "net_wire.h"

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)
#define PEER IP4(10, 0, 2, 2)
#define TOTAL 60000

static uint32_t now;
uint32_t timer_ticks(void) { return now; }
void random_bytes(uint8_t *o, int n) { while (n--) *o++ = (uint8_t)rand(); }

static uint8_t MAC[6] = { 0x52, 0x54, 0, 0x12, 0x34, 0x56 };

/* file de trames en transit */
struct frame { uint32_t at, len; int to_guest, abime; uint8_t b[1600]; };
static struct frame q[256];
static int nq, perte;

static void post(int to_guest, const uint8_t *f, uint32_t len) {
    int copies = perte && rand() % 100 < perte ? 0 : perte && rand() % 20 == 0 ? 2 : 1;
    while (copies-- && nq < 256) {
        struct frame *x = &q[nq++];
        x->at = now + 1 + (perte ? rand() % 6 : 0);
        x->len = len; x->to_guest = to_guest; x->abime = 0;
        memcpy(x->b, f, len);
        if (perte && rand() % 40 == 0) x->abime = 1, x->b[34 + rand() % (len - 34)] ^= (uint8_t)(1 + rand() % 255);
    }
}

/* cote serveur */
static struct {
    int syn, est, fin, finacked;
    uint16_t cport;
    uint32_t iss, una, irs, rcv, last;
    uint32_t cwnd, got, fin_seq;
} s;
static uint8_t down[TOTAL], up[TOTAL];
static int acks, emis, remis;

static uint32_t mk(uint8_t *f, uint8_t fl, uint32_t seq, uint32_t ack, const uint8_t *d, uint32_t n) {
    memset(f, 0, 54);
    memcpy(f, MAC, 6); memcpy(f + 6, "\x52\x55\x0a\0\x02\x02", 6); wr16(f + 12, 0x0800);
    uint8_t *p = f + 14, *g = p + 20;
    p[0] = 0x45; wr16(p + 2, (uint16_t)(40 + n)); p[8] = 64; p[9] = 6;
    wr32(p + 12, PEER); wr32(p + 16, net_ip); wr16(p + 10, csum_fin(csum_add(0, p, 20)));
    wr16(g, 80); wr16(g + 2, s.cport); wr32(g + 4, seq); wr32(g + 8, ack);
    g[12] = 0x50; g[13] = fl; wr16(g + 14, 3000);
    if (n) memcpy(g + 20, d, n);
    wr16(g + 16, csum_l4(PEER, net_ip, 6, g, 20 + n));
    return 54 + n;
}
static void serve(uint8_t fl, uint32_t seq, const uint8_t *d, uint32_t n) {
    uint8_t f[1600];
    post(1, f, mk(f, fl, seq, s.rcv, d, n));
}

int nic_send(const uint8_t *f, uint32_t len) {
    emis++;
    if (rd16(f + 12) == 0x0806) {                        /* ARP : reponse immediate */
        uint8_t r[60] = { 0 };
        memcpy(r, MAC, 6); memcpy(r + 6, "\x52\x55\x0a\0\x02\x02", 6); wr16(r + 12, 0x0806);
        memcpy(r + 14, "\0\1\x08\0\6\4\0\2", 8); memcpy(r + 22, r + 6, 6);
        memcpy(r + 28, f + 38, 4); memcpy(r + 32, MAC, 6); wr32(r + 38, net_ip);
        struct frame *x = &q[nq++]; x->at = now + 1; x->len = 60; x->to_guest = 1; x->abime = 0; memcpy(x->b, r, 60);
        return 0;
    }
    if (len < 54) FAIL("trame TCP trop courte");
    post(0, f, len);
    return 0;
}

static void server_rx(const uint8_t *f, uint32_t len) {
    const uint8_t *g = f + 34;
    uint32_t n = rd16(f + 16) - 20, hl = (g[12] >> 4) * 4;
    if (f[23] != 6 || 34 + n > len || csum_l4(net_ip, PEER, 6, g, n)) return;
    uint32_t seq = rd32(g + 4), ack = rd32(g + 8), dl = n - hl;
    uint8_t fl = g[13];
    if (fl & 0x02) {
        if (!s.syn) { s.syn = 1; s.cport = rd16(g); s.irs = seq; s.rcv = seq + 1; }
        serve(0x12, s.iss, NULL, 0);
        return;
    }
    if (!s.syn || !(fl & 0x10)) return;
    acks++;
    s.est = 1;
    if ((int32_t)(ack - s.una) > 0) s.una = ack;
    if (ack - s.iss - 1 > TOTAL + 1) FAIL("acquittement de donnees jamais envoyees");
    s.cwnd = rd16(g + 14);
    if (s.cwnd > 5840) FAIL("fenetre annoncee trop grande");
    if (dl || fl & 1) {
        if (seq == s.rcv) {
            if (s.got + dl > TOTAL) FAIL("trop d'octets envoyes");
            memcpy(up + s.got, g + hl, dl);
            s.got += dl; s.rcv += dl;
            if (fl & 1) { s.rcv++; s.fin = 1; }
        }
        serve(0x10, s.una, NULL, 0);
    }
}

/* un pas de 10 ms ; envoi : octets que le serveur a envie d'emettre */
static void step(uint32_t envoi, int fin) {
    now++;
    for (int i = 0; i < nq;) {
        if ((int32_t)(now - q[i].at) < 0) { i++; continue; }
        struct frame x = q[i];
        q[i] = q[--nq];
        if (x.to_guest) { remis += !x.abime && x.b[13] == 0; net_rx(x.b, x.len); } else server_rx(x.b, x.len);
    }
    if (s.est && now - s.last >= 3) {                    /* renvoie tout ce qui n'est pas acquitte */
        uint32_t base = s.iss + 1, off = s.una - base;
        s.last = now;
        for (uint32_t sentb = 0; off < envoi && sentb < s.cwnd;) {
            uint32_t n = 1 + rand() % 1400;
            if (n > envoi - off) n = envoi - off;
            if (n > s.cwnd - sentb) n = s.cwnd - sentb;
            serve(0x18, base + off, down + off, n);
            off += n; sentb += n;
        }
        if (fin && off == envoi) serve(0x11, base + envoi, NULL, 0);
    }
    tcp_tick();
}

/* l'ouverture abandonne apres quatre SYN : avec des pertes elle peut echouer, mais
 * seulement si le serveur n'a jamais pu faire passer sa reponse */
static void ouvre(int p) {
    int essais = 0;
encore:
    tcp_abort(); remis = 0;
    memset(&s, 0, sizeof(s)); nq = 0; perte = p;
    s.iss = s.una = (uint32_t)rand() * 2u + (rand() % 3 == 0 ? 0xFFFFF000u - (uint32_t)rand() % 60000 : 0);
    s.una++;
    if (tcp_open(PEER, 80)) FAIL("ouverture");
    for (int i = 0; i < 2000 && !tcp_status(); i++) step(0, 0);
    if (p && !remis && tcp_status() == TCP_TIMEOUT && ++essais < 4) goto encore;
    if (tcp_status() != 1) FAIL("connexion non etablie (%d)", tcp_status());
}

static void echange(int p) {
    static uint8_t rx[TOTAL + 1];
    uint8_t src[TOTAL];
    uint32_t r = 0, w = 0;
    for (int i = 0; i < TOTAL; i++) { down[i] = (uint8_t)rand(); src[i] = (uint8_t)rand(); }
    ouvre(p);
    for (int i = 0; i < 400000 && !(tcp_eof() && w == TOTAL && tcp_idle()); i++) {
        step(TOTAL, 1);
        if (tcp_status() != 1) FAIL("coupure a %u recus, %u envoyes (%d)", r, w, tcp_status());
        w += tcp_write(src + w, TOTAL - w);
        if (rand() % 3) {
            uint8_t b[4000];
            uint32_t n = tcp_read(b, 1 + rand() % 4000);
            if (r + n > TOTAL) FAIL("octets en trop");
            memcpy(rx + r, b, n); r += n;
        }
    }
    if (r != TOTAL || w != TOTAL || s.got != TOTAL) FAIL("transfert incomplet : %u, %u, %u", r, w, s.got);
    if (memcmp(rx, down, TOTAL) || memcmp(up, src, TOTAL)) FAIL("octets differents");
    tcp_shutdown();
    for (int i = 0; i < 3000 && tcp_status() == 1; i++) step(TOTAL, 1);
    if (tcp_status() != 0 || !s.fin) FAIL("fermeture (%d)", tcp_status());
}

/* injecte un segment forge, sans passer par le reseau simule */
static void inject(uint8_t fl, uint32_t seq, uint32_t ack, const void *d, uint32_t n) {
    uint8_t f[1600];
    uint32_t l = mk(f, fl, seq, ack, d, n);
    net_rx(f, l);
}

int main(void) {
    srand(1);
    net_init(MAC);
    echange(0);
    for (int i = 0; i < 12; i++) echange(5 + i);
    printf("transfert : 13 echanges de %d octets dans chaque sens, jusqu'a 16 %% de pertes\n", TOTAL);

    /* refus et absence de reponse */
    tcp_abort(); memset(&s, 0, sizeof(s)); nq = 0; perte = 0;
    tcp_open(PEER, 80);
    for (int i = 0; i < 300 && !s.syn; i++) step(0, 0);
    nq = 0;
    inject(0x14, 0, s.rcv + 5, NULL, 0);
    if (tcp_status()) FAIL("RST accepte avec un mauvais acquittement");
    inject(0x12, 1, s.rcv + 5, NULL, 0);
    if (tcp_status()) FAIL("SYN-ACK accepte avec un mauvais acquittement");
    inject(0x14, 0, s.rcv, NULL, 0);
    if (tcp_status() != TCP_REFUSED) FAIL("refus non signale");
    tcp_open(PEER, 80);
    for (int i = 0; i < 2100 && !tcp_status(); i++) { nq = 0; now++; tcp_tick(); }
    if (tcp_status() != TCP_TIMEOUT) FAIL("silence non signale (%d)", tcp_status());

    /* segments forges sur une connexion ouverte */
    ouvre(0);
    for (int i = 0; i < 10; i++) step(0, 0);
    uint32_t base = s.iss + 1, moi = s.rcv;
    uint8_t b[64];
    inject(0x14, base + 1, moi, NULL, 0);                /* dans la fenetre, pas exact */
    inject(0x14, base + 90000, moi, NULL, 0);
    inject(0x02, base, moi, NULL, 0);                    /* SYN dans une connexion ouverte */
    inject(0x18, base, moi + 1, "faux", 4);              /* acquitte ce qui n'a pas ete envoye */
    inject(0x18, base, moi - 100000, "faux", 4);
    inject(0x18, base + 6000, moi, "faux", 4);
    inject(0x18, base - 4, moi, "faux", 4);
    inject(0x08, base, moi, "faux", 4);                  /* sans ACK */
    if (tcp_status() != 1 || tcp_read(b, 64)) FAIL("segment forge accepte");
    emis = 0;
    for (int i = 0; i < 1000; i++) inject(0x02, (uint32_t)rand(), moi, NULL, 0);
    if (emis > 1) FAIL("%d reponses a une rafale de SYN", emis);
    inject(0x18, base, moi, "vrai", 4);
    inject(0x18, base, moi, "vrai+", 5);                 /* chevauchement */
    if (tcp_read(b, 64) != 5 || memcmp(b, "vrai+", 5)) FAIL("chevauchement mal traite");
    inject(0x14, base + 5, moi, NULL, 0);
    if (tcp_status() != TCP_RESET) FAIL("RST exact ignore");

    /* mutations avec somme de controle juste : aucun crash, aucune trame trop grande */
    for (int i = 0; i < 400000; i++) {
        if (tcp_status() != 1 || i % 500 == 0) ouvre(0);
        uint8_t f[1600], d[1460];
        uint32_t n = rand() % 4 ? (uint32_t)rand() % 40 : (uint32_t)rand() % 1461;
        for (uint32_t k = 0; k < n; k++) d[k] = (uint8_t)rand();
        uint32_t l = mk(f, (uint8_t)(rand() % 3 ? 0x10 | (rand() & 9) : rand()),
                        s.iss + 1 + (uint32_t)(rand() % 12000 - 3000), s.rcv + (uint32_t)(rand() % 5 - 2), d, n);
        for (int k = rand() % 3; k > 0; k--) f[34 + 12 + rand() % 8] = (uint8_t)rand();
        wr16(f + 50, 0); wr16(f + 50, csum_l4(PEER, net_ip, 6, f + 34, l - 34));
        nq = 0;
        net_rx(f, l);
        tcp_write(d, n);
        if (rand() % 2) tcp_read(d, sizeof(d));
        if (rand() % 50 == 0) tcp_shutdown();
        now += (uint32_t)rand() % 30;
        tcp_tick();
    }
    printf("segments forges : refuses ; 400000 mutations, aucun crash\n");
    return 0;
}
