#include "net_wire.h"

/* Client TCP (RFC 9293), volontairement reduit : une seule connexion, sortante,
 * un seul segment en vol, pas d'options hors MSS. Ce qui arrive dans le desordre
 * est jete, l'autre cote le renvoie. Les segments qui ne correspondent pas
 * exactement a la connexion sont ignores ; RST et SYN suivent la RFC 5961. */

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

#define MSS       1460u
#define RX_WIN    (4u * MSS)            /* tient dans l'anneau de reception de la carte */
#define GIVE_UP   (30u * TIMER_HZ)      /* sans acquittement */
#define GIVE_SYN  (10u * TIMER_HZ)      /* sans reponse a l'ouverture */

enum { T_CLOSED, T_SYN_SENT, T_OPEN };

static struct {
    int      state, error;
    uint32_t ip;
    uint16_t lport, rport;
    uint32_t una, nxt;                  /* emission : non acquitte, suivant */
    uint32_t rcv, adv;                  /* reception : attendu, derniere fenetre annoncee */
    uint32_t wnd, mss;                  /* cote distant */
    int      fin_sent, fin_rcvd, deaf;  /* deaf : ferme par nous, les donnees sont jetees */
    uint8_t  flags;                     /* du segment en vol */
    uint32_t len, first, sent, rto;
    uint32_t challenge;
    uint32_t head, count;
} t;

static uint8_t out[MSS];                /* donnees du segment en vol */
static uint8_t in[RX_WIN];

static int32_t diff(uint32_t a, uint32_t b) { return (int32_t)(a - b); }

static int send_seg(uint8_t flags, uint32_t seq, const uint8_t *data, uint32_t len) {
    static uint8_t seg[24 + MSS];
    uint32_t hl = flags & F_SYN ? 24 : 20;
    t.adv = RX_WIN - t.count;
    wr16(seg, t.lport); wr16(seg + 2, t.rport);
    wr32(seg + 4, seq);
    wr32(seg + 8, flags & F_ACK ? t.rcv : 0);
    seg[12] = (uint8_t)(hl / 4 << 4); seg[13] = flags;
    wr16(seg + 14, (uint16_t)t.adv);
    wr16(seg + 16, 0); wr16(seg + 18, 0);
    if (flags & F_SYN) { seg[20] = 2; seg[21] = 4; wr16(seg + 22, MSS); }
    if (len) memcpy(seg + hl, data, len);
    wr16(seg + 16, csum_l4(net_ip, t.ip, 6, seg, hl + len));
    return net_send_ip(t.ip, 6, seg, hl + len);
}

static void send_ack(void) { send_seg(F_ACK, t.nxt, NULL, 0); }

/* Reponse a un segment suspect : au plus une par tick. */
static void send_challenge(void) {
    if (t.challenge == timer_ticks()) return;
    t.challenge = timer_ticks();
    send_ack();
}

static void transmit(void) {
    t.sent = timer_ticks();
    if (send_seg(t.flags, t.una, out, t.len) == -1) t.rto = TIMER_HZ / 10;   /* ARP en cours */
}

static void queue_seg(uint8_t flags, uint32_t len) {
    t.flags = flags;
    t.len = len;
    t.nxt = t.una + len + (flags & (F_SYN | F_FIN) ? 1 : 0);
    t.first = timer_ticks();
    t.rto = TIMER_HZ;
    transmit();
}

static void finish(int error) {
    t.state = T_CLOSED;
    t.error = error;
}

int tcp_open(uint32_t ip, uint16_t port) {
    uint32_t r[2];
    if (t.state != T_CLOSED) return TCP_BUSY;
    random_bytes((uint8_t *)r, sizeof(r));
    memset(&t, 0, sizeof(t));
    t.ip = ip;
    t.rport = port;
    t.lport = (uint16_t)(49152 + r[1] % 16000);
    t.una = r[0];
    t.mss = 536;
    t.challenge = timer_ticks() - 1;
    t.state = T_SYN_SENT;
    queue_seg(F_SYN, 0);
    return 0;
}

int tcp_status(void) {
    if (t.error) return t.error;
    return t.state == T_OPEN;
}

int tcp_idle(void) { return t.una == t.nxt; }
int tcp_eof(void) { return t.fin_rcvd && !t.count; }

/* Accepte ce qui tient dans un segment, rien tant que le precedent est en vol. */
uint32_t tcp_write(const uint8_t *data, uint32_t len) {
    if (t.state != T_OPEN || t.fin_sent || !tcp_idle() || !len) return 0;
    uint32_t max = t.wnd < t.mss ? t.wnd : t.mss;
    if (!max) max = 1;                              /* fenetre fermee : sonde d'un octet */
    if (len > max) len = max;
    memcpy(out, data, len);
    queue_seg(F_ACK | F_PSH, len);
    return len;
}

uint32_t tcp_read(uint8_t *dst, uint32_t max) {
    uint32_t n = 0;
    for (; n < max && t.count; n++, t.count--) {
        dst[n] = in[t.head];
        t.head = (t.head + 1) % RX_WIN;
    }
    if (n && t.state == T_OPEN && !t.fin_rcvd && t.adv < MSS && RX_WIN - t.count >= MSS) send_ack();
    return n;
}

/* Plus rien a envoyer ni a lire. */
void tcp_shutdown(void) {
    t.deaf = 1;
    t.count = 0;
    if (t.state == T_SYN_SENT) finish(0);
    if (t.state != T_OPEN || t.fin_sent || !tcp_idle()) return;
    t.fin_sent = 1;
    queue_seg(F_ACK | F_FIN, 0);
}

void tcp_abort(void) {
    if (t.state == T_OPEN) send_seg(F_RST | F_ACK, t.nxt, NULL, 0);
    finish(0);
}

void tcp_tick(void) {
    if (t.state == T_CLOSED || tcp_idle()) return;
    uint32_t now = timer_ticks();
    if (now - t.first >= (t.state == T_SYN_SENT ? GIVE_SYN : GIVE_UP)) { finish(TCP_TIMEOUT); return; }
    if (now - t.sent < t.rto) return;
    t.rto = t.rto < 2 * TIMER_HZ ? t.rto * 2 : 4 * TIMER_HZ;
    transmit();
}

static uint32_t peer_mss(const uint8_t *o, uint32_t n) {
    for (uint32_t i = 0; i < n && o[i];) {
        if (o[i] == 1) { i++; continue; }
        if (i + 1 >= n || o[i + 1] < 2 || o[i + 1] > n - i) break;
        if (o[i] == 2 && o[i + 1] == 4) {
            uint32_t m = rd16(o + i + 2);
            return m < 64 ? 64 : m > MSS ? MSS : m;
        }
        i += o[i + 1];
    }
    return 536;
}

void tcp_rx(uint32_t src, const uint8_t *d, uint32_t n) {
    if (t.state == T_CLOSED || src != t.ip || n < 20) return;
    if (rd16(d) != t.rport || rd16(d + 2) != t.lport) return;
    uint32_t hl = (uint32_t)(d[12] >> 4) * 4;
    if (hl < 20 || hl > n || csum_l4(src, net_ip, 6, d, n)) return;

    uint32_t seq = rd32(d + 4), ack = rd32(d + 8), len = n - hl;
    uint8_t fl = d[13];
    const uint8_t *data = d + hl;

    if (t.state == T_SYN_SENT) {
        if (!(fl & F_ACK) || ack != t.nxt || t.una == t.nxt) return;
        if (fl & F_RST) { finish(TCP_REFUSED); return; }
        if (!(fl & F_SYN)) return;
        t.una = ack;
        t.rcv = seq + 1;
        t.wnd = rd16(d + 14);
        t.mss = peer_mss(d + 20, hl - 20);
        t.state = T_OPEN;
        send_ack();
        return;                                     /* donnees dans le SYN : elles seront renvoyees */
    }

    uint32_t win = RX_WIN - t.count;
    if (fl & F_RST) {
        if (seq == t.rcv) finish(TCP_RESET);
        else if (seq - t.rcv < win) send_challenge();
        return;
    }
    if (fl & F_SYN) { send_challenge(); return; }
    if (!(fl & F_ACK)) return;
    if (diff(ack, t.nxt) > 0 || diff(ack, t.una) < -65535) { send_challenge(); return; }

    /* hors de la fenetre : deja recu, ou trop loin */
    int32_t off = diff(t.rcv, seq);
    uint32_t span = len + (fl & F_FIN ? 1 : 0);
    if (off < 0 || (uint32_t)off > span || (off && (uint32_t)off == span)) {
        if (off < 0 && (uint32_t)-off > win) send_challenge();
        else if (span) send_ack();
        if (off < 0 || (uint32_t)off > 65535) return;
        span = 0;                                   /* doublon : seul l'acquittement compte */
    }

    if (diff(ack, t.una) > 0) {
        uint32_t got = ack - t.una;
        t.una = ack;
        if (got < t.len) memmove(out, out + got, t.len - got);
        t.len = got < t.len ? t.len - got : 0;
        t.flags &= (uint8_t)~F_SYN;
        t.first = timer_ticks();
        t.rto = TIMER_HZ;
    }
    if (diff(ack, t.una) == 0) t.wnd = rd16(d + 14);

    if (span && !t.fin_rcvd) {
        data += off;
        len = (uint32_t)off < len ? len - (uint32_t)off : 0;
        uint32_t take = t.deaf ? len : len < win ? len : win;
        for (uint32_t i = 0; i < take && !t.deaf; i++)
            in[(t.head + t.count++) % RX_WIN] = data[i];
        t.rcv += take;
        if ((fl & F_FIN) && take == len) {
            t.rcv++;
            t.fin_rcvd = 1;
        }
        send_ack();
    }

    if (t.deaf && !t.fin_sent) tcp_shutdown();
    if (t.fin_sent && t.fin_rcvd && tcp_idle()) finish(0);
}
