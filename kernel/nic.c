#include "lilos.h"

/* Choix de la carte reseau et passage des trames entre son pilote et la pile. */

#define POLL_TICKS 2                    /* duree maximale d'un appel a net_poll */

static struct nic *nic;

const struct nic *nic_get(void) { return nic; }
int nic_present(void) { return nic != NULL; }

/* Memoire lue et ecrite par la carte : a zero, alignee sur 16 octets, jamais rendue. */
void *nic_dma_alloc(uint32_t size) {
    uint8_t *p = kmalloc(size + 15);
    if (!p) return NULL;
    p = (uint8_t *)(((uint32_t)p + 15) & ~15u);
    memset(p, 0, size);
    return p;
}

const struct nic *nic_init(void) {
    if (rtl8139_probe()) nic = &rtl8139;
    else if (e1000_probe()) nic = &e1000;
    else if (pcnet_probe()) nic = &pcnet;
    if (nic) net_init(nic->mac);
    return nic;
}

int nic_send(const uint8_t *frame, uint32_t len) {
    static uint8_t court[60];
    if (!nic || len > 1514) return -1;
    if (len < sizeof(court)) {
        memset(court, 0, sizeof(court));
        memcpy(court, frame, len);
        return nic->send(court, sizeof(court));
    }
    return nic->send(frame, len);
}

/* Remet les trames recues a la pile reseau. Appele hors interruption. Borne :
 * une inondation ne doit pas retenir l'appelant. */
void net_poll(void) {
    static uint8_t frame[FRAME_MAX];
    if (!nic) return;
    uint32_t t0 = timer_ticks();
    while ((uint32_t)(timer_ticks() - t0) < POLL_TICKS) {
        int len = nic->recv(frame);
        if (len == 0) return;
        if (len < 0) { nic->dropped++; continue; }
        nic->received++;
        random_stir((uint32_t)len);
        net_rx(frame, (uint32_t)len);
    }
}
