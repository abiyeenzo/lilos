#include "lilos.h"

/* Pilote Intel 8254x (PRO/1000), une des cartes de VirtualBox et de VMware, et
 * la carte par defaut de QEMU. Sans interruptions : net_poll lit l'anneau de
 * reception, assez grand pour absorber ce qui arrive entre deux ticks. */

#define CTRL   0x0000
#define ICR    0x00C0
#define IMC    0x00D8
#define RCTL   0x0100
#define TCTL   0x0400
#define TIPG   0x0410
#define RDBAL  0x2800
#define RDBAH  0x2804
#define RDLEN  0x2808
#define RDH    0x2810
#define RDT    0x2818
#define TDBAL  0x3800
#define TDBAH  0x3804
#define TDLEN  0x3808
#define TDH    0x3810
#define TDT    0x3818
#define MTA    0x5200
#define RAL0   0x5400
#define RAH0   0x5404

#define CTRL_ASDE (1u << 5)
#define CTRL_SLU  (1u << 6)
#define CTRL_RST  (1u << 26)

#define REGS_SIZE 0x20000u
#define RX_COUNT  32u
#define TX_COUNT  8u                    /* les deux multiples de 8 */
#define BUF_SIZE  2048u

#define DD  1u                          /* descripteur rendu par la carte */
#define EOP 2u                          /* derniere partie de la trame */

struct rx_desc { uint32_t addr, addr_hi; uint16_t len, sum; uint8_t status, errors; uint16_t special; };
struct tx_desc { uint32_t addr, addr_hi; uint16_t len; uint8_t cso, cmd, status, css; uint16_t special; };

static volatile uint8_t *regs;
static volatile struct rx_desc *rx;
static volatile struct tx_desc *tx;
static uint8_t *rx_buf, *tx_buf;
static uint32_t rx_cur, tx_cur;

static uint32_t rd(uint32_t r) { return *(volatile uint32_t *)(regs + r); }
static void wr(uint32_t r, uint32_t v) { *(volatile uint32_t *)(regs + r) = v; }

static int tx_frame(const uint8_t *frame, uint32_t len) {
    volatile struct tx_desc *d = &tx[tx_cur];
    for (int i = 0; !(d->status & DD); i++) {
        if (i == 20000) return -1;                  /* anneau plein, environ 20 ms */
        io_wait();
    }
    memcpy(tx_buf + tx_cur * BUF_SIZE, frame, len);
    d->len = (uint16_t)len;
    d->status = 0;
    d->cmd = 0x0B;                                  /* fin de trame, CRC, compte rendu */
    tx_cur = (tx_cur + 1) % TX_COUNT;
    __asm__ volatile ("" : : : "memory");
    wr(TDT, tx_cur);
    return 0;
}

static int rx_frame(uint8_t *frame) {
    volatile struct rx_desc *d = &rx[rx_cur];
    if (!(d->status & DD)) return 0;
    __asm__ volatile ("" : : : "memory");
    uint32_t len = d->len;
    int ok = (d->status & EOP) && !d->errors && len >= 14 && len <= FRAME_MAX;
    /* la suite d'une trame trop longue n'est pas une trame */
    static int suite;
    if (suite) ok = 0;
    suite = !(d->status & EOP);
    if (ok) memcpy(frame, rx_buf + rx_cur * BUF_SIZE, len);
    d->status = 0;
    __asm__ volatile ("" : : : "memory");
    wr(RDT, rx_cur);                                /* le descripteur retourne a la carte */
    rx_cur = (rx_cur + 1) % RX_COUNT;
    return ok ? (int)len : -1;
}

struct nic e1000 = { .name = "Intel PRO/1000", .send = tx_frame, .recv = rx_frame };

int e1000_probe(void) {
    /* 82540EM, 82543GC et 82545EM : les trois modeles de VirtualBox */
    static const uint16_t ids[] = { 0x100E, 0x1004, 0x100F };
    struct pci_dev d;
    uint32_t k = 0;
    while (!pci_find(0x8086, ids[k], &d))
        if (++k == sizeof(ids) / sizeof(ids[0])) return 0;

    uint32_t bar0 = pci_read32(d.bus, d.dev, d.fn, 0x10);
    if ((bar0 & 1) || !(bar0 & ~0xFu)) return 0;
    if ((bar0 & 6) == 4 && pci_read32(d.bus, d.dev, d.fn, 0x14)) return 0;     /* au-dela de 4 Go */
    regs = paging_map_io(bar0 & ~0xFu, REGS_SIZE);
    rx = nic_dma_alloc(RX_COUNT * sizeof(*rx));
    tx = nic_dma_alloc(TX_COUNT * sizeof(*tx));
    rx_buf = nic_dma_alloc(RX_COUNT * BUF_SIZE);
    tx_buf = nic_dma_alloc(TX_COUNT * BUF_SIZE);
    if (!regs || !rx || !tx || !rx_buf || !tx_buf) return 0;

    uint32_t cmd = pci_read32(d.bus, d.dev, d.fn, 0x04);
    pci_write32(d.bus, d.dev, d.fn, 0x04, cmd | 0x06);          /* memoire + maitre du bus (DMA) */

    wr(IMC, 0xFFFFFFFF);
    wr(CTRL, rd(CTRL) | CTRL_RST);
    for (int i = 0; i < 10000; i++) io_wait();      /* environ 10 ms, la carte recharge son EEPROM */
    wr(IMC, 0xFFFFFFFF);
    rd(ICR);

    /* le reset a recopie l'adresse MAC de l'EEPROM dans le premier filtre */
    uint32_t lo = rd(RAL0), hi = rd(RAH0);
    if (!(hi & 0x80000000u)) return 0;
    for (int i = 0; i < 4; i++) e1000.mac[i] = (uint8_t)(lo >> (8 * i));
    e1000.mac[4] = (uint8_t)hi;
    e1000.mac[5] = (uint8_t)(hi >> 8);

    wr(CTRL, (rd(CTRL) & ~(1u << 3)) | CTRL_SLU | CTRL_ASDE);
    for (uint32_t i = 0; i < 128; i++) wr(MTA + 4 * i, 0);

    for (uint32_t i = 0; i < RX_COUNT; i++) rx[i].addr = (uint32_t)rx_buf + i * BUF_SIZE;
    for (uint32_t i = 0; i < TX_COUNT; i++) {
        tx[i].addr = (uint32_t)tx_buf + i * BUF_SIZE;
        tx[i].status = DD;
    }
    wr(RDBAL, (uint32_t)rx); wr(RDBAH, 0); wr(RDLEN, RX_COUNT * sizeof(*rx));
    wr(RDH, 0); wr(RDT, RX_COUNT - 1);
    wr(TDBAL, (uint32_t)tx); wr(TDBAH, 0); wr(TDLEN, TX_COUNT * sizeof(*tx));
    wr(TDH, 0); wr(TDT, 0);
    wr(TIPG, 0x0060200A);
    wr(TCTL, 0x0004010A);                           /* emission, bourrage, reglages de collision */
    wr(RCTL, 0x04008002);                           /* reception, diffusion, tampons de 2 Ko, sans CRC */
    return 1;
}
