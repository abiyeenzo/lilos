#include "lilos.h"

/* Pilote AMD PCnet-PCI II et FAST III (Am79C970A, Am79C973), la carte que
 * VirtualBox donne aux systemes qu'il ne connait pas. Sans interruptions, comme e1000. */

#define APROM  0x00
#define RDP    0x10
#define RAP    0x12
#define RESET  0x14
#define BDP    0x16

#define CSR0_INIT 0x0001
#define CSR0_STRT 0x0002
#define CSR0_STOP 0x0004
#define CSR0_TDMD 0x0008
#define CSR0_IDON 0x0100

#define RX_LOG   5
#define TX_LOG   3
#define RX_COUNT (1u << RX_LOG)
#define TX_COUNT (1u << TX_LOG)
#define BUF_SIZE 2048u

#define OWN 0x8000u                     /* le descripteur appartient a la carte */
#define ERR 0x4000u
#define STP 0x0200u                     /* debut et fin de trame */
#define ENP 0x0100u

struct desc { uint32_t addr; uint16_t bcnt; volatile uint16_t status; uint32_t msg, reserved; };
struct init { uint16_t mode; uint8_t rlen, tlen, mac[6]; uint16_t reserved; uint8_t filter[8]; uint32_t rx, tx; };

static uint16_t io;
static struct desc *rx, *tx;
static uint8_t *rx_buf, *tx_buf;
static uint32_t rx_cur, tx_cur;

static uint16_t csr_read(uint16_t r) { outw(io + RAP, r); return inw(io + RDP); }
static void csr_write(uint16_t r, uint16_t v) { outw(io + RAP, r); outw(io + RDP, v); }

static int tx_frame(const uint8_t *frame, uint32_t len) {
    struct desc *d = &tx[tx_cur];
    for (int i = 0; d->status & OWN; i++) {
        if (i == 20000) return -1;                  /* anneau plein, environ 20 ms */
        io_wait();
    }
    memcpy(tx_buf + tx_cur * BUF_SIZE, frame, len);
    d->bcnt = (uint16_t)-len;
    d->msg = 0;
    __asm__ volatile ("" : : : "memory");
    d->status = OWN | STP | ENP;
    tx_cur = (tx_cur + 1) % TX_COUNT;
    csr_write(0, CSR0_TDMD);
    return 0;
}

static int rx_frame(uint8_t *frame) {
    struct desc *d = &rx[rx_cur];
    uint32_t st = d->status;
    if (st & OWN) return 0;
    __asm__ volatile ("" : : : "memory");
    uint32_t len = (d->msg & 0xFFF) - 4;            /* sans le CRC */
    /* une trame etalee sur plusieurs tampons est trop longue : refusee */
    int ok = (st & (ERR | STP | ENP)) == (STP | ENP) && len >= 14 && len <= FRAME_MAX;
    if (ok) memcpy(frame, rx_buf + rx_cur * BUF_SIZE, len);
    d->bcnt = (uint16_t)-BUF_SIZE;
    d->msg = 0;
    __asm__ volatile ("" : : : "memory");
    d->status = OWN;
    rx_cur = (rx_cur + 1) % RX_COUNT;
    return ok ? (int)len : -1;
}

struct nic pcnet = { .name = "AMD PCnet", .send = tx_frame, .recv = rx_frame };

int pcnet_probe(void) {
    struct pci_dev d;
    if (!pci_find(0x1022, 0x2000, &d)) return 0;
    uint32_t bar0 = pci_read32(d.bus, d.dev, d.fn, 0x10);
    if (!(bar0 & 1)) return 0;
    io = (uint16_t)(bar0 & 0xFFE0);
    uint32_t cmd = pci_read32(d.bus, d.dev, d.fn, 0x04);
    pci_write32(d.bus, d.dev, d.fn, 0x04, cmd | 0x05);          /* E/S + maitre du bus (DMA) */

    inw(io + RESET);                                /* une lecture suffit */
    for (int i = 0; i < 100; i++) io_wait();
    if (csr_read(0) != CSR0_STOP) return 0;         /* carte absente ou laissee en acces 32 bits */
    for (int i = 0; i < 6; i++) pcnet.mac[i] = inb(io + APROM + i);

    struct init *b = nic_dma_alloc(sizeof(*b));
    rx = nic_dma_alloc(RX_COUNT * sizeof(*rx));
    tx = nic_dma_alloc(TX_COUNT * sizeof(*tx));
    rx_buf = nic_dma_alloc(RX_COUNT * BUF_SIZE);
    tx_buf = nic_dma_alloc(TX_COUNT * BUF_SIZE);
    if (!b || !rx || !tx || !rx_buf || !tx_buf) return 0;

    for (uint32_t i = 0; i < RX_COUNT; i++) {
        rx[i].addr = (uint32_t)rx_buf + i * BUF_SIZE;
        rx[i].bcnt = (uint16_t)-BUF_SIZE;
        rx[i].status = OWN;
    }
    for (uint32_t i = 0; i < TX_COUNT; i++) tx[i].addr = (uint32_t)tx_buf + i * BUF_SIZE;
    b->rlen = RX_LOG << 4;
    b->tlen = TX_LOG << 4;
    memcpy(b->mac, pcnet.mac, 6);
    b->rx = (uint32_t)rx;
    b->tx = (uint32_t)tx;

    outw(io + RAP, 20);
    outw(io + BDP, 0x0102);                         /* descripteurs de 32 bits */
    csr_write(1, (uint16_t)(uint32_t)b);
    csr_write(2, (uint16_t)((uint32_t)b >> 16));
    __asm__ volatile ("" : : : "memory");
    csr_write(0, CSR0_INIT);
    for (int i = 0; !(csr_read(0) & CSR0_IDON); i++) {
        if (i == 10000) { csr_write(0, CSR0_STOP); return 0; }
        io_wait();
    }
    csr_write(0, CSR0_IDON | CSR0_STRT);
    return 1;
}
