#include "lilos.h"

/* Disques ATA en PIO, LBA28, par scrutation (pas d'interruption, pas de DMA). */

#define SR_ERR  0x01
#define SR_DRQ  0x08
#define SR_DF   0x20
#define SR_BSY  0x80

#define TIMEOUT 10                  /* secondes : un disque occupe peut repondre tard */
#define SPIN_MAX 400000000u         /* si l'horloge CMOS est arretee */

static struct ata_disk disks[ATA_DISKS];

static uint16_t base(int d) { return d < 2 ? 0x1F0 : 0x170; }
static uint16_t ctrl(int d) { return d < 2 ? 0x3F6 : 0x376; }

static void delay400(int d) {
    for (int i = 0; i < 4; i++) inb(ctrl(d));
}

/* Attend BSY a 0 et, si besoin, un etat pret pour les donnees. Le temps est lu sur
 * l'horloge CMOS : utilisable avant l'activation des interruptions. */
static int wait_status(int d, int data) {
    uint8_t last = 0;
    int seconds = -1;                               /* la premiere lecture ne compte pas */
    for (uint32_t i = 0; i < SPIN_MAX; i++) {
        uint8_t s = inb(base(d) + 7);
        if (!(s & SR_BSY)) {
            if (!data) return 0;
            if (s & (SR_ERR | SR_DF)) return -1;
            if (s & SR_DRQ) return 0;
        }
        if (i % 1024 == 0) {
            outb(0x70, 0);
            uint8_t now = inb(0x71);
            if (seconds < 0 || now != last) {
                last = now;
                if (++seconds > TIMEOUT) return -1;
            }
        }
    }
    return -1;
}

static int wait_idle(int d) { return wait_status(d, 0); }

static int wait_data(int d) {
    delay400(d);
    return wait_status(d, 1);
}

static int identify(int d) {
    uint16_t b = base(d), id[256];

    outb(b + 6, (uint8_t)(0xA0 | (d & 1) << 4));
    delay400(d);
    if (inb(b + 7) == 0xFF) return 0;               /* bus flottant : pas de controleur */
    if (wait_idle(d)) return 0;
    for (int r = 2; r <= 5; r++) outb((uint16_t)(b + r), 0);
    outb(b + 7, 0xEC);
    delay400(d);
    if (!inb(b + 7) || wait_idle(d)) return 0;
    if (inb(b + 4) || inb(b + 5)) return 0;         /* lecteur de CD (ATAPI) */
    if (wait_data(d)) return 0;
    for (int i = 0; i < 256; i++) id[i] = inw(b);

    if (!(id[49] & 0x200)) return 0;                /* pas de LBA */
    disks[d].sectors = id[60] | (uint32_t)id[61] << 16;
    int n = 0;
    for (int i = 27; i < 47; i++) {
        disks[d].model[n++] = (char)(id[i] >> 8);
        disks[d].model[n++] = (char)id[i];
    }
    while (n > 0 && (disks[d].model[n - 1] == ' ' || !disks[d].model[n - 1])) n--;
    disks[d].model[n] = 0;
    for (int i = 0; i < n; i++)
        if (disks[d].model[i] < 32 || disks[d].model[i] > 126) disks[d].model[i] = '?';
    return disks[d].sectors != 0;
}

void ata_init(void) {
    for (int c = 0; c < ATA_DISKS; c += 2) outb(ctrl(c), 2);     /* interruptions coupees */
    for (int d = 0; d < ATA_DISKS; d++) disks[d].present = identify(d);
}

const struct ata_disk *ata_get(int d) {
    return d >= 0 && d < ATA_DISKS && disks[d].present ? &disks[d] : NULL;
}

static int start(int d, uint32_t lba, uint32_t count, uint8_t cmd) {
    const struct ata_disk *k = ata_get(d);
    uint16_t b = base(d);
    if (!k || lba >= k->sectors || count > k->sectors - lba || wait_idle(d)) return -1;
    outb(b + 6, (uint8_t)(0xE0 | (d & 1) << 4 | lba >> 24));
    delay400(d);
    if (wait_idle(d)) return -1;
    outb(b + 2, (uint8_t)count);
    outb(b + 3, (uint8_t)lba);
    outb(b + 4, (uint8_t)(lba >> 8));
    outb(b + 5, (uint8_t)(lba >> 16));
    outb(b + 7, cmd);
    return 0;
}

#define BLOCK 128                   /* secteurs par commande */

int ata_read(int d, uint32_t lba, void *buf, uint32_t n) {
    uint16_t *p = buf;
    while (n) {
        uint32_t c = n < BLOCK ? n : BLOCK;
        if (start(d, lba, c, 0x20)) return -1;
        for (uint32_t k = 0; k < c; k++) {
            if (wait_data(d)) return -1;
            for (int i = 0; i < 256; i++) *p++ = inw(base(d));
        }
        n -= c;
        lba += c;
    }
    return 0;
}

int ata_write(int d, uint32_t lba, const void *buf, uint32_t n) {
    const uint16_t *p = buf;
    while (n) {
        uint32_t c = n < BLOCK ? n : BLOCK;
        if (start(d, lba, c, 0x30)) return -1;
        for (uint32_t k = 0; k < c; k++) {
            if (wait_data(d)) return -1;
            for (int i = 0; i < 256; i++) outw(base(d), *p++);
        }
        delay400(d);
        if (wait_idle(d) || (inb(base(d) + 7) & (SR_ERR | SR_DF))) return -1;
        n -= c;
        lba += c;
    }
    return 0;
}

/* Vide le cache du disque : au retour, les donnees survivent a une coupure. */
int ata_flush(int d) {
    if (start(d, 0, 0, 0xE7)) return -1;
    delay400(d);
    return wait_idle(d) || (inb(base(d) + 7) & (SR_ERR | SR_DF)) ? -1 : 0;
}
