#include "lilos.h"

/* Mise a jour du noyau, sur deux emplacements (disposition : bootloader/layout.inc).
 *
 * Le nouveau noyau va dans l'emplacement inactif, puis un seul secteur, ecrit en
 * dernier, demande au bootloader de l'essayer une fois. S'il ne confirme pas son
 * demarrage, le redemarrage suivant reprend l'ancien. Le reseau est hostile :
 * seul un manifeste signe, d'une version plus recente, est suivi. */

#define CONTROL_LBA   1
#define CONTROL_MAGIC 0x42414F4Cu
#define SLOT_LBA(s)   (8u + (uint32_t)(s) * 1024u)
#define KERNEL_MAX    (0x7F000u - 0x10000u)
#define KERNEL_MIN    4096u
#define TRY_NONE  0
#define TRY_ARMED 1
#define TRY_USED  2

struct control {
    uint32_t magic;
    uint8_t  active, attempt;
    uint16_t sectors[2];
    uint16_t zero;
    uint32_t floor;                     /* plus haute version confirmee */
};

uint32_t boot_magic, boot_slot;         /* remplis par entry.asm */

static int disk = -1;
static int trial;

/* "1.2.3" donne 1002003. 0 si la forme est mauvaise. */
uint32_t version_number(const char *s) {
    uint32_t v = 0;
    for (int part = 0; part < 3; part++) {
        uint32_t n = 0;
        const char *d = s;
        for (; *s >= '0' && *s <= '9'; s++) n = n * 10 + (uint32_t)(*s - '0');
        if (s == d || s - d > 3 || (*d == '0' && s - d > 1)) return 0;
        v = v * 1000 + n;
        if (*s++ != (part < 2 ? '.' : 0)) return 0;
    }
    return v;
}

static const char *expect(const char *p, const char *word) {
    while (*word) if (*p++ != *word++) return NULL;
    return p;
}

/* Forme exacte, sans rien de plus :
 *   LILOS-MAJ 1
 *   version 0.5.0
 *   taille 131126
 *   sha256 <64 chiffres hexa minuscules> */
int manifest_parse(const char *p, uint32_t len, struct manifest *m) {
    uint32_t n = 0;
    if (strlen(p) != len || !(p = expect(p, "LILOS-MAJ 1\nversion "))) return 0;
    for (; *p && *p != '\n'; p++) {
        if (n + 1 >= sizeof(m->version)) return 0;
        m->version[n++] = *p;
    }
    m->version[n] = 0;
    m->number = version_number(m->version);
    if (!m->number || !(p = expect(p, "\ntaille "))) return 0;
    const char *d = p;
    for (m->size = 0; *p >= '0' && *p <= '9' && p - d < 7; p++) m->size = m->size * 10 + (uint32_t)(*p - '0');
    if (*d == '0' || m->size < KERNEL_MIN || m->size > KERNEL_MAX || !(p = expect(p, "\nsha256 "))) return 0;
    for (int i = 0; i < 64; i++, p++) {
        int h = *p >= '0' && *p <= '9' ? *p - '0' : *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 : -1;
        if (h < 0) return 0;
        m->sum[i / 2] = (uint8_t)(i % 2 ? m->sum[i / 2] | h : h << 4);
    }
    return p[0] == '\n' && !p[1];
}

static int read_control(int d, struct control *c) {
    uint8_t s[512];
    if (ata_read(d, CONTROL_LBA, s, 1)) return 0;
    memcpy(c, s, sizeof(*c));
    return c->magic == CONTROL_MAGIC && c->active < 2 && c->attempt <= TRY_USED;
}

static int write_control(const struct control *c) {
    uint8_t s[512];
    memset(s, 0, sizeof(s));
    memcpy(s, c, sizeof(*c));
    return ata_write(disk, CONTROL_LBA, s, 1) || ata_flush(disk) ? UPDATE_EIO : 0;
}

/* Le disque de demarrage est celui dont l'emplacement contient exactement le
 * noyau qui tourne : on n'ecrira que la. */
static int holds_us(int d, const uint8_t *start, uint32_t len) {
    const struct ata_disk *k = ata_get(d);
    struct control c;
    uint8_t s[512];
    if (!k || k->sectors < SLOT_LBA(2) || !read_control(d, &c)) return 0;
    for (uint32_t off = 0; off < len; off += 512) {
        uint32_t n = len - off < 512 ? len - off : 512;
        if (ata_read(d, SLOT_LBA(boot_slot) + off / 512, s, 1) || memcmp(s, start + off, n)) return 0;
    }
    return 1;
}

int update_init(const void *start, uint32_t len) {
    struct control c;
    int found = -1;
    disk = -1;
    trial = 0;
    if (boot_magic != CONTROL_MAGIC || boot_slot > 1) return UPDATE_ENODISK;
    for (int d = 0; d < ATA_DISKS; d++) {
        if (!holds_us(d, start, len)) continue;
        if (found >= 0) return UPDATE_ENODISK;      /* deux copies : on ne devine pas */
        found = d;
    }
    if (found < 0) return UPDATE_ENODISK;
    disk = found;
    if (!read_control(disk, &c)) { disk = -1; return UPDATE_ENODISK; }
    if (c.attempt != TRY_USED) return 0;
    if (boot_slot != c.active) { trial = 1; return UPDATE_TRIAL; }
    c.attempt = TRY_NONE;
    write_control(&c);
    return UPDATE_REVERTED;
}

/* Le systeme fonctionne : l'emplacement essaye devient l'actif. */
int update_confirm(void) {
    struct control c;
    if (!trial) return 0;
    if (!read_control(disk, &c)) return UPDATE_EIO;
    uint32_t v = version_number(LILOS_VERSION);
    c.active = (uint8_t)boot_slot;
    c.attempt = TRY_NONE;
    if (v > c.floor) c.floor = v;
    int r = write_control(&c);
    if (!r) trial = 0;
    return r ? r : 1;
}

/* Le manifeste est-il signe, bien forme et plus recent que tout ce qui a tourne ? */
int update_check(const char *text, uint32_t len, const uint8_t sig[64], struct manifest *m) {
    struct control c;
    if (disk < 0) return UPDATE_ENODISK;
    if (trial) return UPDATE_ETRIAL;
    if (!release_verify(text, len, sig)) return UPDATE_ESIG;
    if (!manifest_parse(text, len, m)) return UPDATE_EMANIFEST;
    if (!read_control(disk, &c)) return UPDATE_EIO;
    if (m->number <= version_number(LILOS_VERSION) || m->number <= c.floor) return UPDATE_EOLD;
    return 0;
}

/* image : m->size octets, tampon arrondi au secteur superieur. */
int update_install(uint8_t *image, uint32_t len, const struct manifest *m) {
    struct control c;
    uint8_t sum[32], s[512];
    if (disk < 0) return UPDATE_ENODISK;
    if (len != m->size) return UPDATE_EIMAGE;
    sha256(image, len, sum);
    if (memcmp(sum, m->sum, 32)) return UPDATE_EIMAGE;
    if (!read_control(disk, &c) || c.active != boot_slot) return UPDATE_EIO;

    if (c.attempt != TRY_NONE) {                    /* plus d'essai pendant qu'on reecrit l'emplacement */
        c.attempt = TRY_NONE;
        if (write_control(&c)) return UPDATE_EIO;
    }
    int other = c.active ^ 1;
    uint32_t n = (len + 511) / 512;
    memset(image + len, 0, n * 512 - len);
    if (ata_write(disk, SLOT_LBA(other), image, n) || ata_flush(disk)) return UPDATE_EIO;
    for (uint32_t i = 0; i < n; i++)
        if (ata_read(disk, SLOT_LBA(other) + i, s, 1) || memcmp(s, image + i * 512, 512)) return UPDATE_EIO;

    c.sectors[other] = (uint16_t)n;
    c.attempt = TRY_ARMED;
    return write_control(&c);
}

int update_status(int *slot, int *armed) {
    struct control c;
    if (disk < 0 || !read_control(disk, &c)) return UPDATE_ENODISK;
    *slot = (int)boot_slot;
    *armed = c.attempt == TRY_ARMED;
    return trial ? UPDATE_TRIAL : 0;
}

const char *update_strerror(int r) {
    switch (r) {
    case UPDATE_ENODISK:   return "ce support ne se met pas à jour (il faut démarrer sur lilos.img)";
    case UPDATE_ESIG:      return "signature invalide";
    case UPDATE_EMANIFEST: return "manifeste invalide";
    case UPDATE_EOLD:      return "version déjà installée ou plus ancienne";
    case UPDATE_EIMAGE:    return "le noyau reçu ne correspond pas au manifeste";
    case UPDATE_ETRIAL:    return "la version à l'essai n'est pas encore confirmée";
    default:               return "erreur du disque";
    }
}
