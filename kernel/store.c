#include "lilos.h"

/* Comptes et fichiers conserves sur un disque reserve a LilOS.
 *
 * Secteur 0 : signature du disque. Puis deux emplacements ecrits en
 * alternance, chacun avec un en-tete (generation, longueur, SHA-256) et une
 * copie complete de l'etat. L'en-tete est ecrit en dernier : une coupure
 * abime au pire l'emplacement en cours, l'autre reste valide.
 *
 * On n'ecrit jamais sur un disque sans cette signature, et on ne la pose que
 * sur un disque vierge. Le contenu lu n'est pas de confiance : tout est
 * verifie avant d'etre utilise. */

#define SLOT_START   8
#define SLOT_SECTORS 512
#define PAYLOAD_MAX  ((SLOT_SECTORS - 1) * 512)
#define BLANK_HEAD   2048           /* secteurs qui doivent etre vides au debut... */
#define BLANK_TAIL   64             /* ... et a la fin (copie de la table GPT) */

struct slot_head {
    char     magic[8];
    uint32_t gen, len;
    uint8_t  sum[32];
};

static const char DISK_MAGIC[16] = "LILOS-DISQUE-1";
static const char SLOT_MAGIC[8] = "LILOSET";

static int disk = -1, slot;
static uint32_t gen, saved;

static uint32_t slot_lba(int s) { return SLOT_START + (uint32_t)s * SLOT_SECTORS; }
static uint32_t changes(void) { return fs_changes + users_changes; }

static void head_sum(const struct slot_head *h, uint8_t *buf, uint8_t out[32]) {
    /* buf commence par 16 octets libres : l'en-tete est couvert par l'empreinte */
    memcpy(buf, h, 16);
    sha256(buf, 16 + h->len, out);
}

static int is_ours(int d) {
    uint8_t s[512];
    const struct ata_disk *k = ata_get(d);
    return k && k->sectors >= STORE_MIN_SECTORS && !ata_read(d, 0, s, 1) &&
           !memcmp(s, DISK_MAGIC, sizeof(DISK_MAGIC));
}

static int read_head(int d, int s, struct slot_head *h) {
    uint8_t sec[512];
    if (ata_read(d, slot_lba(s), sec, 1)) return 0;
    memcpy(h, sec, sizeof(*h));
    return !memcmp(h->magic, SLOT_MAGIC, 8) && h->len >= 4 && h->len <= PAYLOAD_MAX;
}

/* Charge un emplacement. Rien n'est modifie s'il est invalide. */
static int load(int d, int s, const struct slot_head *h) {
    uint32_t n = (h->len + 511) / 512, ulen;
    uint8_t sum[32];
    int ok = 0;
    uint8_t *buf = kmalloc(16 + n * 512);
    if (!buf) return 0;
    if (!ata_read(d, slot_lba(s) + 1, buf + 16, n)) {
        head_sum(h, buf, sum);
        const uint8_t *p = buf + 16;
        memcpy(&ulen, p, 4);
        if (!memcmp(sum, h->sum, 32) && ulen <= h->len - 4 &&
            users_import(p + 4, ulen, 0) && fs_import(p + 4 + ulen, h->len - 4 - ulen))
            ok = users_import(p + 4, ulen, 1);
    }
    memset(buf, 0, 16 + n * 512);
    kfree(buf);
    return ok;
}

int store_disk(void) { return disk; }

int store_init(void) {
    disk = -1;
    for (int d = 0; d < ATA_DISKS; d++) {
        if (!is_ours(d)) continue;
        struct slot_head h[2];
        int v[2] = { read_head(d, 0, &h[0]), read_head(d, 1, &h[1]) };
        int first = v[1] && (!v[0] || h[1].gen > h[0].gen);
        for (int i = 0; i < 2; i++) {
            int s = first ^ i;
            if (!v[s] || !load(d, s, &h[s])) continue;
            disk = d;
            slot = s;
            gen = h[s].gen;
            saved = changes();
            return STORE_OK;
        }
        return STORE_EDAMAGED;                      /* on n'y touche pas */
    }
    return STORE_ENONE;
}

static int save(void) {
    struct slot_head h;
    uint8_t sec[512];
    int target = slot ^ 1, r = STORE_EIO;
    uint32_t now = changes();
    uint8_t *buf = kmalloc(16 + PAYLOAD_MAX);
    if (!buf) return STORE_ENOMEM;

    uint8_t *p = buf + 16;
    uint32_t ulen = users_export(p + 4, PAYLOAD_MAX - 4);
    memcpy(p, &ulen, 4);
    memcpy(h.magic, SLOT_MAGIC, 8);
    h.gen = gen + 1;
    h.len = 4 + ulen + fs_export(p + 4 + ulen, PAYLOAD_MAX - 4 - ulen);
    uint32_t n = (h.len + 511) / 512;
    memset(p + h.len, 0, n * 512 - h.len);
    head_sum(&h, buf, h.sum);
    memset(sec, 0, sizeof(sec));
    memcpy(sec, &h, sizeof(h));

    if (!ata_write(disk, slot_lba(target) + 1, p, n) && !ata_flush(disk) &&
        !ata_write(disk, slot_lba(target), sec, 1) && !ata_flush(disk)) {
        slot = target;
        gen = h.gen;
        r = STORE_OK;
    }
    saved = now;                                    /* un echec est signale une fois, pas a chaque commande */
    memset(buf, 0, 16 + PAYLOAD_MAX);
    kfree(buf);
    return r;
}

int store_sync(void) {
    if (disk < 0 || saved == changes()) return STORE_OK;
    return save();
}

#define CHUNK 64

static int blank(int d, uint32_t lba, uint32_t n) {
    int r = STORE_OK;
    uint8_t *s = kmalloc(CHUNK * 512);
    if (!s) return STORE_ENOMEM;
    while (n && !r) {
        uint32_t c = n < CHUNK ? n : CHUNK;
        if (ata_read(d, lba, s, c)) r = STORE_EIO;
        for (uint32_t i = 0; !r && i < c * 512; i++)
            if (s[i]) r = STORE_ENOTBLANK;
        n -= c;
        lba += c;
    }
    kfree(s);
    return r;
}

int store_check(int d) {
    const struct ata_disk *k = ata_get(d);
    if (disk >= 0) return STORE_EBUSY;
    if (!k) return STORE_ENONE;
    if (k->sectors < STORE_MIN_SECTORS) return STORE_ESMALL;
    int r = blank(d, 0, BLANK_HEAD);
    return r ? r : blank(d, k->sectors - BLANK_TAIL, BLANK_TAIL);
}

int store_format(int d) {
    uint8_t s[512];
    int r = store_check(d);
    if (r) return r;
    disk = d;
    slot = 1;
    gen = 0;
    r = save();
    if (!r) {
        /* la signature en dernier : un disque a moitie prepare n'est pas reconnu */
        memset(s, 0, sizeof(s));
        memcpy(s, DISK_MAGIC, sizeof(DISK_MAGIC));
        if (ata_write(d, 0, s, 1) || ata_flush(d)) r = STORE_EIO;
    }
    if (r) disk = -1;
    return r;
}

const char *store_strerror(int r) {
    switch (r) {
    case STORE_ENONE:     return "disque introuvable";
    case STORE_EDAMAGED:  return "disque LilOS illisible, il n'est ni utilisé ni modifié";
    case STORE_ENOMEM:    return "mémoire insuffisante";
    case STORE_EIO:       return "erreur du disque";
    case STORE_ENOTBLANK: return "ce disque contient déjà des données, il n'est pas modifié";
    case STORE_ESMALL:    return "disque trop petit (1 Mo minimum)";
    case STORE_EBUSY:     return "un disque LilOS est déjà utilisé";
    default:              return "erreur";
    }
}
