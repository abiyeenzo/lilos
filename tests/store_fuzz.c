/* Stockage persistant sur un faux disque : aller-retour, coupures de courant,
 * corruption, contenu piege, et disques etrangers jamais modifies. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "lilos.h"

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)
#define SECTORS 4096
#define USED ((8 + 1024) * 512)     /* le reste du disque ne change jamais */
#define BLANK_LAST (SECTORS * 512 - 64 * 512)

static uint8_t img[SECTORS * 512], backup[SECTORS * 512];
static struct ata_disk info = { 1, SECTORS, "faux" };
static long writes, cut = -1;

const struct ata_disk *ata_get(int d) { return d == 1 ? &info : NULL; }
int ata_read(int d, uint32_t lba, void *b, uint32_t n) {
    if (d != 1 || lba >= SECTORS || n > SECTORS - lba) FAIL("lecture hors du disque : %u + %u", lba, n);
    memcpy(b, img + lba * 512, n * 512);
    return 0;
}
int ata_write(int d, uint32_t lba, const void *b, uint32_t n) {
    if (d != 1 || lba >= SECTORS || n > SECTORS - lba) FAIL("ecriture hors du disque : %u + %u", lba, n);
    for (uint32_t i = 0; i < n; i++) {
        if (cut >= 0 && writes >= cut) return -1;
        writes++;
        memcpy(img + (lba + i) * 512, (const uint8_t *)b + i * 512, 512);
    }
    return 0;
}
int ata_flush(int d) { return cut >= 0 && writes >= cut ? -1 : 0; }

/* users.c n'appelle rien de tout ca ici */
uint32_t timer_ticks(void) { return 0; }
void timer_sleep_ms(uint32_t ms) { (void)ms; }
int  keyboard_getc(void) { return '\n'; }
void kputs(const char *s) { (void)s; }
void kputc(char c) { (void)c; }
void vga_set_color(uint8_t a, uint8_t b) { (void)a; (void)b; }
void vga_reset_color(void) { }
void panic(const char *m) { FAIL("panic : %s", m); }

static uint32_t lo;
static const uint32_t HSIZE = 8u << 20;

static void put_user(uint8_t *p, uint32_t uid, const char *name) {
    memset(p, 0, 68);
    memcpy(p, &uid, 4);
    strcpy((char *)p + 4, name);
    memset(p + 20, (int)uid + 1, 48);
}

static void set_users(void) {
    uint8_t u[8 + 2 * 68];
    uint32_t next = 1001, n = 2;
    memcpy(u, &next, 4); memcpy(u + 4, &n, 4);
    put_user(u + 8, 0, "root"); put_user(u + 76, 1000, "alice");
    if (!users_import(u, sizeof u, 1)) FAIL("comptes de test refuses");
}

static void clear_ram(void) {
    uint32_t zero = 0;
    if (!fs_import((uint8_t *)&zero, 4)) FAIL("vidage");
}

static uint32_t snap(uint8_t *out) {
    uint32_t n = users_export(out, 1 << 20);
    return n + fs_export(out + n, 1 << 20);
}

static void check_leaks(const char *what) {
    struct heap_stats s;
    clear_ram();
    heap_stats(&s);
    if (s.used || s.blocks != 1) FAIL("%s : fuite memoire, %u octets", what, s.used);
}

static void change(int i) {
    char n[FS_NAME_MAX];
    static uint8_t d[FS_FILE_MAX];
    for (int k = 0; k < FS_FILE_MAX; k++) d[k] = (uint8_t)rand();
    int k = rand() % 8;
    snprintf(n, sizeof n, k < 2 ? "d/f%d" : "f%d", k);
    if (rand() % 5 == 0) fs_mkdir("d", 1000);
    if (rand() % 5 == 0) fs_remove(n, 0);
    else if (fs_write(n, d, (uint32_t)rand() % (FS_FILE_MAX + 1), 0, i % 2 ? 1000 : 0)) fs_write(n, d, 3, 0, 0);
    fs_chmod(n, (uint8_t)(rand() & 077), 0);
}

static void prepare(void) {
    memset(img, 0, sizeof img);
    if (store_init() != STORE_ENONE) FAIL("disque vierge reconnu");
    clear_ram();
    set_users();
    if (store_format(1)) FAIL("preparation");
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    static uint8_t a[1 << 21], b[1 << 21], c[1 << 21];
    lo = (uint32_t)(uintptr_t)mmap(NULL, HSIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    srand(11);
    heap_init(lo, lo + HSIZE);

    /* aller-retour */
    prepare();
    for (int i = 0; i < 300; i++) {
        change(i);
        if (store_sync()) FAIL("enregistrement");
        uint32_t n = snap(a);
        clear_ram();
        if (store_init() != STORE_OK) FAIL("relecture %d", i);
        if (snap(b) != n || memcmp(a, b, n)) FAIL("contenu different apres relecture %d", i);
    }
    long w = writes;
    store_sync();
    if (writes != w) FAIL("ecriture sans modification");
    check_leaks("aller-retour");
    printf("aller-retour: ok\n");

    /* table pleine : 32 fichiers de taille maximale */
    prepare();
    for (int i = 0; i < FS_MAX_FILES; i++) {
        char n[8]; snprintf(n, sizeof n, "p%d", i);
        if (fs_write(n, a, FS_FILE_MAX, 0, 0)) FAIL("remplissage");
    }
    uint32_t full = snap(a);
    if (store_sync()) FAIL("enregistrement plein");
    clear_ram();
    if (store_init() || snap(b) != full || memcmp(a, b, full)) FAIL("table pleine");
    printf("table pleine: ok\n");

    /* coupure apres chaque secteur ecrit : on retrouve l'ancien etat ou le nouveau */
    prepare();
    for (int i = 0; i < 6; i++) change(i);
    store_sync();
    int old = 0, new = 0;
    for (int essai = 0; essai < 25; essai++) {
        memcpy(backup, img, USED);
        for (long k = 0;; k++) {
            memcpy(img, backup, USED);
            if (store_init()) FAIL("etat de depart");
            uint32_t na = snap(a);
            change(essai);
            fs_write("marque", &k, sizeof k, 0, 0);
            uint32_t nb = snap(b);
            writes = 0; cut = k;
            int r = store_sync();
            cut = -1;
            clear_ram();
            if (store_init()) FAIL("coupure apres %ld secteurs : disque perdu", k);
            uint32_t nc = snap(c);
            if (nc == nb && !memcmp(b, c, nb)) new++;
            else if (nc == na && !memcmp(a, c, na) && r) old++;
            else FAIL("coupure apres %ld secteurs : etat incoherent", k);
            if (!r) break;
        }
    }
    if (!old || !new) FAIL("coupures non exercees");
    printf("coupures: ok (%d anciens etats, %d nouveaux)\n", old, new);

    /* corruption aleatoire : jamais de plantage, jamais de contenu altere accepte */
    memcpy(backup, img, USED);
    for (int i = 0; i < 4000; i++) {
        memcpy(img, backup, USED);
        for (int k = rand() % 40; k >= 0; k--) img[(rand() % (8 + 1024)) * 512 + rand() % 64] ^= (uint8_t)(1 << rand() % 8);
        clear_ram();
        writes = 0;
        store_init();
        if (writes) FAIL("ecriture pendant la lecture");
    }
    printf("corruption: ok\n");

    /* contenu piege avec une empreinte correcte */
    prepare();
    for (int i = 0; i < 6; i++) {                   /* petit etat, present dans les deux emplacements */
        char n[8]; snprintf(n, sizeof n, "q%d", i);
        fs_write(n, "contenu", (uint32_t)i, 0, 1000);
        store_sync();
    }
    memcpy(backup, img, USED);
    for (int i = 0; i < 40000; i++) {
        memcpy(img, backup, USED);
        for (int s = 0; s < 2; s++) {
            uint8_t *h = img + (8 + s * 512) * 512, *p = h + 512;
            uint32_t len;
            memcpy(&len, h + 12, 4);
            for (int k = rand() % 6; k >= 0; k--) {
                uint32_t at = rand() % 3 ? (uint32_t)rand() % 200 : (uint32_t)rand() % len;
                p[at] = rand() % 3 ? (uint8_t)rand() : 0xFF;
            }
            if (rand() % 4 == 0) { len = (uint32_t)rand() % (rand() % 50 ? 900 : 511 * 512 + 4); memcpy(h + 12, &len, 4); }
            memcpy(a, h, 16);
            memcpy(a + 16, p, len);
            sha256(a, 16 + len, h + 16);
        }
        clear_ram();
        if (store_init() == STORE_OK) {
            uint32_t uid;
            struct fs_info f;
            if (!users_find_uid("root", &uid) || uid) FAIL("etat sans root accepte");
            for (uint32_t k = 0; fs_list(k, &f); k++)
                if (f.size > FS_FILE_MAX || f.mode > 077 || strlen(f.name) >= FS_PATH_MAX) FAIL("fichier invalide accepte");
        }
    }
    check_leaks("contenu piege");
    printf("contenu piege: ok\n");

    /* un disque qui contient quoi que ce soit n'est jamais modifie */
    static const uint32_t where[] = { 0, 446, 510, 512, 100000, BLANK_LAST, SECTORS * 512 - 1, SECTORS * 512 - 512 };
    for (unsigned i = 0; i < sizeof where / sizeof *where; i++) {
        memset(img, 0, sizeof img);
        img[where[i]] = 1;
        store_init();
        set_users();
        writes = 0;
        if (store_format(1) != STORE_ENOTBLANK) FAIL("disque non vierge accepte (octet %u)", where[i]);
        fs_write("x", "y", 1, 0, 0);
        if (store_sync() || writes) FAIL("disque etranger modifie");
    }
    info.sectors = STORE_MIN_SECTORS - 1;
    memset(img, 0, sizeof img);
    store_init();
    if (store_format(1) != STORE_ESMALL || store_format(0) != STORE_ENONE) FAIL("disque trop petit ou absent accepte");
    printf("disques etrangers: ok\n");
    return 0;
}
