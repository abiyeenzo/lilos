/* Mise a jour : manifestes deformes et coupure de courant a chaque secteur ecrit. */
#include <stdio.h>
#include <stdlib.h>
#include "lilos.h"
static const char *running = "0.4.1";
#undef LILOS_VERSION
#define LILOS_VERSION running
#include "../kernel/update.c"

#define CHECK(c) do { if (!(c)) { printf("ECHEC ligne %d : %s\n", __LINE__, #c); exit(1); } } while (0)
#define OLD_LEN 9000
#define NEW_LEN 20001

static uint8_t dsk[2][SLOT_LBA(2) * 512];
static struct ata_disk info[2] = { { 1, SLOT_LBA(2) }, { 1, SLOT_LBA(2) } };
static int ndisks = 1, budget = -1;

const struct ata_disk *ata_get(int d) { return d < ndisks ? &info[d] : NULL; }
int ata_flush(int d) { return budget == 0; }
int ata_read(int d, uint32_t lba, void *b, uint32_t n) {
    if (d >= ndisks || lba + n > SLOT_LBA(2)) return -1;
    memcpy(b, dsk[d] + lba * 512, n * 512);
    return 0;
}
int ata_write(int d, uint32_t lba, const void *b, uint32_t n) {
    CHECK(d == 0 && lba >= 1 && lba + n <= SLOT_LBA(2));
    for (uint32_t i = 0; i < n; i++) {
        if (budget == 0) return -1;
        if (budget > 0) budget--;
        memcpy(dsk[d] + (lba + i) * 512, (const uint8_t *)b + i * 512, 512);
    }
    return 0;
}
int release_verify(const void *t, uint32_t n, const uint8_t sig[64]) { return sig[0] == 1; }

static uint8_t old[OLD_LEN], new[(NEW_LEN + 511) & ~511];

/* ce que fait bootloader.asm */
static int boot(void) {
    struct control *c = (void *)(dsk[0] + 512);
    CHECK(c->magic == CONTROL_MAGIC);
    int s = c->active;
    if (c->attempt == TRY_ARMED) { c->attempt = TRY_USED; s ^= 1; }
    boot_magic = CONTROL_MAGIC;
    boot_slot = s;
    return s;
}
static int holds(int s, const uint8_t *k, uint32_t len) {
    struct control *c = (void *)(dsk[0] + 512);
    return c->sectors[s] == (len + 511) / 512 && !memcmp(dsk[0] + SLOT_LBA(s) * 512, k, len);
}
static void fresh(void) {
    struct control c = { CONTROL_MAGIC, 0, 0, { (OLD_LEN + 511) / 512, 0 } };
    memset(dsk, 0, sizeof(dsk));
    memcpy(dsk[0] + 512, &c, sizeof(c));
    memcpy(dsk[0] + SLOT_LBA(0) * 512, old, OLD_LEN);
    budget = -1; ndisks = 1; running = "0.4.1";
    CHECK(boot() == 0 && update_init(old, OLD_LEN) == 0);
}
static uint32_t manifest(char *t, const char *v) {
    uint8_t s[32];
    int n = sprintf(t, "LILOS-MAJ 1\nversion %s\ntaille %d\nsha256 ", v, NEW_LEN);
    sha256(new, NEW_LEN, s);
    for (int i = 0; i < 32; i++) n += sprintf(t + n, "%02x", s[i]);
    return n + sprintf(t + n, "\n");
}

int main(void) {
    char t[512], u[512];
    uint8_t sig[64] = { 1 }, bad[64] = { 0 };
    struct manifest m;
    struct control *c = (void *)(dsk[0] + 512);
    srand(7);
    for (int i = 0; i < OLD_LEN; i++) old[i] = rand();
    for (int i = 0; i < NEW_LEN; i++) new[i] = rand();

    CHECK(version_number("0.4.1") == 4001 && version_number("0.10.0") > version_number("0.9.9"));
    const char *wrong[] = { "", "1", "1.2", "1.2.3.4", "1.2.3 ", "01.2.3", "1.2.1000", "-1.2.3", "1..3", "0.0.0", "4294967296.0.1" };
    for (unsigned i = 0; i < sizeof(wrong) / sizeof(*wrong); i++) CHECK(!version_number(wrong[i]));

    uint32_t n = manifest(t, "0.5.0");
    CHECK(manifest_parse(t, n, &m) && m.number == 5000 && m.size == NEW_LEN);
    for (uint32_t i = 0; i < n; i++) { memcpy(u, t, n); u[i] = 0; CHECK(!manifest_parse(u, i, &m) && !manifest_parse(u, n, &m)); }
    memcpy(u, t, n); u[n] = 'x'; u[n + 1] = 0; CHECK(!manifest_parse(u, n + 1, &m));
    for (int k = 0; k < 400000; k++) {
        memcpy(u, t, n + 1);
        for (int j = rand() % 4; j >= 0; j--) u[rand() % n] = rand();
        if (manifest_parse(u, strlen(u), &m))
            CHECK(m.number && m.size >= KERNEL_MIN && m.size <= KERNEL_MAX);
    }

    /* refus */
    fresh();
    uint8_t before[sizeof(dsk)];
    memcpy(before, dsk, sizeof(dsk));
    CHECK(update_check(t, n, bad, &m) == UPDATE_ESIG);
    n = manifest(t, "0.4.1"); CHECK(update_check(t, n, sig, &m) == UPDATE_EOLD);
    n = manifest(t, "0.4.0"); CHECK(update_check(t, n, sig, &m) == UPDATE_EOLD);
    c->floor = 6000; n = manifest(t, "0.5.0"); CHECK(update_check(t, n, sig, &m) == UPDATE_EOLD);
    c->floor = 0; CHECK(!update_check(t, n, sig, &m));
    CHECK(update_install(new, NEW_LEN - 1, &m) == UPDATE_EIMAGE);
    new[5] ^= 1; CHECK(update_install(new, NEW_LEN, &m) == UPDATE_EIMAGE); new[5] ^= 1;
    CHECK(!memcmp(before, dsk, sizeof(dsk)));

    /* coupure apres chaque secteur : on redemarre toujours sur un noyau entier */
    int total = (NEW_LEN + 511) / 512 + 1, seen_new = 0;
    for (int cut = 0; cut <= total; cut++) {
        fresh();
        budget = cut;
        int r = update_install(new, NEW_LEN, &m);
        CHECK((r == 0) == (cut == total) || cut == total);
        budget = -1;
        int s = boot();
        CHECK(s ? holds(1, new, NEW_LEN) : holds(0, old, OLD_LEN));
        seen_new += s;
    }
    CHECK(seen_new == 1);

    /* essai rate : retour a l'ancien, puis nouvel essai coupe a chaque secteur */
    for (int cut = 0; cut <= total + 1; cut++) {
        fresh();
        CHECK(!update_install(new, NEW_LEN, &m) && boot() == 1 && boot() == 0);
        CHECK(update_init(old, OLD_LEN) == UPDATE_REVERTED && c->attempt == TRY_NONE);
        c->attempt = TRY_ARMED;                     /* deja arme : doit etre desarme avant de reecrire */
        budget = cut;
        update_install(new, NEW_LEN, &m);
        budget = -1;
        int s = boot();
        CHECK(s ? holds(1, new, NEW_LEN) : holds(0, old, OLD_LEN));
    }

    /* essai confirme, puis ancienne version refusee */
    fresh();
    CHECK(!update_install(new, NEW_LEN, &m) && boot() == 1);
    running = "0.5.0";
    CHECK(update_init(new, NEW_LEN) == UPDATE_TRIAL && update_check(t, n, sig, &m) == UPDATE_ETRIAL);
    CHECK(update_confirm() == 1 && update_confirm() == 0 && c->active == 1 && c->floor == 5000 && boot() == 1);
    n = manifest(t, "0.4.9"); CHECK(update_check(t, n, sig, &m) == UPDATE_EOLD);

    /* deux copies du disque, ou un autre noyau : on ne touche a rien */
    fresh(); ndisks = 2; memcpy(dsk[1], dsk[0], sizeof(dsk[0]));
    CHECK(update_init(old, OLD_LEN) == UPDATE_ENODISK);
    fresh(); dsk[0][SLOT_LBA(0) * 512 + 100] ^= 1;
    CHECK(update_init(old, OLD_LEN) == UPDATE_ENODISK && update_check(t, n, sig, &m) == UPDATE_ENODISK);
    fresh(); boot_magic = 0;
    CHECK(update_init(old, OLD_LEN) == UPDATE_ENODISK);
    puts("mise a jour : ok");
    return 0;
}
