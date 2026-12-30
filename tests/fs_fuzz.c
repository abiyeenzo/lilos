/* Fuzz hote du systeme de fichiers (droits compris), compare a un modele. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "lilos.h"

void panic(const char *m) { printf("PANIC: %s\n", m); exit(2); }

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)

struct ref { int used; char name[40]; unsigned char data[FS_FILE_MAX]; uint32_t size, uid; uint8_t mode; };
static struct ref model[64];

static const char *names[] = { "a", "b.txt", "c-d_e", "..", "bad/n", "", "x y",
    "AAAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAAAA", "f1", "f2", "f3", "f4", "f5", "f6",
    "f7", "f8", "f9", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8", "g9", "h1", "h2", "h3", "h4",
    "h5", "h6", "h7", "h8", "h9", "i1", "i2" };
#define NN (int)(sizeof names / sizeof *names)
static const uint32_t UIDS[] = { 0, 1000, 1001 };

static int ok_name(const char *n) {
    size_t l = strlen(n);
    if (!l || l >= FS_NAME_MAX || !strcmp(n, "..")) return 0;
    for (; *n; n++)
        if (!((*n >= 'a' && *n <= 'z') || (*n >= 'A' && *n <= 'Z') || (*n >= '0' && *n <= '9') ||
              *n == '.' || *n == '-' || *n == '_')) return 0;
    return 1;
}
static struct ref *mfind(const char *n) {
    for (int i = 0; i < 64; i++) if (model[i].used && !strcmp(model[i].name, n)) return &model[i];
    return NULL;
}
static int mcount(void) { int c = 0; for (int i = 0; i < 64; i++) c += model[i].used; return c; }
static int may(const struct ref *f, uint32_t uid, int want) {
    if (uid == 0) return 1;
    int bits = f->uid == uid ? (f->mode >> 3) & 7 : f->mode & 7;
    return (bits & want) == want;
}
static struct ref *mnew(const char *n, uint32_t uid) {
    for (int i = 0; i < 64; i++) if (!model[i].used) {
        struct ref *m = &model[i];
        m->used = 1; strcpy(m->name, n); m->size = 0; m->uid = uid; m->mode = FS_MODE_DEFAULT;
        return m;
    }
    return NULL;
}

/* resultat attendu de fs_write */
static int expect_write(const char *n, uint32_t len, int append, uint32_t uid) {
    struct ref *m = mfind(n);
    if (!strcmp(n, "bad/n")) return FS_ENOENT;         /* dossier absent */
    if (!ok_name(n)) return FS_ENAME;
    if (len > FS_FILE_MAX) return FS_ETOOBIG;
    if (m && !may(m, uid, 2)) return FS_EPERM;
    uint32_t total = append && m ? m->size + len : len;
    if (total > FS_FILE_MAX) return FS_ETOOBIG;
    if (!m && mcount() >= FS_MAX_FILES) return FS_EFULL;
    if (!m && uid != 0) {
        int own = 0;
        for (int i = 0; i < 64; i++) own += model[i].used && model[i].uid == uid;
        if (own >= FS_USER_FILES || mcount() >= FS_MAX_FILES - FS_ROOT_FILES) return FS_EFULL;
    }
    return FS_OK;
}

static void compare(void) {
    struct fs_info f;
    int n = 0;
    while (fs_list(n, &f)) {
        struct ref *m = mfind(f.name);
        if (!m || m->size != f.size || m->uid != f.uid || m->mode != f.mode) FAIL("liste: %s", f.name);
        const uint8_t *d; uint32_t len;
        if (fs_read(f.name, &d, &len, 0) || len != f.size || memcmp(d, m->data, len)) FAIL("contenu de %s", f.name);
        n++;
    }
    if (n != mcount()) FAIL("nombre de fichiers %d != %d", n, mcount());
}

#define EXPECT(e, v) do { int r_ = (e); if (r_ != (v)) FAIL("%s = %d, attendu %d (ligne %d)", #e, r_, v, __LINE__); } while (0)

static void reset(uint32_t lo, size_t hsize) {
    uint32_t zero = 0;
    if (!fs_import((uint8_t *)&zero, 4)) FAIL("vidage");
    heap_init(lo, lo + hsize);
}

static void dossiers(void) {
    const uint8_t *d; uint32_t len;
    char p[FS_PATH_MAX];
    EXPECT(fs_mkdir("docs", 1000), FS_OK);
    EXPECT(fs_mkdir("docs", 1000), FS_EEXIST);
    EXPECT(fs_mkdir("/", 0), FS_ENAME);
    EXPECT(fs_mkdir("docs/a", 1000), FS_OK);
    EXPECT(fs_mkdir("docs/x/y", 1000), FS_ENOENT);
    EXPECT(fs_write("docs/a/n", "1", 1, 0, 1000), FS_OK);
    EXPECT(fs_write("docs/a/n/z", "1", 1, 0, 1000), FS_ENOTDIR);
    EXPECT(fs_write("docs", "1", 1, 0, 1000), FS_EISDIR);
    EXPECT(fs_read("docs", &d, &len, 1000), FS_EISDIR);
    EXPECT(fs_copy("docs/a/n", "docs/a", 1000), FS_EISDIR);
    /* un autre utilisateur lit mais ne cree ni ne supprime */
    EXPECT(fs_read("/docs//a/./n", &d, &len, 1001), FS_OK);
    EXPECT(fs_write("docs/a/m", "1", 1, 0, 1001), FS_EPERM);
    EXPECT(fs_mkdir("docs/b", 1001), FS_EPERM);
    EXPECT(fs_remove("docs/a/n", 1001), FS_EPERM);
    EXPECT(fs_remove("docs/a", 1000), FS_ENOTEMPTY);
    EXPECT(fs_remove("docs", 0), FS_ENOTEMPTY);
    /* un dossier ferme cache tout ce qu'il contient, meme en profondeur */
    EXPECT(fs_chmod("docs", 060, 1000), FS_OK);
    EXPECT(fs_read("docs/a/n", &d, &len, 1001), FS_EPERM);
    EXPECT(fs_read("docs/a/absent", &d, &len, 1001), FS_EPERM);
    EXPECT(fs_write("docs/a/n", "2", 1, 0, 1001), FS_EPERM);
    EXPECT(fs_dir("docs/a", 1001, p), FS_EPERM);
    EXPECT(fs_chdir("docs", 1001), FS_EPERM);
    EXPECT(fs_read("docs/a/n", &d, &len, 0), FS_OK);
    /* chemins relatifs */
    EXPECT(fs_chdir("docs/a", 1000), FS_OK);
    if (strcmp(fs_cwd(), "docs/a")) FAIL("cwd %s", fs_cwd());
    EXPECT(fs_read("n", &d, &len, 1000), FS_OK);
    EXPECT(fs_read("n", &d, &len, 1001), FS_EPERM);
    EXPECT(fs_read("../a/n", &d, &len, 1000), FS_OK);
    EXPECT(fs_write("../../../../r", "1", 1, 0, 1000), FS_OK);
    EXPECT(fs_read("/r", &d, &len, 1000), FS_OK);
    EXPECT(fs_chdir("n", 1000), FS_ENOTDIR);
    EXPECT(fs_chdir("..", 1000), FS_OK);
    EXPECT(fs_chdir("/", 1000), FS_OK);
    /* limites : 23 par nom, 63 pour le chemin */
    EXPECT(fs_mkdir("AAAAAAAAAAAAAAAAAAAAAAA", 0), FS_OK);
    EXPECT(fs_mkdir("AAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBBB", 0), FS_OK);
    EXPECT(fs_write("AAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBBB/CCCCCCCCCCCCCCCC", "1", 1, 0, 0), FS_ENAME);
    EXPECT(fs_write("AAAAAAAAAAAAAAAAAAAAAAA/BBBBBBBBBBBBBBBBBBBBBBB/CCCCCCCCCCCCCCC", "1", 1, 0, 0), FS_OK);
    /* suppression de compte : le dossier qui contient un fichier de root reste, a root */
    EXPECT(fs_write("docs/a/root", "1", 1, 0, 0), FS_OK);
    fs_remove_owned_by(1000);
    EXPECT(fs_read("docs/a/n", &d, &len, 0), FS_ENOENT);
    EXPECT(fs_read("docs/a/root", &d, &len, 0), FS_OK);
    struct fs_info f;
    for (uint32_t i = 0; fs_list(i, &f); i++) if (f.uid) FAIL("dossier orphelin");
    printf("dossiers: ok\n");
}

/* arbre au hasard : chaque entree garde un parent, et la copie disque est fidele */
static void arbre(void) {
    static uint8_t a[1 << 20], b[1 << 20];
    static const char *n[] = { "a", "b", "c", "..", ".", "/", "a/b", "b/c", "a/b/c", "../a", "/c", "//a//", "c/../b" };
    for (int it = 0; it < 200000; it++) {
        const char *x = n[rand() % 13], *y = n[rand() % 13];
        uint32_t uid = UIDS[rand() % 3];
        switch (rand() % 8) {
        case 0: case 1: fs_mkdir(x, uid); break;
        case 2: fs_write(x, "abc", (uint32_t)rand() % 4, rand() % 2, uid); break;
        case 3: fs_remove(x, uid); break;
        case 4: fs_copy(x, y, uid); break;
        case 5: fs_chmod(x, (uint8_t)rand(), uid); break;
        case 6: fs_chdir(x, uid); break;
        case 7: if (rand() % 50 == 0) fs_remove_owned_by(1000 + (uint32_t)rand() % 2); break;
        }
        struct fs_info f, g;
        for (uint32_t i = 0; fs_list(i, &f); i++) {
            const char *s = strrchr(f.name, '/');
            int ok = !s;
            for (uint32_t k = 0; !ok && fs_list(k, &g); k++)
                ok = g.dir && strlen(g.name) == (size_t)(s - f.name) && !memcmp(g.name, f.name, s - f.name);
            if (!ok) FAIL("%s sans dossier parent", f.name);
        }
        if (it % 100 == 0) {
            uint32_t la = fs_export(a, sizeof a);
            if (!fs_import(a, la)) FAIL("copie refusee");
            if (fs_export(b, sizeof b) != la || memcmp(a, b, la)) FAIL("copie infidele");
        }
    }
    printf("arbre: ok\n");
}

int main(void) {
    size_t hsize = 8u << 20;
    void *mem = mmap(NULL, hsize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    uint32_t lo = (uint32_t)(uintptr_t)mem;
    srand(7);

    for (int round = 0; round < 60; round++) {
        heap_init(lo, lo + hsize);
        memset(model, 0, sizeof model);
        for (int it = 0; it < 4000; it++) {
            const char *n = names[rand() % NN];
            uint32_t uid = UIDS[rand() % 3];
            int op = rand() % 8;
            if (op <= 1) {                                   /* write / append */
                int append = op;
                uint32_t len = (rand() % 4 == 0) ? (uint32_t)(rand() % 6000) : (uint32_t)(rand() % 200);
                unsigned char data[6000];
                for (uint32_t i = 0; i < len; i++) data[i] = (unsigned char)rand();
                int expect = expect_write(n, len, append, uid);
                int r = fs_write(n, data, len, append, uid);
                if (r != expect) FAIL("write(%s,len=%u,append=%d,uid=%u) = %d, attendu %d", n, len, append, uid, r, expect);
                if (r == FS_OK) {
                    struct ref *m = mfind(n);
                    if (!m) m = mnew(n, uid);
                    if (!append) m->size = 0;
                    memcpy(m->data + m->size, data, len);
                    m->size += len;
                }
            } else if (op == 2) {                            /* rm */
                int r = fs_remove(n, uid);
                struct ref *m = mfind(n);
                int expect = !m ? FS_ENOENT : (uid != 0 && m->uid != uid) ? FS_EPERM : FS_OK;
                if (r != expect) FAIL("rm(%s,uid=%u) = %d, attendu %d", n, uid, r, expect);
                if (r == FS_OK) m->used = 0;
            } else if (op == 3) {                            /* cp */
                const char *d = names[rand() % NN];
                struct ref *s = mfind(n);
                int expect;
                if (!s) expect = FS_ENOENT;
                else if (!may(s, uid, 4)) expect = FS_EPERM;
                else expect = expect_write(d, s->size, 0, uid);
                int r = fs_copy(n, d, uid);
                if (r != expect) FAIL("cp(%s,%s,uid=%u) = %d, attendu %d", n, d, uid, r, expect);
                if (r == FS_OK) {
                    struct ref *dm = mfind(d);
                    if (!dm) dm = mnew(d, uid);
                    if (dm != s) { dm->size = s->size; memcpy(dm->data, s->data, s->size); }
                }
            } else if (op == 4) {                            /* chmod */
                uint8_t mode = (uint8_t)rand();
                struct ref *m = mfind(n);
                int expect = !m ? FS_ENOENT : (uid != 0 && m->uid != uid) ? FS_EPERM : FS_OK;
                int r = fs_chmod(n, mode, uid);
                if (r != expect) FAIL("chmod(%s,uid=%u) = %d, attendu %d", n, uid, r, expect);
                if (r == FS_OK) m->mode = mode & 077;
            } else if (op == 5) {                            /* chown */
                uint32_t nu = UIDS[rand() % 3];
                struct ref *m = mfind(n);
                int expect = !m ? FS_ENOENT : uid != 0 ? FS_EPERM : FS_OK;
                int r = fs_chown(n, nu, uid);
                if (r != expect) FAIL("chown(%s,uid=%u) = %d, attendu %d", n, uid, r, expect);
                if (r == FS_OK) m->uid = nu;
            } else if (op == 6) {                            /* read avec droits */
                const uint8_t *d; uint32_t len;
                struct ref *m = mfind(n);
                int expect = !m ? FS_ENOENT : !may(m, uid, 4) ? FS_EPERM : FS_OK;
                int r = fs_read(n, &d, &len, uid);
                if (r != expect) FAIL("read(%s,uid=%u) = %d, attendu %d", n, uid, r, expect);
                if (r == FS_OK && (len != m->size || memcmp(d, m->data, len))) FAIL("read contenu");
            } else {
                compare();
            }
        }
        compare();
        for (int i = 0; i < 64; i++) if (model[i].used) { if (fs_remove(model[i].name, 0)) FAIL("rm final"); }
        struct heap_stats s;
        heap_stats(&s);
        if (s.used || s.blocks != 1) FAIL("fuite: used=%u blocks=%u", s.used, s.blocks);
    }
    printf("fs: ok\n");

    /* suppression d'un compte : ses fichiers disparaissent, ceux des autres restent */
    heap_init(lo, lo + hsize);
    fs_write("a", "x", 1, 0, 1000); fs_write("b", "y", 1, 0, 1001); fs_write("c", "z", 1, 0, 1000);
    fs_remove_owned_by(1000);
    struct fs_info f;
    int count = 0;
    while (fs_list((uint32_t)count, &f)) { if (f.uid != 1001) FAIL("fichier d'un autre uid"); count++; }
    if (count != 1) FAIL("remove_owned_by: %d fichiers restants", count);
    printf("fs_remove_owned_by: ok\n");

    /* un utilisateur ne peut pas remplir la table a lui seul, root garde toujours de la place */
    fs_remove("b", 0);
    heap_init(lo, lo + hsize);
    int faits = 0;
    for (uint32_t uid = 1000; uid < 1004; uid++) {
        int n = 0;
        for (int i = 0; i < FS_MAX_FILES; i++) {
            char nom[FS_NAME_MAX];
            snprintf(nom, sizeof(nom), "u%u-%d", uid, i);
            n += fs_write(nom, "x", 1, 0, uid) == FS_OK;
        }
        if (n > FS_USER_FILES) FAIL("quota: uid %u a cree %d fichiers", uid, n);
        faits += n;
    }
    if (faits != FS_MAX_FILES - FS_ROOT_FILES) FAIL("quota: %d fichiers d'utilisateurs", faits);
    if (fs_write("root", "x", 1, 0, 0)) FAIL("quota: root ne peut plus ecrire");
    printf("quota: ok\n");

    reset(lo, hsize);
    dossiers();
    reset(lo, hsize);
    arbre();

    int32_t v;
    if (parse_int("2147483647", &v) || v != 2147483647) FAIL("parse_int max");
    if (parse_int("-2147483648", &v) || v != INT32_MIN) FAIL("parse_int min");
    if (!parse_int("2147483648", &v) || !parse_int("-2147483649", &v) || !parse_int("-", &v) || !parse_int("--1", &v)) FAIL("parse_int bornes");
    printf("parse_int: ok\n");
    return 0;
}
