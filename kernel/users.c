#include "lilos.h"

/* Comptes utilisateurs. Les mots de passe ne sont jamais stockes : on garde
 * un sel aleatoire et SHA-256 itere. Sans disque LilOS (store.c), les comptes
 * vivent en RAM et sont recrees a chaque demarrage. */

#define MAX_USERS   8
#define NAME_MAX_U  16
#define PW_MIN      6
#define PW_MAX      64
#define ROUNDS      2000

struct user {
    int      used;
    uint32_t uid;
    char     name[NAME_MAX_U];
    uint8_t  salt[16];
    uint8_t  hash[32];
};

static struct user users[MAX_USERS];
static uint32_t next_uid = 1000;
uint32_t users_changes;

/* --- hachage --- */

static void derive(const uint8_t salt[16], const char *pw, uint8_t out[32]) {
    uint8_t buf[32 + 16 + PW_MAX];
    uint32_t pl = (uint32_t)strlen(pw);
    if (pl > PW_MAX) pl = PW_MAX;                   /* buf est dimensionne pour PW_MAX */
    memcpy(buf, salt, 16);
    memcpy(buf + 16, pw, pl);
    sha256(buf, 16 + pl, out);
    for (int i = 1; i < ROUNDS; i++) {
        memcpy(buf, out, 32);
        memcpy(buf + 32, salt, 16);
        memcpy(buf + 48, pw, pl);
        sha256(buf, 48 + pl, out);
    }
    wipe(buf, sizeof(buf));
}

static int ct_equal(const uint8_t *a, const uint8_t *b, int n) {
    uint8_t d = 0;
    for (int i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
    return d == 0;
}

/* Reserve d'alea : l'instant exact de chaque touche et de chaque trame recue y
 * est melange, et chaque tirage la fait avancer. RDRAND s'y ajoute s'il existe. */
static uint8_t pool[32];
static volatile uint32_t stirred[16], stir_count, keys;
#define KEYS_MIN 48                     /* appuis et relachements */

/* Appele depuis les interruptions : pas de hachage ici. */
void random_stir(uint32_t v) {
    uint32_t lo, hi, i = stir_count++ % 16;
    __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
    stirred[i] = (stirred[i] << 7 | stirred[i] >> 25) ^ lo ^ (v << 24);
}

static uint32_t hw_random(void) {
    static int have = -1;
    uint32_t r[4], v = 0;
    if (have < 0) {
        cpuid_leaf(1, r);
        have = (r[2] >> 30) & 1;
    }
    for (int i = 0; have && i < 10; i++) {
        uint8_t ok;
        __asm__ volatile ("rdrand %0; setc %1" : "=r"(v), "=qm"(ok) : : "cc");
        if (ok) return v;
    }
    return 0;
}

/* Les instants du reseau se devinent de l'exterieur : seules les frappes
 * comptent. Une touche maintenue se repete a intervalle fixe et compte une fois. */
void random_key(uint8_t sc) {
    static uint8_t last;
    if (sc != last && keys < KEYS_MIN) keys++;
    last = sc;
    random_stir(sc);
}

/* Assez d'alea pour une cle : RDRAND qui fonctionne, ou assez de frappes. */
int random_ready(void) {
    uint32_t a = hw_random(), b = hw_random();
    return (a && b && a != b) || keys >= KEYS_MIN;
}

void random_bytes(uint8_t *out, int n) {
    static uint32_t counter;
    for (int i = 0; i < n; i += 32) {
        uint32_t lo, hi;
        __asm__ volatile ("rdtsc" : "=a"(lo), "=d"(hi));
        uint32_t seed[9] = { lo, hi, timer_ticks(), ++counter, (uint32_t)inb(0x40),
                             hw_random(), hw_random(), hw_random(), hw_random() };
        uint8_t h[32], in[33];
        struct sha256 s;
        sha256_init(&s);
        sha256_update(&s, pool, 32);
        sha256_update(&s, (const void *)stirred, sizeof(stirred));
        sha256_update(&s, seed, sizeof(seed));
        sha256_final(&s, in + 1);
        in[0] = 1;                                  /* la reserve et la sortie ne se deduisent pas l'une de l'autre */
        sha256(in, 33, pool);
        in[0] = 2;
        sha256(in, 33, h);
        wipe(in, sizeof(in));
        for (int j = 0; j < 32 && i + j < n; j++) out[i + j] = h[j];
    }
}

/* --- gestion --- */

static int valid_user(const char *n) {
    size_t l = strlen(n);
    if (l == 0 || l >= NAME_MAX_U) return 0;
    for (; *n; n++)
        if (!((*n >= 'a' && *n <= 'z') || (*n >= '0' && *n <= '9') || *n == '_')) return 0;
    return 1;
}

static struct user *by_name(const char *name) {
    for (int i = 0; i < MAX_USERS; i++)
        if (users[i].used && !strcmp(users[i].name, name)) return &users[i];
    return NULL;
}

int users_valid_password(const char *pw) {
    size_t l = strlen(pw);
    return l >= PW_MIN && l <= PW_MAX;
}

int users_count(void) {
    int n = 0;
    for (int i = 0; i < MAX_USERS; i++) n += users[i].used;
    return n;
}

int users_add(const char *name, const char *pw, int is_root) {
    if (!valid_user(name) || !users_valid_password(pw)) return -1;
    if (by_name(name)) return -2;
    for (int i = 0; i < MAX_USERS; i++) {
        if (users[i].used) continue;
        memset(&users[i], 0, sizeof(users[i]));
        strncpy(users[i].name, name, NAME_MAX_U - 1);
        users[i].uid = is_root ? 0 : next_uid++;
        random_bytes(users[i].salt, 16);
        derive(users[i].salt, pw, users[i].hash);
        users[i].used = 1;
        users_changes++;
        return (int)users[i].uid;
    }
    return -3;
}

/* Retourne 1 si le mot de passe est bon. Fait le meme travail pour un nom
 * inconnu, pour ne pas reveler quels comptes existent par le temps de reponse. */
int users_check(const char *name, const char *pw, uint32_t *uid) {
    static const uint8_t dummy_salt[16] = { 0 };
    struct user *u = by_name(name);
    uint8_t h[32];
    derive(u ? u->salt : dummy_salt, pw, h);
    if (!u || strlen(pw) > PW_MAX || !ct_equal(h, u->hash, 32)) return 0;
    *uid = u->uid;
    return 1;
}

int users_set_password(const char *name, const char *pw) {
    struct user *u = by_name(name);
    if (!u) return -1;
    if (!users_valid_password(pw)) return -2;
    random_bytes(u->salt, 16);
    derive(u->salt, pw, u->hash);
    users_changes++;
    return 0;
}

int users_remove(const char *name) {
    struct user *u = by_name(name);
    if (!u || u->uid == 0) return -1;
    fs_remove_owned_by(u->uid);
    memset(u, 0, sizeof(*u));
    users_changes++;
    return 0;
}

const char *users_name(uint32_t uid) {
    for (int i = 0; i < MAX_USERS; i++)
        if (users[i].used && users[i].uid == uid) return users[i].name;
    return "?";
}

int users_find_uid(const char *name, uint32_t *uid) {
    struct user *u = by_name(name);
    if (!u) return 0;
    *uid = u->uid;
    return 1;
}

int users_list(int index, const char **name, uint32_t *uid) {
    for (int i = 0; i < MAX_USERS; i++) {
        if (!users[i].used) continue;
        if (index-- == 0) { *name = users[i].name; *uid = users[i].uid; return 1; }
    }
    return 0;
}

/* --- copie sur disque : prochain uid, nombre, puis uid, nom, sel, empreinte --- */

#define REC_USER (4 + NAME_MAX_U + 16 + 32)

uint32_t users_export(uint8_t *out, uint32_t max) {
    uint32_t n = 0, at = 8;
    for (int i = 0; i < MAX_USERS; i++) {
        const struct user *u = &users[i];
        if (!u->used || at + REC_USER > max) continue;
        memcpy(out + at, &u->uid, 4);
        memcpy(out + at + 4, u->name, NAME_MAX_U);
        memcpy(out + at + 4 + NAME_MAX_U, u->salt, 16);
        memcpy(out + at + 20 + NAME_MAX_U, u->hash, 32);
        at += REC_USER;
        n++;
    }
    memcpy(out, &next_uid, 4);
    memcpy(out + 4, &n, 4);
    return at;
}

/* Verifie la liste, et la charge si apply. Il faut un seul root et des uid distincts. */
int users_import(const uint8_t *in, uint32_t len, int apply) {
    static struct user t[MAX_USERS];
    uint32_t next, n, roots = 0;
    if (len < 8) return 0;
    memcpy(&next, in, 4);
    memcpy(&n, in + 4, 4);
    if (n > MAX_USERS || len != 8 + n * REC_USER || next < 1000) return 0;

    wipe(t, sizeof(t));
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t *p = in + 8 + i * REC_USER;
        memcpy(&t[i].uid, p, 4);
        memcpy(t[i].name, p + 4, NAME_MAX_U);
        memcpy(t[i].salt, p + 4 + NAME_MAX_U, 16);
        memcpy(t[i].hash, p + 20 + NAME_MAX_U, 32);
        t[i].used = 1;
        if (t[i].name[NAME_MAX_U - 1] || !valid_user(t[i].name)) return 0;
        if (t[i].uid == 0) roots++;
        else if (t[i].uid < 1000 || t[i].uid >= next) return 0;
        if ((t[i].uid == 0) != !strcmp(t[i].name, "root")) return 0;
        for (uint32_t j = 0; j < i; j++)
            if (t[j].uid == t[i].uid || !strcmp(t[j].name, t[i].name)) return 0;
    }
    if (roots != 1) return 0;
    if (apply) {
        memcpy(users, t, sizeof(users));
        next_uid = next;
    }
    wipe(t, sizeof(t));
    return 1;
}

/* --- saisie --- */

/* Lit une ligne sans l'afficher (mots de passe). Retourne la longueur. */
int read_secret(char *out, int max) {
    int n = 0;
    for (;;) {
        int k = keyboard_getc();
        if (k == '\n') { kputc('\n'); out[n] = 0; return n; }
        if (k == '\b') {
            while (n > 0 && ((uint8_t)out[n - 1] & 0xC0) == 0x80) n--;
            if (n > 0) n--;
        } else if (k >= 32 && k != 127 && k < 0x110000) {
            char enc[4];
            uint32_t el = utf8_encode((uint32_t)k, enc);
            if (n + (int)el < max)
                for (uint32_t i = 0; i < el; i++) out[n++] = enc[i];
        }
    }
}

static int read_name(char *out, int max) {
    int n = 0;
    for (;;) {
        int k = keyboard_getc();
        if (k == '\n') { kputc('\n'); out[n] = 0; return n; }
        if (k == '\b') {
            if (n > 0) { n--; kputc('\b'); }
        } else if (k >= 32 && k < 127 && n < max - 1) {
            out[n++] = (char)k;
            kputc((char)k);
        }
    }
}

/* Demande un mot de passe deux fois. Retourne 0 si accepte. */
int ask_new_password(char *pw, int max) {
    char again[PW_MAX + 4];
    kputs("Nouveau mot de passe (6 caractères minimum) : ");
    read_secret(pw, max);
    if (!users_valid_password(pw)) {
        wipe(pw, (size_t)max);
        kputs("Mot de passe trop court ou trop long.\n");
        return -1;
    }
    kputs("Confirmez le mot de passe : ");
    read_secret(again, sizeof(again));
    int same = !strcmp(pw, again);
    wipe(again, sizeof(again));
    if (!same) {
        wipe(pw, (size_t)max);
        kputs("Les mots de passe ne correspondent pas.\n");
        return -1;
    }
    return 0;
}

/* Premier demarrage : aucun compte, on cree root puis un compte standard. */
static void first_boot(void) {
    char pw[PW_MAX + 4], name[NAME_MAX_U + 4];

    vga_set_color(14, 0);
    kputs("Première utilisation : création des comptes.\n");
    vga_reset_color();
    kputs("Compte administrateur (root).\n");
    while (ask_new_password(pw, sizeof(pw)))
        ;
    users_add("root", pw, 1);

    kputs("\nCompte utilisateur (laissez vide pour passer).\n");
    for (;;) {
        kputs("Nom du compte : ");
        if (!read_name(name, sizeof(name))) break;
        if (!valid_user(name)) {
            kputs("Nom invalide (a-z, 0-9, _ ; 15 caractères maximum).\n");
            continue;
        }
        if (ask_new_password(pw, sizeof(pw))) continue;
        if (users_add(name, pw, 0) >= 0) break;
        kputs("Impossible de créer ce compte.\n");
    }
    wipe(pw, sizeof(pw));
    kputc('\n');
}

/* Boucle de connexion. Retourne l'uid une fois authentifie. */
uint32_t users_login(void) {
    char name[NAME_MAX_U + 4], pw[PW_MAX + 4];
    int fails = 0;

    if (!users_count()) first_boot();

    for (;;) {
        kputs("lilos login : ");
        read_name(name, sizeof(name));
        kputs("Mot de passe : ");
        read_secret(pw, sizeof(pw));
        uint32_t uid;
        int ok = users_check(name, pw, &uid);
        wipe(pw, sizeof(pw));
        if (ok) {
            kputc('\n');
            return uid;
        }
        kputs("Identifiant ou mot de passe incorrect.\n");
        fails++;
        timer_sleep_ms(1000u * (uint32_t)(fails > 5 ? 5 : fails));   /* freine le force brut */
    }
}
