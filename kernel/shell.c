#include "lilos.h"

#define LINE_MAX 128
#define ARGV_MAX 16
#define HIST_MAX 16

static char history[HIST_MAX][LINE_MAX];

/* utilisateur courant ; su empile, deconnexion depile */
static uint32_t uid_stack[4];
static int uid_depth;
static int logout_req;
#define UID() (uid_stack[uid_depth])
static uint32_t hist_count;

extern char _end[];

/* --- saisie --- */

/* Une ligne est une chaine UTF-8 ; cl[] garde la taille en octets de chaque
 * caractere pour que Retour arriere efface un caractere entier. */
struct line {
    char    buf[LINE_MAX];
    uint8_t cl[LINE_MAX];
    int     len, nch;
};

static void line_clear(struct line *l) {
    while (l->nch > 0) {
        kputc('\b');
        l->nch--;
    }
    l->len = 0;
    l->buf[0] = 0;
}

static void line_set(struct line *l, const char *src) {
    line_clear(l);
    for (; *src && l->len < LINE_MAX - 1; src++) {
        l->buf[l->len++] = *src;
        if (((uint8_t)*src & 0xC0) != 0x80) {
            l->cl[l->nch++] = 1;
        } else if (l->nch) {
            l->cl[l->nch - 1]++;
        }
    }
    l->buf[l->len] = 0;
    kputs(l->buf);
}

static void line_add(struct line *l, uint32_t cp) {
    char enc[4];
    int n = (int)utf8_encode(cp, enc);
    if (l->len + n >= LINE_MAX) return;
    memcpy(l->buf + l->len, enc, (size_t)n);
    l->len += n;
    l->cl[l->nch++] = (uint8_t)n;
    l->buf[l->len] = 0;
    for (int i = 0; i < n; i++) kputc(enc[i]);
}

static void line_back(struct line *l) {
    if (!l->nch) return;
    l->len -= l->cl[--l->nch];
    l->buf[l->len] = 0;
    kputc('\b');
}

static void prompt(void) {
    vga_set_color(UID() == 0 ? 12 : 10, 0);
    kputs(users_name(UID()));
    vga_reset_color();
    if (fs_cwd()[0]) kprintf(" %s", fs_cwd());
    kputs(UID() == 0 ? "# " : "$ ");
}

static void readline(char *out) {
    struct line l = { .len = 0, .nch = 0 };
    uint32_t oldest = hist_count > HIST_MAX ? hist_count - HIST_MAX : 0;
    uint32_t pos = hist_count;
    l.buf[0] = 0;

    for (;;) {
        int k = keyboard_getc();

        if (k == '\n') {
            kputc('\n');
            memcpy(out, l.buf, (size_t)l.len + 1);
            return;
        } else if (k == '\b') {
            line_back(&l);
        } else if (k == KEY_UP) {
            if (pos > oldest) {
                pos--;
                line_set(&l, history[pos % HIST_MAX]);
            }
        } else if (k == KEY_DOWN) {
            if (pos < hist_count) {
                pos++;
                line_set(&l, pos == hist_count ? "" : history[pos % HIST_MAX]);
            }
        } else if (k == 12) {               /* Ctrl+L */
            vga_clear();
            prompt();
            kputs(l.buf);
        } else if (k >= 32 && k != 127 && k < 0x110000) {
            line_add(&l, (uint32_t)k);
        }
    }
}

/* --- commandes --- */

struct command {
    const char *name;
    const char *alias;      /* ancien nom anglais, toujours accepte */
    const char *help;
    void (*fn)(int argc, char **argv);
    int root;               /* reserve a root */
};

static const struct command commands[];

static void cmd_help(int argc, char **argv) {
    if (argc > 1) {
        for (const struct command *c = commands; c->name; c++) {
            if (!strcmp(c->name, argv[1]) || (c->alias && !strcmp(c->alias, argv[1]))) {
                kprintf("%s : %s\n", c->name, c->help);
                return;
            }
        }
        kprintf("pas d'aide pour %s\n", argv[1]);
        return;
    }
    int col = 0;
    for (const struct command *c = commands; c->name; c++) {
        int l = (int)strlen(c->name) + 2;
        if (col + l > 78) { kputc('\n'); col = 0; }
        kprintf("%s  ", c->name);
        col += l;
    }
    kputs("\n\naide <commande> pour le détail. Flèches : historique. Ctrl+L : efface.\n");
}

static void cmd_clear(int argc, char **argv) {
    (void)argc; (void)argv;
    vga_clear();
}

static void cmd_echo(int argc, char **argv) {
    for (int i = 1; i < argc; i++) {
        if (i > 1) kputc(' ');
        kputs(argv[i]);
    }
    kputc('\n');
}

static void cmd_version(int argc, char **argv) {
    (void)argc; (void)argv;
    kprintf("LilOS %s (x86, 32 bits)\n", LILOS_VERSION);
}

static void cmd_uptime(int argc, char **argv) {
    (void)argc; (void)argv;
    uint32_t s = timer_ticks() / TIMER_HZ;
    kprintf("%u h %u min %u s (%u ticks)\n", s / 3600, (s / 60) % 60, s % 60,
            timer_ticks());
}

static void cmd_date(int argc, char **argv) {
    (void)argc; (void)argv;
    struct rtc_time t;
    rtc_read(&t);
    kprintf("%04u-%02u-%02u %02u:%02u:%02u\n", t.year, t.month, t.day,
            t.hour, t.min, t.sec);
}

static void cmd_mem(int argc, char **argv) {
    (void)argc; (void)argv;
    struct heap_stats s;
    heap_stats(&s);
    kprintf("kernel : %p - %p (%u Ko)\n", (void *)0x10000, _end,
            ((uint32_t)_end - 0x10000) / 1024);
    kprintf("heap   : %u Ko utilisés, %u Ko libres, %u blocs\n",
            s.used / 1024, s.free / 1024, s.blocks);
    kprintf("paging : PAE, identité sur %u Mo, NX %s, W^X actif\n",
            RAM_MAP_END / (1024 * 1024), paging_nx_enabled() ? "actif" : "indisponible");
}

#define cpuid cpuid_leaf

static void cmd_cpuid(int argc, char **argv) {
    (void)argc; (void)argv;
    uint32_t r[4];
    char vendor[13];

    cpuid(0, r);
    memcpy(vendor, &r[1], 4);
    memcpy(vendor + 4, &r[3], 4);
    memcpy(vendor + 8, &r[2], 4);
    vendor[12] = 0;
    kprintf("fabricant : %s\n", vendor);

    cpuid(0x80000000, r);
    if (r[0] >= 0x80000004) {
        char brand[49];
        for (uint32_t i = 0; i < 3; i++) {
            cpuid(0x80000002 + i, r);
            memcpy(brand + i * 16, r, 16);
        }
        brand[48] = 0;
        const char *b = brand;
        while (*b == ' ') b++;
        kprintf("modèle    : %s\n", b);
    }
}

static void cmd_color(int argc, char **argv) {
    uint32_t fg, bg = 0;
    if (argc < 2 || parse_uint(argv[1], &fg) || fg > 15 ||
        (argc > 2 && (parse_uint(argv[2], &bg) || bg > 15))) {
        kputs("usage : couleur <texte 0-15> [fond 0-15]\n");
        return;
    }
    vga_set_default((uint8_t)fg, (uint8_t)bg);
}

static void cmd_sleep(int argc, char **argv) {
    uint32_t ms;
    if (argc < 2 || parse_uint(argv[1], &ms) || ms > 600000) {
        kputs("usage : pause <ms>\n");
        return;
    }
    timer_sleep_ms(ms);
}

static void cmd_hexdump(int argc, char **argv) {
    uint32_t addr, len = 64;
    if (argc < 2 || parse_uint(argv[1], &addr) ||
        (argc > 2 && parse_uint(argv[2], &len)) || len == 0 || len > 512) {
        kputs("usage : hexdump <adresse> [longueur <= 512]\n");
        return;
    }
    if (!paging_range_mapped(addr, len)) {
        kputs("adresse hors de la zone mappée\n");
        return;
    }
    const uint8_t *p = (const uint8_t *)addr;
    for (uint32_t i = 0; i < len; i += 16) {
        kprintf("%08x  ", addr + i);
        for (uint32_t j = 0; j < 16; j++) {
            if (i + j < len) kprintf("%02x ", p[i + j]);
            else kputs("   ");
        }
        kputc(' ');
        for (uint32_t j = 0; j < 16 && i + j < len; j++) {
            char c = (char)p[i + j];
            kputc(c >= 32 && c < 127 ? c : '.');
        }
        kputc('\n');
    }
}

static void cmd_memtest(int argc, char **argv) {
    (void)argc; (void)argv;
    void *p[32] = { NULL };
    int ok = 1;
    struct heap_stats before, s;
    heap_stats(&before);

    for (int i = 0; i < 32; i++) {
        p[i] = kmalloc(64 + i * 32);
        if (!p[i]) { ok = 0; break; }
        memset(p[i], i, 64 + i * 32);
    }
    for (int i = 0; ok && i < 32; i++) {
        uint8_t *b = p[i];
        for (int j = 0; j < 64 + i * 32; j++)
            if (b[j] != i) { ok = 0; break; }
    }
    if (kmalloc(0xFFFFFFFFu) || kmalloc(HEAP_END) || kmalloc(0)) ok = 0;
    for (int i = 0; i < 32; i += 2) kfree(p[i]);
    for (int i = 1; i < 32; i += 2) kfree(p[i]);

    heap_stats(&s);                                 /* le heap doit revenir a son etat initial */
    if (s.used != before.used || s.blocks != before.blocks) ok = 0;
    kprintf("memtest : %s\n", ok ? "OK" : "ÉCHEC");
}

static void cmd_history(int argc, char **argv) {
    (void)argc; (void)argv;
    uint32_t first = hist_count > HIST_MAX ? hist_count - HIST_MAX : 0;
    for (uint32_t i = first; i < hist_count; i++)
        kprintf("%3u  %s\n", i + 1, history[i % HIST_MAX]);
}

static void cmd_reboot(int argc, char **argv) {
    (void)argc; (void)argv;
    kputs("redémarrage...\n");
    __asm__ volatile ("cli");
    for (int i = 0; i < 100000 && (inb(0x64) & 2); i++)
        ;
    outb(0x64, 0xFE);
    for (;;) __asm__ volatile ("hlt");
}

static void cmd_halt(int argc, char **argv) {
    (void)argc; (void)argv;
    kputs("arrêt du système.\n");
    __asm__ volatile ("cli");
    outw(0x604, 0x2000);        /* QEMU */
    outw(0xB004, 0x2000);       /* Bochs, anciens QEMU */
    for (;;) __asm__ volatile ("hlt");
}

static void cmd_panic(int argc, char **argv) {
    (void)argc; (void)argv;
    panic("déclenché depuis le shell");
}

static void sync_disk(void) {
    int r = store_sync();
    if (r) kprintf("disque : %s, modifications non enregistrées\n", store_strerror(r));
}

static void cmd_disk(int argc, char **argv) {
    uint32_t n;
    if (argc == 1) {
        for (int d = 0; d < ATA_DISKS; d++) {
            const struct ata_disk *k = ata_get(d);
            if (k) kprintf("  %d  %-24s %u Ko%s\n", d + 1, k->model, k->sectors / 2,
                           d == store_disk() ? "  (utilisé par LilOS)" : "");
        }
        kputs(store_disk() >= 0 ? "comptes et fichiers conservés sur le disque\n"
                                : "comptes et fichiers en RAM, perdus à l'arrêt\n");
        return;
    }
    if (strcmp(argv[1], "preparer") || argc < 3 || parse_uint(argv[2], &n) || n < 1 || n > ATA_DISKS) {
        kputs("usage : disque [preparer <numéro> oui]\n");
        return;
    }
    if (UID() != 0) { kputs("permission refusée\n"); return; }
    int d = (int)n - 1, r = store_check(d);
    if (r) { kprintf("erreur : %s\n", store_strerror(r)); return; }
    if (argc < 4 || strcmp(argv[3], "oui")) {
        kprintf("Le disque %u (%s, %u Ko) est vierge et sera réservé à LilOS.\n", n, ata_get(d)->model, ata_get(d)->sectors / 2);
        kprintf("Pour confirmer : disque preparer %u oui\n", n);
        return;
    }
    r = store_format(d);
    if (r) kprintf("erreur : %s\n", store_strerror(r));
    else kputs("disque prêt : comptes et fichiers seront conservés\n");
}

static void fs_report(int r);

/* --- reseau --- */

static void print_ip(uint32_t ip) {
    kprintf("%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
}

static void cmd_net(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "dhcp")) {
        if (UID() != 0) { kputs("permission refusée\n"); return; }
        kputs("recherche d'un serveur DHCP...\n");
        uint32_t lease;
        int r = net_dhcp(&lease);
        if (r == -2) { kputs("aucune carte réseau\n"); return; }
        if (r) { kputs("DHCP : aucune configuration obtenue, réglages inchangés\n"); return; }
        kprintf("DHCP : bail de %u s\n", lease);
    } else if (argc > 1) {
        uint32_t ip, gw, dns, mask = IP4(255, 255, 255, 0);
        if (strcmp(argv[1], "config") || argc != 5 || parse_ip(argv[2], &ip) ||
            parse_ip(argv[3], &gw) || parse_ip(argv[4], &dns)) {
            kputs("usage : reseau [config <ip> <passerelle> <dns> | dhcp]\n");
            return;
        }
        if (UID() != 0) { kputs("permission refusée\n"); return; }
        net_ip = ip; net_gw = gw; net_dns = dns; net_mask = mask;
        net_arp_flush();
    }
    if (!nic_present()) {
        kputs("aucune carte réseau (RTL8139 attendue : qemu -nic user,model=rtl8139)\n");
        return;
    }
    kprintf("carte    : RTL8139, MAC %02x:%02x:%02x:%02x:%02x:%02x, %u trames perdues\n",
            net_mac[0], net_mac[1], net_mac[2], net_mac[3], net_mac[4], net_mac[5], nic_dropped());
    uint32_t st[8];
    nic_status(st);
    kprintf("réception : %u trames, %u remises à zéro ; CR=%02x CAPR=%u CBR=%u ISR=%04x IMR=%04x anneau=%u\n",
            st[0], st[1], st[5], st[3], st[4], st[6], st[7], st[2]);
    kputs("adresse  : "); print_ip(net_ip);
    kputs("\npasserelle : "); print_ip(net_gw);
    kputs("\nDNS      : "); print_ip(net_dns);
    kputc('\n');
}

static void cmd_arp(int argc, char **argv) {
    (void)argc; (void)argv;
    uint32_t ip;
    uint8_t m[6];
    int n = 0, r;
    for (int i = 0; (r = net_arp_entry(i, &ip, m)) >= 0; i++) {
        if (!r) continue;
        n++;
        kputs("  "); print_ip(ip);
        kprintf("  %02x:%02x:%02x:%02x:%02x:%02x\n", m[0], m[1], m[2], m[3], m[4], m[5]);
    }
    if (!n) kputs("cache ARP vide\n");
}

static int resolve_or_report(const char *name, uint32_t *ip) {
    int r = net_resolve(name, ip);
    if (r == -2) kputs("aucune carte réseau\n");
    else if (r == -3) kputs("nom d'hôte invalide\n");
    else if (r) kprintf("impossible de résoudre %s\n", name);
    return r;
}

static void cmd_dns(int argc, char **argv) {
    uint32_t ip;
    if (argc != 2) { kputs("usage : dns <nom>\n"); return; }
    if (resolve_or_report(argv[1], &ip)) return;
    kprintf("%s : ", argv[1]); print_ip(ip); kputc('\n');
}

static const char *tcp_strerror(int e) {
    return e == TCP_REFUSED ? "connexion refusée" : e == TCP_RESET ? "connexion coupée" :
           e == TCP_NOCARD ? "aucune carte réseau" : e == TCP_BUSY ? "connexion déjà en cours" : "délai dépassé";
}

/* Envoie une ligne et affiche la reponse, au plus 64 Ko et une minute. */
static void cmd_tcp(int argc, char **argv) {
    static uint8_t buf[1024];
    uint32_t ip, total = 0;
    int32_t port;
    if (argc < 3 || parse_int(argv[2], &port) || port < 1 || port > 65535) {
        kputs("usage : tcp <adresse ou nom> <port> [texte]\n");
        return;
    }
    if (resolve_or_report(argv[1], &ip)) return;
    int r = net_tcp_connect(ip, (uint16_t)port);
    if (r) { kprintf("tcp : %s\n", tcp_strerror(r)); return; }
    kputs("connecté à "); print_ip(ip); kprintf(" port %d\n", port);
    uint32_t len = 0;
    for (int i = 3; i < argc; i++) {
        uint32_t l = strlen(argv[i]);
        if (len + l + 2 > sizeof(buf)) break;
        memcpy(buf + len, argv[i], l);
        len += l;
        buf[len++] = ' ';
    }
    if (len) {
        buf[len - 1] = '\r';
        buf[len++] = '\n';
        r = net_tcp_send(buf, len);
    }
    uint32_t t0 = timer_ticks();
    while (!r && total < 65536 && timer_ticks() - t0 < 60 * TIMER_HZ) {
        int n = net_tcp_recv(buf, sizeof(buf), 3000);
        if (n <= 0) { r = n == TCP_TIMEOUT ? 0 : n; break; }
        kput_untrusted(buf, (uint32_t)n);
        total += (uint32_t)n;
    }
    net_tcp_close();
    if (r) kprintf("\ntcp : %s\n", tcp_strerror(r));
    kprintf("\n%u octet(s) reçu(s)\n", total);
}

static const char *http_strerror(int e) {
    switch (e) {
    case HTTP_EURL:    return "adresse invalide (http[s]://hôte[:port]/chemin)";
    case HTTP_EBAD:    return "réponse invalide";
    case HTTP_ETOOBIG: return "réponse trop longue";
    case HTTP_EREDIR:  return "redirection refusée";
    case HTTP_ECUT:    return "réponse incomplète";
    case HTTP_EDNS:    return "impossible de résoudre l'hôte";
    case TLS_EPROTO:   return "échange TLS invalide";
    case TLS_EALERT:   return "le serveur refuse la connexion chiffrée";
    case TLS_ECERT:    return "certificat refusé";
    case TLS_ENAME:    return "ce certificat est celui d'un autre serveur";
    case TLS_EDATE:    return "certificat périmé ou pas encore valable (vérifiez la date)";
    case TLS_EMAC:     return "données modifiées en route";
    case TLS_ECUT:     return "connexion chiffrée coupée";
    case TLS_ENOMEM:   return "mémoire insuffisante";
    case TLS_ERANDOM:  return "pas assez d'aléa pour une clé : tapez quelques touches puis réessayez";
    default:           return tcp_strerror(e);
    }
}

static void cmd_http(int argc, char **argv) {
    if (argc < 2 || argc > 3) { kputs("usage : http <adresse> [fichier]\n"); return; }
    uint32_t len, max = argc == 3 ? FS_FILE_MAX : 65536;
    int status;
    uint8_t *buf = kmalloc(max);
    if (!buf) { kputs("mémoire insuffisante\n"); return; }
    int r = http_get(argv[1], buf, max, &len, &status);
    if (r == HTTP_ESTATUS) kprintf("http : le serveur répond %d\n", status);
    else if (r) kprintf("http : %s\n", http_strerror(r));
    else if (argc == 3) {
        r = fs_write(argv[2], buf, len, 0, UID());
        if (r) fs_report(r);
        else kprintf("%u octet(s) dans %s\n", len, argv[2]);
    } else {
        kput_untrusted(buf, len);
        kprintf("\n%u octet(s) reçu(s)\n", len);
    }
    kfree(buf);
}

/* --- mise a jour --- */

static int fetch(const char *base, const char *file, uint8_t *buf, uint32_t max, uint32_t *len) {
    char url[256];
    int status;
    uint32_t n = strlen(base), m = strlen(file);
    if (n + m + 1 >= sizeof(url)) { kputs("adresse trop longue\n"); return 0; }
    memcpy(url, base, n);
    if (n && url[n - 1] != '/') url[n++] = '/';
    memcpy(url + n, file, m + 1);
    int r = http_get(url, buf, max, len, &status);
    if (r == HTTP_ESTATUS) kprintf("%s : le serveur répond %d\n", file, status);
    else if (r) kprintf("%s : %s\n", file, http_strerror(r));
    return !r;
}

#define OFFICIAL "https://github.com/abiyeenzo/lilos/releases/latest/download"

static void cmd_update(int argc, char **argv) {
    int slot, armed;
    if (argc > 2) { kputs("usage : miseajour [officielle | adresse du dossier]\n"); return; }
    int r = update_status(&slot, &armed);
    if (r < 0) { kprintf("miseajour : %s\n", update_strerror(r)); return; }
    if (argc == 1) {
        kprintf("version %s, emplacement %c%s\n", LILOS_VERSION, 'A' + slot, r ? ", à l'essai" : "");
        if (armed) kputs("une nouvelle version sera essayée au prochain démarrage\n");
        return;
    }

    const char *from = strcmp(argv[1], "officielle") ? argv[1] : OFFICIAL;
    char text[256];
    uint8_t sig[65];
    uint32_t len, slen;
    struct manifest m;
    if (!fetch(from, "lilos.maj", (uint8_t *)text, sizeof(text) - 1, &len) ||
        !fetch(from, "lilos.maj.sig", sig, sizeof(sig), &slen)) return;
    text[len] = 0;
    r = slen == 64 ? update_check(text, len, sig, &m) : UPDATE_ESIG;
    if (r) { kprintf("miseajour : %s\n", update_strerror(r)); return; }

    kprintf("version %s, %u Ko\n", m.version, m.size / 1024);
    uint8_t *image = kmalloc((m.size + 511) & ~511u);
    if (!image) { kputs("mémoire insuffisante\n"); return; }
    if (fetch(from, "lilos.kernel", image, m.size, &len)) {
        r = update_install(image, len, &m);
        if (r) kprintf("miseajour : %s\n", update_strerror(r));
        else kprintf("version %s installée, tapez redemarrer pour l'essayer\n", m.version);
    }
    kfree(image);
}

static void cmd_ping(int argc, char **argv) {
    uint32_t ip, rtt;
    if (argc != 2) { kputs("usage : ping <adresse ou nom>\n"); return; }
    if (resolve_or_report(argv[1], &ip)) return;
    int got = 0;
    for (int i = 0; i < 4; i++) {
        int r = net_ping(ip, 2000, &rtt);
        if (r == 0) {
            got++;
            kputs("réponse de "); print_ip(ip); kprintf(" : temps=%u ms\n", rtt);
        } else {
            kputs("délai dépassé pour "); print_ip(ip); kputc('\n');
        }
        if (i < 3) timer_sleep_ms(300);
    }
    kprintf("%d envoyé(s), %d reçu(s)\n", 4, got);
}

/* --- comptes et processus --- */

static void cmd_id(int argc, char **argv) {
    (void)argc; (void)argv;
    kprintf("uid=%u(%s)\n", UID(), users_name(UID()));
}

static void cmd_users(int argc, char **argv) {
    (void)argc; (void)argv;
    const char *name;
    uint32_t uid;
    for (int i = 0; users_list(i, &name, &uid); i++)
        kprintf("  %-16s uid %u\n", name, uid);
}

static int check_password(const char *name) {
    char pw[72];
    uint32_t uid;
    kputs("Mot de passe : ");
    read_secret(pw, sizeof(pw));
    int ok = users_check(name, pw, &uid);
    memset(pw, 0, sizeof(pw));
    if (!ok) timer_sleep_ms(1000);
    return ok;
}

/* Changement d'utilisateur : ni les commandes ni le dossier prive ne suivent. */
static void switch_user(void) {
    hist_count = 0;
    memset(history, 0, sizeof(history));
    if (fs_chdir(fs_cwd(), UID())) fs_chdir("/", UID());
}

static void cmd_su(int argc, char **argv) {
    const char *name = argc > 1 ? argv[1] : "root";
    uint32_t uid;
    if (!users_find_uid(name, &uid)) { kputs("utilisateur inconnu\n"); return; }
    if (uid_depth >= 3) { kputs("trop de su imbriqués\n"); return; }
    if (UID() != 0 && !check_password(name)) { kputs("su : mot de passe incorrect\n"); return; }
    uid_stack[++uid_depth] = uid;
    switch_user();
}

static void cmd_logout(int argc, char **argv) {
    (void)argc; (void)argv;
    if (uid_depth > 0) {
        user_kill_level(uid_depth--);
        switch_user();
    } else logout_req = 1;
}

static void cmd_passwd(int argc, char **argv) {
    const char *target = argc > 1 ? argv[1] : users_name(UID());
    uint32_t uid;
    char pw[72];
    if (!users_find_uid(target, &uid)) { kputs("utilisateur inconnu\n"); return; }
    if (UID() != 0 && uid != UID()) { kputs("permission refusée\n"); return; }
    if (UID() != 0) {                       /* le mot de passe actuel est exige */
        kputs("Mot de passe actuel : ");
        char cur[72];
        read_secret(cur, sizeof(cur));
        uint32_t u2;
        int ok = users_check(target, cur, &u2);
        memset(cur, 0, sizeof(cur));
        if (!ok) { timer_sleep_ms(1000); kputs("mot de passe incorrect\n"); return; }
    }
    if (ask_new_password(pw, sizeof(pw))) return;
    users_set_password(target, pw);
    memset(pw, 0, sizeof(pw));
    kputs("mot de passe modifié\n");
}

static void cmd_adduser(int argc, char **argv) {
    char pw[72];
    uint32_t existing;
    if (argc < 2) { kputs("usage : creeruser <nom>\n"); return; }
    if (users_find_uid(argv[1], &existing)) { kputs("ce compte existe déjà\n"); return; }
    if (ask_new_password(pw, sizeof(pw))) return;
    int r = users_add(argv[1], pw, 0);
    memset(pw, 0, sizeof(pw));
    if (r == -1) kputs("nom invalide (a-z, 0-9, _ ; 15 caractères maximum)\n");
    else if (r == -2) kputs("ce compte existe déjà\n");
    else if (r < 0) kputs("trop de comptes\n");
    else kprintf("compte %s créé (uid %d)\n", argv[1], r);
}

static void cmd_deluser(int argc, char **argv) {
    if (argc < 2) { kputs("usage : supprimeruser <nom>\n"); return; }
    uint32_t uid;
    for (int i = 0; users_find_uid(argv[1], &uid) && i <= uid_depth; i++)
        if (uid_stack[i] == uid && uid != 0) { kputs("suppression impossible (session ouverte)\n"); return; }
    if (users_find_uid(argv[1], &uid) && uid != 0) user_kill_uid(uid);
    if (users_remove(argv[1])) kputs("suppression impossible (compte inconnu ou root)\n");
    else kputs("compte supprimé avec ses fichiers\n");
}

static void cmd_chmod(int argc, char **argv) {
    if (argc < 3 || strlen(argv[2]) != 2 || argv[2][0] < '0' || argv[2][0] > '7' ||
        argv[2][1] < '0' || argv[2][1] > '7') {
        kputs("usage : droits <fichier> <PA>   (P propriétaire, A autres ; 4 lecture + 2 écriture)\n");
        return;
    }
    uint8_t mode = (uint8_t)(((argv[2][0] - '0') << 3) | (argv[2][1] - '0'));
    fs_report(fs_chmod(argv[1], mode, UID()));
}

static void cmd_chown(int argc, char **argv) {
    uint32_t uid;
    if (argc < 3) { kputs("usage : proprietaire <fichier> <utilisateur>\n"); return; }
    if (!users_find_uid(argv[2], &uid)) { kputs("utilisateur inconnu\n"); return; }
    fs_report(fs_chown(argv[1], uid, UID()));
}

static void cmd_programs(int argc, char **argv) {
    (void)argc; (void)argv;
    for (int i = 0; i < user_program_count(); i++)
        kprintf("%s  ", user_program_name(i));
    kputs("\n");
}

static void cmd_run(int argc, char **argv) {
    uint32_t pid;
    int bg = argc > 2 && !strcmp(argv[argc - 1], "&");
    if (bg) argc--;
    if (argc < 2) { kputs("usage : lancer <programme> [arguments] [&]\n"); return; }
    int st = user_run(argv[1], argc - 1, argv + 1, UID(), uid_depth, bg ? &pid : NULL);
    if (bg && !st) kprintf("[%u] %s\n", pid, argv[1]);
    else if (st == USER_NOSLOT) kputs("lancer : trop de processus (voir processus et tuer)\n");
    else if (st == -1) kprintf("lancer : programme inconnu ou invalide : %s\n", argv[1]);
    else if (st == USER_KILLED) kputs("\nprocessus interrompu (Ctrl+C)\n");
    else if (st != 0 && st != USER_FAULTED) kprintf("(code de sortie %d)\n", st);
}

static void cmd_ps(int argc, char **argv) {
    (void)argc; (void)argv;
    struct proc_info p;
    int n = 0;
    for (; user_list(n, &p); n++)
        kprintf("  %5u  %-10s %-16s %s\n", p.pid, users_name(p.uid), p.name, p.state);
    kprintf("%d processus\n", n);
}

static void cmd_kill(int argc, char **argv) {
    int32_t pid;
    if (argc < 2 || parse_int(argv[1], &pid) || pid < 1) { kputs("usage : tuer <numéro>\n"); return; }
    int r = user_kill((uint32_t)pid, UID());
    if (r) kputs(r == -2 ? "permission refusée\n" : "processus introuvable\n");
}

/* --- fichiers en RAM et calculatrice --- */

static int join_args(int argc, char **argv, int from, char *buf, size_t max) {
    size_t n = 0;
    for (int i = from; i < argc; i++) {
        size_t l = strlen(argv[i]);
        if (n + l + 2 > max) return -1;
        if (i > from) buf[n++] = ' ';
        memcpy(buf + n, argv[i], l);
        n += l;
    }
    return (int)n;
}

static void fs_report(int r) {
    if (r) kprintf("erreur : %s\n", fs_strerror(r));
}

static void do_write(int argc, char **argv, int append) {
    char buf[LINE_MAX + 2];
    if (argc < 2) {
        kprintf("usage : %s <fichier> [texte]\n", argv[0]);
        return;
    }
    int n = join_args(argc, argv, 2, buf, sizeof(buf) - 1);
    if (n < 0) {
        kputs("erreur : texte trop long\n");
        return;
    }
    if (n > 0) buf[n++] = '\n';
    fs_report(fs_write(argv[1], buf, (uint32_t)n, append, UID()));
}

static void cmd_write(int argc, char **argv) { do_write(argc, argv, 0); }
static void cmd_append(int argc, char **argv) { do_write(argc, argv, 1); }

static void cmd_cat(int argc, char **argv) {
    const uint8_t *d;
    uint32_t len;
    if (argc < 2) { kputs("usage : afficher <fichier>\n"); return; }
    int r = fs_read(argv[1], &d, &len, UID());
    if (r) { fs_report(r); return; }
    kput_untrusted(d, len);
    if (len && d[len - 1] != '\n') kputc('\n');
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Lit un blob de n octets dans un fichier : soit n octets bruts, soit 2n chiffres
 * hexadecimaux (les espaces et fins de ligne sont ignores). Retourne 0 si correct. */
static int read_blob(const char *name, uint8_t *out, uint32_t n) {
    const uint8_t *d;
    uint32_t len, nbytes = 0;
    int r = fs_read(name, &d, &len, UID());
    if (r) { fs_report(r); return -1; }
    if (len == n) { memcpy(out, d, n); return 0; }
    int pending = -1;                               /* premier chiffre d'un octet, en attente du second */
    for (uint32_t i = 0; i < len; i++) {
        if (d[i] == ' ' || d[i] == '\n' || d[i] == '\r' || d[i] == '\t') continue;
        int v = hex_nibble((char)d[i]);
        if (v < 0 || nbytes >= n) { nbytes = n + 1; break; }
        if (pending < 0) pending = v;
        else { out[nbytes++] = (uint8_t)(pending << 4 | v); pending = -1; }
    }
    if (nbytes == n && pending < 0) return 0;
    kprintf("%s : %u octets bruts ou %u chiffres hexadécimaux attendus\n", name, n, 2 * n);
    return -1;
}

static void cmd_verify(int argc, char **argv) {
    const uint8_t *d;
    uint32_t len;
    uint8_t sig[64], pk[32];
    if (argc < 3 || argc > 4) {
        kputs("usage : verifier <fichier> <fichier signature> [fichier clé publique]\n"
              "  signature : 64 octets bruts ou 128 chiffres hexa ; clé : 32 octets ou 64 chiffres hexa\n"
              "  sans clé, la clé de release du projet est utilisée\n");
        return;
    }
    int r = fs_read(argv[1], &d, &len, UID());
    if (r) { fs_report(r); return; }
    if (read_blob(argv[2], sig, 64)) return;
    if (argc == 4 && read_blob(argv[3], pk, 32)) return;
    uint32_t t0 = timer_ticks();
    int ok = argc == 4 ? ed25519_verify(sig, d, len, pk) : release_verify(d, len, sig);
    uint32_t ms = (uint32_t)(timer_ticks() - t0) * (1000 / TIMER_HZ);
    if (ok) kprintf("signature valide (%u ms), %s\n", ms, argc == 4 ? "clé fournie" : "clé de release");
    else kprintf("signature INVALIDE (%u ms)\n", ms);
}

static void mode_str(uint8_t m, char *out) {
    for (int i = 0; i < 2; i++) {
        uint8_t b = (m >> (3 - 3 * i)) & 7;
        out[3 * i] = b & 4 ? 'r' : '-';
        out[3 * i + 1] = b & 2 ? 'w' : '-';
        out[3 * i + 2] = '-';
    }
    out[6] = 0;
}

static void cmd_ls(int argc, char **argv) {
    struct fs_info f;
    uint32_t total = 0, count = 0;
    char ms[8], dir[FS_PATH_MAX];
    int r = fs_dir(argc > 1 ? argv[1] : ".", UID(), dir);
    if (r) { fs_report(r); return; }
    for (uint32_t i = 0; fs_list(i, &f); i++) {
        const char *name = fs_child(dir, f.name);
        if (!name) continue;
        mode_str(f.mode, ms);
        if (f.dir) {
            kprintf("  %s  %-10s %s/\n", ms, users_name(f.uid), name);
            continue;
        }
        kprintf("  %s  %-10s %-24s %5u octets\n", ms, users_name(f.uid), name, f.size);
        total += f.size;
        count++;
    }
    kprintf("%u fichier(s), %u octets (max %d fichiers)\n", count, total, FS_MAX_FILES);
}

static void cmd_rm(int argc, char **argv) {
    if (argc < 2) { kputs("usage : supprimer <fichier ou dossier vide>\n"); return; }
    fs_report(fs_remove(argv[1], UID()));
}

static void cmd_mkdir(int argc, char **argv) {
    if (argc < 2) { kputs("usage : dossier <nom>\n"); return; }
    fs_report(fs_mkdir(argv[1], UID()));
}

static void cmd_cd(int argc, char **argv) {
    fs_report(fs_chdir(argc > 1 ? argv[1] : "/", UID()));
}

static void cmd_pwd(int argc, char **argv) {
    (void)argc; (void)argv;
    kprintf("/%s\n", fs_cwd());
}

static void cmd_edit(int argc, char **argv) {
    if (argc < 2) { kputs("usage : editer <fichier>\n"); return; }
    editor_run(argv[1], UID());
}

static void cmd_cp(int argc, char **argv) {
    if (argc < 3) { kputs("usage : copier <source> <destination>\n"); return; }
    fs_report(fs_copy(argv[1], argv[2], UID()));
}

static void cmd_calc(int argc, char **argv) {
    int32_t a, b, r = 0;
    if (argc != 4 || parse_int(argv[1], &a) || parse_int(argv[3], &b) || argv[2][1]) {
        kputs("usage : calculer <a> <+ - * / %> <b>   (entiers 32 bits signés)\n");
        return;
    }
    int bad = 0;
    switch (argv[2][0]) {
    case '+': bad = __builtin_add_overflow(a, b, &r); break;
    case '-': bad = __builtin_sub_overflow(a, b, &r); break;
    case '*': bad = __builtin_mul_overflow(a, b, &r); break;
    case '/':
    case '%':
        if (b == 0) { kputs("erreur : division par zéro\n"); return; }
        if (a == INT32_MIN && b == -1) bad = 1;
        else r = argv[2][0] == '/' ? a / b : a % b;
        break;
    default:
        kputs("opérateur inconnu\n");
        return;
    }
    if (bad) kputs("erreur : débordement (résultat hors 32 bits)\n");
    else kprintf("%d\n", r);
}

#pragma GCC diagnostic ignored "-Winfinite-recursion"
static int recurse(int n) {
    volatile char pad[8192];   /* plus grand qu'une page : teste stack-clash */
    pad[0] = (char)n;
    return recurse(n + 1) + pad[0];
}

static void cmd_stacktest(int argc, char **argv) {
    (void)argc; (void)argv;
    kputs("débordement de pile volontaire...\n");
    kprintf("%d\n", recurse(0));
}

static void cmd_nulltest(int argc, char **argv) {
    (void)argc; (void)argv;
    kputs("lecture à l'adresse 0...\n");
    kprintf("%u\n", *(volatile uint32_t *)0);
}

extern char __rodata_start[];
static const char ro_probe[] = "lecture seule";
static uint8_t data_probe[16] = { 0xC3 };

static void run_code_at(void *addr) {
    *(volatile uint8_t *)addr = 0xC3;           /* ret */
    __asm__ volatile ("call *%0" : : "r"(addr) : "memory", "cc");
}

static void cmd_protect(int argc, char **argv) {
    const char *what = argc > 1 ? argv[1] : "";

    if (!strcmp(what, "text")) {
        kputs("écriture dans le code du kernel...\n");
        *(volatile uint8_t *)(void *)cmd_protect = 0x90;
    } else if (!strcmp(what, "rodata")) {
        kputs("écriture dans rodata...\n");
        *(volatile char *)ro_probe = 'X';
    } else if (!strcmp(what, "stack") || !strcmp(what, "heap") || !strcmp(what, "data")) {
        if (!paging_nx_enabled()) {
            kputs("NX indisponible sur ce processeur\n");
            return;
        }
        kprintf("exécution depuis %s...\n", what);
        if (!strcmp(what, "stack")) {
            uint8_t buf[16];
            run_code_at(buf);
        } else if (!strcmp(what, "heap")) {
            void *p = kmalloc(16);
            run_code_at(p);
        } else {
            run_code_at(data_probe);
        }
        kputs("exécution réussie (pas de protection NX)\n");
    } else if (!strcmp(what, "canari")) {
        volatile char buf[16];
        volatile int n = 32;
        kputs("débordement d'un tampon...\n");
        for (int i = 0; i < n; i++) ((volatile char *)buf)[i] = 'A';
    } else {
        kputs("usage : proteger <text|rodata|stack|heap|data|canari>\n");
    }
}

static const struct command commands[] = {
    { "aide", "help", "liste les commandes (aide <commande> pour le détail)", cmd_help, 0 },
    { "effacer", "clear", "efface l'écran (Ctrl+L)", cmd_clear, 0 },
    { "echo", NULL, "affiche ses arguments", cmd_echo, 0 },
    { "version", NULL, "version du système", cmd_version, 0 },
    { "temps", "uptime", "durée depuis le démarrage", cmd_uptime, 0 },
    { "date", NULL, "date et heure (horloge CMOS)", cmd_date, 0 },
    { "memoire", "mem", "mémoire du kernel, heap et paging", cmd_mem, 1 },
    { "cpuid", NULL, "fabricant et modèle du processeur", cmd_cpuid, 0 },
    { "couleur", "color", "couleurs du texte : couleur <texte> [fond]", cmd_color, 0 },
    { "pause", "sleep", "attend un délai : pause <ms>", cmd_sleep, 0 },
    { "hexdump", NULL, "affiche la mémoire : hexdump <adresse> [longueur]", cmd_hexdump, 1 },
    { "memtest", NULL, "teste l'allocateur mémoire", cmd_memtest, 0 },
    { "historique", "history", "dernières commandes", cmd_history, 0 },
    { "disque", "disk", "disques et données conservées : disque [preparer <numéro> oui]", cmd_disk, 0 },
    { "miseajour", "update", "met à jour le noyau : miseajour [officielle | adresse]", cmd_update, 1 },
    { "redemarrer", "reboot", "redémarre la machine", cmd_reboot, 1 },
    { "eteindre", "halt", "éteint (QEMU) ou arrête le processeur", cmd_halt, 1 },
    { "panic", NULL, "provoque un kernel panic", cmd_panic, 1 },
    { "proteger", "protect", "teste les protections : proteger <text|rodata|stack|heap|data|canari>", cmd_protect, 1 },
    { "ls", "lister", "liste les fichiers : ls [dossier]", cmd_ls, 0 },
    { "dossier", "mkdir", "crée un dossier : dossier <nom>", cmd_mkdir, 0 },
    { "aller", "cd", "change de dossier : aller [dossier]", cmd_cd, 0 },
    { "ou", "pwd", "affiche le dossier courant", cmd_pwd, 0 },
    { "editer", "edit", "éditeur de texte : editer <fichier>", cmd_edit, 0 },
    { "ecrire", "write", "écrit un fichier : ecrire <fichier> [texte]", cmd_write, 0 },
    { "ajouter", "append", "ajoute une ligne : ajouter <fichier> <texte>", cmd_append, 0 },
    { "afficher", "cat", "affiche un fichier", cmd_cat, 0 },
    { "verifier", "verify", "vérifie une signature Ed25519 : verifier <f> <fichier sig> [fichier clé]", cmd_verify, 0 },
    { "copier", "cp", "copie un fichier", cmd_cp, 0 },
    { "supprimer", "rm", "supprime un fichier ou un dossier vide", cmd_rm, 0 },
    { "calculer", "calc", "calcule : calculer <a> <+ - * / %> <b>", cmd_calc, 0 },
    { "nulltest", NULL, "lit l'adresse 0 (page fault attendu)", cmd_nulltest, 1 },
    { "stacktest", NULL, "déborde la pile (double fault attendu)", cmd_stacktest, 1 },
    { "id", NULL, "affiche l'utilisateur courant", cmd_id, 0 },
    { "utilisateurs", "users", "liste les comptes", cmd_users, 0 },
    { "su", NULL, "change d'utilisateur : su [nom]", cmd_su, 0 },
    { "deconnexion", "logout", "quitte la session (ou le dernier su)", cmd_logout, 0 },
    { "motdepasse", "passwd", "change un mot de passe : motdepasse [nom]", cmd_passwd, 0 },
    { "creeruser", "adduser", "crée un compte : creeruser <nom>", cmd_adduser, 1 },
    { "supprimeruser", "deluser", "supprime un compte : supprimeruser <nom>", cmd_deluser, 1 },
    { "droits", "chmod", "droits d'un fichier : droits <fichier> <PA>", cmd_chmod, 0 },
    { "proprietaire", "chown", "change le propriétaire : proprietaire <f> <nom>", cmd_chown, 1 },
    { "programmes", "programs", "liste les programmes utilisateur", cmd_programs, 0 },
    { "lancer", "run", "lance un programme en mode utilisateur : lancer <nom> [args] [&]", cmd_run, 0 },
    { "processus", "ps", "liste les processus", cmd_ps, 0 },
    { "tuer", "kill", "arrête un processus : tuer <numéro>", cmd_kill, 0 },
    { "reseau", "net", "état du réseau : reseau [config <ip> <passerelle> <dns> | dhcp]", cmd_net, 0 },
    { "ping", NULL, "ping <adresse ou nom>", cmd_ping, 0 },
    { "dns", "resoudre", "résout un nom : dns <nom>", cmd_dns, 0 },
    { "tcp", "connecter", "échange avec un serveur : tcp <nom> <port> [texte]", cmd_tcp, 0 },
    { "http", "telecharger", "télécharge en HTTP ou HTTPS : http <adresse> [fichier]", cmd_http, 0 },
    { "arp", NULL, "affiche le cache ARP", cmd_arp, 0 },
    { NULL, NULL, NULL, NULL, 0 }
};

static void execute(char *line) {
    char *argv[ARGV_MAX];
    int argc = 0;

    for (char *p = line; *p;) {
        while (*p == ' ') *p++ = 0;
        if (!*p) break;
        if (argc < ARGV_MAX) argv[argc++] = p;
        while (*p && *p != ' ') p++;
    }
    if (!argc) return;

    for (const struct command *c = commands; c->name; c++) {
        if (!strcmp(c->name, argv[0]) || (c->alias && !strcmp(c->alias, argv[0]))) {
            if (c->root && UID() != 0) {
                kputs("permission refusée\n");
                return;
            }
            c->fn(argc, argv);
            return;
        }
    }
    kprintf("commande inconnue : %s (essayez aide)\n", argv[0]);
}

void shell_run(uint32_t uid) {
    char line[LINE_MAX];

    uid_stack[0] = uid;
    uid_depth = 0;
    logout_req = 0;
    hist_count = 0;
    fs_chdir("/", uid);
    memset(history, 0, sizeof(history));

    int r = update_confirm();                       /* une session s'ouvre : cette version fonctionne */
    if (r > 0) kputs("mise à jour confirmée\n");
    else if (r < 0) kprintf("miseajour : %s\n", update_strerror(r));

    while (!logout_req) {
        user_reap();
        sync_disk();
        prompt();
        readline(line);
        if (!line[0]) continue;

        strncpy(history[hist_count % HIST_MAX], line, LINE_MAX - 1);
        hist_count++;
        execute(line);
    }
    user_kill_level(0);
    sync_disk();
    vga_set_default(7, 0);
    kputc('\n');
}
