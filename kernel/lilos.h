#ifndef LILOS_H
#define LILOS_H

#include <stdint.h>
#include <stddef.h>
#include <stdarg.h>

#define LILOS_VERSION "0.6.0"

#define TIMER_HZ     100
#define HEAP_START   0x100000u
#define HEAP_END     0x1000000u
#define RAM_MAP_END  0x2000000u      /* 32 Mo : 0-16 Mo noyau et heap, 16-32 Mo pages des processus */
#define FRAME_POOL_START 0x1000000u
#define STACK_TOP    0x90000u
#define STACK_GUARD  0x7F000u

/* --- ports --- */
static inline void outb(uint16_t port, uint8_t v) {
    __asm__ volatile ("outb %0, %1" : : "a"(v), "Nd"(port));
}
static inline uint8_t inb(uint16_t port) {
    uint8_t v;
    __asm__ volatile ("inb %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void outw(uint16_t port, uint16_t v) {
    __asm__ volatile ("outw %0, %1" : : "a"(v), "Nd"(port));
}
static inline void outl(uint16_t port, uint32_t v) {
    __asm__ volatile ("outl %0, %1" : : "a"(v), "Nd"(port));
}
static inline uint32_t inl(uint16_t port) {
    uint32_t v;
    __asm__ volatile ("inl %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline uint16_t inw(uint16_t port) {
    uint16_t v;
    __asm__ volatile ("inw %1, %0" : "=a"(v) : "Nd"(port));
    return v;
}
static inline void io_wait(void) { outb(0x80, 0); }

/* --- string.c --- */
size_t strlen(const char *s);
int    strcmp(const char *a, const char *b);
int    strncmp(const char *a, const char *b, size_t n);
char  *strncpy(char *dst, const char *src, size_t n);
void  *memset(void *dst, int c, size_t n);

/* Efface un secret : contrairement a memset, le compilateur ne peut pas le supprimer */
static inline void wipe(void *p, size_t n) {
    volatile uint8_t *b = p;
    while (n--) *b++ = 0;
}
void  *memcpy(void *dst, const void *src, size_t n);
void  *memmove(void *dst, const void *src, size_t n);
int    memcmp(const void *a, const void *b, size_t n);
int    parse_uint(const char *s, uint32_t *out);
int    parse_int(const char *s, int32_t *out);

/* --- serial.c --- */
void serial_init(void);
void serial_putc(char c);

/* --- vga.c --- */
void vga_init(void);
void vga_clear(void);
void vga_putc(char c);
void vga_set_color(uint8_t fg, uint8_t bg);
void vga_set_default(uint8_t fg, uint8_t bg);
void vga_reset_color(void);
void vga_put_at(int x, int y, uint32_t cp, uint8_t color);
void vga_cursor(int x, int y);

/* editor.c */
void editor_run(const char *name, uint32_t uid);

/* --- kprintf.c --- */
void kputc(char c);
void kputs(const char *s);
void kput_untrusted(const uint8_t *s, uint32_t len);
void kprintf(const char *fmt, ...);

/* --- interrupts.c --- */
struct regs {
    uint32_t gs, fs, es, ds;
    uint32_t edi, esi, ebp, esp, ebx, edx, ecx, eax;
    uint32_t int_no, err_code;
    uint32_t eip, cs, eflags;
    uint32_t useresp, ss;               /* valides seulement si cs & 3 */
};
typedef void (*isr_handler_t)(struct regs *);

void gdt_init(void);
void tss_set_cr3(uint32_t cr3);
void idt_init(void);
void irq_register(int irq, isr_handler_t h);
void isr_register(int vector, isr_handler_t h);
void panic(const char *msg);
const char *exc_name(uint32_t n);

/* --- timer.c --- */
void     timer_init(uint32_t hz);
uint32_t timer_ticks(void);
void     timer_sleep_ms(uint32_t ms);

/* --- keyboard.c --- */
/* keyboard_getc retourne un point de code Unicode (disposition AZERTY)
 * ou une des touches speciales ci-dessous. */
#define KEY_UP    0x200000
#define KEY_DOWN  0x200001
#define KEY_LEFT  0x200002
#define KEY_RIGHT 0x200003
#define KEY_HOME  0x200005
#define KEY_END   0x200006
#define KEY_PGUP  0x200007
#define KEY_PGDN  0x200008
#define KEY_DEL   0x200009
#define KEY_BREAK 0x200004          /* Ctrl+C pendant un processus */
void keyboard_init(void);
int  keyboard_getc(void);

static inline void cpuid_leaf(uint32_t leaf, uint32_t *r) {
    __asm__ volatile ("cpuid"
                      : "=a"(r[0]), "=b"(r[1]), "=c"(r[2]), "=d"(r[3])
                      : "a"(leaf), "c"(0));
}

/* --- paging.c --- */
void paging_init(void);
int  paging_pae_enabled(void);
int  paging_nx_enabled(void);
void *paging_map_io(uint32_t phys, uint32_t len);
int  paging_range_mapped(uint32_t addr, uint32_t len);
void paging_guard(void *page);
void user_init(void);

/* --- heap.c --- */
struct heap_stats { uint32_t used, free, blocks; };
void  heap_init(uint32_t start, uint32_t end);
void *kmalloc(size_t n);
void *kcalloc(size_t n);
void  kfree(void *p);
void  heap_stats(struct heap_stats *s);

/* --- rtc.c --- */
struct rtc_time { uint8_t sec, min, hour, day, month; uint16_t year; };
void rtc_read(struct rtc_time *t);

/* --- fs.c (systeme de fichiers en RAM) --- */
#define FS_MAX_FILES 32
#define FS_USER_FILES 12            /* par utilisateur */
#define FS_ROOT_FILES 8             /* places gardees pour root */
#define FS_NAME_MAX  24             /* un nom, zero final compris */
#define FS_PATH_MAX  64             /* chemin complet */
#define FS_FILE_MAX  4096
#define FS_OK      0
#define FS_ENAME  (-1)
#define FS_ENOENT (-2)
#define FS_EFULL  (-3)
#define FS_ETOOBIG (-4)
#define FS_ENOMEM (-5)
struct fs_info { const char *name; uint32_t size, uid; uint8_t mode, dir; };
#define FS_EPERM (-6)
#define FS_EISDIR (-7)
#define FS_ENOTDIR (-8)
#define FS_ENOTEMPTY (-9)
#define FS_EEXIST (-10)
#define FS_MODE_DEFAULT 064         /* proprietaire lecture+ecriture, autres lecture */
int  fs_write(const char *name, const void *data, uint32_t len, int append, uint32_t uid);
int  fs_read(const char *name, const uint8_t **data, uint32_t *len, uint32_t uid);
int  fs_remove(const char *name, uint32_t uid);
int  fs_mkdir(const char *name, uint32_t uid);
int  fs_dir(const char *name, uint32_t uid, char *out);
int  fs_chdir(const char *name, uint32_t uid);
const char *fs_cwd(void);
void fs_set_cwd(const char *path);
const char *fs_child(const char *dir, const char *path);
int  fs_copy(const char *src, const char *dst, uint32_t uid);
int  fs_chmod(const char *name, uint8_t mode, uint32_t uid);
int  fs_chown(const char *name, uint32_t new_uid, uint32_t uid);
int  fs_list(uint32_t index, struct fs_info *out);
void fs_remove_owned_by(uint32_t uid);
extern uint32_t fs_changes;         /* augmente a chaque modification */
uint32_t fs_export(uint8_t *out, uint32_t max);
int  fs_import(const uint8_t *in, uint32_t len);
const char *fs_strerror(int err);

/* --- user.c : processus en mode utilisateur --- */
#define USER_KILLED  (-2)
#define USER_FAULTED (-3)
#define USER_NOSLOT  (-4)
struct proc_info { uint32_t pid, uid; const char *name, *state; };
int      user_run(const char *prog, int argc, char **argv, uint32_t uid, int level, uint32_t *bg);
int      user_yield(void);
void     user_reap(void);
int      user_kill(uint32_t pid, uint32_t uid);
void     user_kill_level(int level);
void     user_kill_uid(uint32_t uid);
int      user_list(int i, struct proc_info *out);
void     tss_set_esp0(uint32_t esp);
int      user_program_count(void);
const char *user_program_name(int i);
void     syscall_dispatch(struct regs *r);
void     user_fault(struct regs *r);
void     user_abort(int status) __attribute__((noreturn));
int      user_kill_pending(void);
void     user_ctrlc(void);
int      user_running(void);
uint32_t paging_kernel_cr3(void);
uint32_t paging_space(const uint32_t tables[3], uint32_t win);
void     paging_user_map(const uint32_t tables[3], uint32_t win, uint32_t page, uint32_t phys, int write);
int      paging_user_ok(const uint32_t tables[3], uint32_t win, uint32_t page, int write);
uint32_t utf8_encode(uint32_t cp, char *out);

/* --- pci.c, nic.c et ses pilotes, net.c, net_app.c : reseau --- */
struct pci_dev { uint8_t bus, dev, fn; };
uint32_t pci_read32(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off);
void     pci_write32(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off, uint32_t v);
int      pci_find(uint16_t vendor, uint16_t device, struct pci_dev *out);

#define FRAME_MAX 1536
struct nic {
    const char *name;
    uint8_t  mac[6];
    int      (*send)(const uint8_t *frame, uint32_t len);   /* 60 a 1514 octets */
    int      (*recv)(uint8_t *frame);   /* longueur, 0 si rien n'attend, -1 pour une trame refusee */
    uint32_t received, dropped, resets;
};
extern struct nic rtl8139, e1000, pcnet;
int      rtl8139_probe(void);
int      e1000_probe(void);
int      pcnet_probe(void);
void    *nic_dma_alloc(uint32_t size);
const struct nic *nic_init(void);
const struct nic *nic_get(void);
int      nic_present(void);
int      nic_send(const uint8_t *frame, uint32_t len);
void     net_poll(void);

#define IP4(a, b, c, d) (((uint32_t)(a) << 24) | ((uint32_t)(b) << 16) | ((uint32_t)(c) << 8) | (uint32_t)(d))
extern uint8_t  net_mac[6];
extern uint32_t net_ip, net_mask, net_gw, net_dns;

typedef void (*udp_handler_t)(uint32_t src_ip, uint16_t src_port, const uint8_t *data, uint32_t len);
void     net_init(const uint8_t mac[6]);
void     net_rx(const uint8_t *frame, uint32_t len);
int      net_send_ip(uint32_t dst, uint8_t proto, const uint8_t *payload, uint32_t len);
int      net_send_udp(uint32_t dst, uint16_t sport, uint16_t dport, const uint8_t *data, uint32_t len);
void     net_arp_request(uint32_t ip);
void     net_arp_flush(void);
int      net_arp_lookup(uint32_t ip, uint8_t mac[6]);
int      net_arp_entry(int i, uint32_t *ip, uint8_t mac[6]);
int      udp_bind(uint16_t port, udp_handler_t h);
void     udp_unbind(uint16_t port);
int      net_icmp_echo(uint32_t dst, uint16_t id, uint16_t seq);
void     ping_expect(uint32_t dst, uint16_t id, uint16_t seq);
int      ping_received(void);
int      dns_build_query(const char *name, uint16_t id, uint8_t *out, uint32_t max);

#define DHCP_DISCOVER 1
#define DHCP_OFFER    2
#define DHCP_REQUEST  3
#define DHCP_ACK      5
#define DHCP_NAK      6
struct dhcp_lease { uint32_t ip, mask, gw, dns, server, lease; };
int      dhcp_build(uint8_t *out, uint32_t max, uint8_t type, uint32_t xid, uint32_t req_ip, uint32_t server);
int      dhcp_parse(const uint8_t *d, uint32_t n, uint32_t xid, uint8_t *type, struct dhcp_lease *l);
int      net_dhcp(uint32_t *lease_secs);
int      dns_parse_response(const uint8_t *d, uint32_t n, uint16_t id, uint32_t *ip);
int      net_ping(uint32_t ip, uint32_t timeout_ms, uint32_t *rtt_ms);
int      net_resolve(const char *name, uint32_t *ip);
int      parse_ip(const char *s, uint32_t *ip);

/* --- tcp.c : client TCP, une connexion --- */
#define TCP_TIMEOUT  (-1)               /* pas de reponse */
#define TCP_REFUSED  (-2)
#define TCP_RESET    (-3)               /* coupee par l'autre cote */
#define TCP_NOCARD   (-4)
#define TCP_BUSY     (-5)
int      tcp_open(uint32_t ip, uint16_t port);
int      tcp_status(void);              /* 0 en cours, 1 etablie, negatif : erreur */
uint32_t tcp_write(const uint8_t *data, uint32_t len);
uint32_t tcp_read(uint8_t *out, uint32_t max);
int      tcp_eof(void);
int      tcp_idle(void);                /* tout ce qui a ete envoye est acquitte */
void     tcp_shutdown(void);
void     tcp_abort(void);
void     tcp_tick(void);
void     tcp_rx(uint32_t src, const uint8_t *seg, uint32_t len);
/* operations bloquantes (net_app.c) */
int      net_tcp_connect(uint32_t ip, uint16_t port);
int      net_tcp_send(const void *data, uint32_t len);
int      net_tcp_recv(uint8_t *out, uint32_t max, uint32_t timeout_ms);
void     net_tcp_close(void);

/* --- http.c : client HTTP/1.0, HTTPS par tls.c --- */
#define HTTP_EURL    (-20)
#define HTTP_EBAD    (-21)              /* reponse malformee ou ambigue */
#define HTTP_ETOOBIG (-22)
#define HTTP_EREDIR  (-23)
#define HTTP_ESTATUS (-24)              /* autre etat que 200 */
#define HTTP_ECUT    (-25)              /* corps incomplet */
#define HTTP_EDNS    (-26)
struct http_url { char host[64]; uint16_t port; int tls; char path[2048]; };
struct http {
    int      status, redirect, in_body, has_len;
    uint32_t length, header, n, got, max;
    uint8_t *body;
    char     line[8192], location[2048];
};
int      http_parse_url(const char *s, struct http_url *u);
int      http_redirect(const char *to, struct http_url *u);
int      http_request(const struct http_url *u, char *out, uint32_t max);
void     http_begin(struct http *h, uint8_t *body, uint32_t max);
int      http_feed(struct http *h, const uint8_t *d, uint32_t n);
int      http_complete(const struct http *h);
int      http_finish(const struct http *h);
int      http_get(const char *url, uint8_t *buf, uint32_t max, uint32_t *len, int *status);

/* --- tls.c, x509.c : interfaces internes dans tls.h --- */
#define TLS_EPROTO (-40)                /* message invalide ou hors de l'ordre */
#define TLS_EALERT (-41)                /* refus du serveur */
#define TLS_ECERT  (-42)                /* certificat invalide ou autorite inconnue */
#define TLS_ENAME  (-43)                /* certificat d'un autre serveur */
#define TLS_EDATE  (-44)
#define TLS_EMAC   (-45)                /* donnees modifiees en route */
#define TLS_ECUT   (-46)
#define TLS_ENOMEM (-47)
#define TLS_ERANDOM (-48)               /* pas assez d'alea pour une cle */

/* --- sha512.c, ed25519.c --- */
struct sha512 { uint64_t h[8]; uint8_t buf[128]; uint32_t n; uint64_t total; };
void sha512_init(struct sha512 *s);
void sha512_update(struct sha512 *s, const void *data, uint32_t len);
void sha512_final(struct sha512 *s, uint8_t out[64]);
void sha512(const void *data, uint32_t len, uint8_t out[64]);
void sha384(const void *data, uint32_t len, uint8_t out[48]);
void x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
int  ed25519_verify(const uint8_t sig[64], const void *msg, uint32_t len, const uint8_t pk[32]);
int  release_verify(const void *img, uint32_t len, const uint8_t sig[64]);

/* --- update.c : noyau sur deux emplacements --- */
#define UPDATE_TRIAL     1              /* cette version est a l'essai */
#define UPDATE_REVERTED  2              /* l'essai precedent a echoue */
#define UPDATE_ENODISK   (-1)
#define UPDATE_ESIG      (-2)
#define UPDATE_EMANIFEST (-3)
#define UPDATE_EOLD      (-4)
#define UPDATE_EIMAGE    (-5)
#define UPDATE_ETRIAL    (-6)
#define UPDATE_EIO       (-7)
struct manifest { char version[12]; uint32_t number, size; uint8_t sum[32]; };
uint32_t version_number(const char *s);
int  manifest_parse(const char *p, uint32_t len, struct manifest *m);
int  update_init(const void *start, uint32_t len);
int  update_confirm(void);
int  update_check(const char *text, uint32_t len, const uint8_t sig[64], struct manifest *m);
int  update_install(uint8_t *image, uint32_t len, const struct manifest *m);
int  update_status(int *slot, int *armed);
const char *update_strerror(int r);
const uint8_t *release_pubkey_bytes(void);

/* --- sha256.c, users.c --- */
struct sha256 { uint32_t h[8], n; uint64_t total; uint8_t buf[64]; };
void     sha256_init(struct sha256 *s);
void     sha256_update(struct sha256 *s, const void *data, uint32_t len);
void     sha256_final(struct sha256 *s, uint8_t out[32]);
void     sha256(const void *data, uint32_t len, uint8_t out[32]);
void     random_bytes(uint8_t *out, int n);
void     random_stir(uint32_t v);
void     random_key(uint8_t sc);
int      random_ready(void);
int      users_valid_password(const char *pw);
int      users_count(void);
int      users_add(const char *name, const char *pw, int is_root);
int      users_check(const char *name, const char *pw, uint32_t *uid);
int      users_set_password(const char *name, const char *pw);
int      users_remove(const char *name);
const char *users_name(uint32_t uid);
int      users_find_uid(const char *name, uint32_t *uid);
int      users_list(int index, const char **name, uint32_t *uid);
int      read_secret(char *out, int max);
int      ask_new_password(char *pw, int max);
uint32_t users_login(void);
extern uint32_t users_changes;
uint32_t users_export(uint8_t *out, uint32_t max);
int      users_import(const uint8_t *in, uint32_t len, int apply);

/* --- ata.c, store.c : disque et donnees conservees --- */
#define ATA_DISKS 4
struct ata_disk { int present; uint32_t sectors; char model[41]; };
void     ata_init(void);
const struct ata_disk *ata_get(int d);
int      ata_read(int d, uint32_t lba, void *buf, uint32_t n);
int      ata_write(int d, uint32_t lba, const void *buf, uint32_t n);
int      ata_flush(int d);

#define STORE_MIN_SECTORS 2048
#define STORE_OK        0
#define STORE_ENONE     (-1)
#define STORE_EDAMAGED  (-2)
#define STORE_ENOMEM    (-3)
#define STORE_EIO       (-4)
#define STORE_ENOTBLANK (-5)
#define STORE_ESMALL    (-6)
#define STORE_EBUSY     (-7)
int      store_init(void);
int      store_disk(void);
int      store_sync(void);
int      store_check(int d);
int      store_format(int d);
const char *store_strerror(int r);

/* --- shell.c --- */
void shell_run(uint32_t uid);

#endif
