#include "lilos.h"

/* Processus en mode utilisateur (ring 3).
 *
 * Plusieurs processus et le shell se partagent le processeur. Un processus est
 * preempte au tick du timer, mais seulement en ring 3 : le noyau ne l'est jamais,
 * il ne cede la main qu'en attendant (clavier, sommeil). Chaque processus a sa
 * pile noyau et son propre espace d'adressage PAE :
 * le noyau (identite 0-32 Mo, jamais accessible en ring 3) et une fenetre
 * utilisateur de 2 Mo faite de pages tirees d'un pool. La fenetre est placee au
 * hasard entre 0x40000000 et 0x80000000, l'image et la pile au hasard dedans.
 *   code (lecture + execution), donnees et pile (ecriture, non executable) */

#define P_PRESENT 1ull
#define P_RW      2ull
#define P_USER    4ull
#define P_NX      (1ull << 63)

#define UHDR_MAGIC     0x474F5250u
#define IMAGE_MAX      (64u * 4096)
#define STACK_PAGES    16u
#define ARG_MAX        8
#define ARG_LEN        64
#define WIN_BASE       0x40000000u
#define WIN_PAGES      512u
#define WIN_SIZE       (WIN_PAGES * 4096)
#define R_386_RELATIVE 8u
#define MAX_FRAMES     (3 + 64 + STACK_PAGES)

struct uhdr { uint32_t magic, entry, text_end, data_end, bss_end, rel, rel_end; };

struct program { const char *name; const uint8_t *start, *end; };
extern const struct program programs[];
extern const int program_count;

extern void context_switch(uint32_t *save_esp, uint32_t next_esp);
extern void user_start(void);

/* --- pool de pages physiques (16-32 Mo) --- */

static uint8_t frame_map[(RAM_MAP_END - FRAME_POOL_START) / 4096 / 8];

static uint32_t frame_alloc(void) {
    for (uint32_t i = 0; i < sizeof(frame_map) * 8; i++) {
        if (!(frame_map[i / 8] & (1u << (i % 8)))) {
            frame_map[i / 8] |= (uint8_t)(1u << (i % 8));
            uint32_t phys = FRAME_POOL_START + i * 4096;
            memset((void *)phys, 0, 4096);       /* jamais de fuite entre processus */
            return phys;
        }
    }
    return 0;
}

static void frame_free(uint32_t phys) {
    uint32_t i = (phys - FRAME_POOL_START) / 4096;
    frame_map[i / 8] &= (uint8_t)~(1u << (i % 8));
}

/* --- processus et ordonnanceur --- */

#define MAX_PROCS   6
#define USER_PROCS  4                   /* au plus, hors root */
#define KSTACK      8192

static uint32_t irq_save(void) {
    uint32_t f;
    __asm__ volatile ("pushfl; popl %0; cli" : "=r"(f) : : "memory");
    return f;
}

static void irq_restore(uint32_t f) {
    if (f & 0x200) __asm__ volatile ("sti" : : : "memory");
}

struct proc {
    int      used, done, killed, status, level;
    uint32_t pid, uid, wake, cr3, kesp;
    char     name[16], cwd[FS_PATH_MAX];
    uint64_t *pt;
    uint32_t win;                       /* adresse de la fenetre */
    uint32_t frames[MAX_FRAMES];
    int      nframes;
};

static struct proc procs[MAX_PROCS];
/* Sous chaque pile, une page non mappee arrete un debordement */
static struct { uint8_t guard[4096], stack[KSTACK]; } kstacks[MAX_PROCS] __attribute__((aligned(4096)));
static struct proc *cur;                /* NULL : le shell */
static struct proc *fg;                 /* au premier plan : le shell attend sa fin */
static uint32_t shell_esp, next_pid = 1;

static uint32_t kstack_top(const struct proc *p) {
    return (uint32_t)kstacks[p - procs].stack + KSTACK;
}

void user_init(void) {
    for (int i = 0; i < MAX_PROCS; i++) paging_guard(kstacks[i].guard);
}

static int runnable(const struct proc *p) {
    if (!p) return !fg || fg->done;
    return p->used && !p->done && (p->killed || (int32_t)(timer_ticks() - p->wake) >= 0);
}

/* Cede la main au suivant qui peut tourner. Retourne 0 s'il n'y en a pas. */
int user_yield(void) {
    uint32_t f = irq_save();
    int from = cur ? (int)(cur - procs) + 1 : 0, found = 0;     /* 0 : le shell */
    struct proc *next = NULL;
    for (int i = 1; i <= MAX_PROCS && !found; i++) {
        int k = (from + i) % (MAX_PROCS + 1);
        next = k ? &procs[k - 1] : NULL;
        found = runnable(next);
    }
    if (found) {
        uint32_t *save = cur ? &cur->kesp : &shell_esp;
        cur = next;
        if (next) tss_set_esp0(kstack_top(next));
        __asm__ volatile ("mov %0, %%cr3" : : "r"(next ? next->cr3 : (uint32_t)paging_kernel_pdpt()) : "memory");
        context_switch(save, next ? next->kesp : shell_esp);
    }
    irq_restore(f);
    return found;
}

int user_running(void) { return fg && !fg->done; }
void user_ctrlc(void) { if (user_running()) fg->killed = 1; }
int user_kill_pending(void) { return cur && cur->killed; }

void user_abort(int status) {
    cur->status = status;
    cur->done = 1;
    for (;;)
        if (!user_yield()) __asm__ volatile ("sti; hlt");
}

static void proc_free(struct proc *p) {
    for (int i = 0; i < p->nframes; i++) frame_free(p->frames[i]);
    memset(p, 0, sizeof(*p));
}

/* Les fonctions suivantes sont appelees par le shell : aucun processus ne tourne,
 * tous sont arretes en ring 3 ou dans une attente, sans rien tenir du noyau. */

void user_reap(void) {
    for (struct proc *p = procs; p < procs + MAX_PROCS; p++) {
        if (!p->used || !p->done) continue;
        if (p->status == USER_FAULTED) kprintf("[%u] %s tué\n", p->pid, p->name);
        else kprintf("[%u] %s terminé (code %d)\n", p->pid, p->name, p->status);
        proc_free(p);
    }
}

int user_kill(uint32_t pid, uint32_t uid) {
    for (struct proc *p = procs; p < procs + MAX_PROCS; p++) {
        if (!p->used || p->pid != pid) continue;
        if (uid != 0 && p->uid != uid) return -2;
        proc_free(p);
        return 0;
    }
    return -1;
}

/* Fin d'une session (ou d'un su) : rien de ce qui y a ete lance ne survit. */
void user_kill_level(int level) {
    for (struct proc *p = procs; p < procs + MAX_PROCS; p++)
        if (p->used && p->level >= level) proc_free(p);
}

void user_kill_uid(uint32_t uid) {
    for (struct proc *p = procs; p < procs + MAX_PROCS; p++)
        if (p->used && p->uid == uid) proc_free(p);
}

int user_list(int i, struct proc_info *out) {
    for (struct proc *p = procs; p < procs + MAX_PROCS; p++) {
        if (!p->used || i-- > 0) continue;
        out->pid = p->pid;
        out->uid = p->uid;
        out->name = p->name;
        out->state = p->done ? "terminé" : runnable(p) ? "prêt" : "en attente";
        return 1;
    }
    return 0;
}

int user_program_count(void) { return program_count; }
const char *user_program_name(int i) { return programs[i].name; }

/* --- validation des pointeurs utilisateur --- */

static int uptr_ok(uint32_t addr, uint32_t len, int write) {
    if (!cur) return 0;
    if (len == 0) return 1;
    uint32_t last = addr + len - 1;
    if (addr < cur->win || last < addr || last >= cur->win + WIN_SIZE) return 0;
    for (uint32_t pg = (addr - cur->win) >> 12; pg <= (last - cur->win) >> 12; pg++) {
        uint64_t e = cur->pt[pg];
        if (!(e & P_PRESENT) || !(e & P_USER)) return 0;
        if (write && !(e & P_RW)) return 0;
    }
    return 1;
}

static int copy_user_string(uint32_t addr, char *out, uint32_t max) {
    for (uint32_t i = 0; i < max; i++) {
        if (!uptr_ok(addr + i, 1, 0)) return -1;
        out[i] = *(const char *)(addr + i);
        if (!out[i]) return 0;
    }
    return -1;                                   /* pas de NUL : refuse */
}

/* --- chargement --- */

static const struct program *find_program(const char *name) {
    for (int i = 0; i < program_count; i++)
        if (!strcmp(programs[i].name, name)) return &programs[i];
    return NULL;
}

static uint32_t take(uint32_t *list, int *n) {
    uint32_t f = frame_alloc();
    if (f) list[(*n)++] = f;
    return f;
}

/* Ajoute l'adresse de chargement aux mots designes par .rel.dyn. Les pages de
 * l'image suivent les trois tables dans q->frames. */
static int relocate(struct proc *q, const struct program *p, uint32_t load) {
    const struct uhdr *h = (const struct uhdr *)p->start;
    if (h->rel > h->rel_end || h->rel_end > h->text_end || (h->rel_end - h->rel) % 8) return -1;
    for (uint32_t r = h->rel; r < h->rel_end; r += 8) {
        uint32_t e[2], v = 0;
        memcpy(e, p->start + r, sizeof(e));
        if (e[1] != R_386_RELATIVE || e[0] < sizeof(*h) || e[0] > h->data_end - 4) return -1;
        uint8_t *at[4];
        for (uint32_t i = 0; i < 4; i++) {
            at[i] = (uint8_t *)(q->frames[3 + (e[0] + i) / 4096] + (e[0] + i) % 4096);
            v |= (uint32_t)*at[i] << (8 * i);
        }
        v += load;
        for (uint32_t i = 0; i < 4; i++) *at[i] = (uint8_t)(v >> (8 * i));
    }
    return 0;
}

/* Au premier plan, attend la fin et retourne le code de sortie. En arriere-plan,
 * retourne 0 et le numero du processus dans *bg. */
int user_run(const char *prog, int argc, char **argv, uint32_t uid, int level, uint32_t *bg) {
    const struct program *p = find_program(prog);
    if (!p) return -1;

    const struct uhdr *h = (const struct uhdr *)p->start;
    uint32_t size = (uint32_t)(p->end - p->start);
    if (size < sizeof(*h) || h->magic != UHDR_MAGIC || h->data_end > size ||
        h->text_end > h->data_end || h->bss_end < h->data_end || h->bss_end > IMAGE_MAX ||
        (h->text_end & 0xFFF) || h->entry < sizeof(*h) || h->entry >= h->text_end)
        return -1;
    if (argc > ARG_MAX) return -1;
    for (int i = 0; i < argc; i++)
        if (strlen(argv[i]) >= ARG_LEN) return -1;

    struct proc *q = NULL;
    int others = 0;
    for (struct proc *k = procs; k < procs + MAX_PROCS; k++) {
        if (!k->used) q = k;
        else others += k->uid != 0;
    }
    if (!q || (uid != 0 && others >= USER_PROCS)) return USER_NOSLOT;
    memset(q, 0, sizeof(*q));
    uint32_t pdpt = take(q->frames, &q->nframes);
    uint32_t pd = take(q->frames, &q->nframes);
    uint32_t pt = take(q->frames, &q->nframes);
    if (!pdpt || !pd || !pt) { proc_free(q); return -1; }

    uint64_t nx = paging_nx_on() ? P_NX : 0;
    uint64_t *ptab = (uint64_t *)pt;
    uint32_t npages = (h->bss_end + 4095) / 4096;
    uint32_t text_pages = h->text_end / 4096;
    uint32_t stack_top_frame = 0;

    /* image et pile dans un ordre et a des adresses tires au hasard, separees
     * par au moins une page absente */
    uint32_t rnd[5];
    random_bytes((uint8_t *)rnd, sizeof(rnd));
    uint32_t slack = WIN_PAGES - STACK_PAGES - npages - 1;
    uint32_t lo = rnd[0] % (slack + 1), hi = rnd[1] % (slack + 1);
    if (lo > hi) { uint32_t t = lo; lo = hi; hi = t; }
    int stack_first = rnd[2] & 1;
    uint32_t stack_page = stack_first ? lo : hi + npages + 1;
    uint32_t image_page = stack_first ? hi + STACK_PAGES + 1 : lo;
    uint32_t slot = rnd[3] % 512;
    q->win = WIN_BASE + slot * WIN_SIZE;
    uint32_t load = q->win + image_page * 4096;

    for (uint32_t i = 0; i < npages; i++) {
        uint32_t f = take(q->frames, &q->nframes);
        if (!f) { proc_free(q); return -1; }
        uint32_t off = i * 4096;
        if (off < h->data_end) {
            uint32_t n = h->data_end - off;
            memcpy((void *)f, p->start + off, n > 4096 ? 4096 : n);
        }
        ptab[image_page + i] = i < text_pages ? ((uint64_t)f | P_PRESENT | P_USER)
                                 : ((uint64_t)f | P_PRESENT | P_USER | P_RW | nx);
    }
    if (relocate(q, p, load) < 0) { proc_free(q); return -1; }
    for (uint32_t i = 0; i < STACK_PAGES; i++) {
        uint32_t f = take(q->frames, &q->nframes);
        if (!f) { proc_free(q); return -1; }
        ptab[stack_page + i] =
            (uint64_t)f | P_PRESENT | P_USER | P_RW | nx;
        stack_top_frame = f;
    }

    /* arguments : [argc][argv...][NULL] puis les chaines, au sommet de la pile */
    uint32_t base_virt = q->win + (stack_page + STACK_PAGES - 1) * 4096;
    uint32_t sp = base_virt + 4096 - (rnd[4] & 0x7F0);
    uint32_t ptrs[ARG_MAX];
    for (int i = argc - 1; i >= 0; i--) {
        uint32_t l = (uint32_t)strlen(argv[i]) + 1;
        sp -= l;
        memcpy((void *)(stack_top_frame + (sp - base_virt)), argv[i], l);
        ptrs[i] = sp;
    }
    sp &= ~3u;
    uint32_t words[ARG_MAX + 2], nw = 0;
    words[nw++] = (uint32_t)argc;
    for (int i = 0; i < argc; i++) words[nw++] = ptrs[i];
    words[nw++] = 0;
    sp -= nw * 4;
    sp &= ~15u;
    memcpy((void *)(stack_top_frame + (sp - base_virt)), words, nw * 4);

    ((uint64_t *)pd)[slot] = (uint64_t)pt | P_PRESENT | P_RW | P_USER;
    ((uint64_t *)pdpt)[0] = (uint64_t)paging_kernel_pd() | P_PRESENT;
    ((uint64_t *)pdpt)[1] = (uint64_t)pd | P_PRESENT;

    q->pt = ptab;
    q->cr3 = pdpt;
    q->pid = next_pid++;
    q->uid = uid;
    q->level = level;
    q->wake = timer_ticks();
    strncpy(q->name, prog, sizeof(q->name) - 1);
    strncpy(q->cwd, fs_cwd(), sizeof(q->cwd) - 1);

    /* pile noyau de depart : contexte pour context_switch, puis cadre iret */
    uint32_t frame[11] = { 2, 0, 0, 0, 0, (uint32_t)user_start,
                           load + h->entry, 0x1B, 0x202, sp, 0x23 };
    q->kesp = kstack_top(q) - sizeof(frame);
    memcpy((void *)q->kesp, frame, sizeof(frame));
    q->used = 1;

    if (bg) {
        *bg = q->pid;
        return 0;
    }
    fg = q;
    while (!q->done)
        if (!user_yield()) __asm__ volatile ("sti; hlt");
    fg = NULL;
    int status = q->status;
    proc_free(q);
    return status;
}

/* --- fautes et appels systeme --- */

void user_fault(struct regs *r) {
    uint32_t cr2 = 0;
    if (r->int_no == 14)
        __asm__ volatile ("mov %%cr2, %0" : "=r"(cr2));
    vga_set_color(12, 0);
    kprintf("\nprocessus %s (pid %u) tué : %s", cur->name, cur->pid, exc_name(r->int_no));
    if (r->int_no == 14) kprintf(" à l'adresse %08x", cr2);
    kprintf(" (eip=%08x)\n", r->eip);
    vga_reset_color();
    user_abort(USER_FAULTED);
}

static int32_t sys_read_line(uint32_t buf, uint32_t len) {
    if (len < 2 || len > 1024 || !uptr_ok(buf, len, 1)) return -1;
    char *out = (char *)buf;
    uint32_t n = 0;
    for (;;) {
        if (user_kill_pending()) user_abort(USER_KILLED);
        int k = keyboard_getc();
        if (k == '\n') { kputc('\n'); break; }
        if (k == '\b') {
            while (n > 0 && ((uint8_t)out[n - 1] & 0xC0) == 0x80) n--;   /* octets de suite */
            if (n > 0) { n--; kputc('\b'); }
            continue;
        }
        if (k < 32 || k == 127 || k >= 0x110000) continue;
        char enc[4];
        uint32_t el = utf8_encode((uint32_t)k, enc);
        if (n + el >= len) continue;
        for (uint32_t i = 0; i < el; i++) {
            out[n++] = enc[i];
            kputc(enc[i]);
        }
    }
    out[n] = 0;
    return (int32_t)n;
}

void syscall_dispatch(struct regs *r) {
    uint32_t a = r->ebx, b = r->ecx, c = r->edx, d = r->esi;
    int32_t ret = -1;
    char name[FS_PATH_MAX], keep[FS_PATH_MAX];

    if (!cur) { r->eax = (uint32_t)-1; return; }

    /* La porte d'interruption a coupe les interruptions. Sans elles le timer
     * n'avance plus et une attente (sleep) figerait la machine. */
    __asm__ volatile ("sti");

    /* chemins relatifs au dossier d'ou le processus a ete lance */
    strncpy(keep, fs_cwd(), sizeof(keep) - 1);
    keep[sizeof(keep) - 1] = 0;

    switch (r->eax) {
    case 0:                                              /* exit(code) */
        user_abort((int)(a & 0xFF));                     /* 0-255 : jamais un code interne negatif */
    case 1:                                              /* write(fd, buf, len) */
        if ((a == 1 || a == 2) && c <= 4096 && uptr_ok(b, c, 0)) {
            kput_untrusted((const uint8_t *)b, c);
            ret = (int32_t)c;
        }
        break;
    case 2:                                              /* read(0, buf, len) : une ligne */
        if (a == 0 && cur == fg) ret = sys_read_line(b, c);     /* le clavier est au premier plan */
        break;
    case 3: ret = (int32_t)cur->uid; break;               /* getuid */
    case 4: ret = (int32_t)cur->pid; break;               /* getpid */
    case 5: ret = (int32_t)timer_ticks(); break;         /* ticks */
    case 6: {                                            /* fread(nom, buf, len) */
        const uint8_t *data;
        uint32_t flen;
        if (copy_user_string(a, name, sizeof(name)) || !uptr_ok(b, c, 1)) break;
        fs_set_cwd(cur->cwd);
        int e = fs_read(name, &data, &flen, cur->uid);
        fs_set_cwd(keep);
        if (e) { ret = e; break; }
        if (flen > c) flen = c;
        memcpy((void *)b, data, flen);
        ret = (int32_t)flen;
        break;
    }
    case 7:                                              /* fwrite(nom, buf, len, ajout) */
        if (copy_user_string(a, name, sizeof(name)) || c > FS_FILE_MAX || !uptr_ok(b, c, 0)) break;
        fs_set_cwd(cur->cwd);
        ret = fs_write(name, (const void *)b, c, d != 0, cur->uid);
        fs_set_cwd(keep);
        if (ret == FS_OK) ret = (int32_t)c;
        break;
    case 8:                                              /* sleep(ms) */
        if (a > 10000) break;
        cur->wake = timer_ticks() + (a * TIMER_HZ + 999) / 1000;
        while ((int32_t)(timer_ticks() - cur->wake) < 0) {
            if (user_kill_pending()) user_abort(USER_KILLED);
            if (!user_yield()) __asm__ volatile ("sti; hlt");
        }
        ret = 0;
        break;
    case 9:                                              /* unlink(nom) */
        if (copy_user_string(a, name, sizeof(name))) break;
        fs_set_cwd(cur->cwd);
        ret = fs_remove(name, cur->uid);
        fs_set_cwd(keep);
        break;
    default:
        break;
    }
    r->eax = (uint32_t)ret;
}
