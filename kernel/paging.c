#include "lilos.h"

/* Identite sur 32 Mo avec des droits par page :
 *   code kernel          lecture + execution
 *   rodata               lecture seule, non executable
 *   donnees, pile, heap  lecture/ecriture, non executables
 *   page 0, garde pile   non mappees
 * CR0.WP est active : meme le kernel ne peut pas ecrire dans les pages en
 * lecture seule. Les pages du noyau ne sont jamais accessibles en ring 3
 * (pas de bit U/S) : seules les pages des processus le sont.
 *
 * Deux formats, choisis au demarrage : PAE (entrees de 64 bits), le seul qui
 * offre le bit NX, ou le format 32 bits d'origine quand le processeur n'a pas
 * PAE, ou que la machine virtuelle le cache (reglage par defaut de VirtualBox).
 * Sans NX, seule la partie ecriture des droits s'applique.
 *
 * Les tables se suivent en memoire : dans les deux formats, l'entree d'une page
 * est a l'indice de son numero. La derniere table sert aux registres des cartes. */

#define IO_BASE  RAM_MAP_END
#define IO_PAGES 512u
#define PT_COUNT (RAM_MAP_END / (2u * 1024 * 1024) + 1)

#define P_PRESENT 1u
#define P_RW      2u
#define P_USER    4u
#define P_NOCACHE 0x18u                 /* PWT + PCD */
#define P_NX      (1ull << 63)

extern char __text_start[], __text_end[], __rodata_start[], __rodata_end[];

static uint64_t pdpt[4] __attribute__((aligned(32)));
static uint32_t page_dir[1024] __attribute__((aligned(4096)));
static uint32_t page_tables[PT_COUNT][1024] __attribute__((aligned(4096)));
static uint32_t kernel_cr3, io_used;
static int pae_on, nx_on;

int paging_pae_enabled(void) { return pae_on; }
int paging_nx_enabled(void) { return nx_on; }
uint32_t paging_kernel_cr3(void) { return kernel_cr3; }

static void entry_set(uint32_t table, uint32_t i, uint32_t v, int exec) {
    if (pae_on) ((uint64_t *)table)[i] = v | (nx_on && !exec ? P_NX : 0);
    else ((uint32_t *)table)[i] = v;
}

static uint32_t entry_get(uint32_t table, uint32_t i) {
    return pae_on ? (uint32_t)((uint64_t *)table)[i] : ((uint32_t *)table)[i];
}

static int has_cpuid_feature(uint32_t leaf, int reg, int bit) {
    uint32_t r[4];
    cpuid_leaf(leaf & 0x80000000u, r);
    if (r[0] < leaf) return 0;
    cpuid_leaf(leaf, r);
    return (r[reg] >> bit) & 1;
}

void paging_init(void) {
    pae_on = has_cpuid_feature(1, 3, 6);
    nx_on = pae_on && has_cpuid_feature(0x80000001, 3, 20);

    uint32_t text_lo = (uint32_t)__text_start, text_hi = (uint32_t)__text_end;
    uint32_t ro_lo = (uint32_t)__rodata_start, ro_hi = (uint32_t)__rodata_end;

    for (uint32_t addr = 0; addr < RAM_MAP_END; addr += 4096) {
        int text = addr >= text_lo && addr < text_hi;
        int ro = addr >= ro_lo && addr < ro_hi;
        if (addr == 0 || addr == STACK_GUARD) continue;
        entry_set((uint32_t)page_tables, addr >> 12, addr | P_PRESENT | (text || ro ? 0 : P_RW), text);
    }
    uint32_t span = pae_on ? 512 : 1024;                         /* pages par table */
    for (uint32_t t = 0; t * span < (IO_BASE >> 12) + IO_PAGES; t++)
        entry_set((uint32_t)page_dir, t, (uint32_t)page_tables[t] | P_PRESENT | P_RW, 1);

    uint32_t cr4;
    __asm__ volatile ("mov %%cr4, %0" : "=r"(cr4));
    if (pae_on) {
        pdpt[0] = (uint32_t)page_dir | P_PRESENT;
        kernel_cr3 = (uint32_t)pdpt;
        __asm__ volatile ("mov %0, %%cr4" : : "r"(cr4 | 0x20));  /* PAE */
    } else {
        kernel_cr3 = (uint32_t)page_dir;
    }

    if (nx_on) {
        uint32_t lo, hi;
        __asm__ volatile ("rdmsr" : "=a"(lo), "=d"(hi) : "c"(0xC0000080));
        __asm__ volatile ("wrmsr" : : "a"(lo | (1u << 11)), "d"(hi), "c"(0xC0000080));
    }

    /* CR0.EM : x87 et MMX sont refuses. Leurs registres ne sont pas sauvegardes,
     * ils passeraient donc d'un processus au suivant. */
    __asm__ volatile (
        "mov %0, %%cr3\n"
        "mov %%cr0, %%eax\n"
        "or $0x80010004, %%eax\n"                               /* PG + WP + EM */
        "mov %%eax, %%cr0\n"
        : : "r"(kernel_cr3) : "eax", "memory");
    tss_set_cr3(kernel_cr3);

    /* SMEP : le noyau ne peut jamais executer une page utilisateur */
    uint32_t r[4];
    cpuid_leaf(0, r);
    if (r[0] >= 7) {
        cpuid_leaf(7, r);
        if (r[1] & (1u << 7)) {
            __asm__ volatile ("mov %%cr4, %0" : "=r"(cr4));
            __asm__ volatile ("mov %0, %%cr4" : : "r"(cr4 | (1u << 20)));
        }
    }
}

/* Retire une page du noyau : y toucher est une faute. */
void paging_guard(void *page) {
    entry_set((uint32_t)page_tables, (uint32_t)page >> 12, 0, 1);
    __asm__ volatile ("invlpg (%0)" : : "r"(page) : "memory");
}

/* Vrai si toutes les pages de [addr, addr+len) sont presentes. */
int paging_range_mapped(uint32_t addr, uint32_t len) {
    if (len == 0) return 1;
    uint32_t last = addr + len - 1;
    if (last < addr || last >= RAM_MAP_END) return 0;
    for (uint32_t pg = addr >> 12; pg <= last >> 12; pg++)
        if (!(entry_get((uint32_t)page_tables, pg) & P_PRESENT))
            return 0;
    return 1;
}

/* Rend accessibles au noyau les registres d'une carte PCI. A appeler avant le
 * premier processus. Retourne NULL si la place manque. */
void *paging_map_io(uint32_t phys, uint32_t len) {
    uint32_t n = (len + 4095) / 4096, first = io_used;
    if ((phys & 0xFFF) || n > IO_PAGES - io_used) return NULL;
    for (uint32_t i = 0; i < n; i++)
        entry_set((uint32_t)page_tables, (IO_BASE >> 12) + io_used++,
                  (phys + i * 4096) | P_PRESENT | P_RW | P_NOCACHE, 0);
    return (void *)(IO_BASE + first * 4096);
}

/* --- espace d'adressage d'un processus : une fenetre de 2 Mo alignee, entre 1 et
 * 2 Go, decrite par trois pages mises a zero (la deuxieme ne sert qu'en PAE) --- */

static uint32_t window_index(uint32_t win) {
    return pae_on ? 0 : (win >> 12) & 1023;
}

/* Retourne la valeur de CR3. */
uint32_t paging_space(const uint32_t tables[3], uint32_t win) {
    if (pae_on) {
        entry_set(tables[1], (win >> 21) & 511, tables[2] | P_PRESENT | P_RW | P_USER, 1);
        ((uint64_t *)tables[0])[0] = pdpt[0];
        ((uint64_t *)tables[0])[1] = tables[1] | P_PRESENT;
    } else {
        memcpy((void *)tables[0], page_dir, sizeof(page_dir));
        entry_set(tables[0], win >> 22, tables[2] | P_PRESENT | P_RW | P_USER, 1);
    }
    return tables[0];
}

void paging_user_map(const uint32_t tables[3], uint32_t win, uint32_t page, uint32_t phys, int write) {
    entry_set(tables[2], window_index(win) + page, phys | P_PRESENT | P_USER | (write ? P_RW : 0), !write);
}

int paging_user_ok(const uint32_t tables[3], uint32_t win, uint32_t page, int write) {
    uint32_t want = P_PRESENT | P_USER | (write ? P_RW : 0);
    return (entry_get(tables[2], window_index(win) + page) & want) == want;
}
