#include "lilos.h"

extern char _end[], __text_start[], __data_start[];

static void ok(const char *what) {
    vga_set_color(10, 0);
    kputs("[ ok ] ");
    vga_reset_color();
    kprintf("%s\n", what);
}

static int heap_selftest(void) {
    void *a = kmalloc(100);
    void *b = kmalloc(200);
    if (!a || !b) return 0;
    kfree(a);
    kfree(b);
    struct heap_stats s;
    heap_stats(&s);
    return s.used == 0 && s.blocks == 1;
}

/* Canari de pile (-fstack-protector-strong). L'octet nul arrete les
 * debordements de chaines. */
uint32_t __stack_chk_guard = 0x5AFE0000;

void __attribute__((noreturn)) __stack_chk_fail(void) {
    panic("débordement de tampon sur la pile");
    for (;;) ;
}

void kmain(void) {
    uint32_t guard;
    serial_init();
    vga_init();
    random_bytes((uint8_t *)&guard, sizeof(guard));
    __stack_chk_guard = guard & 0xFFFFFF00;

    vga_set_color(11, 0);
    kprintf("LilOS %s\n", LILOS_VERSION);
    vga_reset_color();
    kprintf("kernel de %u Ko chargé à 0x10000\n\n", ((uint32_t)_end - 0x10000) / 1024);

    gdt_init();
    ok("GDT");
    idt_init();
    ok("IDT et PIC (IRQ 32-47)");
    timer_init(TIMER_HZ);
    ok("timer PIT à 100 Hz");
    keyboard_init();
    ok("clavier PS/2 (AZERTY)");
    paging_init();
    user_init();
    ok(paging_nx_enabled() ? "paging PAE (32 Mo, W^X, NX, page 0 protégée)"
       : paging_pae_enabled() ? "paging PAE (32 Mo, sans NX, page 0 protégée)"
       : "paging 32 bits (32 Mo, sans PAE ni NX, page 0 protégée)");
    heap_init(HEAP_START, HEAP_END);
    if (!heap_selftest())
        panic("autotest du heap en échec");
    ok("heap (15 Mo)");

    const struct nic *nic = nic_init();
    if (nic) {
        char s[40] = "réseau ";
        strncpy(s + strlen(s), nic->name, sizeof(s) - strlen(s) - 1);
        ok(s);
    } else {
        kputs("[    ] pas de carte réseau reconnue\n");
    }

    ata_init();
    int r = store_init();
    if (r == STORE_OK)
        ok("disque LilOS : comptes et fichiers chargés");
    else if (r == STORE_ENONE)
        kputs("[    ] pas de disque LilOS : comptes et fichiers en RAM\n");
    else
        kprintf("[    ] %s\n", store_strerror(r));

    /* le fichier du noyau s'arrete ou commence .bss ; .data a deja change */
    r = update_init(__text_start, (uint32_t)(__data_start - __text_start));
    if (r == UPDATE_TRIAL)
        ok("nouvelle version à l'essai");
    else if (r == UPDATE_REVERTED)
        kputs("[    ] la mise à jour n'a pas démarré : retour à la version précédente\n");

    __asm__ volatile ("sti");
    kprintf("\nLilOS prêt. Tapez aide.\n\n");

    for (;;) {
        uint32_t uid = users_login();
        shell_run(uid);
    }
}
