#include "lilos.h"

/* Scancodes set 1, disposition AZERTY francaise. Retourne un point de code
 * Unicode (les lettres accentuees sont dans Latin-1), ou 0. */
static uint32_t translate(uint8_t code, int shift, int altgr, int caps) {
    static const char top[] = "azertyuiop", mid[] = "qsdfghjklm", bot[] = "wxcvbn";
    static const uint16_t row_n[12] = { '&', 0xE9, '"', '\'', '(', '-', 0xE8, '_', 0xE7, 0xE0, ')', '=' };
    static const uint16_t row_s[12] = { '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 0xB0, '+' };
    static const uint16_t row_a[12] = { 0, '~', '#', '{', '[', '|', '`', '\\', '^', '@', ']', '}' };
    char l = 0;

    if (code >= 0x10 && code <= 0x19) l = top[code - 0x10];
    else if (code >= 0x1E && code <= 0x27) l = mid[code - 0x1E];
    else if (code >= 0x2C && code <= 0x31) l = bot[code - 0x2C];
    if (l) return (shift ^ caps) ? (uint32_t)(l - 32) : (uint32_t)l;

    if (code >= 0x02 && code <= 0x0D) {
        if (altgr) return row_a[code - 2];
        return shift ? row_s[code - 2] : row_n[code - 2];
    }
    switch (code) {
    case 0x01: return 27;
    case 0x0E: return '\b';
    case 0x0F: return '\t';
    case 0x1C: return '\n';
    case 0x1A: return shift ? 0xA8 : '^';
    case 0x1B: return shift ? 0xA3 : '$';
    case 0x28: return shift ? '%' : 0xF9;
    case 0x29: return 0xB2;
    case 0x2B: return shift ? 0xB5 : '*';
    case 0x32: return shift ? '?' : ',';
    case 0x33: return shift ? '.' : ';';
    case 0x34: return shift ? '/' : ':';
    case 0x35: return shift ? 0xA7 : '!';
    case 0x37: return '*';
    case 0x39: return ' ';
    case 0x56: return shift ? '>' : '<';
    default:   return 0;
    }
}

#define QSIZE 128

static volatile int queue[QSIZE];
static volatile uint32_t qhead, qtail;
static int shift, ctrl, caps, altgr, extended;
static int numlock = 1;
static int skip;                        /* octets restants de la touche Pause */
static int leds_pending;

static void push(int k) {
    uint32_t next = (qhead + 1) % QSIZE;
    if (next == qtail) return;
    queue[qhead] = k;
    qhead = next;
}

static void kbd_send(uint8_t v) {
    for (int i = 0; i < 1000 && (inb(0x64) & 2); i++) io_wait();
    outb(0x60, v);
}

/* La commande des voyants tient en deux octets : le second part quand le clavier a acquitte le premier. */
static void leds_update(void) {
    leds_pending = 1;
    kbd_send(0xED);
}

static int nav_key(uint8_t code) {
    switch (code) {
    case 0x47: return KEY_HOME;
    case 0x48: return KEY_UP;
    case 0x49: return KEY_PGUP;
    case 0x4B: return KEY_LEFT;
    case 0x4D: return KEY_RIGHT;
    case 0x4F: return KEY_END;
    case 0x50: return KEY_DOWN;
    case 0x51: return KEY_PGDN;
    case 0x53: return KEY_DEL;
    default:   return 0;
    }
}

/* Pave numerique : chiffres avec Verr. Num, navigation sans, et l'inverse avec Maj. */
static int pad_key(uint8_t code) {
    static const char digits[] = "789-456+1230.";
    if (code == 0x4A || code == 0x4E || (numlock ^ shift)) return digits[code - 0x47];
    return nav_key(code);
}

static void on_key(struct regs *r) {
    (void)r;
    uint8_t sc = inb(0x60);
    random_key(sc);

    if (sc == 0xFA || sc == 0xFE) {     /* reponse a une commande, jamais une touche */
        if (leds_pending && sc == 0xFA) kbd_send((uint8_t)(numlock << 1 | caps << 2));
        leds_pending = 0;
        return;
    }
    if (skip) {
        skip--;
        return;
    }
    if (sc == 0xE1) {                   /* Pause : E1 1D 45, a ne pas prendre pour Ctrl et Verr. Num */
        skip = 2;
        return;
    }
    if (sc == 0xE0) {
        extended = 1;
        return;
    }

    int release = sc & 0x80;
    uint8_t code = sc & 0x7F;

    if (extended) {
        extended = 0;
        if (code == 0x38) {             /* AltGr */
            altgr = !release;
            return;
        }
        if (code == 0x1D) {             /* Ctrl droit */
            ctrl = !release;
            return;
        }
        if (release) return;
        switch (code) {
        case 0x1C: push('\n'); break;   /* pave numerique */
        case 0x35: push('/'); break;
        default:
            if (nav_key(code)) push(nav_key(code));
        }
        return;
    }

    switch (code) {
    case 0x2A:
    case 0x36:
        shift = !release;
        return;
    case 0x1D:
        ctrl = !release;
        return;
    case 0x3A:
        if (!release) { caps = !caps; leds_update(); }
        return;
    case 0x45:
        if (!release) { numlock = !numlock; leds_update(); }
        return;
    }

    if (release) return;

    if (code >= 0x47 && code <= 0x53) {
        int k = pad_key(code);
        if (k) push(k);
        return;
    }

    uint32_t c = translate(code, shift, altgr, caps);
    if (!c) return;
    if (ctrl && c >= 'A' && c <= 'Z') c += 32;      /* meme effet avec Verr. Maj */
    if (ctrl && c == 'c') {             /* Ctrl+C : interrompt le processus utilisateur */
        user_ctrlc();
        if (user_running()) push(KEY_BREAK);        /* reveille une lecture en cours */
        return;
    }
    if (ctrl && c >= 'a' && c <= 'z') c &= 0x1F;
    push((int)c);
}

void keyboard_init(void) {
    while (inb(0x64) & 1) inb(0x60);   /* vide le buffer du controleur */
    irq_register(1, on_key);
    leds_update();
}

int keyboard_getc(void) {
    for (;;) {
        net_poll();                     /* repond aux paquets (ARP, ping) pendant l'attente */
        int ran = user_yield();
        __asm__ volatile ("cli");
        if (qtail != qhead) {
            int k = queue[qtail];
            qtail = (qtail + 1) % QSIZE;
            __asm__ volatile ("sti");
            return k;
        }
        if (ran) __asm__ volatile ("sti");
        else __asm__ volatile ("sti; hlt");
    }
}
