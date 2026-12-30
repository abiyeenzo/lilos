#include "lilos.h"

/* Editeur de texte plein ecran. Le texte est un tampon UTF-8 ; pos est toujours
 * au debut d'un caractere. L'ecran n'est pas copie sur le port serie. */

#define COLS  80
#define ROWS  24                        /* la derniere ligne sert d'etat */
#define TEXT_COLOR   0x07
#define STATUS_COLOR 0x70

#define CTRL(c) ((c) & 0x1F)

static uint8_t *text;
static uint32_t len, pos, top, left;    /* top : debut de la premiere ligne affichee */
static int dirty;

static int cont(uint32_t i) { return i < len && (text[i] & 0xC0) == 0x80; }

static uint32_t next(uint32_t i) {
    if (i < len) i++;
    while (cont(i)) i++;
    return i;
}

static uint32_t prev(uint32_t i) {
    if (i) i--;
    while (i && cont(i)) i--;
    return i;
}

static uint32_t line_start(uint32_t i) {
    while (i && text[i - 1] != '\n') i--;
    return i;
}

static uint32_t line_end(uint32_t i) {
    while (i < len && text[i] != '\n') i++;
    return i;
}

static uint32_t column(uint32_t i) {
    uint32_t c = 0;
    for (uint32_t k = line_start(i); k < i; k = next(k)) c++;
    return c;
}

/* Position de la colonne col dans la ligne qui commence en i. */
static uint32_t at_column(uint32_t i, uint32_t col) {
    while (col-- && i < len && text[i] != '\n') i = next(i);
    return i;
}

static uint32_t decode(uint32_t i) {
    uint32_t n = next(i) - i, c = text[i];
    if (c < 0x80) return c < 32 || c == 127 ? '.' : c;
    if (n == 2) return (c & 0x1F) << 6 | (text[i + 1] & 0x3F);
    if (n == 3) return (c & 0x0F) << 12 | (text[i + 1] & 0x3Fu) << 6 | (text[i + 2] & 0x3F);
    return '?';
}

static void move_lines(int n) {
    uint32_t col = column(pos), s = line_start(pos);
    for (; n < 0 && s; n++) s = line_start(s - 1);
    for (; n > 0 && line_end(s) < len; n--) s = line_end(s) + 1;
    pos = at_column(s, col);
}

static int insert(const char *s, uint32_t n) {
    if (len + n > FS_FILE_MAX) return 0;
    for (uint32_t i = len; i > pos; i--) text[i + n - 1] = text[i - 1];
    memcpy(text + pos, s, n);
    len += n;
    pos += n;
    dirty = 1;
    return 1;
}

static void erase(uint32_t from, uint32_t to) {
    if (from == to) return;
    for (uint32_t i = to; i < len; i++) text[from + i - to] = text[i];
    len -= to - from;
    pos = from;
    dirty = 1;
}

static void status(const char *s) {
    int x = 0;
    while (*s && x < COLS) {
        uint32_t c = (uint8_t)*s++;
        if (c >= 0xC0) c = (c & 0x1F) << 6 | ((uint8_t)*s++ & 0x3F);
        vga_put_at(x++, ROWS, c, STATUS_COLOR);
    }
    while (x < COLS) vga_put_at(x++, ROWS, ' ', STATUS_COLOR);
}

static void draw(void) {
    uint32_t col = column(pos), start = line_start(pos), row = 0;

    if (start < top) top = start;
    for (uint32_t i = top; i < start; i = line_end(i) + 1) row++;
    for (; row >= ROWS; row--) top = line_end(top) + 1;
    if (col < left) left = col;
    if (col >= left + COLS) left = col - COLS + 1;

    uint32_t i = top;
    int more = 1;
    for (int y = 0; y < ROWS; y++) {
        int x = 0;
        if (more) {
            for (uint32_t k = at_column(i, left); k < len && text[k] != '\n' && x < COLS; k = next(k))
                vga_put_at(x++, y, text[k] == '\t' ? ' ' : decode(k), TEXT_COLOR);
            i = line_end(i);
            more = i < len;
            i++;
        }
        while (x < COLS) vga_put_at(x++, y, ' ', TEXT_COLOR);
    }
    vga_cursor((int)(col - left), (int)row);
}

void editor_run(const char *name, uint32_t uid) {
    static const char help[] = "Ctrl+S enregistrer   Ctrl+Q quitter";
    const uint8_t *d;
    uint32_t n = 0;
    int r = fs_read(name, &d, &n, uid);
    if (r && r != FS_ENOENT) { kprintf("erreur : %s\n", fs_strerror(r)); return; }
    text = kmalloc(FS_FILE_MAX);
    if (!text) { kputs("mémoire insuffisante\n"); return; }
    if (n) memcpy(text, d, n);
    len = n;
    pos = top = left = 0;
    dirty = 0;
    kprintf("édition de %s (Ctrl+S enregistrer, Ctrl+Q quitter)\n", name);

    const char *msg = r ? "nouveau fichier   Ctrl+S enregistrer   Ctrl+Q quitter" : help;
    int quit = 0;
    for (;;) {
        draw();
        status(msg);
        msg = help;
        int k = keyboard_getc();
        if (k != CTRL('q')) quit = 0;

        if (k == CTRL('q')) {
            if (!dirty || quit) break;
            quit = 1;
            msg = "modifications non enregistrées : Ctrl+Q encore une fois pour les perdre";
        } else if (k == CTRL('s')) {
            r = fs_write(name, text, len, 0, uid);
            if (!r) dirty = 0;
            int e = r ? 0 : store_sync();
            msg = r ? fs_strerror(r) : e ? store_strerror(e) : "enregistré";
        } else if (k == KEY_LEFT) {
            pos = prev(pos);
        } else if (k == KEY_RIGHT) {
            pos = next(pos);
        } else if (k == KEY_UP || k == KEY_DOWN) {
            move_lines(k == KEY_UP ? -1 : 1);
        } else if (k == KEY_PGUP || k == KEY_PGDN) {
            move_lines(k == KEY_PGUP ? -ROWS : ROWS);
        } else if (k == KEY_HOME) {
            pos = line_start(pos);
        } else if (k == KEY_END) {
            pos = line_end(pos);
        } else if (k == KEY_DEL) {
            erase(pos, next(pos));
        } else if (k == '\b') {
            erase(prev(pos), pos);
        } else {
            char enc[4];
            uint32_t el = 0;
            if (k == '\n') { enc[0] = '\n'; el = 1; }
            else if (k == '\t') { memcpy(enc, "    ", 4); el = 4; }
            else if (k >= 32 && k != 127 && k < 0x110000) el = utf8_encode((uint32_t)k, enc);
            if (el && !insert(enc, el)) msg = "fichier plein (4096 octets max)";
        }
    }
    kfree(text);
    text = NULL;
    vga_clear();
    kputs("édition terminée\n");
}
