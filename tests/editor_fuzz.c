/* Editeur : scenario connu, puis touches au hasard sur des contenus quelconques. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "lilos.h"

#define FAIL(...) do { printf("ECHEC: " __VA_ARGS__); printf("\n"); exit(1); } while (0)
#define CTRL(c) ((c) & 0x1F)

void panic(const char *m) { printf("PANIC: %s\n", m); exit(2); }

static const int *script;
static int left_keys;
static int scr[25][80], curx, cury;

int keyboard_getc(void) {
    static const int k[] = { KEY_UP, KEY_DOWN, KEY_LEFT, KEY_RIGHT, KEY_HOME, KEY_END, KEY_PGUP, KEY_PGDN,
        KEY_DEL, '\b', '\n', '\t', 'a', 'z', 0xE9, 0x20AC, 27, 127, CTRL('s') };
    if (script) return *script++;
    if (left_keys-- <= 0) return CTRL('q');
    return k[rand() % (int)(sizeof k / sizeof *k)];
}
void vga_put_at(int x, int y, uint32_t cp, uint8_t c) {
    (void)c;
    if (x < 0 || x >= 80 || y < 0 || y >= 25) FAIL("hors ecran %d,%d", x, y);
    scr[y][x] = (int)cp;
}
void vga_cursor(int x, int y) {
    if (x < 0 || x >= 80 || y < 0 || y >= 24) FAIL("curseur %d,%d", x, y);
    curx = x; cury = y;
}
void vga_clear(void) {}
void kputs(const char *s) { (void)s; }
void kprintf(const char *f, ...) { (void)f; }
int store_sync(void) { return 0; }
const char *store_strerror(int r) { (void)r; return ""; }

static void expect(const int *keys, const char *before, const char *after) {
    const uint8_t *d; uint32_t len;
    if (fs_write("t", before, (uint32_t)strlen(before), 0, 0)) FAIL("ecriture");
    script = keys;
    editor_run("t", 0);
    script = NULL;
    if (fs_read("t", &d, &len, 0) || len != strlen(after) || memcmp(d, after, len))
        FAIL("obtenu \"%.*s\", attendu \"%s\"", (int)len, d, after);
}

int main(void) {
    size_t hsize = 4u << 20;
    void *mem = mmap(NULL, hsize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    heap_init((uint32_t)(uintptr_t)mem, (uint32_t)(uintptr_t)mem + hsize);
    srand(3);

    expect((int[]){ 'a', 0xE9, '\n', 'b', CTRL('s'), CTRL('q') }, "", "a\xC3\xA9\nb");
    expect((int[]){ KEY_END, '\b', 'e', CTRL('s'), CTRL('q') }, "caf\xC3\xA9\nx", "cafe\nx");
    expect((int[]){ KEY_RIGHT, KEY_RIGHT, KEY_DOWN, '-', CTRL('s'), CTRL('q') }, "abc\nd\nf", "abc\nd-\nf");
    expect((int[]){ KEY_END, KEY_DEL, CTRL('s'), CTRL('q') }, "a\nb", "ab");
    expect((int[]){ KEY_PGDN, KEY_END, '!', KEY_UP, KEY_HOME, '>', CTRL('s'), CTRL('q') }, "a\nb", ">a\nb!");
    expect((int[]){ '\b', KEY_UP, KEY_LEFT, 'x', CTRL('q'), CTRL('q') }, "abc", "abc");      /* abandon */
    expect((int[]){ 'x', CTRL('q'), KEY_END, 'y', CTRL('s'), CTRL('q') }, "abc", "xabcy");   /* Ctrl+Q annule */
    printf("scenarios: ok\n");

    for (int it = 0; it < 3000; it++) {
        static uint8_t d[FS_FILE_MAX];
        uint32_t len = (uint32_t)rand() % (rand() % 4 ? 300 : FS_FILE_MAX + 1);
        for (uint32_t i = 0; i < len; i++) d[i] = rand() % 6 ? (rand() % 3 ? 'a' : (uint8_t)rand()) : '\n';
        if (it % 5 == 0) memset(d, 'a', len);
        if (fs_write("t", d, len, 0, 0)) FAIL("ecriture");
        left_keys = rand() % 150;
        editor_run("t", 0);
    }
    fs_remove("t", 0);
    struct heap_stats s;
    heap_stats(&s);
    if (s.used) FAIL("fuite de %u octets", s.used);
    printf("touches au hasard: ok\n");
    return 0;
}
