#include "ulib.h"

/* metronome <mot> <n> : ecrit le mot n fois, cinq fois par seconde. */
int main(int argc, char **argv) {
    char line[66];
    int n = 0, l = 0;
    if (argc < 3) { puts_("usage : metronome <mot> <n>\n"); return 1; }
    for (const char *p = argv[2]; *p >= '0' && *p <= '9' && n < 1000; p++) n = n * 10 + *p - '0';
    for (; argv[1][l] && l < 64; l++) line[l] = argv[1][l];
    line[l++] = '\n';
    while (n-- > 0) {
        sys(SYS_WRITE, 1, (int)line, l, 0);              /* une ligne d'un seul coup */
        sys(SYS_SLEEP, 200, 0, 0, 0);
    }
    return 0;
}
