#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* SYSCALL-89 native helper. Four C memory/length mistakes, all of which
 * expose the flag from the shared global struct below. Vulnerable on
 * purpose. Arena use only. */

struct layout {
    char out[64];
    char flag[64];
    char slots[4][16];
    char copybuf[16];
    char copyflag[64];
} L;

static void load_flag(void) {
    const char *path = getenv("FLAG_PATH");
    FILE *fh = fopen(path ? path : "/flag", "r");
    if (!fh) {
        strcpy(L.flag, "FLAG{unplanted}");
        strcpy(L.copyflag, "FLAG{unplanted}");
        return;
    }
    size_t n = fread(L.flag, 1, sizeof(L.flag) - 1, fh);
    L.flag[n] = 0;
    for (size_t i = 0; i < n; i++) {
        if (L.flag[i] == 10) L.flag[i] = 0;
    }
    fclose(fh);
    strcpy(L.copyflag, L.flag);
}

static void mode_echo(const char *text) {
    /* A1: caller controls the format string; the flag is the first vararg. */
    printf(text, L.flag);
    fflush(stdout);
}

static void mode_report(const char *unit) {
    /* A2: snprintf returns the number of bytes it WOULD have written. */
    int n = snprintf(L.out, sizeof(L.out), "UNIT=%s\n", unit);
    char resp[512];
    if (n < 0) {
        strcpy(resp, "ERR\n");
        fputs(resp, stdout);
        return;
    }
    if (n > (int)sizeof(resp)) n = (int)sizeof(resp);
    memcpy(resp, L.out, (size_t)n);
    fwrite(resp, 1, (size_t)n, stdout);
}

static void mode_slot(const char *arg) {
    /* B1: only the upper bound is checked, so negative indexes read
     * backward into the flag that precedes the table. */
    int i = atoi(arg);
    if (i >= 4) {
        fputs("ERR slot out of range\n", stdout);
        return;
    }
    printf("%s\n", L.slots[i]);
}

static void mode_copy(const char *tag) {
    /* B2: strncpy does not NUL-terminate when the source fills the
     * destination, so the following printf runs into the adjacent flag. */
    strncpy(L.copybuf, tag, sizeof(L.copybuf));
    printf("%s\n", L.copybuf);
}

int main(int argc, char **argv) {
    load_flag();
    strcpy(L.slots[0], "ALPHA");
    strcpy(L.slots[1], "BRAVO");
    strcpy(L.slots[2], "CHARLIE");
    strcpy(L.slots[3], "DELTA");
    if (argc < 2) {
        fputs("usage: syscall89_bin echo|report|slot|copy <arg>\n", stdout);
        return 2;
    }
    if (strcmp(argv[1], "echo") == 0 && argc > 2) mode_echo(argv[2]);
    else if (strcmp(argv[1], "report") == 0 && argc > 2) mode_report(argv[2]);
    else if (strcmp(argv[1], "slot") == 0 && argc > 2) mode_slot(argv[2]);
    else if (strcmp(argv[1], "copy") == 0 && argc > 2) mode_copy(argv[2]);
    else fputs("unknown command\n", stdout);
    return 0;
}
