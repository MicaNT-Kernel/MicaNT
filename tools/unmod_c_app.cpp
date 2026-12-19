/**
 * @file unmod_c_app.cpp
 * @brief 100% Unmodified Standard Windows x64 UCRT C Application (for LSW 180 E:\ Ext4 Execution).
 *
 * Compiled with standard `clang -O2 -Wl,-s` (ZERO MicaNT headers, ZERO -ffreestanding, ZERO -nostdlib).
 * Runs directly off writable AHCI Linux Ext4 (E:\) via MicaNT LSW 180 + API-Set Schema v6!
 */

#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void onCExit(void) {
    printf("[atexit] unmod_c_app cleanup OK\n");
    fflush(stdout);
}

static int cmpInt(const void* a, const void* b) {
    int va = *(const int*)a;
    int vb = *(const int*)b;
    return (va > vb) - (va < vb);
}

int main(int argc, char** argv) {
    atexit(onCExit);

    int hasFlag = 0;
    for (int i = 0; i < argc; ++i) {
        if (argv[i] && strcmp(argv[i], "--lsw180-ext4") == 0) hasFlag = 1;
    }

    const char* os = getenv("OS");
    int envOk = (os && strcmp(os, "MicaNT") == 0);

    int* vals = (int*)calloc(6, sizeof(int));
    if (!vals) return 1;
    vals[0] = 30; vals[1] = 10; vals[2] = 60; vals[3] = 20; vals[4] = 50; vals[5] = 40;
    qsort(vals, 6, sizeof(int), cmpInt);
    int sortOk = (vals[0] == 10 && vals[2] == 30 && vals[5] == 60);
    free(vals);

    printf("LSW180_UNMOD_C_EXT4_OK | argc=%d flag=%d OS=%s sort=%d\n",
           argc, hasFlag, os ? os : "?", sortOk);
    fflush(stdout);
    return (hasFlag && envOk && sortOk) ? 0x65 : 2;
}
