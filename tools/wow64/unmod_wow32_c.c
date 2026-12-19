/*
 * unmod_wow32_c.c
 * 100% Unmodified Retail 32-Bit x86 C Application (Milestone 65 / LSW 180 32-Bit).
 * Compiled with standard `i686-w64-mingw32-clang -O2` (zero MicaNT headers, zero syscalls!).
 * Exercises 32-bit pointer width, argc/argv, getenv("OS"), calloc/qsort/free, atexit, and stdout
 * directly from Linux Ext4 (E:\) under hardware CS=0x0023 WoW64 Compatibility Mode!
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int cmp_u32(const void* a, const void* b) {
    uint32_t x = *(const uint32_t*)a;
    uint32_t y = *(const uint32_t*)b;
    return (x > y) - (x < y);
}

static void on_wow32_exit(void) {
    printf("[UNMOD32-C] atexit() cleanly invoked in CS=0x23!\n");
    fflush(stdout);
}

int main(int argc, char** argv) {
    atexit(on_wow32_exit);

    if (sizeof(void*) != 4) {
        printf("[UNMOD32-C] FAIL: sizeof(void*)=%u != 4\n", (unsigned)sizeof(void*));
        return 1;
    }

    const char* os = getenv("OS");
    const char* arch = getenv("PROCESSOR_ARCHITECTURE");
    if (!os || strcmp(os, "MicaNT") != 0) {
        printf("[UNMOD32-C] FAIL: getenv(OS)=%s\n", os ? os : "(null)");
        return 2;
    }

    uint32_t* arr = (uint32_t*)calloc(16, sizeof(uint32_t));
    if (!arr) return 3;
    uint32_t seed[16] = { 99, 4, 65, 12, 180, 1, 42, 7, 32, 88, 19, 3, 55, 21, 10, 6 };
    memcpy(arr, seed, sizeof(seed));
    qsort(arr, 16, sizeof(uint32_t), cmp_u32);
    for (int i = 1; i < 16; ++i) {
        if (arr[i] < arr[i - 1]) {
            free(arr);
            return 4;
        }
    }
    uint32_t lo = arr[0], hi = arr[15];
    uintptr_t ptrVal = (uintptr_t)arr;
    free(arr);

    printf("[UNMOD32-C] LSW180_WOW64_32BIT_EXT4_OK ptrSize=%u heap=0x%08X OS=%s ARCH=%s argc=%d arg0=%s sorted=%u..%u\n",
           (unsigned)sizeof(void*), (unsigned)ptrVal, os, arch ? arch : "?",
           argc, (argc > 0 && argv[0]) ? argv[0] : "?", lo, hi);
    fflush(stdout);
    return 0x32;
}
