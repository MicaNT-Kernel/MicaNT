/**
 * @file unmod_msvcrt_c99.c
 * @brief Unmodified Retail Classic MSVCRT.dll C99 Utility (Milestone 78).
 *
 * Compiled with stock MinGW-w64 Clang targeting classic `msvcrt.dll` (`-U_UCRT -lmsvcrt-os`)
 * with ZERO MicaNT headers! Genuinely imports `msvcrt.dll` (`__getmainargs`, `__iob_func`,
 * `malloc`, `realloc`, `free`, `qsort`, `bsearch`, `strtol`, `strtod`, `snprintf`, `sscanf`,
 * `fopen`, `fwrite`, `fseek`, `ftell`, `fread`, `fclose`, `remove`, `fprintf`, `fflush`).
 *
 * Returns Exit Code 0x79 on 100% pass.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp_int(const void* a, const void* b) {
    int ia = *(const int*)a;
    int ib = *(const int*)b;
    return (ia > ib) - (ia < ib);
}

int main(void) {
    /* 1. Classic heap alloc/calloc/realloc/free + qsort + bsearch */
    int* arr = (int*)malloc(4 * sizeof(int));
    if (!arr) return 1;
    arr[0] = 78; arr[1] = 12; arr[2] = 256; arr[3] = 36;
    arr = (int*)realloc(arr, 6 * sizeof(int));
    if (!arr) return 2;
    arr[4] = 50; arr[5] = 7;

    qsort(arr, 6, sizeof(int), cmp_int);
    int key = 78;
    int* found = (int*)bsearch(&key, arr, 6, sizeof(int), cmp_int);
    int sort_ok = (arr[0] == 7 && arr[1] == 12 && arr[5] == 256 && found != NULL && *found == 78);
    free(arr);

    /* 2. strtol / strtod / snprintf / sscanf */
    char* endp = NULL;
    long parsed_hex = strtol("0x78", &endp, 16);
    double parsed_dbl = strtod("36.50", NULL);
    char fmt_buf[128];
    int nfmt = snprintf(fmt_buf, sizeof(fmt_buf), "M78=%ld;DLLS=%.2f;TAG=%s", parsed_hex, parsed_dbl, "MSVCRT");
    int scan_a = 0;
    char scan_tag[32] = {0};
    int nscan = sscanf("M78=120;TAG=CLASSIC", "M78=%d;TAG=%31s", &scan_a, scan_tag);
    int parse_ok = (parsed_hex == 120L && parsed_dbl > 36.49 && parsed_dbl < 36.51 &&
                    nfmt > 10 && nscan == 2 && scan_a == 120 && strcmp(scan_tag, "CLASSIC") == 0);

    /* 3. Live NTFS 3.1 stdio round-trip (fopen/fwrite/fseek/ftell/fread/fclose/remove) */
    const char* tmp_path = "C:\\m78_msvcrt_tmp.txt";
    const char* payload = "MicaNT-M78-Classic-MSVCRT-C99-OK!";
    size_t plen = strlen(payload);
    int io_ok = 0;
    FILE* wf = fopen(tmp_path, "wb");
    if (wf) {
        size_t wr = fwrite(payload, 1, plen, wf);
        fclose(wf);
        if (wr == plen) {
            FILE* rf = fopen(tmp_path, "rb");
            if (rf) {
                fseek(rf, 0, SEEK_END);
                long sz = ftell(rf);
                fseek(rf, 0, SEEK_SET);
                char rbuf[64] = {0};
                size_t rd = fread(rbuf, 1, sizeof(rbuf) - 1, rf);
                fclose(rf);
                if (sz == (long)plen && rd == plen && strcmp(rbuf, payload) == 0) {
                    io_ok = 1;
                }
            }
        }
        remove(tmp_path);
    }

    if (!sort_ok || !parse_ok || !io_ok) {
        fprintf(stdout, "M78_UNMOD_MSVCRT FAIL sort=%d parse=%d io=%d\n", sort_ok, parse_ok, io_ok);
        fflush(stdout);
        return 3;
    }

    fprintf(stdout, "M78_UNMOD_MSVCRT: sort=OK parse=%ld io=%u fmt=%s\n",
            parsed_hex, (unsigned)plen, fmt_buf);
    fflush(stdout);
    return 0x79;
}
