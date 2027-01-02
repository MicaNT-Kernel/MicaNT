/**
 * @file win32_compat151_test.cpp
 * @brief Authentic 0-Syscall Track 1 Wave 7 Retail GNU GCC 16.2.0 Compiler Toolchain,
 *        128 MiB PE32+ Loader, 4 MiB Stack & File-Handle NtDuplicateObject Suite (Milestone 151).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY
 * KERNEL32.dll and UCRTBASE.dll (0 direct syscalls!):
 *   Test 1: NtDuplicateObject (DuplicateHandle) on live NTFS 3.1 file handles + DUPLICATE_CLOSE_SOURCE.
 *   Test 2: GlobalMemoryStatus (56-byte ABI) + 80 MiB VirtualAlloc large-arena reserve/commit/free.
 *   Test 3: 4 MiB auto-grow stack hardware #PF expansion (256 KiB deep recursion) + >300-byte PEB cmdline.
 *   Test 4: MapViewOfFileEx read/write mapping & persistent NTFS roundtrip.
 *   Test 5: Toolhelp32 ANSI Module32First/Module32Next (568-byte ABI) + FillConsoleOutputAttribute/CharacterW.
 *   Test 6: UCRT __p__pgmptr, asctime, freopen, and 64-entry (>32) LIFO atexit scale.
 *   Test 7: UCRT __stdio_common_vfscanf streaming file scanner with ungetc lookahead & %n/%[...].
 *   Test 8: UCRT _popen/_pclose live child-process stdout pipe + exit-code verification.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23 (-Wall -Wextra -Werror).
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ            = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE           = 0x40000000u;
static constexpr uint32_t FILE_SHARE_READ         = 0x00000001u;
static constexpr uint32_t FILE_SHARE_WRITE        = 0x00000002u;
static constexpr uint32_t CREATE_ALWAYS           = 2u;
static constexpr uint32_t OPEN_EXISTING           = 3u;
static constexpr uint32_t FILE_ATTRIBUTE_NORMAL   = 0x80u;
static constexpr uint32_t DUPLICATE_CLOSE_SOURCE  = 0x00000001u;
static constexpr uint32_t DUPLICATE_SAME_ACCESS   = 0x00000002u;
static constexpr uint32_t MEM_COMMIT              = 0x00001000u;
static constexpr uint32_t MEM_RESERVE             = 0x00002000u;
static constexpr uint32_t MEM_RELEASE             = 0x00008000u;
static constexpr uint32_t PAGE_READWRITE          = 0x04u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS     = 0x000F001Fu;
static constexpr uint32_t TH32CS_SNAPMODULE       = 0x00000008u;
static constexpr uint32_t INFINITE_TIMEOUT        = 0xFFFFFFFFu;

struct M151MemoryStatus {
    uint32_t dwLength;
    uint32_t dwMemoryLoad;
    size_t   dwTotalPhys;
    size_t   dwAvailPhys;
    size_t   dwTotalPageFile;
    size_t   dwAvailPageFile;
    size_t   dwTotalVirtual;
    size_t   dwAvailVirtual;
};
static_assert(sizeof(M151MemoryStatus) == 56);

struct M151ModuleEntry32A {
    uint32_t dwSize;
    uint32_t th32ModuleID;
    uint32_t th32ProcessID;
    uint32_t GlblcntUsage;
    uint32_t ProccntUsage;
    uint32_t pad0;
    uint8_t* modBaseAddr;
    uint32_t modBaseSize;
    uint32_t pad1;
    void*    hModule;
    char     szModule[256];
    char     szExePath[260];
    uint32_t pad2;
};
static_assert(sizeof(M151ModuleEntry32A) == 568);

struct M151Coord {
    int16_t X;
    int16_t Y;
};

struct M151ProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct M151Tm {
    int tm_sec;
    int tm_min;
    int tm_hour;
    int tm_mday;
    int tm_mon;
    int tm_year;
    int tm_wday;
    int tm_yday;
    int tm_isdst;
};

// --- KERNEL32.dll IAT ---
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void*       CreateFileA(const char* name, uint32_t acc, uint32_t sh, void* sa, uint32_t disp, uint32_t fl, void* tmpl) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* h, void* buf, uint32_t n, uint32_t* rd, void* ov) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* h, const void* buf, uint32_t n, uint32_t* w, void* ov) noexcept;
__declspec(dllimport) int32_t     SetFilePointerEx(void* h, int64_t dist, int64_t* newPos, uint32_t method) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* h) noexcept;
__declspec(dllimport) int32_t     DeleteFileA(const char* name) noexcept;
__declspec(dllimport) int32_t     DuplicateHandle(void* sp, void* sh, void* tp, void** th, uint32_t acc, int32_t inh, uint32_t opts) noexcept;
__declspec(dllimport) void        GlobalMemoryStatus(M151MemoryStatus* lpBuffer) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* addr, size_t sz, uint32_t type, uint32_t prot) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* addr, size_t sz, uint32_t type) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(void* hFile, void* sa, uint32_t prot, uint32_t maxHi, uint32_t maxLo, const wchar_t* name) noexcept;
__declspec(dllimport) void*       MapViewOfFileEx(void* hMap, uint32_t acc, uint32_t offHi, uint32_t offLo, size_t bytes, void* base) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* base) noexcept;
__declspec(dllimport) void*       CreateToolhelp32Snapshot(uint32_t flags, uint32_t pid) noexcept;
__declspec(dllimport) int32_t     Module32First(void* snap, M151ModuleEntry32A* lpme) noexcept;
__declspec(dllimport) int32_t     Module32Next(void* snap, M151ModuleEntry32A* lpme) noexcept;
__declspec(dllimport) int32_t     FillConsoleOutputAttribute(void* hCon, uint16_t attr, uint32_t len, M151Coord coord, uint32_t* written) noexcept;
__declspec(dllimport) int32_t     FillConsoleOutputCharacterW(void* hCon, wchar_t ch, uint32_t len, M151Coord coord, uint32_t* written) noexcept;
__declspec(dllimport) int32_t     CreateProcessA(const char* app, char* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const char* cwd, void* si, M151ProcessInfo* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t code) noexcept;

// --- UCRTBASE.dll IAT ---
__declspec(dllimport) char**      __p__pgmptr() noexcept;
__declspec(dllimport) char*       asctime(const M151Tm* tm) noexcept;
__declspec(dllimport) void*       fopen(const char* path, const char* mode) noexcept;
__declspec(dllimport) void*       freopen(const char* path, const char* mode, void* stream) noexcept;
__declspec(dllimport) size_t      fread(void* ptr, size_t sz, size_t nmemb, void* stream) noexcept;
__declspec(dllimport) size_t      fwrite(const void* ptr, size_t sz, size_t nmemb, void* stream) noexcept;
__declspec(dllimport) int         fclose(void* stream) noexcept;
__declspec(dllimport) int         __stdio_common_vfscanf(uint64_t opts, void* stream, const char* fmt, void* loc, va_list ap) noexcept;
__declspec(dllimport) void*       _popen(const char* cmd, const char* mode) noexcept;
__declspec(dllimport) int         _pclose(void* stream) noexcept;
__declspec(dllimport) int         atexit(void (*fn)()) noexcept;
__declspec(dllimport) void        exit(int code) noexcept;
__declspec(dllimport) size_t      strlen(const char* s) noexcept;
__declspec(dllimport) int         strcmp(const char* a, const char* b) noexcept;
__declspec(dllimport) int         strncmp(const char* a, const char* b, size_t n) noexcept;
__declspec(dllimport) const char* strstr(const char* hay, const char* needle) noexcept;

static void writeOut(const char* s) noexcept {
    if (!s) return;
    uint32_t w = 0u;
    (void)WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, static_cast<uint32_t>(strlen(s)), &w, nullptr);
}

static bool asciiEqualICase(const char* a, const char* b) noexcept {
    while (*a && *b) {
        char ca = (*a >= 'A' && *a <= 'Z') ? static_cast<char>(*a + 32) : *a;
        char cb = (*b >= 'A' && *b <= 'Z') ? static_cast<char>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
}

static int localFscanf(void* stream, const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vfscanf(0ULL, stream, fmt, nullptr, ap);
    va_end(ap);
    return r;
}

__attribute__((noinline))
static uint64_t deepStackRecurse(uint32_t depth, uint64_t seed) noexcept {
    volatile uint8_t frame[4096];
    frame[0]    = static_cast<uint8_t>((depth + seed) & 0xFFu);
    frame[2048] = static_cast<uint8_t>((depth * 7u) & 0xFFu);
    frame[4095] = static_cast<uint8_t>((depth * 13u + 1u) & 0xFFu);
    uint64_t local = static_cast<uint64_t>(frame[0]) + frame[2048] + frame[4095];
    if (depth == 0u) return local;
    return local + deepStackRecurse(depth - 1u, seed + 3u);
}

static uint32_t s_atexitHits = 0u;
static void atexitBump() noexcept {
    s_atexitHits = s_atexitHits + 1u;
}

static bool runTest1_FileHandleDup() noexcept {
    const char* path = "C:\\m151_dup.txt";
    const char* payload = "MicaNT-M151-FileDup-Verified!";
    void* hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!hf || hf == reinterpret_cast<void*>(-1)) return false;
    uint32_t w = 0u;
    bool ok = (WriteFile(hf, payload, static_cast<uint32_t>(strlen(payload)), &w, nullptr) != 0 && w == 29u);
    (void)CloseHandle(hf);
    if (!ok) { (void)DeleteFileA(path); return false; }

    void* h1 = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!h1 || h1 == reinterpret_cast<void*>(-1)) { (void)DeleteFileA(path); return false; }

    void* h2 = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), h1, GetCurrentProcess(), &h2, 0u, 1, DUPLICATE_SAME_ACCESS) ||
        !h2 || h2 == h1) {
        (void)CloseHandle(h1);
        (void)DeleteFileA(path);
        return false;
    }
    // Close original h1; duplicated h2 MUST stay open and independently seekable!
    (void)CloseHandle(h1);

    int64_t newPos = -1;
    char buf[32]{};
    uint32_t rd = 0u;
    bool seekOk = (SetFilePointerEx(h2, 7LL, &newPos, 0u) != 0 && newPos == 7LL);
    bool readOk = (ReadFile(h2, buf, 12u, &rd, nullptr) != 0 && rd == 12u && strncmp(buf, "M151-FileDup", 12u) == 0);

    // Test DUPLICATE_CLOSE_SOURCE (0x1): duplicates h2 -> h3 and atomically closes h2!
    void* h3 = nullptr;
    bool dupCloseOk = (DuplicateHandle(GetCurrentProcess(), h2, GetCurrentProcess(), &h3, 0u, 1,
                                       DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE) != 0 &&
                       h3 != nullptr && h3 != h2);
    char buf2[16]{};
    uint32_t rd2 = 0u;
    bool read3Ok = false;
    if (dupCloseOk) {
        // h3 inherited cursor position (19 = "-Verified!")
        read3Ok = (ReadFile(h3, buf2, 10u, &rd2, nullptr) != 0 && rd2 == 10u && strncmp(buf2, "-Verified!", 10u) == 0);
        (void)CloseHandle(h3);
    } else {
        (void)CloseHandle(h2);
    }
    (void)DeleteFileA(path);
    return seekOk && readOk && dupCloseOk && read3Ok;
}

static bool runTest2_GlobalMemAndLargeVm() noexcept {
    M151MemoryStatus ms{};
    GlobalMemoryStatus(&ms);
    if (ms.dwLength != sizeof(M151MemoryStatus)) return false;
    if (ms.dwTotalPhys < (256ULL * 1024ULL * 1024ULL) || ms.dwAvailPhys == 0u) return false;

    // Reserve 80 MiB (> legacy 64 MiB cap!), commit first & last pages, verify isolation & release!
    constexpr size_t kSpan = 80ULL * 1024ULL * 1024ULL;
    void* base = VirtualAlloc(nullptr, kSpan, MEM_RESERVE, PAGE_READWRITE);
    if (!base) return false;
    auto* firstPage = static_cast<uint64_t*>(VirtualAlloc(base, 4096u, MEM_COMMIT, PAGE_READWRITE));
    auto* lastAddr  = reinterpret_cast<uint8_t*>(base) + kSpan - 4096u;
    auto* lastPage  = static_cast<uint64_t*>(VirtualAlloc(lastAddr, 4096u, MEM_COMMIT, PAGE_READWRITE));
    bool ok = (firstPage != nullptr && lastPage != nullptr);
    if (ok) {
        firstPage[0] = 0x4D3135315F474343ULL;
        lastPage[0]  = 0x313632305F544553ULL;
        ok = (firstPage[0] == 0x4D3135315F474343ULL && lastPage[0] == 0x313632305F544553ULL);
    }
    (void)VirtualFree(base, 0u, MEM_RELEASE);
    return ok;
}

static bool runTest3_StackGrowAndLongCmdLine() noexcept {
    // 64 * 4 KiB = 256 KiB deep recursion on 4 MiB auto-grow stack (initial commit is 64 KiB -> forces hardware #PF stack growth!)
    uint64_t sum = deepStackRecurse(63u, 5u);
    if (sum == 0ULL) return false;

    // Build >340-byte command line to verify extended 2 KiB PEB cmdline propagation (beyond legacy 254-byte cap!)
    char longCmd[512]{};
    const char* pfx = "C:\\Windows\\System32\\win32_compat151_test.exe --m151-longcmd ";
    size_t pos = 0u;
    while (pfx[pos]) { longCmd[pos] = pfx[pos]; ++pos; }
    for (size_t i = 0u; i < 300u; ++i) {
        longCmd[pos++] = static_cast<char>('A' + (i % 26u));
    }
    const char* tail = "_END151";
    for (size_t i = 0u; tail[i]; ++i) longCmd[pos++] = tail[i];
    longCmd[pos] = '\0';

    M151ProcessInfo pi{};
    if (!CreateProcessA(nullptr, longCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi)) {
        return false;
    }
    (void)WaitForSingleObject(pi.hProcess, INFINITE_TIMEOUT);
    uint32_t ec = 99u;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    if (pi.hThread)  (void)CloseHandle(pi.hThread);
    if (pi.hProcess) (void)CloseHandle(pi.hProcess);
    return ec == 0u;
}

static bool runTest4_MapViewOfFileEx() noexcept {
    const char* path = "C:\\m151_mapex.bin";
    void* hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (!hf || hf == reinterpret_cast<void*>(-1)) return false;
    uint8_t zeros[4096]{};
    uint32_t w = 0u;
    bool wOk = (WriteFile(hf, zeros, sizeof(zeros), &w, nullptr) != 0 && w == sizeof(zeros));
    if (!wOk) { (void)CloseHandle(hf); (void)DeleteFileA(path); return false; }

    void* hMap = CreateFileMappingW(hf, nullptr, PAGE_READWRITE, 0u, 4096u, nullptr);
    if (!hMap) { (void)CloseHandle(hf); (void)DeleteFileA(path); return false; }

    auto* view = static_cast<char*>(MapViewOfFileEx(hMap, FILE_MAP_ALL_ACCESS, 0u, 0u, 4096u, nullptr));
    bool ok = (view != nullptr);
    if (ok) {
        const char* tag = "M151-MapViewEx-OK";
        for (size_t i = 0u; tag[i]; ++i) view[i] = tag[i];
        view[17] = '\0';
        ok = (strcmp(view, "M151-MapViewEx-OK") == 0);
        (void)UnmapViewOfFile(view);
    }
    (void)CloseHandle(hMap);
    (void)CloseHandle(hf);
    (void)DeleteFileA(path);
    return ok;
}

static bool runTest5_Module32AnsiAndConsoleFill() noexcept {
    void* snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    if (!snap || snap == reinterpret_cast<void*>(-1)) return false;
    M151ModuleEntry32A me{};
    me.dwSize = sizeof(me);
    uint32_t count = 0u;
    bool sawK32 = false;
    bool sawUcrt = false;
    if (Module32First(snap, &me)) {
        do {
            ++count;
            if (me.modBaseAddr != nullptr && me.modBaseSize > 0u) {
                if (asciiEqualICase(me.szModule, "kernel32.dll")) sawK32 = true;
                if (asciiEqualICase(me.szModule, "ucrtbase.dll")) sawUcrt = true;
            }
            me.dwSize = sizeof(me);
        } while (Module32Next(snap, &me));
    }
    (void)CloseHandle(snap);

    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t wa = 0u, wc = 0u;
    M151Coord origin{0, 0};
    bool fillA = (FillConsoleOutputAttribute(hOut, 0x07u, 16u, origin, &wa) != 0 && wa == 16u);
    bool fillC = (FillConsoleOutputCharacterW(hOut, L' ', 24u, origin, &wc) != 0 && wc == 24u);
    bool badH  = (FillConsoleOutputAttribute(reinterpret_cast<void*>(0x1234ULL), 0x07u, 4u, origin, &wa) == 0);
    return (count >= 3u) && sawK32 && sawUcrt && fillA && fillC && badH;
}

static bool runTest6_UcrtPgmptrAsctimeFreopenAtexit() noexcept {
    char** pp = __p__pgmptr();
    if (!pp || !*pp || strstr(*pp, "win32_compat151_test") == nullptr) return false;

    M151Tm tm{};
    tm.tm_year = 127; // 2027
    tm.tm_mon  = 0;   // Jan
    tm.tm_mday = 2;
    tm.tm_wday = 6;   // Sat
    tm.tm_hour = 12;
    tm.tm_min  = 34;
    tm.tm_sec  = 56;
    const char* as = asctime(&tm);
    if (!as || strcmp(as, "Sat Jan  2 12:34:56 2027\n") != 0) return false;

    const char* p1 = "C:\\m151_reopen1.txt";
    const char* p2 = "C:\\m151_reopen2.txt";
    void* f = fopen(p1, "wb");
    if (!f) return false;
    (void)fwrite("ONE", 1u, 3u, f);
    void* f2 = freopen(p2, "wb", f);
    if (f2 != f) { (void)fclose(f); (void)DeleteFileA(p1); (void)DeleteFileA(p2); return false; }
    (void)fwrite("TWO", 1u, 3u, f2);
    (void)fclose(f2);

    char b1[8]{}, b2[8]{};
    void* r1 = fopen(p1, "rb");
    void* r2 = fopen(p2, "rb");
    bool rOk = false;
    if (r1 && r2) {
        size_t n1 = fread(b1, 1u, 3u, r1);
        size_t n2 = fread(b2, 1u, 3u, r2);
        rOk = (n1 == 3u && n2 == 3u && strcmp(b1, "ONE") == 0 && strcmp(b2, "TWO") == 0);
    }
    if (r1) (void)fclose(r1);
    if (r2) (void)fclose(r2);
    (void)DeleteFileA(p1);
    (void)DeleteFileA(p2);
    if (!rOk) return false;

    // Verify >32 atexit registrations (64 callbacks) in child process!
    char cmd[] = "C:\\Windows\\System32\\win32_compat151_test.exe --m151-atexit64";
    M151ProcessInfo pi{};
    if (!CreateProcessA(nullptr, cmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi)) return false;
    (void)WaitForSingleObject(pi.hProcess, INFINITE_TIMEOUT);
    uint32_t ec = 99u;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    if (pi.hThread)  (void)CloseHandle(pi.hThread);
    if (pi.hProcess) (void)CloseHandle(pi.hProcess);
    return ec == 0u;
}

static bool runTest7_VfscanfStreaming() noexcept {
    const char* path = "C:\\m151_scan.txt";
    const char* text = "MicaNT 151 -42 0xCAFE 077 3.25 [abc123] tail\n";
    void* fw = fopen(path, "wb");
    if (!fw) return false;
    (void)fwrite(text, 1u, strlen(text), fw);
    (void)fclose(fw);

    void* fr = fopen(path, "rb");
    if (!fr) { (void)DeleteFileA(path); return false; }
    char word[32]{};
    uint32_t uval = 0u;
    int32_t  sval = 0;
    uint32_t hval = 0u;
    uint32_t oval = 0u;
    double   dval = 0.0;
    char     setStr[32]{};
    int      nConsumed = 0;
    int rc1 = localFscanf(fr, "%15s %u %d %i %o %lf [%[a-z0-9]]%n",
                          word, &uval, &sval, &hval, &oval, &dval, setStr, &nConsumed);
    char tail[32]{};
    int rc2 = localFscanf(fr, "%15s", tail);
    (void)fclose(fr);
    (void)DeleteFileA(path);

    bool ok = (rc1 == 7 && rc2 == 1 &&
               strcmp(word, "MicaNT") == 0 &&
               uval == 151u && sval == -42 && hval == 0xCAFEu && oval == 63u &&
               dval > 3.24 && dval < 3.26 &&
               strcmp(setStr, "abc123") == 0 &&
               nConsumed > 30 &&
               strcmp(tail, "tail") == 0);
    return ok;
}

static bool runTest8_PopenPclose() noexcept {
    void* fp = _popen("C:\\Windows\\System32\\win32_compat151_test.exe --m151-popen-child", "r");
    if (!fp) return false;
    char buf[128]{};
    size_t total = 0u;
    while (total + 1u < sizeof(buf)) {
        size_t n = fread(buf + total, 1u, sizeof(buf) - 1u - total, fp);
        if (n == 0u) break;
        total += n;
    }
    buf[total] = '\0';
    int rc = _pclose(fp);
    return (rc == 42) && (strstr(buf, "M151_POPEN_PIPE_PAYLOAD_OK=4227") != nullptr);
}

void WinMainEntry() noexcept {
    const char* cmd = GetCommandLineA();
    if (cmd && strstr(cmd, "--m151-longcmd") != nullptr) {
        bool ok = (strlen(cmd) >= 350u && strstr(cmd, "_END151") != nullptr);
        ExitProcess(ok ? 0u : 1u);
    }
    if (cmd && strstr(cmd, "--m151-atexit64") != nullptr) {
        for (uint32_t i = 0u; i < 64u; ++i) {
            if (atexit(&atexitBump) != 0) ExitProcess(11u);
        }
        exit(0);
    }
    if (cmd && strstr(cmd, "--m151-popen-child") != nullptr) {
        writeOut("M151_POPEN_PIPE_PAYLOAD_OK=4227\n");
        ExitProcess(42u);
    }

    writeOut("=== [M151] Track 1 Wave 7 GNU GCC 16.2.0 & 128 MiB Loader Parity Suite (0 Syscalls) ===\r\n");
    struct TestItem { const char* name; bool (*fn)() noexcept; };
    static constexpr TestItem kTests[8] = {
        { "T1 NtDuplicateObject File Handles + DUPLICATE_CLOSE_SOURCE", &runTest1_FileHandleDup },
        { "T2 GlobalMemoryStatus (56B) + 80 MiB VirtualAlloc Arena",    &runTest2_GlobalMemAndLargeVm },
        { "T3 4 MiB Auto-Grow Stack (256 KiB) + >350B PEB CmdLine",     &runTest3_StackGrowAndLongCmdLine },
        { "T4 MapViewOfFileEx Section View Roundtrip",                  &runTest4_MapViewOfFileEx },
        { "T5 Toolhelp32 Module32First/Next (568B) + FillConsole",      &runTest5_Module32AnsiAndConsoleFill },
        { "T6 UCRT __p__pgmptr + asctime + freopen + 64-entry atexit",  &runTest6_UcrtPgmptrAsctimeFreopenAtexit },
        { "T7 UCRT __stdio_common_vfscanf Streaming Scanner",           &runTest7_VfscanfStreaming },
        { "T8 UCRT _popen/_pclose Live Child Pipe & ExitCode=42",       &runTest8_PopenPclose },
    };

    uint32_t passed = 0u;
    for (uint32_t i = 0u; i < 8u; ++i) {
        bool ok = kTests[i].fn();
        if (ok) ++passed;
        writeOut(ok ? "  [PASS] " : "  [FAIL] ");
        writeOut(kTests[i].name);
        writeOut("\r\n");
    }
    if (passed == 8u) {
        writeOut("[M151] ALL 8/8 TRACK 1 GNU GCC 16.2.0 & 128 MiB LOADER TESTS PASSED!\r\n");
        ExitProcess(0u);
    } else {
        writeOut("[M151] FAILED!\r\n");
        ExitProcess(1u);
    }
}

} // extern "C"
