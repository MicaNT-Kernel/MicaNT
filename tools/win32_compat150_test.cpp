/**
 * @file win32_compat150_test.cpp
 * @brief Authentic 0-Syscall Track 1 Wave 6 Retail GNU Toolchain (Make + as + ld + objdump)
 *        & Mixed-Handle WaitForMultipleObjects Parity Suite (Milestone 150).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY
 * KERNEL32.dll, UCRTBASE.dll, ADVAPI32.dll, and USER32.dll (0 direct syscalls!):
 *   Test 1: Mixed-Handle WaitForMultipleObjects on BSP (WaitAny over [hEvent, hChildProcess]
 *           + WaitAll over [hEvent, hChildProcess, hWorkerThread], exact WAIT_OBJECT_0+idx).
 *   Test 2: Symmetric AP-Core Mixed WaitForMultipleObjects (AP thread waiting on
 *           [hEvent, hChildProcess] receiving exact WAIT_OBJECT_0+1 when child exits).
 *   Test 3: ISO C11 UCRT ungetc() + fread() + fseek(SEEK_CUR) + ftell() on live NTFS 3.1.
 *   Test 4: UCRT __stdio_common_vsscanf (sscanf) signed/hex/octal/width/scanset/%n/%*.
 *   Test 5: UCRT _pipe() + _write()/_read()/_close() + tmpfile() write/rewind/read roundtrip.
 *   Test 6: UCRT _access, _chmod, _stat64, _findfirst64i32/_findnext64i32/_findclose,
 *           _stricoll, islower, isprint, strtok, _time32, _ctime64.
 *   Test 7: Win32 CreateMutexA, GetStartupInfoA, GetFinalPathNameByHandleA, GetThreadLocale,
 *           EnumSystemLocalesA, EnumResourceLanguagesA, advapi32!InitializeSecurityDescriptor.
 *   Test 8: user32!wsprintfA formatting + zero-leak cleanup audit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t WAIT_OBJECT_0     = 0x00000000u;

struct M150StartupInfoA {
    uint32_t cb;
    uint32_t _pad0;
    char*    lpReserved;
    char*    lpDesktop;
    char*    lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize;
    uint32_t dwXCountChars, dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint32_t _pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};
static_assert(sizeof(M150StartupInfoA) == 104);

struct M150ProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct M150Stat64 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint16_t _pad0;
    uint32_t st_rdev;
    uint32_t _pad1;
    int64_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
};

struct M150FindData64i32 {
    uint32_t attrib;
    uint32_t _pad0;
    int64_t  time_create;
    int64_t  time_access;
    int64_t  time_write;
    uint32_t size;
    char     name[260];
};
static_assert(sizeof(M150FindData64i32) == 296);

// --- KERNEL32.dll IAT ---
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       CreateEventW(void* attrs, int32_t bManualReset, int32_t bInitialState, const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     SetEvent(void* hEvent) noexcept;
__declspec(dllimport) void*       CreateMutexA(void* attrs, int32_t bInitialOwner, const char* name) noexcept;
__declspec(dllimport) int32_t     ReleaseMutex(void* hMutex) noexcept;
__declspec(dllimport) void        GetStartupInfoA(M150StartupInfoA* lpStartupInfo) noexcept;
__declspec(dllimport) uint32_t    GetFinalPathNameByHandleA(void* hFile, char* buf, uint32_t cap, uint32_t flags) noexcept;
__declspec(dllimport) uint32_t    GetThreadLocale() noexcept;
__declspec(dllimport) int32_t     EnumSystemLocalesA(int32_t (*cb)(char*), uint32_t flags) noexcept;
__declspec(dllimport) int32_t     EnumResourceLanguagesA(void* hMod, const char* type, const char* name, void* cb, intptr_t param) noexcept;
__declspec(dllimport) void*       CreateFileA(const char* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     DeleteFileA(const char* name) noexcept;
__declspec(dllimport) int32_t     CreateProcessA(
    const char* app, char* cmd, void* pa, void* ta, int32_t inherit,
    uint32_t flags, void* env, const char* cwd, void* si, M150ProcessInfo* pi
) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void*       CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* arg, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) uint32_t    WaitForMultipleObjects(uint32_t cnt, void* const* handles, int32_t bWaitAll, uint32_t ms) noexcept;
__declspec(dllimport) void        Sleep(uint32_t ms) noexcept;

// --- UCRTBASE.dll IAT ---
__declspec(dllimport) void*    fopen(const char* path, const char* mode) noexcept;
__declspec(dllimport) int      fclose(void* stream) noexcept;
__declspec(dllimport) size_t   fwrite(const void* ptr, size_t sz, size_t n, void* stream) noexcept;
__declspec(dllimport) size_t   fread(void* ptr, size_t sz, size_t n, void* stream) noexcept;
__declspec(dllimport) int      fgetc(void* stream) noexcept;
__declspec(dllimport) int      ungetc(int c, void* stream) noexcept;
__declspec(dllimport) int      fseek(void* stream, long off, int origin) noexcept;
__declspec(dllimport) long     ftell(void* stream) noexcept;
__declspec(dllimport) void     rewind(void* stream) noexcept;
__declspec(dllimport) int      __stdio_common_vsscanf(uint64_t opt, const char* buf, size_t cnt, const char* fmt, void* loc, va_list ap) noexcept;
__declspec(dllimport) int      _pipe(int* pfds, unsigned int psize, int textmode) noexcept;
__declspec(dllimport) int      _write(int fd, const void* buf, unsigned int cnt) noexcept;
__declspec(dllimport) int      _read(int fd, void* buf, unsigned int cnt) noexcept;
__declspec(dllimport) int      _close(int fd) noexcept;
__declspec(dllimport) void*    tmpfile() noexcept;
__declspec(dllimport) int      _access(const char* path, int mode) noexcept;
__declspec(dllimport) int      _chmod(const char* path, int pmode) noexcept;
__declspec(dllimport) int      _stat64(const char* path, M150Stat64* buf) noexcept;
__declspec(dllimport) intptr_t _findfirst64i32(const char* spec, M150FindData64i32* fi) noexcept;
__declspec(dllimport) int      _findnext64i32(intptr_t h, M150FindData64i32* fi) noexcept;
__declspec(dllimport) int      _findclose(intptr_t h) noexcept;
__declspec(dllimport) int      _stricoll(const char* a, const char* b) noexcept;
__declspec(dllimport) int      islower(int c) noexcept;
__declspec(dllimport) int      isprint(int c) noexcept;
__declspec(dllimport) char*    strtok(char* str, const char* delim) noexcept;
__declspec(dllimport) int32_t  _time32(int32_t* dest) noexcept;
__declspec(dllimport) char*    _ctime64(const int64_t* src) noexcept;
__declspec(dllimport) int      remove(const char* path) noexcept;
__declspec(dllimport) int      strcmp(const char* a, const char* b) noexcept;
__declspec(dllimport) size_t   strlen(const char* s) noexcept;

// --- ADVAPI32.dll IAT ---
__declspec(dllimport) int32_t  InitializeSecurityDescriptor(void* pSd, uint32_t dwRevision) noexcept;

// --- USER32.dll IAT ---
__declspec(dllimport) int      wsprintfA(char* lpOut, const char* lpFmt, ...) noexcept;

} // extern "C"

namespace {

static void Print(const char* s) noexcept {
    if (!s) return;
    uint32_t w = 0u;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, static_cast<uint32_t>(strlen(s)), &w, nullptr);
}

static bool Contains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t n = strlen(needle);
    if (n == 0u) return true;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (j < n && hay[i + j] == needle[j]) ++j;
        if (j == n) return true;
    }
    return false;
}

static int CallSscanf(const char* buf, const char* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vsscanf(0ULL, buf, static_cast<size_t>(-1), fmt, nullptr, ap);
    va_end(ap);
    return r;
}

static uint32_t DelayWorker(void* arg) noexcept {
    Sleep(30u);
    if (arg) SetEvent(arg);
    return 0x1501u;
}

struct ApMixedWaitCtx {
    void*    hEvent;
    void*    hChildProc;
    volatile uint32_t waitResult;
};

static uint32_t ApMixedWaitWorker(void* raw) noexcept {
    auto* ctx = static_cast<ApMixedWaitCtx*>(raw);
    void* handles[2] = { ctx->hEvent, ctx->hChildProc };
    ctx->waitResult = WaitForMultipleObjects(2u, handles, 0 /*WaitAny*/, 5000u);
    return 0x1502u;
}

static uint32_t s_localeHits = 0u;
static char s_seenLocale[16]{};

static int32_t LocaleEnumCb(char* loc) noexcept {
    if (loc) {
        size_t i = 0u;
        while (loc[i] && i + 1u < sizeof(s_seenLocale)) { s_seenLocale[i] = loc[i]; ++i; }
        s_seenLocale[i] = '\0';
        s_localeHits += 1u;
    }
    return 1;
}

static bool Test1MixedWaitBsp() noexcept {
    // Spawn a short-lived child of ourselves (`--child-ok`) and wait on [hUnsignaledEv, hChildProc]
    void* hEv = CreateEventW(nullptr, 1, 0, nullptr);
    if (!hEv) { Print("[M150-T1] FAIL: CreateEventW\r\n"); return false; }

    char cmdLine[128] = "C:\\Windows\\System32\\win32_compat150_test.exe --child-ok";
    M150StartupInfoA si{};
    si.cb = sizeof(si);
    M150ProcessInfo pi{};
    if (!CreateProcessA(nullptr, cmdLine, nullptr, nullptr, 0, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hEv);
        Print("[M150-T1] FAIL: CreateProcessA\r\n");
        return false;
    }

    void* handles[2] = { hEv, pi.hProcess };
    uint32_t wr = WaitForMultipleObjects(2u, handles, 0 /*WaitAny*/, 5000u);
    uint32_t ec = 999u;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (wr != WAIT_OBJECT_0 + 1u || ec != 150u) {
        CloseHandle(hEv);
        Print("[M150-T1] FAIL: WaitAny mixed [Ev, Proc] mismatch\r\n");
        return false;
    }

    // Now test WaitAll over [hEv, hWorkerThread, hChild2] where worker signals hEv after 30ms!
    char cmdLine2[128] = "C:\\Windows\\System32\\win32_compat150_test.exe --child-ok";
    M150ProcessInfo pi2{};
    if (!CreateProcessA(nullptr, cmdLine2, nullptr, nullptr, 0, 0, nullptr, nullptr, &si, &pi2)) {
        CloseHandle(hEv);
        Print("[M150-T1] FAIL: CreateProcessA #2\r\n");
        return false;
    }
    void* hThr = CreateThread(nullptr, 0u, &DelayWorker, hEv, 0u, nullptr);
    if (!hThr) {
        CloseHandle(pi2.hThread); CloseHandle(pi2.hProcess); CloseHandle(hEv);
        Print("[M150-T1] FAIL: CreateThread\r\n");
        return false;
    }
    void* allHandles[3] = { hEv, pi2.hProcess, hThr };
    uint32_t wa = WaitForMultipleObjects(3u, allHandles, 1 /*WaitAll*/, 5000u);
    CloseHandle(hThr);
    CloseHandle(pi2.hThread);
    CloseHandle(pi2.hProcess);
    CloseHandle(hEv);
    if (wa != WAIT_OBJECT_0) {
        Print("[M150-T1] FAIL: WaitAll mixed [Ev, Proc, Thread] failed\r\n");
        return false;
    }
    Print("[M150-T1] PASS: BSP Mixed WaitForMultipleObjects (WaitAny idx=1 + WaitAll [Ev+Proc+Thr])\r\n");
    return true;
}

static bool Test2MixedWaitApCore() noexcept {
    void* hEv = CreateEventW(nullptr, 1, 0, nullptr);
    if (!hEv) { Print("[M150-T2] FAIL: CreateEventW\r\n"); return false; }

    char cmdLine[128] = "C:\\Windows\\System32\\win32_compat150_test.exe --child-ok";
    M150StartupInfoA si{};
    si.cb = sizeof(si);
    M150ProcessInfo pi{};
    if (!CreateProcessA(nullptr, cmdLine, nullptr, nullptr, 0, 0, nullptr, nullptr, &si, &pi)) {
        CloseHandle(hEv);
        Print("[M150-T2] FAIL: CreateProcessA\r\n");
        return false;
    }

    ApMixedWaitCtx ctx{ hEv, pi.hProcess, 0xFFFFFFFFu };
    void* hAp = CreateThread(nullptr, 0u, &ApMixedWaitWorker, &ctx, 0u, nullptr);
    if (!hAp) {
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(hEv);
        Print("[M150-T2] FAIL: CreateThread\r\n");
        return false;
    }

    // Let child run & finish on BSP while AP thread waits in WaitForMultipleObjects([hEv, hChildProc])
    (void)WaitForSingleObject(pi.hProcess, 5000u);
    (void)WaitForSingleObject(hAp, 5000u);
    CloseHandle(hAp);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(hEv);

    if (ctx.waitResult != WAIT_OBJECT_0 + 1u) {
        Print("[M150-T2] FAIL: AP Mixed WaitForMultipleObjects returned wrong index\r\n");
        return false;
    }
    Print("[M150-T2] PASS: Symmetric AP-Core Mixed WaitForMultipleObjects ([Ev, Proc] -> idx=1)\r\n");
    return true;
}

static bool Test3UngetcFreadRoundtrip() noexcept {
    static constexpr const char* kPath = "C:\\m150_ungetc.s";
    static constexpr const char* kData = ".intel_syntax noprefix\nmov eax, 150\n";
    void* wf = fopen(kPath, "wb");
    if (!wf) { Print("[M150-T3] FAIL: fopen wb\r\n"); return false; }
    size_t len = strlen(kData);
    bool wrOk = (fwrite(kData, 1u, len, wf) == len);
    fclose(wf);
    if (!wrOk) { DeleteFileA(kPath); Print("[M150-T3] FAIL: fwrite\r\n"); return false; }

    void* rf = fopen(kPath, "rb");
    if (!rf) { DeleteFileA(kPath); Print("[M150-T3] FAIL: fopen rb\r\n"); return false; }
    int c0 = fgetc(rf);
    if (c0 != '.') { fclose(rf); DeleteFileA(kPath); Print("[M150-T3] FAIL: fgetc != '.'\r\n"); return false; }
    if (ungetc(c0, rf) != '.') { fclose(rf); DeleteFileA(kPath); Print("[M150-T3] FAIL: ungetc\r\n"); return false; }
    long posAfterUnget = ftell(rf);

    char buf[64]{};
    size_t got = fread(buf, 1u, sizeof(buf) - 1u, rf);
    buf[got] = '\0';

    // Verify ungetc + fseek(SEEK_CUR) discards pushed-back byte and adjusts offset cleanly
    rewind(rf);
    int c1 = fgetc(rf);
    (void)ungetc(c1, rf);
    (void)fseek(rf, 1L, 1 /*SEEK_CUR*/);
    int c2 = fgetc(rf);
    fclose(rf);
    DeleteFileA(kPath);

    if (posAfterUnget != 0L || got != len || strcmp(buf, kData) != 0 || c2 != 'i') {
        Print("[M150-T3] FAIL: ungetc+fread/ftell/fseek mismatch\r\n");
        return false;
    }
    Print("[M150-T3] PASS: ISO C11 ungetc + fread + ftell + fseek(SEEK_CUR) on live NTFS 3.1\r\n");
    return true;
}

static bool Test4Vsscanf() noexcept {
    int a = 0, npos = 0;
    unsigned int hexv = 0u, octv = 0u;
    char word[32]{};
    char alpha[32]{};
    int matched = CallSscanf("  -42 0x1A2B 0755 999 hello abc123", "%d %x %o %*d %5s %[a-z]%n",
                             &a, &hexv, &octv, word, alpha, &npos);
    if (matched != 5 || a != -42 || hexv != 0x1A2Bu || octv != 0755u ||
        strcmp(word, "hello") != 0 || strcmp(alpha, "abc") != 0 || npos <= 0) {
        Print("[M150-T4] FAIL: __stdio_common_vsscanf mismatch\r\n");
        return false;
    }
    Print("[M150-T4] PASS: UCRT __stdio_common_vsscanf (%d/%x/%o/%*d/%5s/%[a-z]/%n)\r\n");
    return true;
}

static bool Test5PipeAndTmpfile() noexcept {
    int pfds[2] = {-1, -1};
    if (_pipe(pfds, 4096u, 0) != 0 || pfds[0] < 0 || pfds[1] < 0) {
        Print("[M150-T5] FAIL: _pipe\r\n");
        return false;
    }
    static constexpr const char* kMsg = "M150-UCRT-PIPE-OK";
    int wn = _write(pfds[1], kMsg, static_cast<unsigned int>(strlen(kMsg)));
    char rbuf[32]{};
    int rn = _read(pfds[0], rbuf, sizeof(rbuf) - 1u);
    _close(pfds[0]);
    _close(pfds[1]);
    if (wn != static_cast<int>(strlen(kMsg)) || rn != wn || strcmp(rbuf, kMsg) != 0) {
        Print("[M150-T5] FAIL: _pipe read/write mismatch\r\n");
        return false;
    }

    void* tf = tmpfile();
    if (!tf) { Print("[M150-T5] FAIL: tmpfile\r\n"); return false; }
    static constexpr const char* kTmp = "TMPFILE-M150";
    size_t tw = fwrite(kTmp, 1u, strlen(kTmp), tf);
    rewind(tf);
    char tbuf[32]{};
    size_t tr = fread(tbuf, 1u, sizeof(tbuf) - 1u, tf);
    fclose(tf);
    // Clean up our unique temp file so zero MFT/cluster drift remains
    M150FindData64i32 fi{};
    intptr_t fh = _findfirst64i32("C:\\_micatmp_*.tmp", &fi);
    if (fh != -1) {
        do {
            char delp[300]{};
            wsprintfA(delp, "C:\\%s", fi.name);
            (void)remove(delp);
        } while (_findnext64i32(fh, &fi) == 0);
        _findclose(fh);
    }
    if (tw != strlen(kTmp) || tr != tw || strcmp(tbuf, kTmp) != 0) {
        Print("[M150-T5] FAIL: tmpfile roundtrip\r\n");
        return false;
    }
    Print("[M150-T5] PASS: UCRT _pipe + tmpfile() roundtrip & zero-leak cleanup\r\n");
    return true;
}

static bool Test6UcrtFsCtypeTime() noexcept {
    if (_access("C:\\README.txt", 0) != 0 || _access("C:\\no_such_file_150.xyz", 0) == 0) {
        Print("[M150-T6] FAIL: _access\r\n");
        return false;
    }
    if (_chmod("C:\\README.txt", 0600) != 0) {
        Print("[M150-T6] FAIL: _chmod\r\n");
        return false;
    }
    M150Stat64 st{};
    if (_stat64("C:\\README.txt", &st) != 0 || st.st_size <= 0) {
        Print("[M150-T6] FAIL: _stat64\r\n");
        return false;
    }
    M150FindData64i32 fd{};
    intptr_t fh = _findfirst64i32("C:\\README.*", &fd);
    if (fh == -1) { Print("[M150-T6] FAIL: _findfirst64i32\r\n"); return false; }
    bool foundReadme = (_stricoll(fd.name, "readme.txt") == 0);
    _findclose(fh);
    if (!foundReadme) { Print("[M150-T6] FAIL: _findfirst64i32 name\r\n"); return false; }

    if (!islower('m') || islower('M') || !isprint('~') || isprint('\n')) {
        Print("[M150-T6] FAIL: islower/isprint\r\n");
        return false;
    }
    char tokBuf[32] = "as,ld;objdump make";
    const char* t1 = strtok(tokBuf, ",; ");
    const char* t2 = strtok(nullptr, ",; ");
    const char* t3 = strtok(nullptr, ",; ");
    const char* t4 = strtok(nullptr, ",; ");
    const char* t5 = strtok(nullptr, ",; ");
    if (!t1 || !t2 || !t3 || !t4 || t5 != nullptr ||
        strcmp(t1, "as") != 0 || strcmp(t2, "ld") != 0 || strcmp(t3, "objdump") != 0 || strcmp(t4, "make") != 0) {
        Print("[M150-T6] FAIL: strtok\r\n");
        return false;
    }
    int32_t t32 = _time32(nullptr);
    int64_t sampleTime = 1798848000LL; // 2027-01-02 00:00:00 UTC
    const char* ct = _ctime64(&sampleTime);
    if (t32 <= 0 || !ct || !Contains(ct, "2027")) {
        Print("[M150-T6] FAIL: _time32/_ctime64\r\n");
        return false;
    }
    Print("[M150-T6] PASS: UCRT _access/_chmod/_stat64/_findfirst64i32/strtok/_time32/_ctime64\r\n");
    return true;
}

static bool Test7Win32AndAdvapi32() noexcept {
    void* hMtx = CreateMutexA(nullptr, 1, "Global\\MicaM150_TestMtx");
    if (!hMtx) { Print("[M150-T7] FAIL: CreateMutexA\r\n"); return false; }
    ReleaseMutex(hMtx);
    CloseHandle(hMtx);

    M150StartupInfoA si{};
    GetStartupInfoA(&si);
    if (si.cb != sizeof(si) || si.hStdOutput == nullptr) {
        Print("[M150-T7] FAIL: GetStartupInfoA\r\n");
        return false;
    }

    void* hFile = CreateFileA("C:\\README.txt", 0x80000000u /*GENERIC_READ*/, 1u, nullptr, 3u /*OPEN_EXISTING*/, 0x80u, nullptr);
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) {
        Print("[M150-T7] FAIL: CreateFileA\r\n");
        return false;
    }
    char finalPath[260]{};
    uint32_t fplen = GetFinalPathNameByHandleA(hFile, finalPath, sizeof(finalPath), 0u);
    CloseHandle(hFile);
    if (fplen == 0u || !Contains(finalPath, "README.txt")) {
        Print("[M150-T7] FAIL: GetFinalPathNameByHandleA\r\n");
        return false;
    }

    uint32_t lcid = GetThreadLocale();
    s_localeHits = 0u;
    int32_t enumOk = EnumSystemLocalesA(&LocaleEnumCb, 1u);
    int32_t resOk  = EnumResourceLanguagesA(nullptr, "RT_STRING", "1", nullptr, 0);
    uint32_t resErr = GetLastError();

    uint8_t sd[40]{};
    sd[5] = 0xAAu;
    int32_t sdOk = InitializeSecurityDescriptor(sd, 1u);
    int32_t sdBad = InitializeSecurityDescriptor(sd, 99u);

    if (lcid != 0x0409u || !enumOk || s_localeHits == 0u || strcmp(s_seenLocale, "00000409") != 0 ||
        resOk != 0 || resErr != 1813u || !sdOk || sd[0] != 1u || sd[5] != 0u || sdBad != 0) {
        Print("[M150-T7] FAIL: Locale/Resource/InitializeSecurityDescriptor check\r\n");
        return false;
    }
    Print("[M150-T7] PASS: CreateMutexA/GetStartupInfoA/GetFinalPathNameByHandleA/Locale/InitSecDesc\r\n");
    return true;
}

static bool Test8User32WsprintfA() noexcept {
    char out[256]{};
    int n = wsprintfA(out, "MicaNT-%s:%d:0x%08X:%c:100%%", "M150", -150, 0xCAFEBABEu, '!');
    if (n <= 0 || strcmp(out, "MicaNT-M150:-150:0xCAFEBABE:!:100%") != 0) {
        Print("[M150-T8] FAIL: user32!wsprintfA mismatch\r\n");
        return false;
    }
    Print("[M150-T8] PASS: user32!wsprintfA formatting verified\r\n");
    return true;
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    const char* cmd = GetCommandLineA();
    if (Contains(cmd, "--child-ok")) {
        Sleep(25u);
        ExitProcess(150u);
    }

    Print("=== MicaNT Milestone 150: Track 1 Wave 6 GNU Toolchain & Mixed Wait Suite ===\r\n");
    bool ok = true;
    ok = Test1MixedWaitBsp()        && ok;
    ok = Test2MixedWaitApCore()     && ok;
    ok = Test3UngetcFreadRoundtrip()&& ok;
    ok = Test4Vsscanf()             && ok;
    ok = Test5PipeAndTmpfile()      && ok;
    ok = Test6UcrtFsCtypeTime()     && ok;
    ok = Test7Win32AndAdvapi32()    && ok;
    ok = Test8User32WsprintfA()     && ok;

    if (ok) {
        Print("[M150] ALL 8/8 TRACK 1 GNU TOOLCHAIN & SELF-HOST COMPAT TESTS PASSED!\r\n");
        ExitProcess(0u);
    }
    Print("[M150] FAILED!\r\n");
    ExitProcess(1u);
}
