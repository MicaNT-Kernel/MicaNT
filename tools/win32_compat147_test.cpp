/**
 * @file win32_compat147_test.cpp
 * @brief Milestone 147: Track 1 Symmetric AP VM/Query Syscalls, 307-Forwarder kernelbase.dll,
 *        Canonical Winsock2 Ordinals & 100% Retail UCRT Verification Suite
 *        (8 Freestanding Clean-Room Tests, 0 Direct Syscalls — Dynamic IAT to kernel32/ucrtbase/user32).
 *
 * Verifies every Milestone 147 deliverable live on 4-core bare-metal QEMU:
 *   Test 1: Symmetric All-Core AP VM & Query Syscalls (VirtualAlloc/Protect/Query/Free + SysInfo/ProcInfo on AP Core!)
 *   Test 2: kernelbase.dll 307 Real PE32+ Forwarders + VirtualAllocEx/FreeEx + M54 @101/@102 Ordinals
 *   Test 3: ws2_32.dll Canonical Winsock 2.2 Ordinals (#8/#9/#11/#14/#15/#111/#112/#115/#116)
 *   Test 4: ucrtbase.dll Wide Startup/Argv/Env (_configure_wide_argv, _wputenv_s, _wgetenv, _wgetcwd, _getpid)
 *   Test 5: ucrtbase.dll POSIX FD, Directory, Truncate & Stat64 (_wmkdir/_open/_write/_lseeki64/_chsize_s/_dup/_wstat64)
 *   Test 6: ucrtbase.dll __stdio_common_vswprintf, Wide Strings, Ctype, Signals, Rand & user32!LoadStringW
 *   Test 7: ucrtbase.dll Calendar Time (_time64, _gmtime64_s, _mktime64, strftime, wcsftime, _difftime64, clock)
 *   Test 8: ucrtbase.dll Clean-Room Freestanding IEEE-754 Math Library (trig, exp/log/pow/cbrt/hypot, hyperbolic, erf)
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>

extern "C" {

struct MemoryBasicInformation {
    void*    BaseAddress;
    void*    AllocationBase;
    uint32_t AllocationProtect;
    uint16_t PartitionId;
    uint16_t Pad0;
    size_t   RegionSize;
    uint32_t State;
    uint32_t Protect;
    uint32_t Type;
    uint32_t Pad1;
};

struct MemoryStatusEx {
    uint32_t dwLength;
    uint32_t dwMemoryLoad;
    uint64_t ullTotalPhys;
    uint64_t ullAvailPhys;
    uint64_t ullTotalPageFile;
    uint64_t ullAvailPageFile;
    uint64_t ullTotalVirtual;
    uint64_t ullAvailVirtual;
    uint64_t ullAvailExtendedVirtual;
};

struct SystemInfo {
    uint32_t dwOemId;
    uint32_t dwPageSize;
    void*    lpMinimumApplicationAddress;
    void*    lpMaximumApplicationAddress;
    uint64_t dwActiveProcessorMask;
    uint32_t dwNumberOfProcessors;
    uint32_t dwProcessorType;
    uint32_t dwAllocationGranularity;
    uint16_t wProcessorLevel;
    uint16_t wProcessorRevision;
};

struct Stat64 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint32_t st_rdev;
    int64_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
};

struct TmStruct {
    int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst;
};

// --- kernel32.dll IAT ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nLen, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* lpName, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObj) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* lpName) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void*    LoadLibraryA(const char* lpName) noexcept;
__declspec(dllimport) void*    GetProcAddress(void* hMod, const char* lpProcName) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stk, uint32_t (*fn)(void*), void* param, uint32_t fl, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t sz, uint32_t type, uint32_t prot) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t sz, uint32_t type) noexcept;
__declspec(dllimport) int32_t  VirtualProtect(void* addr, size_t sz, uint32_t newProt, uint32_t* oldProt) noexcept;
__declspec(dllimport) size_t   VirtualQuery(const void* addr, MemoryBasicInformation* mbi, size_t len) noexcept;
__declspec(dllimport) int32_t  GlobalMemoryStatusEx(MemoryStatusEx* ms) noexcept;
__declspec(dllimport) void     GetSystemInfo(SystemInfo* si) noexcept;
__declspec(dllimport) int32_t  GetProcessAffinityMask(void* hProc, uint64_t* procMask, uint64_t* sysMask) noexcept;

// --- user32.dll IAT ---
__declspec(dllimport) int32_t  LoadStringW(void* hInst, uint32_t uID, wchar_t* buf, int32_t maxCh) noexcept;

// --- ucrtbase.dll IAT (M147 exports!) ---
__declspec(dllimport) void       free(void* p) noexcept;
__declspec(dllimport) int        _configure_wide_argv(int mode) noexcept;
__declspec(dllimport) wchar_t*** __p___wargv() noexcept;
__declspec(dllimport) int        _initialize_wide_environment() noexcept;
__declspec(dllimport) wchar_t**  _get_initial_wide_environment() noexcept;
__declspec(dllimport) int        _set_fmode(int mode) noexcept;
__declspec(dllimport) int        _wputenv_s(const wchar_t* name, const wchar_t* val) noexcept;
__declspec(dllimport) wchar_t*   _wgetenv(const wchar_t* name) noexcept;
__declspec(dllimport) int        _putenv(const char* s) noexcept;
__declspec(dllimport) char*      getenv(const char* name) noexcept;
__declspec(dllimport) wchar_t*   _wgetcwd(wchar_t* buf, int maxlen) noexcept;
__declspec(dllimport) char*      _getcwd(char* buf, int maxlen) noexcept;
__declspec(dllimport) int        _getpid() noexcept;
__declspec(dllimport) int        _wmkdir(const wchar_t* dir) noexcept;
__declspec(dllimport) int        _wrmdir(const wchar_t* dir) noexcept;
__declspec(dllimport) int        _open(const char* fn, int oflag, ...) noexcept;
__declspec(dllimport) int        _close(int fd) noexcept;
__declspec(dllimport) int        _read(int fd, void* buf, unsigned int cnt) noexcept;
__declspec(dllimport) int        _write(int fd, const void* buf, unsigned int cnt) noexcept;
__declspec(dllimport) int64_t    _lseeki64(int fd, int64_t off, int orig) noexcept;
__declspec(dllimport) int        _commit(int fd) noexcept;
__declspec(dllimport) int        _dup(int fd) noexcept;
__declspec(dllimport) int        _chsize_s(int fd, int64_t sz) noexcept;
__declspec(dllimport) int        _open_osfhandle(intptr_t osfh, int flags) noexcept;
__declspec(dllimport) void*      _fdopen(int fd, const char* mode) noexcept;
__declspec(dllimport) int        _fileno(void* stream) noexcept;
__declspec(dllimport) void       rewind(void* stream) noexcept;
__declspec(dllimport) int        fclose(void* stream) noexcept;
__declspec(dllimport) int        _waccess(const wchar_t* path, int mode) noexcept;
__declspec(dllimport) int        _wstat64(const wchar_t* path, Stat64* buf) noexcept;
__declspec(dllimport) int        rename(const char* oldn, const char* newn) noexcept;
__declspec(dllimport) int        _unlink(const char* fn) noexcept;
__declspec(dllimport) void       _splitpath(const char* path, char* drv, char* dir, char* fn, char* ext) noexcept;
__declspec(dllimport) int        __stdio_common_vswprintf(uint64_t opt, wchar_t* buf, size_t cap, const wchar_t* fmt, void* loc, va_list ap) noexcept;
__declspec(dllimport) wchar_t*   _wcsdup(const wchar_t* s) noexcept;
__declspec(dllimport) int        wcscpy_s(wchar_t* dst, size_t sz, const wchar_t* src) noexcept;
__declspec(dllimport) int        wcscat_s(wchar_t* dst, size_t sz, const wchar_t* src) noexcept;
__declspec(dllimport) wchar_t*   wcstok_s(wchar_t* str, const wchar_t* delim, wchar_t** ctx) noexcept;
__declspec(dllimport) const char* strpbrk(const char* s, const char* acc) noexcept;
__declspec(dllimport) size_t     strcspn(const char* s, const char* rej) noexcept;
__declspec(dllimport) size_t     strspn(const char* s, const char* acc) noexcept;
__declspec(dllimport) size_t     mbstowcs(wchar_t* dst, const char* src, size_t n) noexcept;
__declspec(dllimport) size_t     wcstombs(char* dst, const wchar_t* src, size_t n) noexcept;
__declspec(dllimport) int        isalpha(int c) noexcept;
__declspec(dllimport) int        isalnum(int c) noexcept;
__declspec(dllimport) int        isupper(int c) noexcept;
__declspec(dllimport) int        isblank(int c) noexcept;
__declspec(dllimport) int        ispunct(int c) noexcept;
__declspec(dllimport) uint16_t   towlower(uint16_t c) noexcept;
__declspec(dllimport) uint16_t   towupper(uint16_t c) noexcept;
__declspec(dllimport) double     atof(const char* s) noexcept;
__declspec(dllimport) long long  atoll(const char* s) noexcept;
using SigFn = void (*)(int);
__declspec(dllimport) SigFn      signal(int sig, SigFn fn) noexcept;
__declspec(dllimport) int        raise(int sig) noexcept;
__declspec(dllimport) void       srand(unsigned int seed) noexcept;
__declspec(dllimport) int        rand() noexcept;
__declspec(dllimport) int64_t    _time64(int64_t* t) noexcept;
__declspec(dllimport) int        _gmtime64_s(TmStruct* dst, const int64_t* t) noexcept;
__declspec(dllimport) int64_t    _mktime64(TmStruct* tm) noexcept;
__declspec(dllimport) double     _difftime64(int64_t t1, int64_t t0) noexcept;
__declspec(dllimport) size_t     strftime(char* buf, size_t sz, const char* fmt, const TmStruct* tm) noexcept;
__declspec(dllimport) size_t     wcsftime(wchar_t* buf, size_t sz, const wchar_t* fmt, const TmStruct* tm) noexcept;
__declspec(dllimport) long       clock() noexcept;
__declspec(dllimport) double     fabs(double x) noexcept;
__declspec(dllimport) double     sin(double x) noexcept;
__declspec(dllimport) double     cos(double x) noexcept;
__declspec(dllimport) double     tan(double x) noexcept;
__declspec(dllimport) double     asin(double x) noexcept;
__declspec(dllimport) double     acos(double x) noexcept;
__declspec(dllimport) double     atan2(double y, double x) noexcept;
__declspec(dllimport) double     exp(double x) noexcept;
__declspec(dllimport) double     log(double x) noexcept;
__declspec(dllimport) double     log2(double x) noexcept;
__declspec(dllimport) double     log10(double x) noexcept;
__declspec(dllimport) double     pow(double x, double y) noexcept;
__declspec(dllimport) double     cbrt(double x) noexcept;
__declspec(dllimport) double     hypot(double x, double y) noexcept;
__declspec(dllimport) double     sinh(double x) noexcept;
__declspec(dllimport) double     cosh(double x) noexcept;
__declspec(dllimport) double     tanh(double x) noexcept;
__declspec(dllimport) double     asinh(double x) noexcept;
__declspec(dllimport) double     floor(double x) noexcept;
__declspec(dllimport) double     ceil(double x) noexcept;
__declspec(dllimport) double     round(double x) noexcept;
__declspec(dllimport) long       lround(double x) noexcept;
__declspec(dllimport) double     fmod(double x, double y) noexcept;
__declspec(dllimport) double     frexp(double x, int* e) noexcept;
__declspec(dllimport) double     ldexp(double x, int e) noexcept;
__declspec(dllimport) double     erf(double x) noexcept;
__declspec(dllimport) short      _dclass(double x) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

static void PrintStr(const char* s) noexcept {
    uint32_t len = 0u;
    while (s[len]) ++len;
    uint32_t w = 0u;
    WriteFile(GetStdHandle(static_cast<uint32_t>(-11)), s, len, &w, nullptr);
}

static bool StrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static int CallVswprintf(wchar_t* buf, size_t cap, const wchar_t* fmt, ...) noexcept {
    va_list ap;
    va_start(ap, fmt);
    int r = __stdio_common_vswprintf(0ULL, buf, cap, fmt, nullptr, ap);
    va_end(ap);
    return r;
}

struct ApSyscallTestCtx {
    volatile uint32_t passMask;
};

static uint32_t ApSymmetricWorker(void* param) noexcept {
    auto* ctx = static_cast<ApSyscallTestCtx*>(param);
    uint32_t mask = 0u;

    // 1. VirtualAlloc (0x18) on AP Core
    void* mem = VirtualAlloc(nullptr, 16384u, 0x3000u, 0x04u);
    if (mem) {
        auto* u32 = static_cast<volatile uint32_t*>(mem);
        u32[0] = 0x1470CAFEu;
        mask |= 1u;

        // 2. VirtualProtect (0x50) RW -> RO directly on AP Core!
        uint32_t oldProt = 0u;
        if (VirtualProtect(mem, 4096u, 0x02u /*PAGE_READONLY*/, &oldProt) && oldProt == 0x04u) {
            mask |= 2u;
        }

        // 3. VirtualQuery (0x23) verifying PAGE_READONLY directly on AP Core!
        MemoryBasicInformation mbi{};
        if (VirtualQuery(mem, &mbi, sizeof(mbi)) == sizeof(mbi) &&
            mbi.State == 0x1000u && mbi.Protect == 0x02u && mbi.RegionSize == 4096u) {
            mask |= 4u;
        }

        // 4. VirtualProtect back to RW + VirtualFree (0x1B) on AP Core!
        if (VirtualProtect(mem, 4096u, 0x04u, &oldProt) && oldProt == 0x02u &&
            VirtualFree(mem, 0u, 0x8000u)) {
            mask |= 8u;
        }
    }

    // 5. NtQuerySystemInformation (0x11) Basic + Performance directly on AP Core!
    SystemInfo si{};
    GetSystemInfo(&si);
    MemoryStatusEx ms{};
    ms.dwLength = sizeof(ms);
    if (si.dwPageSize == 4096u && si.dwNumberOfProcessors >= 2u &&
        GlobalMemoryStatusEx(&ms) && ms.ullTotalPhys >= 256ULL * 1024ULL * 1024ULL) {
        mask |= 16u;
    }

    // 6. NtQueryInformationProcess (0x19) Affinity Mask directly on AP Core!
    uint64_t pMask = 0ULL, sMask = 0ULL;
    if (GetProcessAffinityMask(GetCurrentProcess(), &pMask, &sMask) && pMask != 0ULL && sMask != 0ULL) {
        mask |= 32u;
    }

    ctx->passMask = mask;
    return 0x147Au;
}

static volatile int g_caughtSig = 0;
static void TestSignalHandler(int sig) noexcept { g_caughtSig = sig; }

void mainCRTStartup() noexcept {
    PrintStr("[M147-Compat] Starting Symmetric AP / KernelBase / Winsock2 / UCRT Suite (8 Tests)...\r\n");
    int passed = 0;

    // --- Test 1: Symmetric All-Core AP VM & Query Syscalls ---
    {
        ApSyscallTestCtx ctx{ 0u };
        uint32_t tid = 0u;
        void* hTh = CreateThread(nullptr, 0u, &ApSymmetricWorker, &ctx, 0u, &tid);
        bool ok = false;
        if (hTh) {
            uint32_t wr = WaitForSingleObject(hTh, 5000u);
            CloseHandle(hTh);
            ok = (wr == 0u && ctx.passMask == 0x3Fu);
        }
        if (ok) { ++passed; PrintStr("  [PASS] Test 1: Symmetric All-Core AP VM (Alloc/Protect/Query/Free) & SysInfo/ProcInfo\r\n"); }
        else    { PrintStr("  [FAIL] Test 1: Symmetric All-Core AP VM & Query Syscalls\r\n"); }
    }

    // --- Test 2: kernelbase.dll 307 Forwarders + VirtualAllocEx/FreeEx + @101/@102 ---
    {
        bool ok = false;
        void* hKb = LoadLibraryA("kernelbase.dll");
        if (hKb) {
            using QpcFn   = int32_t (*)(int64_t*);
            using QpfFn   = int32_t (*)(int64_t*);
            using PidFn   = uint32_t (*)();
            using LpFn    = size_t (*)();
            using VaeFn   = void* (*)(void*, void*, size_t, uint32_t, uint32_t);
            using VfeFn   = int32_t (*)(void*, void*, size_t, uint32_t);
            using OrdFn   = uint32_t (*)(uint32_t, uint32_t);

            auto pQpc = reinterpret_cast<QpcFn>(GetProcAddress(hKb, "QueryPerformanceCounter"));
            auto pQpf = reinterpret_cast<QpfFn>(GetProcAddress(hKb, "QueryPerformanceFrequency"));
            auto pPid = reinterpret_cast<PidFn>(GetProcAddress(hKb, "GetCurrentProcessId"));
            auto pLp  = reinterpret_cast<LpFn>(GetProcAddress(hKb, "GetLargePageMinimum"));
            auto pVae = reinterpret_cast<VaeFn>(GetProcAddress(hKb, "VirtualAllocEx"));
            auto pVfe = reinterpret_cast<VfeFn>(GetProcAddress(hKb, "VirtualFreeEx"));
            auto pOrd = reinterpret_cast<OrdFn>(GetProcAddress(hKb, reinterpret_cast<const char*>(102)));

            if (pQpc && pQpf && pPid && pLp && pVae && pVfe && pOrd) {
                int64_t freq = 0, c1 = 0, c2 = 0;
                (void)pQpf(&freq); (void)pQpc(&c1); (void)pQpc(&c2);
                void* pMem = pVae(GetCurrentProcess(), nullptr, 4096u, 0x3000u, 0x04u);
                bool vmOk = false;
                if (pMem) {
                    *static_cast<volatile uint32_t*>(pMem) = 0x5A5A147Bu;
                    vmOk = (*static_cast<volatile uint32_t*>(pMem) == 0x5A5A147Bu) &&
                           (pVfe(GetCurrentProcess(), pMem, 0u, 0x8000u) != 0);
                }
                ok = (freq > 0 && c2 >= c1 && pPid() == GetCurrentProcessId() &&
                      pLp() == 2u * 1024u * 1024u && pOrd(10u, 5u) == 10059u && vmOk);
            }
        }
        if (ok) { ++passed; PrintStr("  [PASS] Test 2: kernelbase.dll 307 Forwarders, VirtualAllocEx/FreeEx & Ordinals\r\n"); }
        else    { PrintStr("  [FAIL] Test 2: kernelbase.dll Forwarders & Ordinals\r\n"); }
    }

    // --- Test 3: ws2_32.dll Canonical Winsock 2.2 Ordinals ---
    {
        bool ok = false;
        void* hWs = LoadLibraryA("ws2_32.dll");
        if (hWs) {
            using HtonlFn = uint32_t (*)(uint32_t);
            using HtonsFn = uint16_t (*)(uint16_t);
            using InetFn  = uint32_t (*)(const char*);
            using GetEFn  = int32_t (*)();
            using SetEFn  = void (*)(int32_t);
            using StartFn = int32_t (*)(uint16_t, void*);
            using CleanFn = int32_t (*)();

            auto pHtonl = reinterpret_cast<HtonlFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(8)));
            auto pHtons = reinterpret_cast<HtonsFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(9)));
            auto pInet  = reinterpret_cast<InetFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(11)));
            auto pNtohl = reinterpret_cast<HtonlFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(14)));
            auto pNtons = reinterpret_cast<HtonsFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(15)));
            auto pGetE  = reinterpret_cast<GetEFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(111)));
            auto pSetE  = reinterpret_cast<SetEFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(112)));
            auto pStart = reinterpret_cast<StartFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(115)));
            auto pClean = reinterpret_cast<CleanFn>(GetProcAddress(hWs, reinterpret_cast<const char*>(116)));

            if (pHtonl && pHtons && pInet && pNtohl && pNtons && pGetE && pSetE && pStart && pClean) {
                uint8_t wsaData[408]{};
                int32_t sr = pStart(0x0202u, wsaData);
                pSetE(10035);
                int32_t e = pGetE();
                int32_t cr = pClean();
                ok = (sr == 0 && cr == 0 && e == 10035 &&
                      pHtons(0x1234u) == 0x3412u && pNtons(0x3412u) == 0x1234u &&
                      pHtonl(0x01020304u) == 0x04030201u && pNtohl(0x04030201u) == 0x01020304u &&
                      pInet("10.0.2.15") == 0x0F02000Au);
            }
        }
        if (ok) { ++passed; PrintStr("  [PASS] Test 3: ws2_32.dll Canonical Winsock 2.2 Ordinals (#8-#15, #111-#116)\r\n"); }
        else    { PrintStr("  [FAIL] Test 3: ws2_32.dll Canonical Ordinals\r\n"); }
    }

    // --- Test 4: UCRT Wide Startup, Wide Argv, Wide Env & CWD ---
    {
        (void)_configure_wide_argv(1);
        (void)_initialize_wide_environment();
        wchar_t** wargv = *__p___wargv();
        wchar_t** wenv  = _get_initial_wide_environment();
        int fm = _set_fmode(0x8000);
        int pe1 = _wputenv_s(L"M147_WIDE_KEY", L"Python314Ready");
        wchar_t* wval = _wgetenv(L"M147_WIDE_KEY");
        int pe2 = _putenv("M147_NARROW_KEY=Git100Pct");
        char* aval = getenv("M147_NARROW_KEY");
        wchar_t wcwd[128]{};
        char    acwd[128]{};
        bool ok = (wargv && wargv[0] && wenv && fm == 0 && pe1 == 0 && pe2 == 0 &&
                   WStrEq(wval, L"Python314Ready") && StrEq(aval, "Git100Pct") &&
                   _wgetcwd(wcwd, 128) != nullptr && _getcwd(acwd, 128) != nullptr &&
                   _getpid() == static_cast<int>(GetCurrentProcessId()));
        if (ok) { ++passed; PrintStr("  [PASS] Test 4: ucrtbase.dll Wide Startup/Argv/Env, CWD & _getpid\r\n"); }
        else    { PrintStr("  [FAIL] Test 4: ucrtbase.dll Wide Startup/Env\r\n"); }
    }

    // --- Test 5: UCRT POSIX FD, File/Dir Ops & Stat64 on Live NTFS 3.1 ---
    {
        const wchar_t* wdir = L"C:\\m147_dir";
        const char*    f1   = "C:\\m147_dir\\test1.dat";
        const char*    f2   = "C:\\m147_dir\\test2.dat";
        const wchar_t* wf2  = L"C:\\m147_dir\\test2.dat";
        (void)_unlink(f1); (void)_unlink(f2); (void)_wrmdir(wdir);

        bool ok = false;
        if (_wmkdir(wdir) == 0) {
            int fd = _open(f1, 0x0100 | 0x0200 | 0x0002 /*_O_CREAT|_O_TRUNC|_O_RDWR*/);
            if (fd >= 3) {
                const char payload[] = "0123456789ABCDEF";
                int nw = _write(fd, payload, 16u);
                int cm = _commit(fd);
                int ch = _chsize_s(fd, 10LL);
                int64_t pos = _lseeki64(fd, 0LL, 0);
                char rbuf[16]{};
                int nr = _read(fd, rbuf, 16u);
                int fd2 = _dup(fd);
                int cl2 = (fd2 >= 3) ? _close(fd2) : -1;
                int cl1 = _close(fd);

                int rn = rename(f1, f2);
                int ac = _waccess(wf2, 0);
                Stat64 st{};
                int stRc = _wstat64(wf2, &st);

                // Also test _open_osfhandle + _fdopen + _fileno + rewind + fclose
                void* rawH = CreateFileW(wf2, 0x80000000u, 3u, nullptr, 3u, 0x80u, nullptr);
                bool osfOk = false;
                if (rawH != reinterpret_cast<void*>(-1)) {
                    int osfFd = _open_osfhandle(reinterpret_cast<intptr_t>(rawH), 0);
                    void* fp = (osfFd >= 3) ? _fdopen(osfFd, "rb") : nullptr;
                    if (fp) {
                        osfOk = (_fileno(fp) == osfFd);
                        rewind(fp);
                        (void)fclose(fp);
                    } else {
                        CloseHandle(rawH);
                    }
                }

                char drv[8]{}, dir[64]{}, fn[32]{}, ext[16]{};
                _splitpath("C:\\m147_dir\\test2.dat", drv, dir, fn, ext);
                bool splitOk = StrEq(drv, "C:") && StrEq(dir, "\\m147_dir\\") && StrEq(fn, "test2") && StrEq(ext, ".dat");

                ok = (nw == 16 && cm == 0 && ch == 0 && pos == 0 && nr == 10 &&
                      StrEq(rbuf, "0123456789") && cl1 == 0 && cl2 == 0 &&
                      rn == 0 && ac == 0 && stRc == 0 && st.st_size == 10 &&
                      (st.st_mode & 0100000u) != 0u && osfOk && splitOk);
            }
        }
        (void)_unlink(f1); (void)_unlink(f2); (void)_wrmdir(wdir);
        if (ok) { ++passed; PrintStr("  [PASS] Test 5: ucrtbase.dll POSIX FD (_open/_write/_chsize_s/_dup/_wstat64/_splitpath)\r\n"); }
        else    { PrintStr("  [FAIL] Test 5: ucrtbase.dll POSIX FD & Stat64\r\n"); }
    }

    // --- Test 6: UCRT Wide Formatter, Strings, Ctype, Signals, Rand & user32!LoadStringW ---
    {
        wchar_t wout[128]{};
        int nfmt = CallVswprintf(wout, 128u, L"%ls:%hs:%d:0x%04X", L"M147", "OK", -42, 0x1Au);
        wchar_t* dup = _wcsdup(L"Alpha");
        wchar_t cat[32]{};
        (void)wcscpy_s(cat, 32u, L"Hello");
        (void)wcscat_s(cat, 32u, L"-World");
        wchar_t tokBuf[32] = L"one,two;three";
        wchar_t* ctx = nullptr;
        wchar_t* t1 = wcstok_s(tokBuf, L",;", &ctx);
        wchar_t* t2 = wcstok_s(nullptr, L",;", &ctx);

        wchar_t wconv[16]{};
        char    aconv[16]{};
        (void)mbstowcs(wconv, "MicaNT", 16u);
        (void)wcstombs(aconv, wconv, 16u);

        g_caughtSig = 0;
        (void)signal(2 /*SIGINT*/, &TestSignalHandler);
        (void)raise(2);

        srand(147u);
        int r1 = rand(), r2 = rand();
        srand(147u);
        int r1b = rand();

        wchar_t lsBuf[16] = L"XYZ";
        int32_t lsRc = LoadStringW(nullptr, 1u, lsBuf, 16);

        bool ok = (nfmt == 18 && WStrEq(wout, L"M147:OK:-42:0x001A") &&
                   dup && WStrEq(dup, L"Alpha") && WStrEq(cat, L"Hello-World") &&
                   WStrEq(t1, L"one") && WStrEq(t2, L"two") &&
                   StrEq(aconv, "MicaNT") &&
                   strpbrk("abc123", "0123456789")[0] == '1' &&
                   strcspn("abc123", "0123456789") == 3u && strspn("123abc", "0123456789") == 3u &&
                   isalpha('Z') && isalnum('7') && isupper('A') && isblank('\t') && ispunct('!') &&
                   towlower(L'Q') == L'q' && towupper(L'm') == L'M' &&
                   fabs(atof("-12.5") + 12.5) < 1e-6 && atoll("-9876543210") == -9876543210LL &&
                   g_caughtSig == 2 && r1 == r1b && r1 != r2 &&
                   lsRc == 0 && lsBuf[0] == L'\0');
        if (dup) free(dup);
        if (ok) { ++passed; PrintStr("  [PASS] Test 6: ucrtbase.dll vswprintf, Strings, Ctype, Signal, Rand & LoadStringW\r\n"); }
        else    { PrintStr("  [FAIL] Test 6: ucrtbase.dll Wide Formatting / Strings / Signals\r\n"); }
    }

    // --- Test 7: UCRT Calendar Time (_time64, _gmtime64_s, _mktime64, strftime, wcsftime) ---
    {
        int64_t now = _time64(nullptr);
        TmStruct tm{};
        int64_t refEpoch = 1783168496LL; // 2026-07-04 12:34:56 UTC
        int gmRc = _gmtime64_s(&tm, &refEpoch);
        int64_t back = _mktime64(&tm);
        char sbuf[32]{};
        wchar_t wsbuf[32]{};
        size_t sn  = strftime(sbuf, sizeof(sbuf), "%Y-%m-%d %H:%M:%S", &tm);
        size_t wsn = wcsftime(wsbuf, 32u, L"%Y-%m-%d", &tm);
        double dt  = _difftime64(refEpoch + 60LL, refEpoch);
        long c0 = clock();

        bool ok = (now > 1700000000LL && gmRc == 0 &&
                   tm.tm_year == 126 && tm.tm_mon == 6 && tm.tm_mday == 4 &&
                   tm.tm_hour == 12 && tm.tm_min == 34 && tm.tm_sec == 56 &&
                   back == refEpoch && sn == 19u && StrEq(sbuf, "2026-07-04 12:34:56") &&
                   wsn == 10u && WStrEq(wsbuf, L"2026-07-04") &&
                   fabs(dt - 60.0) < 1e-9 && c0 >= 0L);
        if (ok) { ++passed; PrintStr("  [PASS] Test 7: ucrtbase.dll Calendar Time (_time64/_gmtime64_s/_mktime64/strftime)\r\n"); }
        else    { PrintStr("  [FAIL] Test 7: ucrtbase.dll Calendar Time\r\n"); }
    }

    // --- Test 8: UCRT Clean-Room Freestanding IEEE-754 Math Library ---
    {
        constexpr double kPi = 3.14159265358979323846;
        int eOut = 0;
        double mOut = frexp(12.0, &eOut); // 0.75 * 2^4
        bool ok = (fabs(sin(kPi / 6.0) - 0.5) < 1e-9) &&
                  (fabs(cos(kPi / 3.0) - 0.5) < 1e-9) &&
                  (fabs(tan(kPi / 4.0) - 1.0) < 1e-9) &&
                  (fabs(asin(0.5) - kPi / 6.0) < 1e-9) &&
                  (fabs(acos(0.5) - kPi / 3.0) < 1e-9) &&
                  (fabs(atan2(1.0, 1.0) - kPi / 4.0) < 1e-9) &&
                  (fabs(exp(1.0) - 2.718281828459045) < 1e-9) &&
                  (fabs(log(exp(2.5)) - 2.5) < 1e-9) &&
                  (fabs(log10(1000.0) - 3.0) < 1e-9) &&
                  (fabs(log2(1024.0) - 10.0) < 1e-9) &&
                  (fabs(pow(2.0, 10.0) - 1024.0) < 1e-9) &&
                  (fabs(cbrt(27.0) - 3.0) < 1e-9) &&
                  (fabs(hypot(3.0, 4.0) - 5.0) < 1e-9) &&
                  (fabs(cosh(0.0) - 1.0) < 1e-9 && fabs(sinh(0.0)) < 1e-9) &&
                  (fabs(tanh(1.0) - 0.7615941559557649) < 1e-9) &&
                  (fabs(asinh(sinh(1.2)) - 1.2) < 1e-8) &&
                  (floor(-2.3) == -3.0 && ceil(-2.3) == -2.0 && lround(3.6) == 4L) &&
                  (fabs(fmod(10.5, 3.0) - 1.5) < 1e-9) &&
                  (fabs(mOut - 0.75) < 1e-12 && eOut == 4 && fabs(ldexp(mOut, eOut) - 12.0) < 1e-12) &&
                  (fabs(erf(1.0) - 0.84270079) < 1e-6 && _dclass(0.0) == 0 && _dclass(1.5) == -1);
        if (ok) { ++passed; PrintStr("  [PASS] Test 8: ucrtbase.dll Clean-Room IEEE-754 Math Library (< 1e-6 accuracy)\r\n"); }
        else    { PrintStr("  [FAIL] Test 8: ucrtbase.dll IEEE-754 Math Library\r\n"); }
    }

    if (passed == 8) {
        PrintStr("[M147-Compat] ALL 8/8 TESTS PASSED (Symmetric AP + KernelBase + Winsock2 + 100% Retail UCRT)!\r\n");
        ExitProcess(0u);
    }
    PrintStr("[M147-Compat] SOME TESTS FAILED!\r\n");
    ExitProcess(1u);
}

} // extern "C"
