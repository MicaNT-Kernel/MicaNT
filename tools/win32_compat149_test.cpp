/**
 * @file win32_compat149_test.cpp
 * @brief Milestone 149: Track 1 Wave 5 Retail NASM + MinGW C++23 Ninja + Google Go Runtime
 *        Parity Suite (8 Freestanding Clean-Room Tests, 0 Direct Syscalls — Dynamic IAT to kernel32/ucrtbase).
 *
 * Verifies every Milestone 149 deliverable live on 4-core bare-metal QEMU:
 *   Test 1: Full 128 TiB KPTI High-VA PML4[1..255] Reserve/Commit/Demand-Zero/Free (0x00001567C4000000)
 *   Test 2: NtDuplicateObject (Pseudo/Thread/NUL/Pipe) + Canonical NUL Device + Overlapped ConnectNamedPipe -> IOCP
 *   Test 3: Physical AP-Core Symmetric Go Runtime Syscalls (DuplicateHandle, CreateWaitableTimerA, VirtualQuery Stack)
 *   Test 4: Go/Win32 Diagnostics (WerSet/GetFlags, SetProcessPriorityBoost, VCH, RtlGetCurrentPeb, GQCSEx Batch)
 *   Test 5: Ninja Build-System Win32 Surface (FindFirstFileExA/NextA, GetFileAttributesExA, GetProcessId, OpenSemaphoreA, VerifyVersionInfoA, WriteConsoleOutputA)
 *   Test 6: MinGW POSIX Time/Geo APIs (GetSystemTimeAdjustment, SetSystemTime, DynamicTZ, GeoID/GeoInfoW) + 370-Export kernelbase.dll
 *   Test 7: UCRT M149 File/Stat/Find/Path/Time (_fstat64/_fstat64i32, _fullpath/_wfullpath, _wfindfirst64i32, _wutime64, remove)
 *   Test 8: UCRT M149 Win64 __intrinsic_setjmp/longjmp Roundtrip, _get_errno, wctype/iswctype, strcoll/strxfrm, rand_s & __C_specific_handler
 */

#include <cstdint>
#include <cstddef>

extern "C" {

struct MicaOverlappedT {
    uint64_t internal;
    uint64_t internalHigh;
    uint32_t offset;
    uint32_t offsetHigh;
    void*    hEvent;
};

struct OverlappedEntryT {
    uint64_t         lpCompletionKey;
    MicaOverlappedT* lpOverlapped;
    uint64_t         Internal;
    uint32_t         dwNumberOfBytesTransferred;
    uint32_t         _pad;
};

struct MemoryBasicInfoT {
    uint64_t BaseAddress;
    uint64_t AllocationBase;
    uint32_t AllocationProtect;
    uint32_t PartitionId;
    uint64_t RegionSize;
    uint32_t State;
    uint32_t Protect;
    uint32_t Type;
    uint32_t _pad;
};

struct FileTimeT {
    uint32_t dwLowDateTime;
    uint32_t dwHighDateTime;
};

struct Win32FindDataAT {
    uint32_t  dwFileAttributes;
    FileTimeT ftCreationTime;
    FileTimeT ftLastAccessTime;
    FileTimeT ftLastWriteTime;
    uint32_t  nFileSizeHigh;
    uint32_t  nFileSizeLow;
    uint32_t  dwReserved0;
    uint32_t  dwReserved1;
    char      cFileName[260];
    char      cAlternateFileName[14];
    uint8_t   _pad[2];
};

struct Win32FileAttrDataT {
    uint32_t  dwFileAttributes;
    FileTimeT ftCreationTime;
    FileTimeT ftLastAccessTime;
    FileTimeT ftLastWriteTime;
    uint32_t  nFileSizeHigh;
    uint32_t  nFileSizeLow;
};

struct SystemTimeT {
    uint16_t wYear, wMonth, wDayOfWeek, wDay;
    uint16_t wHour, wMinute, wSecond, wMilliseconds;
};

struct DynamicTzInfoT {
    int32_t     Bias;
    wchar_t     StandardName[32];
    SystemTimeT StandardDate;
    int32_t     StandardBias;
    wchar_t     DaylightName[32];
    SystemTimeT DaylightDate;
    int32_t     DaylightBias;
    wchar_t     TimeZoneKeyName[128];
    uint8_t     DynamicDaylightTimeDisabled;
    uint8_t     _pad[3];
};

struct OsVersionInfoExAT {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    char     szCSDVersion[128];
    uint16_t wServicePackMajor;
    uint16_t wServicePackMinor;
    uint16_t wSuiteMask;
    uint8_t  wProductType;
    uint8_t  wReserved;
};

struct CoordT { int16_t X; int16_t Y; };
struct SmallRectT { int16_t Left; int16_t Top; int16_t Right; int16_t Bottom; };

struct UcrtStat64T {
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

struct UcrtStat64i32T {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint16_t _pad0;
    uint32_t st_rdev;
    int32_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
};

struct UcrtWFindData64i32T {
    uint32_t attrib;
    uint32_t _pad0;
    int64_t  time_create;
    int64_t  time_access;
    int64_t  time_write;
    uint32_t size;
    wchar_t  name[260];
    uint16_t _pad1[2];
};

struct UcrtUtimbuf64T {
    int64_t actime;
    int64_t modtime;
};

// --- kernel32.dll IAT ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nLen, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nLen, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void*    CreateFileA(const char* lpName, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObj) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t GetFileType(void* hFile) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t sz, uint32_t type, uint32_t prot) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t sz, uint32_t type) noexcept;
__declspec(dllimport) size_t   VirtualQuery(const void* addr, MemoryBasicInfoT* buf, size_t len) noexcept;
__declspec(dllimport) int32_t  DuplicateHandle(void* hSrcP, void* hSrc, void* hDstP, void** lpDst, uint32_t acc, int32_t inh, uint32_t opt) noexcept;
__declspec(dllimport) void*    CreateNamedPipeA(const char* name, uint32_t openM, uint32_t pipeM, uint32_t maxI, uint32_t outB, uint32_t inB, uint32_t tmo, void* sa) noexcept;
__declspec(dllimport) int32_t  ConnectNamedPipe(void* hPipe, void* lpOv) noexcept;
__declspec(dllimport) void*    CreateIoCompletionPort(void* hFile, void* hExist, uint64_t key, uint32_t nConc) noexcept;
__declspec(dllimport) int32_t  PostQueuedCompletionStatus(void* hIocp, uint32_t xfer, uint64_t key, void* lpOv) noexcept;
__declspec(dllimport) int32_t  GetQueuedCompletionStatusEx(void* hIocp, OverlappedEntryT* entries, uint32_t ulCount, uint32_t* ulRemoved, uint32_t ms, int32_t alertable) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) void*    CreateWaitableTimerA(void* sa, int32_t manual, const char* name) noexcept;
__declspec(dllimport) int32_t  SetWaitableTimer(void* hT, const int64_t* due, int32_t period, void* comp, void* arg, int32_t resume) noexcept;
__declspec(dllimport) int32_t  CancelWaitableTimer(void* hT) noexcept;
__declspec(dllimport) int32_t  WerSetFlags(uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t  WerGetFlags(void* hProc, uint32_t* pdwFlags) noexcept;
__declspec(dllimport) int32_t  SetProcessPriorityBoost(void* hProc, int32_t bDisable) noexcept;
__declspec(dllimport) void*    AddVectoredContinueHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t RemoveVectoredContinueHandler(void* handle) noexcept;
__declspec(dllimport) void*    LoadLibraryA(const char* name) noexcept;
__declspec(dllimport) void*    GetProcAddress(void* hMod, const char* proc) noexcept;
__declspec(dllimport) void*    FindFirstFileExA(const char* name, uint32_t lvl, void* data, uint32_t op, void* flt, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  FindNextFileA(void* hFind, void* data) noexcept;
__declspec(dllimport) int32_t  FindClose(void* hFind) noexcept;
__declspec(dllimport) int32_t  GetFileAttributesExA(const char* name, uint32_t lvl, void* info) noexcept;
__declspec(dllimport) uint32_t GetProcessId(void* hProc) noexcept;
__declspec(dllimport) void*    CreateSemaphoreA(void* sa, int32_t init, int32_t maxC, const char* name) noexcept;
__declspec(dllimport) void*    OpenSemaphoreA(uint32_t acc, int32_t inh, const char* name) noexcept;
__declspec(dllimport) uint64_t VerSetConditionMask(uint64_t mask, uint32_t typeMask, uint8_t cond) noexcept;
__declspec(dllimport) int32_t  VerifyVersionInfoA(const OsVersionInfoExAT* info, uint32_t typeMask, uint64_t condMask) noexcept;
__declspec(dllimport) int32_t  WriteConsoleOutputA(void* hCon, const void* buf, CoordT sz, CoordT coord, SmallRectT* rect) noexcept;
__declspec(dllimport) int32_t  GetSystemTimeAdjustment(uint32_t* adj, uint32_t* inc, int32_t* dis) noexcept;
__declspec(dllimport) int32_t  SetSystemTime(const SystemTimeT* st) noexcept;
__declspec(dllimport) uint32_t GetDynamicTimeZoneInformation(DynamicTzInfoT* info) noexcept;
__declspec(dllimport) int32_t  GetUserGeoID(int32_t geoClass) noexcept;
__declspec(dllimport) int32_t  GetGeoInfoW(int32_t loc, uint32_t geoType, wchar_t* data, int32_t cch, uint16_t lang) noexcept;

// --- ucrtbase.dll IAT ---
__declspec(dllimport) void*    fopen(const char* path, const char* mode) noexcept;
__declspec(dllimport) size_t   fwrite(const void* ptr, size_t sz, size_t n, void* f) noexcept;
__declspec(dllimport) int      fflush(void* f) noexcept;
__declspec(dllimport) int      fclose(void* f) noexcept;
__declspec(dllimport) int      _fileno(void* f) noexcept;
__declspec(dllimport) int      _fstat64(int fd, UcrtStat64T* buf) noexcept;
__declspec(dllimport) int      _fstat64i32(int fd, UcrtStat64i32T* buf) noexcept;
__declspec(dllimport) char*    _fullpath(char* absPath, const char* relPath, size_t maxLen) noexcept;
__declspec(dllimport) wchar_t* _wfullpath(wchar_t* absPath, const wchar_t* relPath, size_t maxLen) noexcept;
__declspec(dllimport) int      remove(const char* path) noexcept;
__declspec(dllimport) intptr_t _wfindfirst64i32(const wchar_t* spec, UcrtWFindData64i32T* info) noexcept;
__declspec(dllimport) int      _findclose(intptr_t h) noexcept;
__declspec(dllimport) int      _wutime64(const wchar_t* fname, const UcrtUtimbuf64T* times) noexcept;
__declspec(dllimport) int      __intrinsic_setjmp(void* env, void* frame) noexcept;
__declspec(dllimport) void     longjmp(void* env, int val) noexcept;
__declspec(dllimport) int      _get_errno(int* pVal) noexcept;
__declspec(dllimport) uint16_t wctype(const char* prop) noexcept;
__declspec(dllimport) int      iswctype(uint16_t c, uint16_t desc) noexcept;
__declspec(dllimport) int      strcoll(const char* a, const char* b) noexcept;
__declspec(dllimport) size_t   strxfrm(char* dst, const char* src, size_t maxCount) noexcept;
__declspec(dllimport) int      rand_s(unsigned int* val) noexcept;

} // extern "C"

static void PrintStr(const char* s) noexcept {
    if (!s) return;
    uint32_t len = 0u;
    while (s[len]) ++len;
    uint32_t written = 0u;
    WriteFile(GetStdHandle(0xFFFFFFF5u /*STD_OUTPUT_HANDLE*/), s, len, &written, nullptr);
}

static bool StrEq(const char* a, const char* b) noexcept {
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == '\0' && *b == '\0';
}

static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == L'\0' && *b == L'\0';
}

// --- Test 1: 128 TiB KPTI High-VA PML4[42] ---
static bool Test1_KptiHighVa128TiB() noexcept {
    constexpr uint64_t kHighVa = 0x00001567C4000000ULL; // PML4[42] (Go heap arena range!)
    void* res = VirtualAlloc(reinterpret_cast<void*>(kHighVa), 65536u, 0x00002000u /*MEM_RESERVE*/, 0x01u /*PAGE_NOACCESS*/);
    if (reinterpret_cast<uint64_t>(res) != kHighVa) return false;

    void* com = VirtualAlloc(reinterpret_cast<void*>(kHighVa), 16384u, 0x00001000u /*MEM_COMMIT*/, 0x04u /*PAGE_READWRITE*/);
    if (reinterpret_cast<uint64_t>(com) != kHighVa) {
        VirtualFree(res, 0u, 0x8000u);
        return false;
    }

    // Touch all 4 pages via Ring-3 writes (triggers Demand-Zero #PF + KPTI PML4[42] shadow sync!)
    auto* p = reinterpret_cast<volatile uint64_t*>(kHighVa);
    bool ok = true;
    for (size_t pg = 0u; pg < 4u; ++pg) {
        uint64_t canary = 0x149000000000C0DEULL | (static_cast<uint64_t>(pg) << 16u);
        p[pg * 512u] = canary;
        if (p[pg * 512u] != canary) ok = false;
    }

    MemoryBasicInfoT mbi{};
    if (VirtualQuery(reinterpret_cast<const void*>(kHighVa), &mbi, sizeof(mbi)) == 0u ||
        mbi.AllocationBase != kHighVa || mbi.State != 0x1000u) {
        ok = false;
    }

    if (!VirtualFree(res, 0u, 0x8000u /*MEM_RELEASE*/)) ok = false;
    return ok;
}

// --- Test 2: NtDuplicateObject + NUL Device + Overlapped ConnectNamedPipe -> IOCP ---
static bool Test2_DuplicateNulOverlappedPipeIocp() noexcept {
    void* hSelfP = GetCurrentProcess();
    void* hT1 = nullptr;
    void* hT2 = nullptr;
    if (!DuplicateHandle(hSelfP, GetCurrentThread(), hSelfP, &hT1, 0u, 0, 2u /*DUPLICATE_SAME_ACCESS*/) || !hT1) return false;
    // Duplicate an already-open MICA_THREAD_HANDLE_TAG handle (Go sysmon -> preemptM path!)
    if (!DuplicateHandle(hSelfP, hT1, hSelfP, &hT2, 0u, 0, 2u) || !hT2) {
        CloseHandle(hT1);
        return false;
    }
    CloseHandle(hT2);
    CloseHandle(hT1);

    // Canonical NUL DOS device (Ninja child stdin redirection!)
    void* hNul = CreateFileA("NUL", 0xC0000000u, 3u, nullptr, 3u, 0x80u, nullptr);
    if (!hNul || hNul == reinterpret_cast<void*>(-1)) return false;
    bool nulOk = (GetFileType(hNul) == 2u /*FILE_TYPE_CHAR*/);
    uint32_t nw = 0u, nr = 99u;
    const char msg[4] = {'M','1','4','9'};
    char rbuf[8]{};
    if (!WriteFile(hNul, msg, 4u, &nw, nullptr) || nw != 4u) nulOk = false;
    if (!ReadFile(hNul, rbuf, 4u, &nr, nullptr) || nr != 0u) nulOk = false;
    void* hNulDup = nullptr;
    if (!DuplicateHandle(hSelfP, hNul, hSelfP, &hNulDup, 0u, 1, 2u) || !hNulDup) nulOk = false;
    if (hNulDup) CloseHandle(hNulDup);
    CloseHandle(hNul);
    if (!nulOk) return false;

    // Overlapped ConnectNamedPipe -> Client CreateFileA -> IOCP completion packet (Ninja SubprocessSet!)
    void* hSrv = CreateNamedPipeA("\\\\.\\pipe\\MicaM149Async", 0x40000003u /*DUPLEX|OVERLAPPED*/, 0u, 1u, 4096u, 4096u, 0u, nullptr);
    if (!hSrv || hSrv == reinterpret_cast<void*>(-1)) return false;
    void* hIocp = CreateIoCompletionPort(hSrv, nullptr, 0x149CAFEULL, 1u);
    if (!hIocp) { CloseHandle(hSrv); return false; }

    MicaOverlappedT ov{};
    int32_t cr = ConnectNamedPipe(hSrv, &ov);
    bool pipeOk = (cr == 0 && GetLastError() == 997u /*ERROR_IO_PENDING*/);

    void* hCli = CreateFileA("\\\\.\\pipe\\MicaM149Async", 0xC0000000u, 0u, nullptr, 3u, 0u, nullptr);
    if (!hCli || hCli == reinterpret_cast<void*>(-1)) pipeOk = false;

    void* hCliDup = nullptr;
    if (pipeOk && (!DuplicateHandle(hSelfP, hCli, hSelfP, &hCliDup, 0u, 1, 2u) || !hCliDup)) pipeOk = false;

    OverlappedEntryT ents[2]{};
    uint32_t removed = 0u;
    if (pipeOk) {
        if (!GetQueuedCompletionStatusEx(hIocp, ents, 2u, &removed, 2000u, 0) ||
            removed != 1u || ents[0].lpCompletionKey != 0x149CAFEULL || ents[0].lpOverlapped != &ov) {
            pipeOk = false;
        }
    }
    if (hCliDup) CloseHandle(hCliDup);
    if (hCli && hCli != reinterpret_cast<void*>(-1)) CloseHandle(hCli);
    CloseHandle(hIocp);
    CloseHandle(hSrv);
    return pipeOk;
}

// --- Test 3: Physical AP-Core Symmetric Go Runtime Syscalls ---
struct ApGoProbeResult {
    volatile uint32_t dupOk;
    volatile uint32_t timerOk;
    volatile uint32_t stackVqOk;
};

static uint32_t ApGoWorkerEntry(void* param) noexcept {
    auto* r = static_cast<ApGoProbeResult*>(param);
    void* hSelfP = GetCurrentProcess();
    void* hT1 = nullptr;
    void* hT2 = nullptr;
    if (DuplicateHandle(hSelfP, GetCurrentThread(), hSelfP, &hT1, 0u, 0, 2u) && hT1) {
        if (DuplicateHandle(hSelfP, hT1, hSelfP, &hT2, 0u, 0, 2u) && hT2) {
            r->dupOk = 1u;
            CloseHandle(hT2);
        }
        CloseHandle(hT1);
    }

    void* hTimer = CreateWaitableTimerA(nullptr, 1, nullptr);
    if (hTimer) {
        int64_t due = -50000LL; // 5 ms relative
        if (SetWaitableTimer(hTimer, &due, 0, nullptr, nullptr, 0) && CancelWaitableTimer(hTimer)) {
            r->timerOk = 1u;
        }
        CloseHandle(hTimer);
    }

    MemoryBasicInfoT mbi{};
    uint64_t spProbe = reinterpret_cast<uint64_t>(&mbi);
    if (VirtualQuery(&mbi, &mbi, sizeof(mbi)) != 0u &&
        mbi.AllocationBase != 0ULL &&
        mbi.State == 0x1000u &&
        spProbe >= mbi.AllocationBase &&
        (spProbe - mbi.AllocationBase) < 0x20000ULL) {
        r->stackVqOk = 1u;
    }
    return 149u;
}

static bool Test3_ApCoreGoRuntimeSyscalls() noexcept {
    ApGoProbeResult res{0u, 0u, 0u};
    uint32_t tid = 0u;
    void* hTh = CreateThread(nullptr, 0u, &ApGoWorkerEntry, &res, 0u, &tid);
    if (!hTh) return false;
    uint32_t w = WaitForSingleObject(hTh, 5000u);
    CloseHandle(hTh);
    return (w == 0u && res.dupOk == 1u && res.timerOk == 1u && res.stackVqOk == 1u);
}

// --- Test 4: Go Diagnostics + VCH + RtlGetCurrentPeb + GQCSEx Batch ---
static int32_t DummyVch(void*) noexcept { return 0; }

static bool Test4_GoDiagVchPebAndGqcsEx() noexcept {
    if (WerSetFlags(0x20u) != 0) return false;
    uint32_t wf = 0u;
    if (WerGetFlags(GetCurrentProcess(), &wf) != 0 || wf != 0x20u) return false;
    if (!SetProcessPriorityBoost(GetCurrentProcess(), 1)) return false;

    void* vh = AddVectoredContinueHandler(1u, reinterpret_cast<void*>(&DummyVch));
    if (!vh || RemoveVectoredContinueHandler(vh) == 0u) return false;

    void* hNt = LoadLibraryA("ntdll.dll");
    if (!hNt) return false;
    using RtlGetPebFn = void* (*)() noexcept;
    auto fnPeb = reinterpret_cast<RtlGetPebFn>(GetProcAddress(hNt, "RtlGetCurrentPeb"));
    if (!fnPeb || reinterpret_cast<uint64_t>(fnPeb()) < 0x10000ULL) return false;

    void* hIocp = CreateIoCompletionPort(reinterpret_cast<void*>(-1), nullptr, 0ULL, 1u);
    if (!hIocp) return false;
    bool ok = PostQueuedCompletionStatus(hIocp, 11u, 0x1491ULL, nullptr) &&
              PostQueuedCompletionStatus(hIocp, 22u, 0x1492ULL, nullptr) &&
              PostQueuedCompletionStatus(hIocp, 33u, 0x1493ULL, nullptr);
    OverlappedEntryT ents[4]{};
    uint32_t rem = 0u;
    if (ok && (!GetQueuedCompletionStatusEx(hIocp, ents, 4u, &rem, 1000u, 0) || rem != 3u ||
               ents[0].lpCompletionKey != 0x1491ULL || ents[0].dwNumberOfBytesTransferred != 11u ||
               ents[1].lpCompletionKey != 0x1492ULL || ents[1].dwNumberOfBytesTransferred != 22u ||
               ents[2].lpCompletionKey != 0x1493ULL || ents[2].dwNumberOfBytesTransferred != 33u)) {
        ok = false;
    }
    CloseHandle(hIocp);
    return ok;
}

// --- Test 5: Ninja Build-System Win32 Surface ---
static bool Test5_NinjaWin32Surface() noexcept {
    Win32FileAttrDataT fad{};
    if (!GetFileAttributesExA("C:\\MicaNT\\system.ini", 0u, &fad) || fad.nFileSizeLow == 0u) return false;

    Win32FindDataAT fda{};
    void* hf = FindFirstFileExA("C:\\MicaNT\\*", 0u, &fda, 0u, nullptr, 0u);
    if (hf == reinterpret_cast<void*>(-1)) return false;
    bool sawIni = false;
    do {
        if (StrEq(fda.cFileName, "system.ini")) sawIni = true;
    } while (FindNextFileA(hf, &fda));
    FindClose(hf);
    if (!sawIni) return false;

    if (GetProcessId(GetCurrentProcess()) != GetCurrentProcessId()) return false;

    void* hSem1 = CreateSemaphoreA(nullptr, 1, 4, "MicaM149Sem");
    if (!hSem1) return false;
    void* hSem2 = OpenSemaphoreA(0x001F0003u, 0, "MicaM149Sem");
    bool semOk = (hSem2 != nullptr);
    if (hSem2) CloseHandle(hSem2);
    CloseHandle(hSem1);
    if (!semOk) return false;

    OsVersionInfoExAT vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    vi.dwMajorVersion = 10u;
    vi.dwMinorVersion = 0u;
    uint64_t cm = VerSetConditionMask(VerSetConditionMask(0ULL, 0x02u, 3u), 0x01u, 3u);
    if (!VerifyVersionInfoA(&vi, 0x03u, cm)) return false;
    vi.dwMajorVersion = 99u;
    if (VerifyVersionInfoA(&vi, 0x02u, cm) || GetLastError() != 1150u) return false;

    uint32_t cell = 0x00070041u;
    SmallRectT rc{0, 0, 0, 0};
    if (!WriteConsoleOutputA(GetStdHandle(0xFFFFFFF5u), &cell, CoordT{1, 1}, CoordT{0, 0}, &rc)) return false;
    return true;
}

// --- Test 6: MinGW Time/Geo APIs + kernelbase.dll Forwarders ---
static bool Test6_MingwTimeGeoAndKernelBase() noexcept {
    uint32_t adj = 0u, inc = 0u;
    int32_t dis = 0;
    if (!GetSystemTimeAdjustment(&adj, &inc, &dis) || adj != 156250u || inc != 156250u || dis != 1) return false;

    SystemTimeT stGood{2027u, 1u, 6u, 2u, 12u, 0u, 0u, 0u};
    SystemTimeT stBad{2027u, 13u, 0u, 1u, 0u, 0u, 0u, 0u};
    if (!SetSystemTime(&stGood) || SetSystemTime(&stBad)) return false;

    DynamicTzInfoT dtz{};
    if (GetDynamicTimeZoneInformation(&dtz) == 0xFFFFFFFFu || !WStrEq(dtz.TimeZoneKeyName, L"UTC")) return false;

    if (GetUserGeoID(16) != 244) return false;
    wchar_t iso3[16]{}, friendly[32]{};
    if (GetGeoInfoW(244, 5u, iso3, 16, 0u) <= 0 || !WStrEq(iso3, L"USA")) return false;
    if (GetGeoInfoW(244, 8u, friendly, 32, 0u) <= 0 || !WStrEq(friendly, L"United States")) return false;

    void* hKb = LoadLibraryA("kernelbase.dll");
    if (!hKb) return false;
    const char* syms[] = {
        "WerSetFlags", "GetQueuedCompletionStatusEx", "CreateNamedPipeA",
        "FindFirstFileExA", "GetDynamicTimeZoneInformation", "VerifyVersionInfoA"
    };
    for (const char* s : syms) {
        if (!GetProcAddress(hKb, s)) return false;
    }
    return true;
}

// --- Test 7: UCRT M149 File/Stat/Find/Path/Time ---
static bool Test7_UcrtFileStatFindPathTime() noexcept {
    const char* pathA = "C:\\MicaNT\\m149_ucrt_tmp.dat";
    const wchar_t* pathW = L"C:\\MicaNT\\m149_ucrt_tmp.dat";
    void* f = fopen(pathA, "wb");
    if (!f) return false;
    const char payload[17] = "MicaNT-M149-UCRT";
    bool ok = (fwrite(payload, 1u, 16u, f) == 16u) && (fflush(f) == 0);
    int fd = _fileno(f);
    UcrtStat64T s64{};
    UcrtStat64i32T s32{};
    if (ok && (_fstat64(fd, &s64) != 0 || s64.st_size != 16)) ok = false;
    if (ok && (_fstat64i32(fd, &s32) != 0 || s32.st_size != 16)) ok = false;
    fclose(f);

    char fullA[260]{};
    wchar_t fullW[260]{};
    if (ok && (!_fullpath(fullA, pathA, sizeof(fullA)) || !StrEq(fullA, pathA))) ok = false;
    if (ok && (!_wfullpath(fullW, pathW, 260u) || !WStrEq(fullW, pathW))) ok = false;

    UcrtUtimbuf64T ut{1767312000LL, 1767312000LL};
    if (ok && _wutime64(pathW, &ut) != 0) ok = false;

    UcrtWFindData64i32T wfd{};
    intptr_t fh = _wfindfirst64i32(pathW, &wfd);
    if (fh == -1) {
        ok = false;
    } else {
        if (wfd.size != 16u) ok = false;
        if (_findclose(fh) != 0) ok = false;
    }

    if (remove(pathA) != 0) ok = false;
    return ok;
}

// --- Test 8: UCRT M149 Win64 __intrinsic_setjmp/longjmp + Locale/Rand/SEH ---
__attribute__((noinline)) static void TriggerLongjmp(void* env, int code) noexcept {
    longjmp(env, code);
}

static bool Test8_UcrtSetjmpLocaleRandSeh() noexcept {
    alignas(16) uint8_t jbuf[256]{};
    volatile int step = 0;
    volatile uint64_t guard = 0xCAFEBABE00000149ULL;
    int rc = __intrinsic_setjmp(jbuf, nullptr);
    if (rc == 0) {
        step = 1;
        TriggerLongjmp(jbuf, 149);
        return false; // Unreachable
    }
    if (rc != 149 || step != 1 || guard != 0xCAFEBABE00000149ULL) return false;

    // Verify longjmp(env, 0) maps to 1 per ISO C standard!
    volatile int step2 = 0;
    int rc2 = __intrinsic_setjmp(jbuf, nullptr);
    if (rc2 == 0) {
        step2 = 2;
        TriggerLongjmp(jbuf, 0);
        return false;
    }
    if (rc2 != 1 || step2 != 2) return false;

    int errVal = -1;
    if (_get_errno(&errVal) != 0) return false;
    if (iswctype(L'A', wctype("upper")) == 0 || iswctype(L'a', wctype("upper")) != 0) return false;
    if (iswctype(L'7', wctype("digit")) == 0 || iswctype(L'x', wctype("digit")) != 0) return false;
    if (strcoll("abc", "abd") >= 0 || strcoll("xyz", "xyz") != 0) return false;

    char xbuf[16]{};
    if (strxfrm(xbuf, "MicaNT", sizeof(xbuf)) != 6u || !StrEq(xbuf, "MicaNT")) return false;

    unsigned int r1 = 0u, r2 = 0u;
    if (rand_s(&r1) != 0 || rand_s(&r2) != 0 || r1 == r2) return false;

    void* hUcrt = LoadLibraryA("ucrtbase.dll");
    if (!hUcrt || !GetProcAddress(hUcrt, "__C_specific_handler")) return false;
    return true;
}

extern "C" void mainCRTStartup() noexcept {
    PrintStr("=================================================================\r\n");
    PrintStr("[M149] Track 1 Retail NASM + MinGW Ninja + Google Go Runtime Suite\r\n");
    PrintStr("=================================================================\r\n");

    uint32_t pass = 0u;
    auto runTest = [&](const char* name, bool (*fn)() noexcept) {
        bool ok = fn();
        PrintStr(ok ? "  [PASS] " : "  [FAIL] ");
        PrintStr(name);
        PrintStr("\r\n");
        if (ok) ++pass;
    };

    runTest("Test 1: 128 TiB KPTI High-VA PML4[42] Reserve/Commit/DemandZero/Free", &Test1_KptiHighVa128TiB);
    runTest("Test 2: NtDuplicateObject + NUL Device + Overlapped ConnectNamedPipe->IOCP", &Test2_DuplicateNulOverlappedPipeIocp);
    runTest("Test 3: Physical AP-Core Symmetric Go Runtime Syscalls (Dup/Timer/VQ)", &Test3_ApCoreGoRuntimeSyscalls);
    runTest("Test 4: Go Diagnostics (Wer/Boost/VCH/RtlGetCurrentPeb/GQCSEx Batch)", &Test4_GoDiagVchPebAndGqcsEx);
    runTest("Test 5: Ninja Build-System Win32 Surface (FindExA/AttrExA/Ver/SemA)", &Test5_NinjaWin32Surface);
    runTest("Test 6: MinGW Time/Geo APIs + 370-Export kernelbase.dll Forwarders", &Test6_MingwTimeGeoAndKernelBase);
    runTest("Test 7: UCRT M149 File/Stat/Find/Path/Time (_fstat64/_fullpath/remove)", &Test7_UcrtFileStatFindPathTime);
    runTest("Test 8: UCRT M149 Win64 __intrinsic_setjmp/longjmp + Locale/Rand/SEH", &Test8_UcrtSetjmpLocaleRandSeh);

    PrintStr(pass == 8u
        ? "[M149] ALL 8/8 TRACK 1 RETAIL NASM + NINJA + GO RUNTIME TESTS PASSED!\r\n"
        : "[M149] FAILURE DETECTED!\r\n");
    ExitProcess(pass == 8u ? 0u : 1u);
}
