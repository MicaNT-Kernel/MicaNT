/**
 * @file win32_sysinfo69_test.cpp
 * @brief Milestone 69 8-Test Live Hardware Suite:
 *        Clean-Room Windows NT x64 System Telemetry, Hardware Topology,
 *        Toolhelp32 Snapshots, PSAPI v2 (psapi.dll + K32*), Version Resources
 *        (version.dll RT_VERSION / VS_VERSIONINFO), Unmodified Retail C++23
 *        System Introspection Binary, & 186-Export WDK Audit (micadiag.sys).
 *
 * Freestanding ISO C++23. ZERO direct syscalls!
 * Dynamic PE32+ IAT imports strictly from ntdll.dll, kernel32.dll,
 * advapi32.dll, psapi.dll, and version.dll!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sysinfo_ext.hpp"
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

struct SystemInfoWin {
    uint16_t wProcessorArchitecture;
    uint16_t wReserved;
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
static_assert(sizeof(SystemInfoWin) == 48);

struct LogicalProcInfoWin {
    uint64_t ProcessorMask;
    uint32_t Relationship;
    uint32_t pad0;
    uint8_t  Info[16];
};
static_assert(sizeof(LogicalProcInfoWin) == 32);

struct OsVersionInfoW {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    wchar_t  szCSDVersion[128];
};
static_assert(sizeof(OsVersionInfoW) == 276);

struct OsVersionInfoA {
    uint32_t dwOSVersionInfoSize;
    uint32_t dwMajorVersion;
    uint32_t dwMinorVersion;
    uint32_t dwBuildNumber;
    uint32_t dwPlatformId;
    char     szCSDVersion[128];
};

struct ProcessEntry32W {
    uint32_t dwSize;
    uint32_t cntUsage;
    uint32_t th32ProcessID;
    uint32_t pad0;
    uint64_t th32DefaultHeapID;
    uint32_t th32ModuleID;
    uint32_t cntThreads;
    uint32_t th32ParentProcessID;
    int32_t  pcPriClassBase;
    uint32_t dwFlags;
    wchar_t  szExeFile[260];
    uint32_t pad1;
};
static_assert(sizeof(ProcessEntry32W) == 568);

struct ThreadEntry32 {
    uint32_t dwSize;
    uint32_t cntUsage;
    uint32_t th32ThreadID;
    uint32_t th32OwnerProcessID;
    int32_t  tpBasePri;
    int32_t  tpDeltaPri;
    uint32_t dwFlags;
};
static_assert(sizeof(ThreadEntry32) == 28);

struct ModuleEntry32W {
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
    wchar_t  szModule[256];
    wchar_t  szExePath[260];
};
static_assert(sizeof(ModuleEntry32W) == 1080);

struct ModuleInfoWin {
    void*    lpBaseOfDll;
    uint32_t SizeOfImage;
    uint32_t pad0;
    void*    EntryPoint;
};
static_assert(sizeof(ModuleInfoWin) == 24);

struct WorkingSetExInfoWin {
    void*    VirtualAddress;
    uint64_t VirtualAttributes;
};
static_assert(sizeof(WorkingSetExInfoWin) == 16);

struct VsFixedFileInfoWin {
    uint32_t dwSignature;
    uint32_t dwStrucVersion;
    uint32_t dwFileVersionMS;
    uint32_t dwFileVersionLS;
    uint32_t dwProductVersionMS;
    uint32_t dwProductVersionLS;
    uint32_t dwFileFlagsMask;
    uint32_t dwFileFlags;
    uint32_t dwFileOS;
    uint32_t dwFileType;
    uint32_t dwFileSubtype;
    uint32_t dwFileDateMS;
    uint32_t dwFileDateLS;
};
static_assert(sizeof(VsFixedFileInfoWin) == 52);

struct StartupInfoW {
    uint32_t cb, pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow, cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

struct ProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct SecAttr {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

using ThreadProcFn = uint32_t (*)(void*);

// ntdll.dll IAT (0 direct syscalls in this exe!)
__declspec(dllimport) uint64_t NtQuerySystemInformation(uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen) noexcept;
__declspec(dllimport) uint64_t NtQueryInformationProcess(void* hProc, uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen) noexcept;

// kernel32.dll IAT
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadProcFn start, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) void     Sleep(uint32_t ms) noexcept;
__declspec(dllimport) void*    VirtualAlloc(void* addr, size_t sz, uint32_t type, uint32_t prot) noexcept;
__declspec(dllimport) int32_t  VirtualFree(void* addr, size_t sz, uint32_t type) noexcept;
__declspec(dllimport) void     GetSystemInfo(void* lpSi) noexcept;
__declspec(dllimport) void     GetNativeSystemInfo(void* lpSi) noexcept;
__declspec(dllimport) int32_t  GlobalMemoryStatusEx(micant::abi::MicaMemoryStatusEx* lpBuf) noexcept;
__declspec(dllimport) int32_t  GetLogicalProcessorInformation(LogicalProcInfoWin* buf, uint32_t* retLen) noexcept;
__declspec(dllimport) uint32_t GetSystemDirectoryW(wchar_t* buf, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetSystemDirectoryA(char* buf, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetWindowsDirectoryW(wchar_t* buf, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetWindowsDirectoryA(char* buf, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  GetComputerNameW(wchar_t* buf, uint32_t* nSize) noexcept;
__declspec(dllimport) int32_t  GetComputerNameA(char* buf, uint32_t* nSize) noexcept;
__declspec(dllimport) int32_t  GetComputerNameExW(uint32_t nameType, wchar_t* buf, uint32_t* nSize) noexcept;
__declspec(dllimport) int32_t  GetVersionExW(OsVersionInfoW* lpVer) noexcept;
__declspec(dllimport) int32_t  GetVersionExA(OsVersionInfoA* lpVer) noexcept;
__declspec(dllimport) int32_t  GetSystemTimes(uint64_t* idle, uint64_t* kernel, uint64_t* user) noexcept;
__declspec(dllimport) int32_t  GetProcessTimes(void* hProc, uint64_t* cr, uint64_t* ex, uint64_t* kt, uint64_t* ut) noexcept;
__declspec(dllimport) void*    CreateToolhelp32Snapshot(uint32_t flags, uint32_t pid) noexcept;
__declspec(dllimport) int32_t  Process32FirstW(void* hSnap, ProcessEntry32W* lppe) noexcept;
__declspec(dllimport) int32_t  Process32NextW(void* hSnap, ProcessEntry32W* lppe) noexcept;
__declspec(dllimport) int32_t  Thread32First(void* hSnap, ThreadEntry32* lpte) noexcept;
__declspec(dllimport) int32_t  Thread32Next(void* hSnap, ThreadEntry32* lpte) noexcept;
__declspec(dllimport) int32_t  Module32FirstW(void* hSnap, ModuleEntry32W* lpme) noexcept;
__declspec(dllimport) int32_t  Module32NextW(void* hSnap, ModuleEntry32W* lpme) noexcept;
__declspec(dllimport) void     QueryToolhelpStatsMica(uint32_t* outCreated, uint32_t* outActive) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, void* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(const wchar_t* app, wchar_t* cmd, void* psa, void* tsa, int32_t inherit, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProc, uint32_t* exitCode) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t  QuerySysInfo69TelemetryMica(micant::abi::MicaSysInfo69Telemetry* outTel) noexcept;
__declspec(dllimport) int32_t  QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;

// advapi32.dll IAT
__declspec(dllimport) int32_t  GetUserNameW(wchar_t* lpBuffer, uint32_t* pcbBuffer) noexcept;
__declspec(dllimport) int32_t  GetUserNameA(char* lpBuffer, uint32_t* pcbBuffer) noexcept;

// psapi.dll IAT
__declspec(dllimport) int32_t  EnumProcesses(uint32_t* pids, uint32_t cb, uint32_t* needed) noexcept;
__declspec(dllimport) int32_t  EnumProcessModules(void* hProc, void** mods, uint32_t cb, uint32_t* needed) noexcept;
__declspec(dllimport) int32_t  EnumProcessModulesEx(void* hProc, void** mods, uint32_t cb, uint32_t* needed, uint32_t filter) noexcept;
__declspec(dllimport) uint32_t GetModuleBaseNameW(void* hProc, void* hMod, wchar_t* name, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetModuleBaseNameA(void* hProc, void* hMod, char* name, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetModuleFileNameExW(void* hProc, void* hMod, wchar_t* path, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetModuleFileNameExA(void* hProc, void* hMod, char* path, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  GetModuleInformation(void* hProc, void* hMod, ModuleInfoWin* mi, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  GetProcessMemoryInfo(void* hProc, void* mc, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  GetPerformanceInfo(micant::abi::MicaPerformanceInfo* pi, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  EmptyWorkingSet(void* hProc) noexcept;
__declspec(dllimport) int32_t  QueryWorkingSetEx(void* hProc, void* pv, uint32_t cb) noexcept;
__declspec(dllimport) uint32_t GetMappedFileNameW(void* hProc, void* lpv, wchar_t* path, uint32_t sz) noexcept;

// version.dll IAT
__declspec(dllimport) uint32_t GetFileVersionInfoSizeW(const wchar_t* fn, uint32_t* h) noexcept;
__declspec(dllimport) uint32_t GetFileVersionInfoSizeA(const char* fn, uint32_t* h) noexcept;
__declspec(dllimport) uint32_t GetFileVersionInfoSizeExW(uint32_t flags, const wchar_t* fn, uint32_t* h) noexcept;
__declspec(dllimport) int32_t  GetFileVersionInfoW(const wchar_t* fn, uint32_t h, uint32_t len, void* data) noexcept;
__declspec(dllimport) int32_t  GetFileVersionInfoA(const char* fn, uint32_t h, uint32_t len, void* data) noexcept;
__declspec(dllimport) int32_t  GetFileVersionInfoExW(uint32_t flags, const wchar_t* fn, uint32_t h, uint32_t len, void* data) noexcept;
__declspec(dllimport) int32_t  VerQueryValueW(const void* block, const wchar_t* sub, void** buf, uint32_t* len) noexcept;
__declspec(dllimport) int32_t  VerQueryValueA(const void* block, const char* sub, void** buf, uint32_t* len) noexcept;

// ============================================================================
// Minimal Freestanding Console Logger & String Helpers
// ============================================================================
static char   s_out[4096]{};
static size_t s_outLen = 0u;

static void Flush(void* hOut) noexcept {
    if (s_outLen == 0u) return;
    uint32_t w = 0u;
    (void)WriteFile(hOut, s_out, static_cast<uint32_t>(s_outLen), &w, nullptr);
    s_outLen = 0u;
}

static void AppCh(char c) noexcept {
    if (s_outLen + 1u < sizeof(s_out)) s_out[s_outLen++] = c;
}

static void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s) AppCh(*s++);
}

static void AppDec(uint64_t v) noexcept {
    char tmp[24]{};
    size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u) AppCh(tmp[--n]);
}

static void AppHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (uint32_t i = 0u; i < digits; ++i) {
        uint32_t shift = (digits - 1u - i) * 4u;
        AppCh(kHex[(v >> shift) & 0xFu]);
    }
}

static char ToLowerA(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static wchar_t ToLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
}

static bool StrEq(const char* a, const char* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == '\0' && b[i] == '\0';
}

static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == L'\0' && b[i] == L'\0';
}

static bool WStrEqI(const wchar_t* a, const wchar_t* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (ToLowerW(a[i]) != ToLowerW(b[i])) return false; ++i; }
    return a[i] == L'\0' && b[i] == L'\0';
}

static bool ContainsStrI(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) {
            if (ToLowerA(hay[i + j]) != ToLowerA(needle[j])) { m = false; break; }
        }
        if (m) return true;
    }
    return false;
}

static bool WContainsI(const wchar_t* hay, const wchar_t* needle) noexcept {
    size_t hLen = 0u, nLen = 0u;
    while (hay[hLen]) ++hLen;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || hLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) {
            if (ToLowerW(hay[i + j]) != ToLowerW(needle[j])) { m = false; break; }
        }
        if (m) return true;
    }
    return false;
}

// ============================================================================
// Live AP-Core Worker Thread for Snapshot Enumeration Tests (T1 & T2)
// ============================================================================
struct ApWorkerCtx {
    volatile uint32_t ready;
    volatile uint32_t stop;
    volatile uint32_t cpuId;
};

static uint32_t ApHoldWorkerProc(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    __atomic_store_n(&ctx->cpuId, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);
    while (!__atomic_load_n(&ctx->stop, __ATOMIC_ACQUIRE)) {
        Sleep(1u);
    }
    return 0u;
}

// Helper: Build a custom binary VS_VERSIONINFO blob in memory to verify version.dll's
// recursive 4-byte-aligned tree walker on arbitrary non-synthetic data!
static uint32_t BuildCustomVsBlob(uint8_t* buf) noexcept {
    uint32_t pos = 0u;
    auto pad4 = [&]() noexcept { while (pos & 3u) buf[pos++] = 0u; };
    auto putU16 = [&](uint16_t v) noexcept { memcpy(buf + pos, &v, 2u); pos += 2u; };
    auto putW = [&](const wchar_t* s) noexcept {
        for (size_t i = 0u; ; ++i) { putU16(static_cast<uint16_t>(s[i])); if (s[i] == L'\0') break; }
    };
    auto beginNode = [&](uint16_t vLen, uint16_t type, const wchar_t* key) noexcept -> uint32_t {
        pad4();
        uint32_t st = pos;
        putU16(0u); putU16(vLen); putU16(type); putW(key); pad4();
        return st;
    };
    auto endNode = [&](uint32_t st) noexcept {
        uint16_t len = static_cast<uint16_t>(pos - st);
        memcpy(buf + st, &len, 2u);
    };

    VsFixedFileInfoWin ffi{};
    ffi.dwSignature     = 0xFEEF04BDu;
    ffi.dwStrucVersion  = 0x00010000u;
    ffi.dwFileVersionMS = (7u << 16) | 42u;
    ffi.dwFileVersionLS = (1234u << 16) | 56u;
    ffi.dwFileOS        = 0x00040004u;
    ffi.dwFileType      = 2u;

    uint32_t root = beginNode(sizeof(ffi), 0u, L"VS_VERSION_INFO");
    memcpy(buf + pos, &ffi, sizeof(ffi));
    pos += sizeof(ffi);

    uint32_t sfi = beginNode(0u, 1u, L"StringFileInfo");
    uint32_t st  = beginNode(0u, 1u, L"040904B0");
    uint32_t ent = beginNode(13u, 1u, L"CustomTag");
    putW(L"MicaNT-M69!!");
    endNode(ent);
    endNode(st);
    endNode(sfi);
    pad4();
    endNode(root);
    return pos;
}

// ============================================================================
// Main Entrypoint
// ============================================================================
void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(0xFFFFFFF5u); // STD_OUTPUT_HANDLE
    uint32_t pass = 0u;
    constexpr uint32_t total = 8u;
    const uint32_t myPid = GetCurrentProcessId();

    AppStr("=== [MILESTONE 69] WINDOWS NT SYSINFO, TOOLHELP32, PSAPI, VERSION & 186-WDK SUITE ===\r\n");
    Flush(hOut);

    // ------------------------------------------------------------------------
    // TEST 1: Authentic NtQuerySystemInformation (0x11) & NtQueryInformationProcess (0x19)
    // ------------------------------------------------------------------------
    {
        ApWorkerCtx wctx{};
        uint32_t wtid = 0u;
        void* hW = CreateThread(nullptr, 0u, ApHoldWorkerProc, &wctx, 0u, &wtid);
        uint32_t spin = 0u;
        while (!__atomic_load_n(&wctx.ready, __ATOMIC_ACQUIRE) && spin++ < 2000u) Sleep(1u);

        micant::abi::MicaSystemBasicInfo bi{};
        bool basicOk = (NtQuerySystemInformation(micant::abi::MICA_SYSINFO_BASIC, &bi, sizeof(bi), nullptr) == 0ULL &&
                        bi.pageSize == 4096u && bi.allocationGranularity == 65536u &&
                        bi.numberOfProcessors == 4u && bi.numberOfPhysicalPages > 0u &&
                        bi.activeProcessorsAffinityMask == 0x0FULL);

        micant::abi::MicaSystemTimeOfDayInfo tod{};
        bool todOk = (NtQuerySystemInformation(micant::abi::MICA_SYSINFO_TIMEOFDAY, &tod, sizeof(tod), nullptr) == 0ULL &&
                      tod.currentTime >= tod.bootTime && tod.currentTime > 0LL);

        micant::abi::MicaSystemHandleSnapshot hs{};
        bool hsOk = (NtQuerySystemInformation(micant::abi::MICA_SYSINFO_HANDLE_INFO, &hs, sizeof(hs), nullptr) == 0ULL &&
                     hs.magic == micant::abi::MICA_SYSINFO69_MAGIC &&
                     hs.totalOpenHandles >= 2u && hs.activeProcesses >= 2u && hs.activeThreads >= 3u);

        micant::abi::MicaPerformanceInfo perf{};
        bool perfOk = (NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PERF_COUNTERS, &perf, sizeof(perf), nullptr) == 0ULL &&
                       perf.cb == sizeof(perf) && perf.pageSize == 4096ULL &&
                       perf.physicalTotal > 0ULL && perf.commitLimit >= perf.physicalTotal &&
                       perf.processCount >= 2u && perf.threadCount >= 3u);

        micant::abi::MicaProcSnapEntry procs[32]{};
        uint64_t nProcs = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_PROCESS_LIST, procs, sizeof(procs), nullptr);
        bool selfProcOk = false;
        if (nProcs <= 32ULL) {
            for (uint64_t i = 0u; i < nProcs; ++i) {
                if (procs[i].pid == myPid && procs[i].threadCount >= 2u) {
                    selfProcOk = true;
                    break;
                }
            }
        }

        micant::abi::MicaThreadSnapEntry thrs[64]{};
        uint64_t nThrs = NtQuerySystemInformation(micant::abi::MICA_SYSINFO_THREAD_LIST, thrs, sizeof(thrs), nullptr);
        bool workerThrOk = false;
        if (nThrs <= 64ULL) {
            for (uint64_t i = 0u; i < nThrs; ++i) {
                if (thrs[i].tid == wtid && thrs[i].ownerPid == myPid) {
                    workerThrOk = true;
                    break;
                }
            }
        }

        wchar_t imgPath[260]{};
        bool imgOk = (NtQueryInformationProcess(GetCurrentProcess(), micant::abi::MICA_PROCESS_INFO_IMAGE_FILENAME,
                                                imgPath, sizeof(imgPath), nullptr) == 0ULL &&
                      WContainsI(imgPath, L"win32_sysinfo69_test.exe"));

        __atomic_store_n(&wctx.stop, 1u, __ATOMIC_RELEASE);
        if (hW) { WaitForSingleObject(hW, 3000u); CloseHandle(hW); }

        bool ok = basicOk && todOk && hsOk && perfOk && selfProcOk && workerThrOk && imgOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: NtQuerySystemInformation/ProcInfo (cpus="); AppDec(bi.numberOfProcessors);
        AppStr(" handles="); AppDec(hs.totalOpenHandles);
        AppStr(" procs="); AppDec(nProcs);
        AppStr(" thrs="); AppDec(nThrs);
        AppStr(" AP="); AppDec(wctx.cpuId);
        AppStr(" img="); AppDec(imgOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 2: kernel32.dll Toolhelp32 Snapshots (Process + Thread + Module + 0-Leak)
    // ------------------------------------------------------------------------
    {
        ApWorkerCtx wctx{};
        uint32_t wtid = 0u;
        void* hW = CreateThread(nullptr, 0u, ApHoldWorkerProc, &wctx, 0u, &wtid);
        uint32_t spin = 0u;
        while (!__atomic_load_n(&wctx.ready, __ATOMIC_ACQUIRE) && spin++ < 2000u) Sleep(1u);

        void* hSnap = CreateToolhelp32Snapshot(0x00000002u | 0x00000004u | 0x00000008u, myPid);
        bool snapValid = (hSnap != nullptr && hSnap != reinterpret_cast<void*>(-1));
        uint32_t procCnt = 0u, ownThrCnt = 0u, modCnt = 0u;
        bool foundSelf = false, foundCmd = false, foundWorkerTid = false;
        bool foundExe = false, foundNtdll = false, foundK32 = false, foundPsapi = false, foundVer = false;

        if (snapValid) {
            ProcessEntry32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(hSnap, &pe)) {
                do {
                    ++procCnt;
                    if (pe.th32ProcessID == myPid) foundSelf = true;
                    if (WContainsI(pe.szExeFile, L"cmd.exe")) foundCmd = true;
                } while (Process32NextW(hSnap, &pe));
            }

            ThreadEntry32 te{};
            te.dwSize = sizeof(te);
            if (Thread32First(hSnap, &te)) {
                do {
                    if (te.th32OwnerProcessID == myPid) {
                        ++ownThrCnt;
                        if (te.th32ThreadID == wtid) foundWorkerTid = true;
                    }
                } while (Thread32Next(hSnap, &te));
            }

            ModuleEntry32W me{};
            me.dwSize = sizeof(me);
            if (Module32FirstW(hSnap, &me)) {
                do {
                    ++modCnt;
                    if (me.modBaseAddr != nullptr && me.modBaseSize > 0u) {
                        if (WContainsI(me.szModule, L"win32_sysinfo69_test.exe")) foundExe = true;
                        else if (WStrEqI(me.szModule, L"ntdll.dll")) foundNtdll = true;
                        else if (WStrEqI(me.szModule, L"kernel32.dll")) foundK32 = true;
                        else if (WStrEqI(me.szModule, L"psapi.dll")) foundPsapi = true;
                        else if (WStrEqI(me.szModule, L"version.dll")) foundVer = true;
                    }
                } while (Module32NextW(hSnap, &me));
            }

            CloseHandle(hSnap);
        }

        __atomic_store_n(&wctx.stop, 1u, __ATOMIC_RELEASE);
        if (hW) { WaitForSingleObject(hW, 3000u); CloseHandle(hW); }

        uint32_t thCreated = 0u, thActive = 99u;
        QueryToolhelpStatsMica(&thCreated, &thActive);

        bool ok = snapValid && foundSelf && foundCmd && procCnt >= 2u &&
                  ownThrCnt >= 2u && foundWorkerTid &&
                  foundExe && foundNtdll && foundK32 && foundPsapi && foundVer &&
                  modCnt >= 6u && thCreated >= 1u && thActive == 0u;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Toolhelp32 Snapshots (procs="); AppDec(procCnt);
        AppStr(" ownThr="); AppDec(ownThrCnt);
        AppStr(" mods="); AppDec(modCnt);
        AppStr(" psapi/ver="); AppDec(foundPsapi ? 1u : 0u); AppStr("/"); AppDec(foundVer ? 1u : 0u);
        AppStr(" th32Act="); AppDec(thActive);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 3: Live Hardware System, Topology, Identity & Timing APIs
    // ------------------------------------------------------------------------
    {
        SystemInfoWin si{}, nsi{};
        GetSystemInfo(&si);
        GetNativeSystemInfo(&nsi);
        bool siOk = (si.wProcessorArchitecture == 9u && si.dwNumberOfProcessors == 4u &&
                     si.dwPageSize == 4096u && si.dwAllocationGranularity == 65536u &&
                     nsi.dwNumberOfProcessors == 4u && nsi.dwActiveProcessorMask == 0x0FULL);

        micant::abi::MicaMemoryStatusEx ms{};
        ms.dwLength = sizeof(ms);
        bool msOk = (GlobalMemoryStatusEx(&ms) != 0 && ms.ullTotalPhys > 0ULL && ms.ullAvailPhys > 0ULL);

        uint32_t lpiLen = 0u;
        bool lpiProbeOk = (GetLogicalProcessorInformation(nullptr, &lpiLen) == 0 &&
                           GetLastError() == 122u && lpiLen == 7u * sizeof(LogicalProcInfoWin));
        LogicalProcInfoWin lpi[16]{};
        bool lpiFillOk = (GetLogicalProcessorInformation(lpi, &lpiLen) != 0 &&
                          lpiLen == 7u * sizeof(LogicalProcInfoWin));
        uint32_t cores = 0u, numa = 0u, pkgs = 0u;
        if (lpiFillOk) {
            for (uint32_t i = 0u; i < 7u; ++i) {
                if (lpi[i].Relationship == 0u) ++cores;
                else if (lpi[i].Relationship == 1u) ++numa;
                else if (lpi[i].Relationship == 3u) ++pkgs;
            }
        }

        wchar_t sysW[64]{}, winW[64]{}, compW[32]{}, compExW[32]{}, userW[32]{};
        char    sysA[64]{}, winA[64]{}, compA[32]{}, userA[32]{};
        uint32_t cWLen = 32u, cALen = 32u, cExLen = 32u, uWLen = 32u, uALen = 32u;
        bool dirsOk = (GetSystemDirectoryW(sysW, 64u) == 19u && WStrEq(sysW, L"C:\\Windows\\System32") &&
                       GetSystemDirectoryA(sysA, 64u) == 19u && StrEq(sysA, "C:\\Windows\\System32") &&
                       GetWindowsDirectoryW(winW, 64u) == 10u && WStrEq(winW, L"C:\\Windows") &&
                       GetWindowsDirectoryA(winA, 64u) == 10u && StrEq(winA, "C:\\Windows"));
        bool idOk = (GetComputerNameW(compW, &cWLen) != 0 && WStrEq(compW, L"MicaNT") &&
                     GetComputerNameA(compA, &cALen) != 0 && StrEq(compA, "MicaNT") &&
                     GetComputerNameExW(0u, compExW, &cExLen) != 0 && WStrEq(compExW, L"MicaNT") &&
                     GetUserNameW(userW, &uWLen) != 0 && WStrEq(userW, L"SYSTEM") &&
                     GetUserNameA(userA, &uALen) != 0 && StrEq(userA, "SYSTEM"));

        OsVersionInfoW vw{}; vw.dwOSVersionInfoSize = sizeof(vw);
        OsVersionInfoA va{}; va.dwOSVersionInfoSize = sizeof(va);
        bool verOk = (GetVersionExW(&vw) != 0 && vw.dwMajorVersion == 10u && vw.dwMinorVersion == 0u && vw.dwBuildNumber == 26100u &&
                      GetVersionExA(&va) != 0 && va.dwMajorVersion == 10u && va.dwBuildNumber == 26100u);

        uint64_t stIdle = 0ULL, stKern = 0ULL, stUser = 0ULL;
        uint64_t ptCr = 0ULL, ptEx = 0ULL, ptKern = 0ULL, ptUser = 0ULL;
        bool timesOk = (GetSystemTimes(&stIdle, &stKern, &stUser) != 0 &&
                        GetProcessTimes(GetCurrentProcess(), &ptCr, &ptEx, &ptKern, &ptUser) != 0);

        bool ok = siOk && msOk && lpiProbeOk && lpiFillOk &&
                  cores == 4u && numa == 2u && pkgs == 1u &&
                  dirsOk && idOk && verOk && timesOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: HW Topology & Identity (cores="); AppDec(cores);
        AppStr(" numa="); AppDec(numa);
        AppStr(" pkg="); AppDec(pkgs);
        AppStr(" host="); AppStr(compA);
        AppStr(" user="); AppStr(userA);
        AppStr(" build="); AppDec(vw.dwBuildNumber);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 4: New Sovereign psapi.dll + Live VAD WorkingSet Delta Proof!
    // ------------------------------------------------------------------------
    {
        uint32_t pids[32]{};
        uint32_t pidsNeeded = 0u;
        bool enumPidsOk = (EnumProcesses(pids, sizeof(pids), &pidsNeeded) != 0 && pidsNeeded >= 8u);
        bool myPidListed = false;
        for (uint32_t i = 0u; i < pidsNeeded / sizeof(uint32_t); ++i) {
            if (pids[i] == myPid) { myPidListed = true; break; }
        }

        void* mods[32]{};
        uint32_t modsNeeded = 0u, modsNeededEx = 0u;
        bool enumModsOk = (EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &modsNeeded) != 0 &&
                           EnumProcessModulesEx(GetCurrentProcess(), mods, sizeof(mods), &modsNeededEx, 0x03u) != 0 &&
                           modsNeeded >= 6u * sizeof(void*) && modsNeeded == modsNeededEx);

        wchar_t baseW[128]{}, pathW[260]{}, mappedW[260]{};
        char    baseA[128]{}, pathA[260]{};
        ModuleInfoWin mi{};
        bool modMetaOk = (GetModuleBaseNameW(GetCurrentProcess(), mods[0], baseW, 128u) > 0u &&
                          GetModuleBaseNameA(GetCurrentProcess(), mods[0], baseA, 128u) > 0u &&
                          GetModuleFileNameExW(GetCurrentProcess(), mods[0], pathW, 260u) > 0u &&
                          GetModuleFileNameExA(GetCurrentProcess(), mods[0], pathA, 260u) > 0u &&
                          GetModuleInformation(GetCurrentProcess(), mods[0], &mi, sizeof(mi)) != 0 &&
                          mi.lpBaseOfDll == mods[0] && mi.SizeOfImage > 0u &&
                          WContainsI(baseW, L"win32_sysinfo69_test.exe") &&
                          ContainsStrI(pathA, 259u, "C:\\Windows\\System32\\win32_sysinfo69_test.exe") &&
                          GetMappedFileNameW(GetCurrentProcess(), reinterpret_cast<void*>(&WinMainEntry), mappedW, 260u) > 0u &&
                          WContainsI(mappedW, L"win32_sysinfo69_test.exe"));

        // Live VirtualAlloc(256 KiB) -> GetProcessMemoryInfo delta -> QueryWorkingSetEx -> VirtualFree -> shrink!
        micant::abi::MicaProcessMemCounters mcBefore{}, mcAfterAlloc{}, mcAfterFree{};
        bool pmc1 = (GetProcessMemoryInfo(GetCurrentProcess(), &mcBefore, sizeof(mcBefore)) != 0);
        void* bigMem = VirtualAlloc(nullptr, 262144u, 0x3000u, 0x04u);
        bool wsExOk = false;
        if (bigMem) {
            static_cast<uint8_t*>(bigMem)[0] = 0x69u;
            static_cast<uint8_t*>(bigMem)[262143] = 0x96u;
            WorkingSetExInfoWin wsx{};
            wsx.VirtualAddress = bigMem;
            wsExOk = (QueryWorkingSetEx(GetCurrentProcess(), &wsx, sizeof(wsx)) != 0 &&
                      (wsx.VirtualAttributes & 1ULL) != 0ULL);
        }
        bool pmc2 = (GetProcessMemoryInfo(GetCurrentProcess(), &mcAfterAlloc, sizeof(mcAfterAlloc)) != 0);
        if (bigMem) (void)VirtualFree(bigMem, 0u, 0x8000u);
        bool pmc3 = (GetProcessMemoryInfo(GetCurrentProcess(), &mcAfterFree, sizeof(mcAfterFree)) != 0);

        uint64_t deltaUp = (mcAfterAlloc.workingSetSize > mcBefore.workingSetSize)
            ? (mcAfterAlloc.workingSetSize - mcBefore.workingSetSize) : 0ULL;
        bool deltaOk = (pmc1 && pmc2 && pmc3 && bigMem != nullptr &&
                        deltaUp >= 262144ULL &&
                        mcAfterFree.workingSetSize < mcAfterAlloc.workingSetSize);

        micant::abi::MicaPerformanceInfo perf{};
        perf.cb = sizeof(perf);
        bool perfOk = (GetPerformanceInfo(&perf, sizeof(perf)) != 0 &&
                       perf.pageSize == 4096ULL && perf.physicalTotal > 0ULL && perf.processCount >= 2u);
        bool emptyOk = (EmptyWorkingSet(GetCurrentProcess()) != 0);

        bool ok = enumPidsOk && myPidListed && enumModsOk && modMetaOk && deltaOk && wsExOk && perfOk && emptyOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign psapi.dll (mods="); AppDec(modsNeeded / sizeof(void*));
        AppStr(" imgSz="); AppDec(mi.SizeOfImage);
        AppStr(" +VA="); AppDec(deltaUp);
        AppStr("B wsEx="); AppDec(wsExOk ? 1u : 0u);
        AppStr(" perfPgs="); AppDec(perf.physicalTotal);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 5: New Sovereign version.dll (RT_VERSION / VS_VERSIONINFO W+A + Custom Blob)
    // ------------------------------------------------------------------------
    {
        uint32_t hTmp = 0u;
        uint32_t kSzW = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\ntoskrnl.exe", &hTmp);
        uint32_t kSzA = GetFileVersionInfoSizeA("C:\\Windows\\System32\\ntoskrnl.exe", &hTmp);
        uint32_t pSz  = GetFileVersionInfoSizeExW(0u, L"C:\\Windows\\System32\\psapi.dll", &hTmp);
        uint32_t vSz  = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\version.dll", &hTmp);
        uint32_t badSz = GetFileVersionInfoSizeW(L"C:\\Windows\\System32\\does_not_exist_69.dll", &hTmp);

        static uint8_t kBuf[2048]{};
        static uint8_t pBuf[2048]{};
        bool loadOk = (kSzW > 0u && kSzW == kSzA && kSzW <= sizeof(kBuf) &&
                       pSz > 0u && pSz <= sizeof(pBuf) && vSz > 0u && badSz == 0u &&
                       GetFileVersionInfoW(L"C:\\Windows\\System32\\ntoskrnl.exe", 0u, sizeof(kBuf), kBuf) != 0 &&
                       GetFileVersionInfoExW(0u, L"C:\\Windows\\System32\\psapi.dll", 0u, sizeof(pBuf), pBuf) != 0);

        VsFixedFileInfoWin* kFfi = nullptr;
        VsFixedFileInfoWin* pFfi = nullptr;
        uint32_t kFfiLen = 0u, pFfiLen = 0u;
        bool ffiOk = false;
        if (loadOk &&
            VerQueryValueW(kBuf, L"\\", reinterpret_cast<void**>(&kFfi), &kFfiLen) &&
            VerQueryValueW(pBuf, L"\\", reinterpret_cast<void**>(&pFfi), &pFfiLen)) {
            ffiOk = (kFfi && pFfi && kFfiLen == 52u &&
                     kFfi->dwSignature == 0xFEEF04BDu && kFfi->dwFileType == 1u &&
                     kFfi->dwFileVersionMS == ((10u << 16) | 0u) &&
                     kFfi->dwFileVersionLS == ((26100u << 16) | 5900u) &&
                     pFfi->dwSignature == 0xFEEF04BDu && pFfi->dwFileType == 2u);
        }

        wchar_t* prodW = nullptr;
        wchar_t* origW = nullptr;
        char*    compA = nullptr;
        char*    verA  = nullptr;
        uint16_t* trans = nullptr;
        uint32_t l1 = 0u, l2 = 0u, l3 = 0u, l4 = 0u, l5 = 0u;
        bool strOk = (loadOk &&
                      VerQueryValueW(kBuf, L"\\StringFileInfo\\040904B0\\ProductName", reinterpret_cast<void**>(&prodW), &l1) &&
                      prodW && WStrEq(prodW, L"MicaNT Operating System") &&
                      VerQueryValueW(pBuf, L"\\StringFileInfo\\040904B0\\OriginalFilename", reinterpret_cast<void**>(&origW), &l2) &&
                      origW && WStrEqI(origW, L"psapi.dll") &&
                      VerQueryValueA(kBuf, "\\StringFileInfo\\040904B0\\CompanyName", reinterpret_cast<void**>(&compA), &l3) &&
                      compA && StrEq(compA, "MicaNT Project") &&
                      VerQueryValueA(kBuf, "\\StringFileInfo\\040904B0\\FileVersion", reinterpret_cast<void**>(&verA), &l4) &&
                      verA && StrEq(verA, "10.0.26100.5900") &&
                      VerQueryValueW(kBuf, L"\\VarFileInfo\\Translation", reinterpret_cast<void**>(&trans), &l5) &&
                      trans && l5 >= 4u && trans[0] == 0x0409u && trans[1] == 0x04B0u);

        // Custom raw binary VS_VERSIONINFO tree-walk verification
        static uint8_t customBlob[512]{};
        (void)BuildCustomVsBlob(customBlob);
        VsFixedFileInfoWin* cFfi = nullptr;
        wchar_t* cTag = nullptr;
        uint32_t cFfiLen = 0u, cTagLen = 0u;
        bool customOk = (VerQueryValueW(customBlob, L"\\", reinterpret_cast<void**>(&cFfi), &cFfiLen) &&
                         cFfi && cFfi->dwFileVersionMS == ((7u << 16) | 42u) &&
                         VerQueryValueW(customBlob, L"\\StringFileInfo\\040904B0\\CustomTag", reinterpret_cast<void**>(&cTag), &cTagLen) &&
                         cTag && WStrEq(cTag, L"MicaNT-M69!!"));

        bool ok = loadOk && ffiOk && strOk && customOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Sovereign version.dll (kSz="); AppDec(kSzW);
        AppStr(" ffi="); AppDec(ffiOk ? 1u : 0u);
        AppStr(" strWA="); AppDec(strOk ? 1u : 0u);
        AppStr(" customTree="); AppDec(customOk ? 1u : 0u);
        AppStr(" neg="); AppDec(badSz == 0u ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 6: Unmodified Retail C++23 System Introspection App (Exit=0x69)
    // ------------------------------------------------------------------------
    {
        void* hRd = nullptr;
        void* hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        bool childOk = false;
        uint32_t exitCode = 0u;
        char childOut[512]{};
        uint32_t outLen = 0u;

        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            StartupInfoW si{};
            si.cb         = sizeof(si);
            si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
            si.hStdOutput = hWr;
            si.hStdError  = hWr;
            ProcessInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_sysinfo_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_sysinfo_cxx23.exe", cmdLine,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr);
                hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                (void)GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t nRead = 0u;
                while (outLen + 1u < sizeof(childOut)) {
                    if (!ReadFile(hRd, childOut + outLen, static_cast<uint32_t>(sizeof(childOut) - 1u - outLen), &nRead, nullptr) || nRead == 0u) break;
                    outLen += nRead;
                }
                childOut[outLen] = '\0';
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                childOk = (exitCode == 0x69u &&
                           ContainsStrI(childOut, outLen, "[UNMOD_SYSINFO_CXX23] PASS cpus=4 numa=2") &&
                           ContainsStrI(childOut, outLen, "ver=10.0.26100.5900"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }

        AppStr(childOk ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 SysInfo App (exit="); AppHex(exitCode, 2u);
        AppStr(" outBytes="); AppDec(outLen);
        AppStr(")\r\n"); Flush(hOut);
        if (childOk) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 7: Landmark 186-Export WDK Live Audit (micadiag.sys 182 IAT, IOCTL 0x002200DC)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSysInfo69WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioReq{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) ioReq.deviceName[i] = kDev[i];
        ioReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_SYSINFO69_WDK_AUDIT;
        ioReq.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        ioReq.outputLength  = sizeof(rep);

        bool ok = (DeviceIoControlMica(&ioReq) != 0 &&
                   ioReq.outBytesReturned == sizeof(rep) &&
                   rep.magic == micant::abi::MICA_SYSINFO69_MAGIC &&
                   rep.exportsTested == 6u &&
                   rep.maxProcessors == 4u &&
                   rep.callerPid == myPid &&
                   rep.lookupPidOk == 1u &&
                   rep.derefOk == 1u &&
                   rep.rtlVerBuild == 26100u &&
                   rep.imageNameOk == 1u &&
                   ContainsStrI(rep.imageName, sizeof(rep.imageName), "win32_sysinfo69") &&
                   rep.wdkTotalExports >= 186u);

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 186-Export WDK Audit (maxCpu="); AppDec(rep.maxProcessors);
        AppStr(" pid="); AppDec(rep.callerPid);
        AppStr(" lookup/deref="); AppDec(rep.lookupPidOk); AppStr("/"); AppDec(rep.derefOk);
        AppStr(" rtlBld="); AppDec(rep.rtlVerBuild);
        AppStr(" img="); AppStr(rep.imageName);
        AppStr(" total="); AppDec(rep.wdkTotalExports);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 8: Zero-Leak M69 Telemetry (SSN 0xFD + Toolhelp32 + MT ThreadPool)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSysInfo69Telemetry tel69{};
        micant::abi::MicaMtThreadTelemetry telMt{};
        uint32_t thCreated = 0u, thActive = 99u;
        QueryToolhelpStatsMica(&thCreated, &thActive);
        bool q69 = (QuerySysInfo69TelemetryMica(&tel69) != 0);
        bool qMt = (QueryMtThreadTelemetryMica(&telMt) != 0);

        bool ok = q69 && qMt &&
                  tel69.magic == micant::abi::MICA_SYSINFO69_MAGIC &&
                  tel69.sysBasicQueries >= 1u &&
                  tel69.sysTimeOfDayQueries >= 1u &&
                  tel69.sysHandleQueries >= 1u &&
                  tel69.sysPerfCounterQueries >= 1u &&
                  tel69.procListQueries >= 2u &&
                  tel69.threadListQueries >= 2u &&
                  tel69.procVmQueries >= 3u &&
                  tel69.procModuleQueries >= 2u &&
                  tel69.procImageNameQueries >= 1u &&
                  tel69.wdkProcInfoCalls >= 6u &&
                  tel69.wdkExportCount >= 186u &&
                  thCreated >= 1u && thActive == 0u &&
                  telMt.activeThreadsNow == 0u;

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M69 Telemetry (basic="); AppDec(tel69.sysBasicQueries);
        AppStr(" proc="); AppDec(tel69.procListQueries);
        AppStr(" thr="); AppDec(tel69.threadListQueries);
        AppStr(" vm="); AppDec(tel69.procVmQueries);
        AppStr(" mod="); AppDec(tel69.procModuleQueries);
        AppStr(" wdkCalls="); AppDec(tel69.wdkProcInfoCalls);
        AppStr(" th32="); AppDec(thCreated); AppStr("/"); AppDec(thActive);
        AppStr(" thrAct="); AppDec(telMt.activeThreadsNow);
        AppStr(" wdk="); AppDec(tel69.wdkExportCount);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    AppStr("=== [MILESTONE 69] RESULT: ");
    AppDec(pass); AppStr("/"); AppDec(total);
    AppStr(pass == total ? " PASSED ===\r\n" : " FAILED ===\r\n");
    Flush(hOut);

    ExitProcess(pass == total ? 0u : 1u);
}

} // extern "C"
