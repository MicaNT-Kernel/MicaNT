/**
 * @file win32_diag70_test.cpp
 * @brief Milestone 70 8-Test Live Hardware Suite:
 *        Clean-Room Windows NT x64 Symbol & Stack Diagnostics (dbghelp.dll),
 *        Authentic Ring-0 Service Control Manager (SCM + advapi32.dll + AP Cores
 *        + 4-Point Auto-Reclaim), Complete Win32 Console Subsystem (kernel32.dll),
 *        Unmodified Retail C++23 Diagnostics/SCM/Console App, & Landmark 192-Export WDK.
 *
 * Freestanding ISO C++23. -Wall -Wextra -Werror. ZERO direct syscalls!
 * Dynamic PE32+ IAT imports strictly from kernel32.dll, advapi32.dll, & dbghelp.dll!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/seh.hpp"
#include "micant/shared/abi/scm_diag.hpp"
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

// Win64 DbgHelp structs
struct DbgSymbolInfoA {
    uint32_t SizeOfStruct, TypeIndex;
    uint64_t Reserved[2];
    uint32_t Index, Size;
    uint64_t ModBase;
    uint32_t Flags, pad0;
    uint64_t Value, Address;
    uint32_t Register, Scope, Tag, NameLen, MaxNameLen;
    char     Name[1];
};
struct DbgSymbolInfoW {
    uint32_t SizeOfStruct, TypeIndex;
    uint64_t Reserved[2];
    uint32_t Index, Size;
    uint64_t ModBase;
    uint32_t Flags, pad0;
    uint64_t Value, Address;
    uint32_t Register, Scope, Tag, NameLen, MaxNameLen;
    wchar_t  Name[1];
};
struct DbgAddress64 { uint64_t Offset; uint16_t Segment, pad0; uint32_t Mode; };
struct DbgStackFrame64 {
    DbgAddress64 AddrPC, AddrReturn, AddrFrame, AddrStack, AddrBStore;
    void* FuncTableEntry;
    uint64_t Params[4];
    int32_t Far, Virtual;
    uint64_t Reserved[3];
    uint8_t KdHelp[112];
};
struct DbgImageHlpModule64 {
    uint32_t SizeOfStruct, pad0;
    uint64_t BaseOfImage;
    uint32_t ImageSize, TimeDateStamp, CheckSum, NumSyms, SymType;
    char ModuleName[32];
    char ImageName[256];
    char LoadedImageName[256];
    char LoadedPdbName[256];
    uint32_t CVSig;
    char CVData[780];
    uint32_t PdbSig;
    uint8_t PdbSig70[16];
    uint32_t PdbAge;
    int32_t PdbUnmatched, DbgUnmatched, LineNumbers, GlobalSymbols, TypeInfo, SourceIndexed, Publics;
    uint32_t MachineType, Reserved;
};

// Win64 SCM structs
struct ServiceStatusWin {
    uint32_t dwServiceType, dwCurrentState, dwControlsAccepted, dwWin32ExitCode,
             dwServiceSpecificExitCode, dwCheckPoint, dwWaitHint;
};
struct EnumSvcStatusProcW {
    wchar_t* lpServiceName;
    wchar_t* lpDisplayName;
    micant::abi::MicaServiceStatusProcess ServiceStatusProcess;
    uint32_t pad0;
};
struct QuerySvcConfigW {
    uint32_t dwServiceType, dwStartType, dwErrorControl, pad0;
    wchar_t* lpBinaryPathName;
    wchar_t* lpLoadOrderGroup;
    uint32_t dwTagId, pad1;
    wchar_t* lpDependencies;
    wchar_t* lpServiceStartName;
    wchar_t* lpDisplayName;
};

// Win64 Console structs
struct CoordWin { int16_t X, Y; };
struct SmallRectWin { int16_t Left, Top, Right, Bottom; };
struct ConsoleBufInfoWin {
    CoordWin dwSize, dwCursorPosition;
    uint16_t wAttributes;
    SmallRectWin srWindow;
    CoordWin dwMaximumWindowSize;
};
struct ConsoleCursorInfoWin { uint32_t dwSize; int32_t bVisible; };
struct KeyEventWin {
    int32_t bKeyDown; uint16_t wRepeatCount, wVirtualKeyCode, wVirtualScanCode, uChar; uint32_t dwControlKeyState;
};
struct InputRecordWin { uint16_t EventType, pad0; KeyEventWin KeyEvent; };

struct StartupInfoW {
    uint32_t cb, pad0;
    wchar_t *lpReserved, *lpDesktop, *lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2; uint32_t pad1;
    uint8_t* lpReserved2;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void *hProcess, *hThread; uint32_t dwProcessId, dwThreadId; };
struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };

using ThreadProcFn  = uint32_t (*)(void*);
using CtrlHandlerFn = int32_t (*)(uint32_t);

// kernel32.dll IAT
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void*    GetStdHandle(uint32_t nStd) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* fn, uint32_t acc, uint32_t sh, void* sa, uint32_t disp, uint32_t attr, void* t) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* h, const void* buf, uint32_t n, uint32_t* w, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* h, void* buf, uint32_t n, uint32_t* r, void* ov) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* fn) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t st, ThreadProcFn fn, void* p, uint32_t fl, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) void*    GetModuleHandleW(const wchar_t* name) noexcept;
__declspec(dllimport) void     RtlCaptureContext(micant::abi::MicaContext64* ctx) noexcept;
__declspec(dllimport) uint16_t RtlCaptureStackBackTrace(uint32_t skip, uint32_t cap, void** bt, uint32_t* hash) noexcept;
__declspec(dllimport) uint16_t CaptureStackBackTrace(uint32_t skip, uint32_t cap, void** bt, uint32_t* hash) noexcept;
__declspec(dllimport) int32_t  GetConsoleMode(void* h, uint32_t* mode) noexcept;
__declspec(dllimport) int32_t  SetConsoleMode(void* h, uint32_t mode) noexcept;
__declspec(dllimport) int32_t  GetConsoleScreenBufferInfo(void* h, ConsoleBufInfoWin* info) noexcept;
__declspec(dllimport) int32_t  SetConsoleTextAttribute(void* h, uint16_t attr) noexcept;
__declspec(dllimport) int32_t  SetConsoleCursorPosition(void* h, CoordWin pos) noexcept;
__declspec(dllimport) int32_t  GetConsoleCursorInfo(void* h, ConsoleCursorInfoWin* info) noexcept;
__declspec(dllimport) int32_t  SetConsoleCursorInfo(void* h, const ConsoleCursorInfoWin* info) noexcept;
__declspec(dllimport) uint32_t GetConsoleTitleW(wchar_t* buf, uint32_t sz) noexcept;
__declspec(dllimport) uint32_t GetConsoleTitleA(char* buf, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  SetConsoleTitleW(const wchar_t* t) noexcept;
__declspec(dllimport) int32_t  SetConsoleTitleA(const char* t) noexcept;
__declspec(dllimport) int32_t  WriteConsoleInputW(void* h, const InputRecordWin* buf, uint32_t len, uint32_t* wr) noexcept;
__declspec(dllimport) int32_t  PeekConsoleInputW(void* h, InputRecordWin* buf, uint32_t len, uint32_t* rd) noexcept;
__declspec(dllimport) int32_t  ReadConsoleInputW(void* h, InputRecordWin* buf, uint32_t len, uint32_t* rd) noexcept;
__declspec(dllimport) int32_t  GetNumberOfConsoleInputEvents(void* h, uint32_t* cnt) noexcept;
__declspec(dllimport) int32_t  FlushConsoleInputBuffer(void* h) noexcept;
__declspec(dllimport) int32_t  SetConsoleCtrlHandler(CtrlHandlerFn fn, int32_t add) noexcept;
__declspec(dllimport) int32_t  GenerateConsoleCtrlEvent(uint32_t ev, uint32_t grp) noexcept;
__declspec(dllimport) uint32_t GetConsoleCP() noexcept;
__declspec(dllimport) uint32_t GetConsoleOutputCP() noexcept;
__declspec(dllimport) int32_t  SetConsoleCP(uint32_t cp) noexcept;
__declspec(dllimport) int32_t  SetConsoleOutputCP(uint32_t cp) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** r, void** w, void* sa, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(const wchar_t* app, wchar_t* cmd, void* psa, void* tsa, int32_t inh, uint32_t fl, void* env, const wchar_t* cwd, void* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(void* req) noexcept;
__declspec(dllimport) int32_t  QueryDiag70TelemetryMica(micant::abi::MicaDiag70Telemetry* tel) noexcept;
__declspec(dllimport) int32_t  QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* tel) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;

// advapi32.dll IAT (SCM)
__declspec(dllimport) void*   OpenSCManagerW(const wchar_t* m, const wchar_t* d, uint32_t acc) noexcept;
__declspec(dllimport) void*   OpenSCManagerA(const char* m, const char* d, uint32_t acc) noexcept;
__declspec(dllimport) int32_t CloseServiceHandle(void* h) noexcept;
__declspec(dllimport) void*   CreateServiceW(void* scm, const wchar_t* n, const wchar_t* disp, uint32_t acc, uint32_t type, uint32_t start, uint32_t err, const wchar_t* bin, const wchar_t* grp, uint32_t* tag, const wchar_t* dep, const wchar_t* usr, const wchar_t* pwd) noexcept;
__declspec(dllimport) void*   OpenServiceW(void* scm, const wchar_t* n, uint32_t acc) noexcept;
__declspec(dllimport) int32_t DeleteService(void* svc) noexcept;
__declspec(dllimport) int32_t StartServiceW(void* svc, uint32_t argc, const wchar_t** argv) noexcept;
__declspec(dllimport) int32_t ControlService(void* svc, uint32_t ctrl, ServiceStatusWin* ss) noexcept;
__declspec(dllimport) int32_t QueryServiceStatus(void* svc, ServiceStatusWin* ss) noexcept;
__declspec(dllimport) int32_t QueryServiceStatusEx(void* svc, uint32_t lvl, uint8_t* buf, uint32_t sz, uint32_t* need) noexcept;
__declspec(dllimport) int32_t QueryServiceConfigW(void* svc, QuerySvcConfigW* cfg, uint32_t sz, uint32_t* need) noexcept;
__declspec(dllimport) int32_t ChangeServiceConfigW(void* svc, uint32_t type, uint32_t start, uint32_t err, const wchar_t* bin, const wchar_t* grp, uint32_t* tag, const wchar_t* dep, const wchar_t* usr, const wchar_t* pwd, const wchar_t* disp) noexcept;
__declspec(dllimport) int32_t EnumServicesStatusExW(void* scm, uint32_t lvl, uint32_t type, uint32_t state, uint8_t* buf, uint32_t sz, uint32_t* need, uint32_t* ret, uint32_t* resume, const wchar_t* grp) noexcept;

// dbghelp.dll IAT
__declspec(dllimport) uint32_t SymSetOptions(uint32_t opt) noexcept;
__declspec(dllimport) uint32_t SymGetOptions() noexcept;
__declspec(dllimport) int32_t  SymInitializeW(void* hp, const wchar_t* path, int32_t invade) noexcept;
__declspec(dllimport) int32_t  SymCleanup(void* hp) noexcept;
__declspec(dllimport) int32_t  SymGetModuleInfo64(void* hp, uint64_t addr, DbgImageHlpModule64* mi) noexcept;
__declspec(dllimport) int32_t  SymFromAddr(void* hp, uint64_t addr, uint64_t* disp, DbgSymbolInfoA* si) noexcept;
__declspec(dllimport) int32_t  SymFromAddrW(void* hp, uint64_t addr, uint64_t* disp, DbgSymbolInfoW* si) noexcept;
__declspec(dllimport) int32_t  SymFromName(void* hp, const char* name, DbgSymbolInfoA* si) noexcept;
__declspec(dllimport) void*    SymFunctionTableAccess64(void* hp, uint64_t addr) noexcept;
__declspec(dllimport) uint64_t SymGetModuleBase64(void* hp, uint64_t addr) noexcept;
__declspec(dllimport) int32_t  StackWalk64(uint32_t mach, void* hp, void* ht, DbgStackFrame64* sf, void* ctx, void* rm, void* fta, void* gmb, void* ta) noexcept;
__declspec(dllimport) uint32_t UnDecorateSymbolName(const char* name, char* out, uint32_t cap, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  MiniDumpWriteDump(void* hp, uint32_t pid, void* hf, uint32_t dt, void* ex, void* us, void* cb) noexcept;
__declspec(dllimport) void*    ImageNtHeader(void* base) noexcept;
__declspec(dllimport) void*    ImageDirectoryEntryToData(void* base, uint8_t mapped, uint16_t dir, uint32_t* sz) noexcept;

// ============================================================================
// Minimal Freestanding Console Logger & Helpers
// ============================================================================
static char   s_out[4096]{};
static size_t s_outLen = 0u;

static void Flush(void* hOut) noexcept {
    if (s_outLen == 0u) return;
    uint32_t w = 0u;
    (void)WriteFile(hOut, s_out, static_cast<uint32_t>(s_outLen), &w, nullptr);
    s_outLen = 0u;
}
static void AppCh(char c) noexcept { if (s_outLen + 1u < sizeof(s_out)) s_out[s_outLen++] = c; }
static void AppStr(const char* s) noexcept { while (s && *s) AppCh(*s++); }
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{}; size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u) AppCh(tmp[--n]);
}
static void AppHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (uint32_t i = 0u; i < digits; ++i) AppCh(kHex[(v >> ((digits - 1u - i) * 4u)) & 0xFu]);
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
static bool ContainsStr(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u; while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { m = false; break; }
        if (m) return true;
    }
    return false;
}

// 3-deep noinline chain for Test 2 (.pdata StackWalk64 + RtlCaptureStackBackTrace)
struct WalkProbeOut {
    uint16_t btCount;
    uint32_t btHash;
    uint32_t walkCount;
    uint32_t validFtaCount;
};

static __attribute__((noinline)) uint32_t WalkLevel3(WalkProbeOut* out) noexcept {
    void* bt[12]{};
    uint32_t hash = 0u;
    out->btCount = RtlCaptureStackBackTrace(0u, 12u, bt, &hash);
    out->btHash  = hash;

    micant::abi::MicaContext64 ctx{};
    RtlCaptureContext(&ctx);
    DbgStackFrame64 sf{};
    uint32_t wc = 0u, ftaOk = 0u;
    for (uint32_t i = 0u; i < 12u; ++i) {
        if (!StackWalk64(0x8664u, GetCurrentProcess(), GetCurrentThread(), &sf, &ctx,
                         nullptr, nullptr, nullptr, nullptr)) break;
        if (sf.AddrPC.Offset != 0ULL) {
            ++wc;
            if (SymFunctionTableAccess64(GetCurrentProcess(), sf.AddrPC.Offset) != nullptr &&
                SymGetModuleBase64(GetCurrentProcess(), sf.AddrPC.Offset) != 0ULL) {
                ++ftaOk;
            }
        }
    }
    out->walkCount     = wc;
    out->validFtaCount = ftaOk;
    return wc;
}

static __attribute__((noinline)) uint32_t WalkLevel2(WalkProbeOut* out) noexcept {
    volatile uint32_t x = 70u;
    return WalkLevel3(out) + (x == 70u ? 0u : 1u);
}

static __attribute__((noinline)) uint32_t WalkLevel1(WalkProbeOut* out) noexcept {
    volatile uint32_t y = 71u;
    return WalkLevel2(out) + (y == 71u ? 0u : 1u);
}

// AP-core SCM worker for Test 4
struct ApScmCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
    volatile uint32_t svcCount;
};

static uint32_t ApScmWorkerProc(void* param) noexcept {
    auto* ctx = static_cast<ApScmCtx*>(param);
    __atomic_store_n(&ctx->cpuId, GetCurrentProcessorNumber(), __ATOMIC_RELEASE);
    void* hScm = OpenSCManagerW(nullptr, nullptr, 0x000F003Fu);
    if (!hScm) return 1u;
    void* hSvc = OpenServiceW(hScm, L"MicaDiag", 0x000F01FFu);
    micant::abi::MicaServiceStatusProcess ssp{};
    uint32_t need = 0u;
    bool qOk = (hSvc != nullptr &&
                QueryServiceStatusEx(hSvc, 0u, reinterpret_cast<uint8_t*>(&ssp), sizeof(ssp), &need) != 0 &&
                ssp.dwCurrentState == micant::abi::MICA_SERVICE_RUNNING);
    uint8_t enumBuf[4096]{};
    uint32_t eNeed = 0u, eCnt = 0u;
    bool eOk = (EnumServicesStatusExW(hScm, 0u, 0x3Bu, 3u, enumBuf, sizeof(enumBuf), &eNeed, &eCnt, nullptr, nullptr) != 0 &&
                eCnt >= 7u);
    if (hSvc) CloseServiceHandle(hSvc);
    CloseServiceHandle(hScm);
    __atomic_store_n(&ctx->svcCount, eCnt, __ATOMIC_RELEASE);
    __atomic_store_n(&ctx->ok, (qOk && eOk) ? 1u : 0u, __ATOMIC_RELEASE);
    return 0u;
}

// Console Ctrl+C LIFO handlers for Test 5
static uint32_t s_ctrlOrder[4]{};
static uint32_t s_ctrlSeq = 0u;

static int32_t CtrlHandler1(uint32_t ev) noexcept {
    if (s_ctrlSeq < 4u) s_ctrlOrder[s_ctrlSeq++] = 100u + ev;
    return 1; // Stop chain
}
static int32_t CtrlHandler2(uint32_t ev) noexcept {
    if (s_ctrlSeq < 4u) s_ctrlOrder[s_ctrlSeq++] = 200u + ev;
    return 0; // Continue chain to Handler1!
}

void WinMainEntry() noexcept {
    const char* cmdA = GetCommandLineA();
    if (cmdA && ContainsStr(cmdA, 128u, "/leak-scm")) {
        // Deliberately open 2 SCM/Service handles and exit without closing -> tests 4-point Ring-0 auto-reclaim!
        void* hScm = OpenSCManagerW(nullptr, nullptr, 0x000F003Fu);
        if (hScm) (void)OpenServiceW(hScm, L"Ntfs", 0x000F01FFu);
        ExitProcess(0x7Au);
    }

    void* hOut = GetStdHandle(0xFFFFFFF5u);
    void* hIn  = GetStdHandle(0xFFFFFFF6u);
    uint32_t pass = 0u;
    constexpr uint32_t total = 8u;

    AppStr("=== [MILESTONE 70] DBGHELP, SCM, WIN32 CONSOLE, RETAIL DIAG & 192-WDK SUITE ===\r\n");
    Flush(hOut);

    // ------------------------------------------------------------------------
    // TEST 1: Sovereign dbghelp.dll PE32+ Symbol Engine, Undecorator & Image Helpers
    // ------------------------------------------------------------------------
    {
        uint32_t opt = SymSetOptions(0x00000006u);
        bool initOk = (opt == 0x00000006u && SymGetOptions() == 0x00000006u &&
                       SymInitializeW(GetCurrentProcess(), nullptr, 1) != 0);

        const uint64_t pidFnVa = reinterpret_cast<uint64_t>(&GetCurrentProcessId);
        const uint64_t symFnVa = reinterpret_cast<uint64_t>(&SymFromAddr);

        static DbgImageHlpModule64 mi{};
        mi.SizeOfStruct = sizeof(mi);
        bool modOk = (SymGetModuleInfo64(GetCurrentProcess(), pidFnVa, &mi) != 0 &&
                      mi.BaseOfImage != 0ULL && mi.NumSyms >= 50u && StrEq(mi.ModuleName, "kernel32"));

        alignas(8) uint8_t sbA[sizeof(DbgSymbolInfoA) + 128u]{};
        auto* siA = reinterpret_cast<DbgSymbolInfoA*>(sbA);
        siA->SizeOfStruct = sizeof(DbgSymbolInfoA);
        siA->MaxNameLen   = 127u;
        uint64_t disp0 = 99u, disp4 = 99u;
        bool addrExact = (SymFromAddr(GetCurrentProcess(), pidFnVa, &disp0, siA) != 0 &&
                          disp0 == 0ULL && StrEq(siA->Name, "GetCurrentProcessId"));
        bool addrOff4  = (SymFromAddr(GetCurrentProcess(), pidFnVa + 4ULL, &disp4, siA) != 0 &&
                          disp4 == 4ULL && StrEq(siA->Name, "GetCurrentProcessId"));

        alignas(8) uint8_t sbW[sizeof(DbgSymbolInfoW) + 256u]{};
        auto* siW = reinterpret_cast<DbgSymbolInfoW*>(sbW);
        siW->SizeOfStruct = sizeof(DbgSymbolInfoW);
        siW->MaxNameLen   = 127u;
        uint64_t dispW = 99u;
        bool addrWOk = (SymFromAddrW(GetCurrentProcess(), symFnVa, &dispW, siW) != 0 &&
                        dispW == 0ULL && WStrEq(siW->Name, L"SymFromAddr"));

        bool nameOk = (SymFromName(GetCurrentProcess(), "kernel32!GetCurrentProcessId", siA) != 0 &&
                       siA->Address == pidFnVa &&
                       SymFromName(GetCurrentProcess(), "dbghelp!SymFromAddr", siA) != 0 &&
                       siA->Address == symFnVa);

        char u1[64]{}, u2[64]{};
        bool undecOk = (UnDecorateSymbolName("?Run@Exec@MicaNT@@YAHXZ", u1, sizeof(u1), 0u) > 0u &&
                        StrEq(u1, "MicaNT::Exec::Run(void)") &&
                        UnDecorateSymbolName("_ZN6MicaNT4Core4InitEv", u2, sizeof(u2), 0u) > 0u &&
                        StrEq(u2, "MicaNT::Core::Init()"));

        void* k32Base = GetModuleHandleW(L"kernel32.dll");
        uint32_t expSz = 0u;
        bool peOk = (k32Base != nullptr && ImageNtHeader(k32Base) != nullptr &&
                     ImageDirectoryEntryToData(k32Base, 1u, 0u, &expSz) != nullptr && expSz > 40u);

        bool ok = initOk && modOk && addrExact && addrOff4 && addrWOk && nameOk && undecOk && peOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign dbghelp.dll Symbols (k32Syms="); AppDec(mi.NumSyms);
        AppStr(" disp0/4="); AppDec(disp0); AppStr("/"); AppDec(disp4);
        AppStr(" name="); AppDec(nameOk ? 1u : 0u);
        AppStr(" undec="); AppDec(undecOk ? 1u : 0u);
        AppStr(" pe="); AppDec(peOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 2: Live x64 .pdata StackWalk64, RtlCaptureStackBackTrace & MiniDumpWriteDump
    // ------------------------------------------------------------------------
    {
        WalkProbeOut wp{};
        (void)WalkLevel1(&wp);

        void* capBt[8]{};
        uint32_t capHash = 0u;
        uint16_t capCnt = CaptureStackBackTrace(0u, 8u, capBt, &capHash);

        // MiniDumpWriteDump -> write 5-stream Windows MDMP via dbghelp.dll -> verify & delete
        const wchar_t* kDmp = L"C:\\Windows\\Minidump\\m70_dbg.dmp";
        void* hF = CreateFileW(kDmp, 0x40000000u, 0u, nullptr, 2u, 0x80u, nullptr);
        bool mdmpOk = false;
        uint32_t streams = 0u;
        if (hF && hF != reinterpret_cast<void*>(-1)) {
            int32_t wOk = MiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hF, 0u, nullptr, nullptr, nullptr);
            CloseHandle(hF);
            if (wOk) {
                void* hR = CreateFileW(kDmp, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
                if (hR && hR != reinterpret_cast<void*>(-1)) {
                    uint32_t hdr[8]{};
                    uint32_t nr = 0u;
                    if (ReadFile(hR, hdr, sizeof(hdr), &nr, nullptr) && nr == sizeof(hdr)) {
                        streams = hdr[2];
                        mdmpOk = (hdr[0] == 0x504D444Du && (hdr[1] & 0xFFFFu) == 0xA793u && streams == 5u);
                    }
                    CloseHandle(hR);
                }
            }
            (void)DeleteFileW(kDmp);
        }
        (void)SymCleanup(GetCurrentProcess());

        bool ok = (wp.btCount >= 3u && wp.btHash != 0u && capCnt >= 1u && capHash != 0u &&
                   wp.walkCount >= 3u && wp.validFtaCount >= 3u && mdmpOk);
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: .pdata StackWalk64 & MiniDumpWriteDump (bt="); AppDec(wp.btCount);
        AppStr(" cap="); AppDec(capCnt);
        AppStr(" walk="); AppDec(wp.walkCount);
        AppStr(" fta="); AppDec(wp.validFtaCount);
        AppStr(" mdmpStreams="); AppDec(streams);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 3: Authentic Ring-0 Service Control Manager (advapi32.dll SCM Lifecycle)
    // ------------------------------------------------------------------------
    {
        void* hScm = OpenSCManagerW(nullptr, nullptr, 0x000F003Fu);
        void* hScmA = OpenSCManagerA(nullptr, nullptr, 0x000F003Fu);
        bool openOk = (hScm != nullptr && hScmA != nullptr);
        if (hScmA) CloseServiceHandle(hScmA);

        // Built-in boot service Ntfs must be RUNNING & protected from DeleteService (ERROR_ACCESS_DENIED=5)
        void* hNtfs = hScm ? OpenServiceW(hScm, L"Ntfs", 0x000F01FFu) : nullptr;
        ServiceStatusWin ssNtfs{};
        bool ntfsOk = (hNtfs != nullptr && QueryServiceStatus(hNtfs, &ssNtfs) != 0 &&
                       ssNtfs.dwCurrentState == micant::abi::MICA_SERVICE_RUNNING &&
                       DeleteService(hNtfs) == 0 && GetLastError() == 5u);
        if (hNtfs) CloseServiceHandle(hNtfs);

        // Full lifecycle on custom service MicaTestSvc70
        void* hSvc = hScm ? CreateServiceW(hScm, L"MicaTestSvc70", L"MicaNT M70 Test Service",
            0x000F01FFu, micant::abi::MICA_SERVICE_WIN32_OWN_PROCESS, micant::abi::MICA_SERVICE_DEMAND_START,
            1u, L"C:\\Windows\\System32\\svchost.exe", nullptr, nullptr, nullptr, nullptr, nullptr) : nullptr;
        bool dupReject = (hScm && CreateServiceW(hScm, L"MicaTestSvc70", L"Dup", 0x000F01FFu, 0x10u, 3u, 1u,
                          L"C:\\Windows\\System32\\svchost.exe", nullptr, nullptr, nullptr, nullptr, nullptr) == nullptr &&
                          GetLastError() == 1073u);

        static uint8_t cfgBuf[512]{};
        uint32_t cfgNeed = 0u;
        bool cfgOk = false;
        if (hSvc &&
            ChangeServiceConfigW(hSvc, 0xFFFFFFFFu, micant::abi::MICA_SERVICE_AUTO_START, 0xFFFFFFFFu,
                                 nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, L"MicaNT M70 Renamed") &&
            QueryServiceConfigW(hSvc, reinterpret_cast<QuerySvcConfigW*>(cfgBuf), sizeof(cfgBuf), &cfgNeed)) {
            auto* cfg = reinterpret_cast<QuerySvcConfigW*>(cfgBuf);
            cfgOk = (cfg->dwStartType == micant::abi::MICA_SERVICE_AUTO_START &&
                     cfg->lpDisplayName && WStrEq(cfg->lpDisplayName, L"MicaNT M70 Renamed"));
        }

        ServiceStatusWin ss{};
        micant::abi::MicaServiceStatusProcess ssp{};
        uint32_t spNeed = 0u;
        bool stateOk = (hSvc &&
                        StartServiceW(hSvc, 0u, nullptr) != 0 &&
                        QueryServiceStatusEx(hSvc, 0u, reinterpret_cast<uint8_t*>(&ssp), sizeof(ssp), &spNeed) != 0 &&
                        ssp.dwCurrentState == micant::abi::MICA_SERVICE_RUNNING && ssp.dwProcessId > 0u &&
                        ControlService(hSvc, micant::abi::MICA_SERVICE_CONTROL_PAUSE, &ss) != 0 &&
                        ss.dwCurrentState == micant::abi::MICA_SERVICE_PAUSED &&
                        ControlService(hSvc, micant::abi::MICA_SERVICE_CONTROL_CONTINUE, &ss) != 0 &&
                        ss.dwCurrentState == micant::abi::MICA_SERVICE_RUNNING &&
                        ControlService(hSvc, micant::abi::MICA_SERVICE_CONTROL_INTERROGATE, &ss) != 0 &&
                        ss.dwCurrentState == micant::abi::MICA_SERVICE_RUNNING &&
                        ControlService(hSvc, micant::abi::MICA_SERVICE_CONTROL_STOP, &ss) != 0 &&
                        ss.dwCurrentState == micant::abi::MICA_SERVICE_STOPPED);

        // Two-call EnumServicesStatusExW (ERROR_MORE_DATA = 234 -> fill)
        uint32_t eNeed = 0u, eCnt = 0u;
        bool probeOk = (hScm && EnumServicesStatusExW(hScm, 0u, 0x3Bu, 3u, nullptr, 0u, &eNeed, &eCnt, nullptr, nullptr) == 0 &&
                        GetLastError() == 234u && eNeed > 0u);
        static uint8_t enumBuf[4096]{};
        bool enumOk = (probeOk && eNeed <= sizeof(enumBuf) &&
                       EnumServicesStatusExW(hScm, 0u, 0x3Bu, 3u, enumBuf, sizeof(enumBuf), &eNeed, &eCnt, nullptr, nullptr) != 0 &&
                       eCnt >= 8u);

        bool delOk = (hSvc && DeleteService(hSvc) != 0);
        if (hSvc) CloseServiceHandle(hSvc);
        // After closing last handle, service must be reclaimed immediately (1060 = ERROR_SERVICE_DOES_NOT_EXIST)
        bool goneOk = (hScm && OpenServiceW(hScm, L"MicaTestSvc70", 0x000F01FFu) == nullptr && GetLastError() == 1060u);
        if (hScm) CloseServiceHandle(hScm);

        bool ok = openOk && ntfsOk && dupReject && cfgOk && stateOk && enumOk && delOk && goneOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Ring-0 SCM Lifecycle (ntfsProt="); AppDec(ntfsOk ? 1u : 0u);
        AppStr(" dupRej="); AppDec(dupReject ? 1u : 0u);
        AppStr(" cfg="); AppDec(cfgOk ? 1u : 0u);
        AppStr(" states="); AppDec(stateOk ? 1u : 0u);
        AppStr(" enum="); AppDec(eCnt);
        AppStr(" delReclaim="); AppDec(goneOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 4: Multi-Core AP SCM Access & 4-Point Process-Exit Auto-Reclamation
    // ------------------------------------------------------------------------
    {
        ApScmCtx actx{};
        uint32_t tid = 0u;
        void* hTh = CreateThread(nullptr, 0u, ApScmWorkerProc, &actx, 0u, &tid);
        if (hTh) { WaitForSingleObject(hTh, 3000u); CloseHandle(hTh); }

        micant::abi::MicaDiag70Telemetry tBefore{}, tAfter{};
        (void)QueryDiag70TelemetryMica(&tBefore);

        // Spawn child that leaks 2 SCM/Service handles on ExitProcess -> Ring-0 must auto-reclaim both!
        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        wchar_t leakCmd[] = L"C:\\Windows\\System32\\win32_diag70_test.exe /leak-scm";
        uint32_t childExit = 0u;
        bool childSpawned = (CreateProcessW(L"C:\\Windows\\System32\\win32_diag70_test.exe", leakCmd,
                                            nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0);
        if (childSpawned) {
            WaitForSingleObject(pi.hProcess, 5000u);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        (void)QueryDiag70TelemetryMica(&tAfter);

        uint32_t reclaimedDelta = tAfter.handlesAutoReclaimed - tBefore.handlesAutoReclaimed;
        bool ok = (actx.ok == 1u && actx.svcCount >= 7u &&
                   childSpawned && childExit == 0x7Au &&
                   reclaimedDelta >= 2u &&
                   tAfter.scmHandlesActive == 0u && tAfter.svcHandlesActive == 0u);
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: AP-Core SCM & Auto-Reclaim (AP="); AppDec(actx.cpuId);
        AppStr(" apSvcs="); AppDec(actx.svcCount);
        AppStr(" leakReclaimed="); AppDec(reclaimedDelta);
        AppStr(" active="); AppDec(tAfter.scmHandlesActive + tAfter.svcHandlesActive);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 5: Complete Win32 Console Subsystem (Modes, Buffer, Input Ring, LIFO Ctrl)
    // ------------------------------------------------------------------------
    {
        uint32_t outMode0 = 0u, outMode1 = 0u, inMode0 = 0u;
        bool modeOk = (GetConsoleMode(hOut, &outMode0) != 0 &&
                       GetConsoleMode(hIn, &inMode0) != 0 &&
                       SetConsoleMode(hOut, outMode0 | 0x0004u) != 0 &&
                       GetConsoleMode(hOut, &outMode1) != 0 &&
                       (outMode1 & 0x0004u) != 0u);

        ConsoleBufInfoWin csbi{};
        ConsoleCursorInfoWin ciSet{ 50u, 0 }, ciGet{};
        bool bufOk = (SetConsoleTextAttribute(hOut, 0x1Fu) != 0 &&
                      SetConsoleCursorPosition(hOut, { 10, 5 }) != 0 &&
                      SetConsoleCursorPosition(hOut, { 999, 999 }) == 0 &&
                      GetConsoleScreenBufferInfo(hOut, &csbi) != 0 &&
                      csbi.dwSize.X == 120 && csbi.dwSize.Y == 30 &&
                      csbi.dwCursorPosition.X == 10 && csbi.dwCursorPosition.Y == 5 &&
                      csbi.wAttributes == 0x1Fu &&
                      SetConsoleCursorInfo(hOut, &ciSet) != 0 &&
                      GetConsoleCursorInfo(hOut, &ciGet) != 0 && ciGet.dwSize == 50u && ciGet.bVisible == 0);

        wchar_t tw[64]{}; char ta[64]{};
        bool titleCpOk = (SetConsoleTitleW(L"MicaNT-Console-70") != 0 &&
                          GetConsoleTitleW(tw, 64u) == 17u && WStrEq(tw, L"MicaNT-Console-70") &&
                          GetConsoleTitleA(ta, 64u) == 17u && StrEq(ta, "MicaNT-Console-70") &&
                          SetConsoleTitleA("MicaNT-M70") != 0 &&
                          GetConsoleTitleA(ta, 64u) == 10u && StrEq(ta, "MicaNT-M70") &&
                          GetConsoleCP() == 65001u && GetConsoleOutputCP() == 65001u &&
                          SetConsoleCP(1252u) != 0 && GetConsoleCP() == 1252u &&
                          SetConsoleOutputCP(65001u) != 0 && SetConsoleCP(65001u) != 0);

        InputRecordWin inRecs[2]{}, peekRec{}, readRec{};
        inRecs[0].EventType = 1u; inRecs[0].KeyEvent.bKeyDown = 1; inRecs[0].KeyEvent.uChar = L'A';
        inRecs[1].EventType = 1u; inRecs[1].KeyEvent.bKeyDown = 1; inRecs[1].KeyEvent.uChar = L'B';
        uint32_t nw = 0u, ne = 0u, np = 0u, nr = 0u, neAfterFlush = 99u;
        bool ringOk = (WriteConsoleInputW(hIn, inRecs, 2u, &nw) != 0 && nw == 2u &&
                       GetNumberOfConsoleInputEvents(hIn, &ne) != 0 && ne == 2u &&
                       PeekConsoleInputW(hIn, &peekRec, 1u, &np) != 0 && np == 1u && peekRec.KeyEvent.uChar == L'A' &&
                       ReadConsoleInputW(hIn, &readRec, 1u, &nr) != 0 && nr == 1u && readRec.KeyEvent.uChar == L'A' &&
                       FlushConsoleInputBuffer(hIn) != 0 &&
                       GetNumberOfConsoleInputEvents(hIn, &neAfterFlush) != 0 && neAfterFlush == 0u);

        s_ctrlSeq = 0u;
        bool ctrlOk = (SetConsoleCtrlHandler(CtrlHandler1, 1) != 0 &&
                       SetConsoleCtrlHandler(CtrlHandler2, 1) != 0 &&
                       GenerateConsoleCtrlEvent(0u, 0u) != 0 &&
                       s_ctrlSeq == 2u && s_ctrlOrder[0] == 200u && s_ctrlOrder[1] == 100u &&
                       SetConsoleCtrlHandler(CtrlHandler2, 0) != 0 &&
                       SetConsoleCtrlHandler(CtrlHandler1, 0) != 0);

        bool ok = modeOk && bufOk && titleCpOk && ringOk && ctrlOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Win32 Console Subsystem (vt="); AppDec((outMode1 & 4u) ? 1u : 0u);
        AppStr(" buf=120x30 ring="); AppDec(ringOk ? 1u : 0u);
        AppStr(" lifoCtrl="); AppDec(ctrlOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 6: Unmodified Retail C++23 Diagnostics, SCM & Console App (Exit=0x70)
    // ------------------------------------------------------------------------
    {
        void* hRd = nullptr; void* hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        bool childOk = false;
        uint32_t exitCode = 0u;
        char childOut[512]{};
        uint32_t outLen = 0u;

        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            StartupInfoW si{};
            si.cb = sizeof(si); si.dwFlags = 0x100u; si.hStdOutput = hWr; si.hStdError = hWr;
            ProcessInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_diag_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_diag_cxx23.exe", cmdLine,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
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
                childOk = (exitCode == 0x70u &&
                           ContainsStr(childOut, outLen, "[UNMOD_DIAG_CXX23] PASS sym=OK") &&
                           ContainsStr(childOut, outLen, "mdmp=5") &&
                           ContainsStr(childOut, outLen, "con=OK"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }

        AppStr(childOk ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 Diag/SCM/Console App (exit="); AppHex(exitCode, 2u);
        AppStr(" outBytes="); AppDec(outLen);
        AppStr(")\r\n"); Flush(hOut);
        if (childOk) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 7: Landmark 192-Export WDK Live Audit (micadiag.sys 188 IAT, IOCTL 0x002200E0)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDiag70WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioReq{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) ioReq.deviceName[i] = kDev[i];
        ioReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_DIAG70_WDK_AUDIT;
        ioReq.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        ioReq.outputLength  = sizeof(rep);

        bool ok = (DeviceIoControlMica(&ioReq) != 0 &&
                   ioReq.outBytesReturned == sizeof(rep) &&
                   rep.magic == micant::abi::MICA_DIAG70_MAGIC &&
                   rep.exportsTested == 6u &&
                   rep.bugCheckRegOk == 1u &&
                   rep.bugCheckDeregOk == 1u &&
                   rep.stackFramesCaptured >= 1u &&
                   rep.stackBackTraceHash != 0u &&
                   rep.firstCapturedRip >= 0xFFFFFA8000000000ULL &&
                   rep.zwSysBasicCpus == 4u &&
                   rep.prevModeOk == 1u &&
                   rep.validAddrOk == 1u &&
                   rep.wdkTotalExports == 192u);

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 192-Export WDK Audit (bc="); AppDec(rep.bugCheckRegOk); AppStr("/"); AppDec(rep.bugCheckDeregOk);
        AppStr(" r0Bt="); AppDec(rep.stackFramesCaptured);
        AppStr(" zwCpu="); AppDec(rep.zwSysBasicCpus);
        AppStr(" validAddr="); AppDec(rep.validAddrOk);
        AppStr(" total="); AppDec(rep.wdkTotalExports);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 8: Zero-Leak M70 Telemetry (SSN 0xFF + MT ThreadPool)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDiag70Telemetry tel70{};
        micant::abi::MicaMtThreadTelemetry telMt{};
        bool q70 = (QueryDiag70TelemetryMica(&tel70) != 0);
        bool qMt = (QueryMtThreadTelemetryMica(&telMt) != 0);

        bool ok = q70 && qMt &&
                  tel70.magic == micant::abi::MICA_DIAG70_MAGIC &&
                  tel70.scmHandlesOpened >= 4u &&
                  tel70.scmHandlesActive == 0u &&
                  tel70.svcHandlesOpened >= 4u &&
                  tel70.svcHandlesActive == 0u &&
                  tel70.servicesCreated >= 2u &&
                  tel70.servicesDeleted >= 2u &&
                  tel70.servicesActive == 7u &&
                  tel70.serviceStarts >= 2u &&
                  tel70.serviceControls >= 6u &&
                  tel70.serviceEnums >= 4u &&
                  tel70.handlesAutoReclaimed >= 2u &&
                  tel70.bugCheckCallbacksRegistered >= 1u &&
                  tel70.bugCheckCallbacksActive == 0u &&
                  tel70.wdkDiagCalls >= 6u &&
                  tel70.wdkExportCount == 192u &&
                  telMt.activeThreadsNow == 0u;

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M70 Telemetry (scm="); AppDec(tel70.scmHandlesOpened); AppStr("/"); AppDec(tel70.scmHandlesActive);
        AppStr(" svc="); AppDec(tel70.servicesCreated); AppStr("/"); AppDec(tel70.servicesDeleted); AppStr("/"); AppDec(tel70.servicesActive);
        AppStr(" recl="); AppDec(tel70.handlesAutoReclaimed);
        AppStr(" bc="); AppDec(tel70.bugCheckCallbacksRegistered); AppStr("/"); AppDec(tel70.bugCheckCallbacksActive);
        AppStr(" wdk="); AppDec(tel70.wdkExportCount);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    AppStr("=== [MILESTONE 70] RESULT: ");
    AppDec(pass); AppStr("/"); AppDec(total);
    AppStr(pass == total ? " PASSED ===\r\n" : " FAILED ===\r\n");
    Flush(hOut);

    ExitProcess(pass == total ? 0u : 1u);
}

} // extern "C"
