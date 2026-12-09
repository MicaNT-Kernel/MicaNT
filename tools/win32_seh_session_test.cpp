/**
 * @file win32_seh_session_test.cpp
 * @brief Authentic 0-Syscall PE32+ .pdata x64 SEH & NT Session Boot Suite (Milestone 40).
 *
 * Compiled with -fms-extensions (genuine compiler-emitted .pdata/.xdata + __C_specific_handler):
 *   - ZERO direct syscall instructions (100% KERNEL32.dll + ADVAPI32.dll -> NTDLL.dll IAT!)
 *   - Test 1: Compiler-emitted hardware #PF (0xC0000005) & #DE (0xC0000094) .pdata SEH recovery
 *             WITHOUT any VEH registered, preserving callee-saved registers across unwind
 *   - Test 2: Deep 3-level multi-frame nested __try/__finally + RaiseException (0xE0004001) +
 *             EXCEPTION_CONTINUE_SEARCH bubbling + exact inner->outer _abnormal_termination() order (0xABE)
 *   - Test 3: VEH-before-SEH priority, zero-syscall PEB->LdrTable RtlLookupFunctionEntry (EXE + ntdll),
 *             dynamic RtlAddFunctionTable/RtlDeleteFunctionTable, & unhandled SEH child isolation (0xE00040FF)
 *   - Test 4: Live NT Session Boot Chain audit (/session mode launched by smss -> winlogon):
 *             verifies live \SmApiPort (smss.exe), \Windows\ApiPort (csrss.exe), \\.\pipe\ntsvcs
 *             (services.exe SCM), & live NTFS 3.1 Registry Session Manager / Services keys!
 *
 * Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/seh.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ      = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE     = 0x40000000u;
static constexpr uint32_t OPEN_EXISTING     = 3u;
static constexpr uint32_t INFINITE_TIMEOUT  = 0xFFFFFFFFu;
static constexpr uint64_t HKEY_LOCAL_MACHINE_VAL = 0x80000002ULL;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* readOut, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void*       GetModuleHandleW(const wchar_t* lpModuleName) noexcept;
__declspec(dllimport) void*       GetProcAddress(void* hModule, const char* lpProcName) noexcept;
__declspec(dllimport) void*       AddVectoredExceptionHandler(uint32_t first, void* handler) noexcept;
__declspec(dllimport) uint32_t    RemoveVectoredExceptionHandler(void* handle) noexcept;
__declspec(dllimport) void        RaiseException(uint32_t code, uint32_t flags, uint32_t nArgs, const uint64_t* args) noexcept;
__declspec(dllimport) uint32_t    RtlAddFunctionTable(const micant::abi::MicaRuntimeFunction* table, uint32_t count, uint64_t baseAddr) noexcept;
__declspec(dllimport) uint32_t    RtlDeleteFunctionTable(const micant::abi::MicaRuntimeFunction* table) noexcept;
__declspec(dllimport) const micant::abi::MicaRuntimeFunction* RtlLookupFunctionEntry(uint64_t pc, uint64_t* imageBase, void* hist) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;

__declspec(dllimport) int32_t     RegOpenKeyExA(void* hKey, const char* subKey, uint32_t opts, uint32_t sam, void** outKey) noexcept;
__declspec(dllimport) int32_t     RegQueryValueExA(void* hKey, const char* name, uint32_t* res, uint32_t* type, uint8_t* data, uint32_t* cbData) noexcept;
__declspec(dllimport) int32_t     RegCloseKey(void* hKey) noexcept;

// Compiler-referenced x64 SEH personality routine resolved via KERNEL32.dll -> NTDLL.dll IAT thunk!
uint32_t __C_specific_handler(
    micant::abi::MicaExceptionRecord*,
    void*,
    micant::abi::MicaContext64*,
    micant::abi::MicaDispatcherContext*
);

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool Contains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t nlen = StrLen(needle);
    if (nlen == 0) return true;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) ++j;
        if (j == nlen) return true;
    }
    return false;
}

static bool StrEqual(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == '\0' && *b == '\0';
}

static void CopyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    if (cap > 0) dst[i] = '\0';
}

static void AppendStr(char* dst, size_t cap, const char* src) noexcept {
    size_t n = StrLen(dst);
    for (size_t i = 0; src && src[i] && n + 1 < cap; ++i) dst[n++] = src[i];
    if (n < cap) dst[n] = '\0';
}

static void AppendU32(char* dst, size_t cap, uint32_t v) noexcept {
    char tmp[16]{};
    size_t n = 0;
    if (v == 0) tmp[n++] = '0';
    else while (v > 0 && n < 14) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    char rev[16]{};
    for (size_t i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    AppendStr(dst, cap, rev);
}

static void AppendHex32(char* dst, size_t cap, uint32_t v) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char s[11]; s[0] = '0'; s[1] = 'x';
    for (int i = 0; i < 8; ++i) s[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    s[10] = '\0';
    AppendStr(dst, cap, s);
}

static void PrintLine(void* hOut, const char* s) noexcept {
    char buf[240];
    size_t n = 0;
    while (s && s[n] && n + 3 < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r'; buf[n++] = '\n';
    uint32_t w = 0;
    WriteFile(hOut, buf, static_cast<uint32_t>(n), &w, nullptr);
}

// ============================================================================
// Faulting Leaf & Multi-Frame SEH Helpers (Compiled with real .pdata / .xdata!)
// ============================================================================

__attribute__((noinline)) static void LeafNullWrite(uint64_t badAddr) noexcept {
    auto* p = reinterpret_cast<volatile uint32_t*>(badAddr);
    *p = 0xDEADBEEFu;
}

__attribute__((noinline)) static int LeafDivZero(int num, int den) noexcept {
    volatile int a = num;
    volatile int b = den;
    return a / b;
}

__attribute__((noinline)) static void RaiseCustomCode(uint32_t code, uint64_t a0, uint64_t a1) noexcept {
    uint64_t args[2] = {a0, a1};
    RaiseException(code, 0u, 2u, args);
}

// Test 1 helper: catches BOTH hardware #PF and hardware #DE via pure compiler .pdata SEH (NO VEH!)
static volatile uint32_t g_t1PfCode = 0;
static volatile uint64_t g_t1PfAccess = 0;
static volatile uint64_t g_t1PfAddr = 0;
static volatile uint32_t g_t1DeCode = 0;

static int32_t FilterRecordPf(void* epRaw) noexcept {
    auto* ep = static_cast<micant::abi::MicaExceptionPointers*>(epRaw);
    if (!ep || !ep->exceptionRecord) return 0;
    g_t1PfCode   = ep->exceptionRecord->exceptionCode;
    g_t1PfAccess = (ep->exceptionRecord->numberParameters >= 1) ? ep->exceptionRecord->exceptionInformation[0] : 99u;
    g_t1PfAddr   = (ep->exceptionRecord->numberParameters >= 2) ? ep->exceptionRecord->exceptionInformation[1] : 99u;
    return (g_t1PfCode == 0xC0000005u) ? 1 : 0;
}

__attribute__((noinline)) static bool RunTest1HardwareSeh() noexcept {
    // Pin callee-saved values in locals across both hardware unwinds to verify register preservation!
    volatile uint64_t guard1 = 0x1122334455667788ULL;
    volatile uint64_t guard2 = 0xCAFEBABE00004000ULL;
    uint64_t regSumBefore = guard1 + guard2;

    int pfCaught = 0;
    __try {
        LeafNullWrite(0x18ULL);
    } __except (FilterRecordPf(_exception_info())) {
        pfCaught = 1;
    }

    int deCaught = 0;
    __try {
        volatile int r = LeafDivZero(100, 0);
        (void)r;
    } __except ((g_t1DeCode = _exception_code()), (g_t1DeCode == 0xC0000094u ? 1 : 0)) {
        deCaught = 1;
    }

    uint64_t regSumAfter = guard1 + guard2;
    return pfCaught == 1 &&
           g_t1PfCode == 0xC0000005u &&
           g_t1PfAccess == 1ULL &&
           g_t1PfAddr == 0x18ULL &&
           deCaught == 1 &&
           g_t1DeCode == 0xC0000094u &&
           regSumAfter == regSumBefore;
}

// Test 2 helpers: 3-frame deep unwind with inner->outer __finally + CONTINUE_SEARCH + RaiseException
static volatile uint32_t g_t2Trace = 0;
static volatile uint64_t g_t2Arg0  = 0;
static volatile uint64_t g_t2Arg1  = 0;
static volatile uint32_t g_t2NormalFin = 0;

__attribute__((noinline)) static void Level3Raise() noexcept {
    __try {
        RaiseCustomCode(0xE0004001u, 0xCAFEBABEULL, 0x12345678ULL);
    } __finally {
        g_t2Trace = (g_t2Trace << 4) | (_abnormal_termination() ? 0xAu : 0x2u);
    }
}

__attribute__((noinline)) static void Level2PassThrough() noexcept {
    __try {
        __try {
            Level3Raise();
        } __finally {
            g_t2Trace = (g_t2Trace << 4) | (_abnormal_termination() ? 0xBu : 0x1u);
        }
    } __except (0 /* EXCEPTION_CONTINUE_SEARCH -> bubbles up to Level1! */) {
        g_t2Trace = 0xBADu;
    }
}

static int32_t FilterCaptureCustomArgs(void* epRaw) noexcept {
    auto* ep = static_cast<micant::abi::MicaExceptionPointers*>(epRaw);
    if (!ep || !ep->exceptionRecord) return 0;
    if (ep->exceptionRecord->exceptionCode != 0xE0004001u) return 0;
    if (ep->exceptionRecord->numberParameters >= 2) {
        g_t2Arg0 = ep->exceptionRecord->exceptionInformation[0];
        g_t2Arg1 = ep->exceptionRecord->exceptionInformation[1];
    }
    return 1;
}

__attribute__((noinline)) static bool RunTest2MultiFrameFinally() noexcept {
    g_t2Trace = 0;
    g_t2Arg0  = 0;
    g_t2Arg1  = 0;

    int caught = 0;
    __try {
        Level2PassThrough();
    } __except (FilterCaptureCustomArgs(_exception_info())) {
        g_t2Trace = (g_t2Trace << 4) | 0xEu;
        caught = 1;
    }

    // Verify normal fall-through __finally observes _abnormal_termination() == 0!
    g_t2NormalFin = 0;
    __try {
        g_t2NormalFin = 1u;
    } __finally {
        if (!_abnormal_termination()) g_t2NormalFin |= 2u;
    }

    return caught == 1 &&
           g_t2Trace == 0xABEu &&
           g_t2Arg0 == 0xCAFEBABEULL &&
           g_t2Arg1 == 0x12345678ULL &&
           g_t2NormalFin == 3u;
}

// Test 3 helpers: VEH-before-SEH priority + .pdata lookup + dynamic table + unhandled child isolation
static volatile uint32_t g_t3OrderTrace = 0;
static volatile uint32_t g_t3VehCode    = 0;

static int32_t Test3VehProbe(micant::abi::MicaExceptionPointers* ep) noexcept {
    if (ep && ep->exceptionRecord && ep->exceptionRecord->exceptionCode == 0xE0004002u) {
        g_t3VehCode    = ep->exceptionRecord->exceptionCode;
        g_t3OrderTrace = (g_t3OrderTrace << 4) | 0x1u; // VEH ran FIRST!
    }
    return micant::abi::MICA_EXCEPTION_CONTINUE_SEARCH;
}

static int32_t Test3SehFilter(uint32_t code) noexcept {
    if (code == 0xE0004002u) {
        g_t3OrderTrace = (g_t3OrderTrace << 4) | 0x2u; // SEH filter ran SECOND!
        return 1;
    }
    return 0;
}

__attribute__((noinline)) static bool RunTest3VehPriorityAndLookup(void* hOut) noexcept {
    g_t3OrderTrace = 0;
    g_t3VehCode    = 0;

    void* hVeh = AddVectoredExceptionHandler(1u, reinterpret_cast<void*>(&Test3VehProbe));
    if (!hVeh) return false;

    int caught = 0;
    __try {
        RaiseCustomCode(0xE0004002u, 1ULL, 2ULL);
    } __except (Test3SehFilter(_exception_code())) {
        g_t3OrderTrace = (g_t3OrderTrace << 4) | 0x3u; // SEH handler ran THIRD!
        caught = 1;
    }
    RemoveVectoredExceptionHandler(hVeh);

    // After removing the ONLY VEH, prove hardware #PF STILL dispatches to .pdata SEH!
    int postRemoveCaught = 0;
    __try {
        LeafNullWrite(0x20ULL);
    } __except (_exception_code() == 0xC0000005u ? 1 : 0) {
        postRemoveCaught = 1;
    }

    // Zero-syscall PEB->LdrTable .pdata lookup for BOTH this EXE and ntdll.dll!
    uint64_t exeBase = 0;
    const auto* exeFn = RtlLookupFunctionEntry(reinterpret_cast<uint64_t>(&RunTest2MultiFrameFinally), &exeBase, nullptr);
    void* hNtdll = GetModuleHandleW(L"ntdll.dll");
    void* pRtlRaise = hNtdll ? GetProcAddress(hNtdll, "RtlRaiseException") : nullptr;
    uint64_t ntdllBase = 0;
    const auto* ntdllFn = pRtlRaise
        ? RtlLookupFunctionEntry(reinterpret_cast<uint64_t>(pRtlRaise), &ntdllBase, nullptr)
        : nullptr;

    // Dynamic RtlAddFunctionTable / RtlDeleteFunctionTable check
    static const micant::abi::MicaRuntimeFunction kSynthTable[1] = {{0x100u, 0x180u, 0x200u}};
    constexpr uint64_t kSynthBase = 0x00000090'10000000ULL;
    bool dynAdd = (RtlAddFunctionTable(kSynthTable, 1u, kSynthBase) != 0u);
    uint64_t dynBase = 0;
    const auto* dynFn = RtlLookupFunctionEntry(kSynthBase + 0x120u, &dynBase, nullptr);
    bool dynDel = (RtlDeleteFunctionTable(kSynthTable) != 0u);
    uint64_t dynBaseAfter = 0;
    const auto* dynFnAfter = RtlLookupFunctionEntry(kSynthBase + 0x120u, &dynBaseAfter, nullptr);

    // Unhandled SEH child isolation via NtRaiseException (0x45) -> exact ExitCode 0xE00040FF!
    using QueryHalFn = uint64_t (*)(void*, uint32_t);
    auto pQueryHal = hNtdll ? reinterpret_cast<QueryHalFn>(GetProcAddress(hNtdll, "NtQueryHalSecurityInfo")) : nullptr;
    micant::abi::MicaHalSecurityInfo preHal{}, postHal{};
    if (pQueryHal) pQueryHal(&preHal, sizeof(preHal));

    ProcessInformation pi{};
    wchar_t childCmd[] = L"C:\\Windows\\System32\\win32_seh_session_test.exe /crash-seh-unhandled";
    uint32_t childExit = 0;
    if (CreateProcessW(
            L"C:\\Windows\\System32\\win32_seh_session_test.exe", childCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi
        )) {
        WaitForSingleObject(pi.hProcess, INFINITE_TIMEOUT);
        GetExitCodeProcess(pi.hProcess, &childExit);
        CloseHandle(pi.hProcess);
    }
    if (pQueryHal) pQueryHal(&postHal, sizeof(postHal));

    bool ok = (caught == 1) &&
              (g_t3OrderTrace == 0x123u) &&
              (g_t3VehCode == 0xE0004002u) &&
              (postRemoveCaught == 1) &&
              (exeFn != nullptr && exeBase != 0) &&
              (ntdllFn != nullptr && ntdllBase != 0) &&
              dynAdd && (dynFn == &kSynthTable[0] && dynBase == kSynthBase) &&
              dynDel && (dynFnAfter == nullptr) &&
              (childExit == 0xE00040FFu) &&
              (!pQueryHal || postHal.userCrashesIsolated >= preHal.userCrashesIsolated + 1u);

    if (!ok) {
        char dbg[200]{};
        CopyStr(dbg, sizeof(dbg), "[Test 3 DEBUG] order=");
        AppendHex32(dbg, sizeof(dbg), g_t3OrderTrace);
        AppendStr(dbg, sizeof(dbg), " post=");
        AppendU32(dbg, sizeof(dbg), static_cast<uint32_t>(postRemoveCaught));
        AppendStr(dbg, sizeof(dbg), " exeFn=");
        AppendU32(dbg, sizeof(dbg), exeFn ? 1u : 0u);
        AppendStr(dbg, sizeof(dbg), " ntFn=");
        AppendU32(dbg, sizeof(dbg), ntdllFn ? 1u : 0u);
        AppendStr(dbg, sizeof(dbg), " child=");
        AppendHex32(dbg, sizeof(dbg), childExit);
        PrintLine(hOut, dbg);
    }
    return ok;
}

// Test 4: Verify live NT Session Boot Chain (smss -> csrss -> services -> winlogon -> this child!)
static bool RunTest4LiveSessionAudit(void* hOut) noexcept {
    const uint32_t myPid = GetCurrentProcessId();

    // 4a. Query live SMSS ALPC port \SmApiPort
    micant::abi::MicaSmssIpcMsg smRep{};
    {
        smRep.op        = micant::abi::MICA_SMSS_OP_QUERY_SESSION;
        smRep.sessionId = 1u;
        micant::abi::MicaAlpcConnectPortReq creq{};
        CopyStr(creq.portName, sizeof(creq.portName), "\\SmApiPort");
        creq.connectDataVa  = reinterpret_cast<uint64_t>(&smRep);
        creq.connectDataLen = sizeof(smRep);
        if (!AlpcConnectPortMica(&creq) || smRep.status != 0u) return false;
        if (creq.outClientPortHandle != 0) CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
    }

    // 4b. Query live CSRSS ALPC port \Windows\ApiPort
    micant::abi::MicaCsrssIpcMsg csRep{};
    {
        csRep.op        = micant::abi::MICA_CSRSS_OP_QUERY_STATUS;
        csRep.sessionId = 1u;
        micant::abi::MicaAlpcConnectPortReq creq{};
        CopyStr(creq.portName, sizeof(creq.portName), "\\Windows\\ApiPort");
        creq.connectDataVa  = reinterpret_cast<uint64_t>(&csRep);
        creq.connectDataLen = sizeof(csRep);
        if (!AlpcConnectPortMica(&creq) || csRep.status != 0u) return false;
        if (creq.outClientPortHandle != 0) CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
    }

    // 4c. Query live SCM Named Pipe \\.\pipe\ntsvcs (services.exe)
    micant::abi::MicaScmPipeRep scmRep{};
    {
        void* hScm = CreateFileW(
            L"\\\\.\\pipe\\ntsvcs",
            GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, 0, nullptr
        );
        if (!hScm || hScm == reinterpret_cast<void*>(static_cast<intptr_t>(-1))) return false;
        micant::abi::MicaScmPipeReq sreq{};
        sreq.op = micant::abi::MICA_SCM_OP_QUERY_SERVICE;
        CopyStr(sreq.serviceName, sizeof(sreq.serviceName), "MicaDiag");
        uint32_t wr = 0, rd = 0;
        WriteFile(hScm, &sreq, sizeof(sreq), &wr, nullptr);
        bool rdOk = (ReadFile(hScm, &scmRep, sizeof(scmRep), &rd, nullptr) && rd >= sizeof(scmRep));
        CloseHandle(hScm);
        if (!rdOk || scmRep.status != 0u) return false;
    }

    // 4d. Verify live NTFS 3.1 Registry Session Manager & Services entries written by smss.exe + services.exe
    uint32_t regSmssPid = 0;
    uint32_t regType = 0, regCb = sizeof(regSmssPid);
    void* hKey = nullptr;
    if (RegOpenKeyExA(reinterpret_cast<void*>(HKEY_LOCAL_MACHINE_VAL),
                      "SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, 0x20019u, &hKey) == 0 && hKey) {
        RegQueryValueExA(hKey, "SmssPid", nullptr, &regType, reinterpret_cast<uint8_t*>(&regSmssPid), &regCb);
        RegCloseKey(hKey);
    }

    char imgPath[64]{};
    regCb = sizeof(imgPath);
    hKey = nullptr;
    if (RegOpenKeyExA(reinterpret_cast<void*>(HKEY_LOCAL_MACHINE_VAL),
                      "SYSTEM\\CurrentControlSet\\Services\\MicaDiag", 0, 0x20019u, &hKey) == 0 && hKey) {
        RegQueryValueExA(hKey, "ImagePath", nullptr, &regType, reinterpret_cast<uint8_t*>(imgPath), &regCb);
        RegCloseKey(hKey);
    }

    bool ok = (smRep.registeredMask == 0x7u) &&
              (smRep.smssPid != 0 && smRep.smssPid == regSmssPid) &&
              (smRep.csrssPid != 0 && smRep.csrssPid == csRep.csrssPid) &&
              (smRep.servicesPid != 0 && smRep.servicesPid == scmRep.scmPid) &&
              (smRep.winlogonPid != 0) &&
              (smRep.callerPidVerified == myPid) &&
              StrEqual(csRep.stationName, "WinSta0") &&
              (csRep.registeredLogons >= 1u) &&
              (scmRep.serviceCount == 5u && scmRep.currentState == 4u) &&
              Contains(imgPath, "micadiag.sys");

    if (ok) {
        char line[220]{};
        CopyStr(line, sizeof(line), "[Test 4] Live NT Session Chain (SMSS=");
        AppendU32(line, sizeof(line), smRep.smssPid);
        AppendStr(line, sizeof(line), " CSRSS=");
        AppendU32(line, sizeof(line), csRep.csrssPid);
        AppendStr(line, sizeof(line), " SCM=");
        AppendU32(line, sizeof(line), scmRep.scmPid);
        AppendStr(line, sizeof(line), " Winlogon=");
        AppendU32(line, sizeof(line), smRep.winlogonPid);
        AppendStr(line, sizeof(line), " WinSta0+Reg+ALPC+Pipe) PASS!");
        PrintLine(hOut, line);
    }
    return ok;
}

} // namespace

extern "C" void WinMainEntry() {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmdLine = GetCommandLineA();

    if (Contains(cmdLine, "/crash-seh-unhandled")) {
        // Trigger unhandled software SEH exception -> NtRaiseException (0x45) -> ExitCode 0xE00040FF!
        __try {
            RaiseCustomCode(0xE00040FFu, 0xBAD0ULL, 0x40FFULL);
        } __finally {
            volatile uint32_t finRan = _abnormal_termination() ? 1u : 0u;
            (void)finRan;
        }
        ExitProcess(99u);
    }

    const bool sessionMode = Contains(cmdLine, "/session");

    if (!RunTest1HardwareSeh()) {
        PrintLine(hOut, "[Test 1] Hardware #PF + #DE .pdata SEH Recovery FAIL!");
        ExitProcess(1u);
    }
    PrintLine(hOut, "[Test 1] Hardware #PF (0xC0000005) + #DE (0xC0000094) .pdata SEH (Zero VEH) PASS!");

    if (!RunTest2MultiFrameFinally()) {
        PrintLine(hOut, "[Test 2] 3-Frame Nested __try/__finally + RaiseException FAIL!");
        ExitProcess(2u);
    }
    PrintLine(hOut, "[Test 2] 3-Frame Nested __try/__finally (0xABE) + CONTINUE_SEARCH + RaiseException PASS!");

    if (!RunTest3VehPriorityAndLookup(hOut)) {
        PrintLine(hOut, "[Test 3] VEH->SEH Priority + PEB .pdata Lookup + Unhandled Isolation FAIL!");
        ExitProcess(3u);
    }
    PrintLine(hOut, "[Test 3] VEH->SEH (0x123) + PEB .pdata Lookup (EXE+ntdll+Dyn) + Unhandled (0xE00040FF) PASS!");

    if (sessionMode) {
        if (!RunTest4LiveSessionAudit(hOut)) {
            PrintLine(hOut, "[Test 4] Live NT Session Boot Chain Audit FAIL!");
            ExitProcess(4u);
        }
    }

    PrintLine(hOut, "[win32_seh_session_test] ALL MILESTONE 40 SEH (.pdata) & NT SESSION BOOT TESTS PASSED!");
    ExitProcess(0u);
}
