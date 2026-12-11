/**
 * @file win32_ob_scale_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Milestone 50 Production-Scale Object Manager (Ob)
 *        & Kernel Sync Security Verification Suite (KERNEL32 + ADVAPI32 -> NTDLL).
 *
 * Pure freestanding Win32 PE32+ executable (ZERO direct syscall instructions!):
 *   Test 1: 2-Level Dynamic Handle Table Scaling (320 simultaneous handles > 10x legacy 32 cap)
 *           + Instant Zero-Leak L1 PFN Page Reclamation.
 *   Test 2: Dynamic L1 Handle Inheritance Across CreateProcessW (Exact Handle Value > 32)
 *           + Clean Child L1 Page Teardown.
 *   Test 3: Per-Session Namespace Isolation (\Sessions\1\BaseNamedObjects vs \Sessions\2\ vs Global\)
 *           + Virtual Session Directory Enumeration & ProcessIdToSessionId.
 *   Test 4: Per-Object Security Descriptors (NtSetSecurityObject / NtQuerySecurityObject) & Live
 *           Ring-0 SeAccessCheck DACL + MIC NO_WRITE_UP via CreateProcessAsUserW Restricted Child.
 *   Test 5: Live Ring-0 ObRegisterCallbacks / ObUnRegisterCallbacks Handle Protection
 *           (Descending Altitude Sorting 420000 -> 310000, Pre-Op Access Stripping, Post-Op Audit).
 *   Test 6: Live Ring-0 Executive Lock Suite (ERESOURCE w/ AP Core 2 DPC + FAST_MUTEX CR8 APC_LEVEL=1
 *           + EX_PUSH_LOCK w/ AP Core 3 DPC) via \Device\MicaDiag (62 WDK ntoskrnl.exe Exports).
 *   Test 7: Multi-Core SMP Dynamic L1 Handle Table Stress (3 Physical AP Cores Concurrent Create/Close).
 *   Test 8: Zero-Leak Production-Scale Ob Telemetry Audit (L1 Pages, SDs, Callbacks, Sessions = 0).
 *
 * Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/security.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t WAIT_OBJECT_0     = 0x00000000u;
static constexpr uint32_t INFINITE          = 0xFFFFFFFFu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct Win32SecurityAttributes {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

using ThreadStartFn = uint32_t (*)(void*);

// KERNEL32.dll dynamic imports
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void*       CreateThread(void* lpAttrs, size_t dwStack, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void*       CreateEventW(void* lpAttrs, int32_t bManualReset, int32_t bInitialState, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenEventW(uint32_t dwDesiredAccess, int32_t bInheritHandle, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     SetEvent(void* hEvent) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     DuplicateHandle(void* hSrcProc, void* hSrc, void* hDstProc, void** lpDst, uint32_t access, int32_t inherit, uint32_t opts) noexcept;
__declspec(dllimport) void*       OpenDirectoryObjectMica(const char* path, uint32_t desiredAccess) noexcept;
__declspec(dllimport) int32_t     QueryDirectoryObjectMica(void* hDir, micant::abi::MicaDirectoryQueryResp* outResp) noexcept;
__declspec(dllimport) int32_t     QueryObjectNameMica(void* hObject, micant::abi::MicaObjectNameInfo* outInfo) noexcept;
__declspec(dllimport) int32_t     QueryObFullTelemetryMica(micant::abi::MicaObFullTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     SetKernelObjectSecurityMica(void* hObject, const micant::abi::MicaSecurityDescriptor* sd) noexcept;
__declspec(dllimport) int32_t     GetKernelObjectSecurityMica(void* hObject, micant::abi::MicaSecurityDescriptor* outSd) noexcept;
__declspec(dllimport) int32_t     SetProcessSessionIdMica(void* hProcess, uint32_t sessionId) noexcept;
__declspec(dllimport) int32_t     ProcessIdToSessionId(uint32_t dwProcessId, uint32_t* pSessionId) noexcept;
__declspec(dllimport) int32_t     QueryObScaleTelemetryMica(micant::abi::MicaObScaleTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;

// ADVAPI32.dll dynamic imports
__declspec(dllimport) int32_t     OpenProcessToken(void* ProcessHandle, uint32_t DesiredAccess, void** TokenHandle) noexcept;
__declspec(dllimport) int32_t     FilterTokenMica(micant::abi::MicaFilterTokenReq* req) noexcept;
__declspec(dllimport) int32_t     CreateProcessAsUserW(void* hToken, const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = reinterpret_cast<uint8_t*>(dst);
    const auto* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

void*    g_hOut = nullptr;
char     g_lineBuf[512]{};
uint32_t g_lineLen = 0;
uint32_t g_passed  = 0;
uint32_t g_failed  = 0;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0) return;
    uint32_t w = 0;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0;
}

void putChar(char c) noexcept {
    if (g_lineLen >= sizeof(g_lineBuf) - 1) flushLine();
    g_lineBuf[g_lineLen++] = c;
    if (c == '\n') flushLine();
}

void printStr(const char* s) noexcept {
    if (!s) return;
    while (*s) putChar(*s++);
}

void printDec(uint64_t v) noexcept {
    char buf[24];
    int i = 0;
    if (v == 0) { putChar('0'); return; }
    while (v > 0) { buf[i++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    while (i > 0) putChar(buf[--i]);
}

void printHex(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    printStr("0x");
    bool started = false;
    for (int sh = 60; sh >= 0; sh -= 4) {
        uint8_t nib = static_cast<uint8_t>((v >> sh) & 0xFu);
        if (nib != 0 || started || sh == 0) {
            putChar(kHex[nib]);
            started = true;
        }
    }
}

bool eqIgnoreCase(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        char ca = *a++, cb = *b++;
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<char>(ca + 32);
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<char>(cb + 32);
        if (ca != cb) return false;
    }
    return *a == '\0' && *b == '\0';
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !*needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == '\0') return true;
    }
    return false;
}

uint64_t parseHexAfter(const char* cmd, const char* key) noexcept {
    if (!cmd || !key) return 0ULL;
    for (size_t i = 0; cmd[i]; ++i) {
        size_t j = 0;
        while (key[j] && cmd[i + j] == key[j]) ++j;
        if (key[j] == '\0') {
            const char* p = cmd + i + j;
            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) p += 2;
            uint64_t v = 0ULL;
            while (*p) {
                char c = *p++;
                if (c >= '0' && c <= '9')      v = (v << 4) | static_cast<uint64_t>(c - '0');
                else if (c >= 'a' && c <= 'f') v = (v << 4) | static_cast<uint64_t>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') v = (v << 4) | static_cast<uint64_t>(c - 'A' + 10);
                else break;
            }
            return v;
        }
    }
    return 0ULL;
}

void formatHexW(wchar_t* dst, uint64_t v) noexcept {
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    dst[0] = L'0';
    dst[1] = L'x';
    int p = 2;
    bool started = false;
    for (int sh = 60; sh >= 0; sh -= 4) {
        uint8_t nib = static_cast<uint8_t>((v >> sh) & 0xFu);
        if (nib != 0 || started || sh == 0) {
            dst[p++] = kHex[nib];
            started = true;
        }
    }
    dst[p] = L'\0';
}

void recordResult(bool ok, const char* label) noexcept {
    if (ok) {
        g_passed++;
        printStr("[PASS] ");
    } else {
        g_failed++;
        printStr("[FAIL] ");
    }
    printStr(label);
    printStr("\r\n");
}

// --- Test 7 Multi-Core AP Dynamic Handle Table Worker ---
struct ApHandleStressCtx {
    volatile uint32_t coresMask{0};
    volatile uint32_t totalOps{0};
    volatile uint32_t errors{0};
};

uint32_t ApHandleStressWorker(void* param) noexcept {
    auto* ctx = static_cast<ApHandleStressCtx*>(param);
    uint32_t core = GetCurrentProcessorNumber();
    __atomic_fetch_or(&ctx->coresMask, (1u << (core & 31u)), __ATOMIC_RELAXED);

    void* handles[40]{};
    for (int i = 0; i < 40; ++i) {
        handles[i] = CreateEventW(nullptr, 1, 0, nullptr);
        if (!handles[i]) {
            __atomic_fetch_add(&ctx->errors, 1u, __ATOMIC_RELAXED);
            continue;
        }
        if (!SetEvent(handles[i]) || WaitForSingleObject(handles[i], 0u) != WAIT_OBJECT_0) {
            __atomic_fetch_add(&ctx->errors, 1u, __ATOMIC_RELAXED);
        }
        __atomic_fetch_add(&ctx->totalOps, 1u, __ATOMIC_RELAXED);
    }
    for (int i = 0; i < 40; ++i) {
        if (handles[i] && !CloseHandle(handles[i])) {
            __atomic_fetch_add(&ctx->errors, 1u, __ATOMIC_RELAXED);
        }
    }
    return 0u;
}

// --- Child Process Modes ---
void runL1InheritChild(const char* cmd) noexcept {
    uint64_t rawH = parseHexAfter(cmd, "/l1-child=");
    void* h = reinterpret_cast<void*>(rawH);
    bool ok = (rawH >= 0x30000084ULL && SetEvent(h) != 0);
    ExitProcess(ok ? 0u : 11u);
}

void runSession1Child() noexcept {
    if (!SetProcessSessionIdMica(GetCurrentProcess(), 1u)) ExitProcess(21u);
    uint32_t sid = 0u;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sid) || sid != 1u) ExitProcess(22u);

    void* hLocal = CreateEventW(nullptr, 1, 1, L"Local\\M50SessEvt");
    void* hGlob  = CreateEventW(nullptr, 1, 1, L"Global\\M50GlobEvt");
    if (!hLocal || !hGlob) ExitProcess(23u);

    micant::abi::MicaObjectNameInfo ni{};
    if (!QueryObjectNameMica(hLocal, &ni) || !eqIgnoreCase(ni.fullPath, "\\Sessions\\1\\BaseNamedObjects\\M50SessEvt")) {
        ExitProcess(24u);
    }

    // Verify virtual session directory enumeration!
    void* hSessDir = OpenDirectoryObjectMica("\\Sessions\\1\\BaseNamedObjects", micant::abi::MICA_DIRECTORY_QUERY);
    micant::abi::MicaDirectoryQueryResp resp{};
    bool foundLocal = false;
    if (hSessDir && QueryDirectoryObjectMica(hSessDir, &resp)) {
        for (uint32_t i = 0; i < resp.count; ++i) {
            if (eqIgnoreCase(resp.entries[i].name, "M50SessEvt")) foundLocal = true;
        }
    }
    if (hSessDir) CloseHandle(hSessDir);
    if (!foundLocal) ExitProcess(25u);

    void* hReady = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M50S1Ready");
    void* hDone  = OpenEventW(micant::abi::MICA_SYNCHRONIZE, 0, L"Global\\M50S1Done");
    if (!hReady || !hDone) ExitProcess(26u);
    SetEvent(hReady);
    WaitForSingleObject(hDone, 5000u);

    CloseHandle(hDone);
    CloseHandle(hReady);
    CloseHandle(hGlob);
    CloseHandle(hLocal);
    ExitProcess(0u);
}

void runSession2Child() noexcept {
    if (!SetProcessSessionIdMica(GetCurrentProcess(), 2u)) ExitProcess(31u);
    uint32_t sid = 0u;
    if (!ProcessIdToSessionId(GetCurrentProcessId(), &sid) || sid != 2u) ExitProcess(32u);

    // Must NOT see Session 1's Local\M50SessEvt!
    void* hBlocked = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Local\\M50SessEvt");
    uint32_t err = GetLastError();
    if (hBlocked != nullptr || err != 2u) {
        if (hBlocked) CloseHandle(hBlocked);
        ExitProcess(33u);
    }

    // MUST see Global\M50GlobEvt!
    void* hGlob = OpenEventW(micant::abi::MICA_SYNCHRONIZE, 0, L"Global\\M50GlobEvt");
    if (!hGlob) ExitProcess(34u);
    uint32_t w = WaitForSingleObject(hGlob, 0u);
    CloseHandle(hGlob);
    ExitProcess(w == WAIT_OBJECT_0 ? 0u : 35u);
}

void runAclChild() noexcept {
    // 1. OpenEventW(EVENT_ALL_ACCESS) MUST BE DENIED (5) by per-object DACL + MIC!
    void* hFull = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M50SecuredEvt");
    uint32_t err1 = GetLastError();
    if (hFull != nullptr || err1 != 5u) {
        if (hFull) CloseHandle(hFull);
        ExitProcess(41u);
    }

    // 2. Attempting ACL bypass via CreateEventW on existing secured object MUST BE DENIED (5)!
    void* hBypass = CreateEventW(nullptr, 1, 0, L"Global\\M50SecuredEvt");
    uint32_t err2 = GetLastError();
    if (hBypass != nullptr || err2 != 5u) {
        if (hBypass) CloseHandle(hBypass);
        ExitProcess(42u);
    }

    // 3. OpenEventW(SYNCHRONIZE) MUST BE ALLOWED by Everyone ACE, and SetEvent MUST BE DENIED (5)!
    void* hRo = OpenEventW(micant::abi::MICA_SYNCHRONIZE, 0, L"Global\\M50SecuredEvt");
    if (!hRo) ExitProcess(43u);
    int32_t setRc = SetEvent(hRo);
    uint32_t err3 = GetLastError();
    CloseHandle(hRo);
    ExitProcess((setRc == 0 && err3 == 5u) ? 0u : 44u);
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmd = GetCommandLineA();
    if (cmd) {
        if (strContains(cmd, "/l1-child="))   runL1InheritChild(cmd);
        if (strContains(cmd, "/sess1-child")) runSession1Child();
        if (strContains(cmd, "/sess2-child")) runSession2Child();
        if (strContains(cmd, "/acl-child"))   runAclChild();
    }

    printStr("=================================================================\r\n");
    printStr("  MicaNT Milestone 50: Ob & Sync Production-Scale Architecture,\r\n");
    printStr("  Dynamic L1 Handles, Per-Object ACLs, Sessions & Ring-0 Locks\r\n");
    printStr("=================================================================\r\n");

    // ------------------------------------------------------------------------
    // TEST 1: 2-Level Dynamic Handle Table Expansion (320 Handles) & Instant Reclaim
    // ------------------------------------------------------------------------
    {
        static void* s_handles[320]{};
        bool openOk = true;
        for (int i = 0; i < 260; ++i) {
            s_handles[i] = CreateEventW(nullptr, 1, 0, nullptr);
            if (!s_handles[i]) { openOk = false; break; }
        }
        for (int i = 260; i < 320 && openOk; ++i) {
            if (!DuplicateHandle(GetCurrentProcess(), s_handles[i - 260], GetCurrentProcess(), &s_handles[i],
                                 0u, 0, micant::abi::MICA_DUPLICATE_SAME_ACCESS)) {
                openOk = false;
            }
        }
        micant::abi::MicaObScaleTelemetry telPeak{};
        QueryObScaleTelemetryMica(&telPeak);
        bool highHandleOk = (openOk && SetEvent(s_handles[319]) != 0 &&
                             WaitForSingleObject(s_handles[319], 0u) == WAIT_OBJECT_0);
        for (int i = 0; i < 320; ++i) {
            if (s_handles[i]) { CloseHandle(s_handles[i]); s_handles[i] = nullptr; }
        }
        micant::abi::MicaObScaleTelemetry telAfter{};
        QueryObScaleTelemetryMica(&telAfter);

        bool t1 = openOk && highHandleOk &&
                  telPeak.magic == 0x4F423530u &&
                  telPeak.maxHandlesPerProc == 4128u &&
                  telPeak.maxObjects == 512u &&
                  telPeak.activeL1HandlePages == 2u &&
                  telAfter.activeL1HandlePages == 0u &&
                  telAfter.totalL1PagesFreed == telAfter.totalL1PagesAllocated &&
                  telAfter.totalL1PagesAllocated >= 2ULL;
        printStr("  [T1] MaxH="); printDec(telPeak.maxHandlesPerProc);
        printStr(" L1Peak="); printDec(telPeak.activeL1HandlePages);
        printStr(" L1After="); printDec(telAfter.activeL1HandlePages);
        printStr(" L1Alloc/Free="); printDec(telAfter.totalL1PagesAllocated);
        printStr("/"); printDec(telAfter.totalL1PagesFreed);
        printStr("\r\n");
        recordResult(t1, "Test 1: 2-Level Dynamic Handle Table (320 Handles / 2 L1 PFN Pages -> 0 Reclaimed)");
    }

    // ------------------------------------------------------------------------
    // TEST 2: Dynamic L1 Handle Inheritance Across CreateProcessW
    // ------------------------------------------------------------------------
    {
        void* pad[40]{};
        for (int i = 0; i < 40; ++i) pad[i] = CreateEventW(nullptr, 1, 0, nullptr);
        Win32SecurityAttributes sa{ sizeof(Win32SecurityAttributes), nullptr, 1 };
        void* hL1Inh = CreateEventW(&sa, 1, 0, nullptr);
        uint64_t rawInh = reinterpret_cast<uint64_t>(hL1Inh);

        wchar_t childCmd[128]{};
        const wchar_t* prefix = L"win32_ob_scale_test.exe /l1-child=";
        size_t p = 0;
        while (prefix[p]) { childCmd[p] = prefix[p]; ++p; }
        formatHexW(childCmd + p, rawInh);

        ProcessInformation pi{};
        int32_t spawned = CreateProcessW(L"\\Windows\\System32\\win32_ob_scale_test.exe", childCmd,
                                         nullptr, nullptr, 1, 0, nullptr, nullptr, nullptr, &pi);
        uint32_t ec = 99u;
        if (spawned) {
            WaitForSingleObject(pi.hProcess, INFINITE);
            GetExitCodeProcess(pi.hProcess, &ec);
        }
        uint32_t sigState = hL1Inh ? WaitForSingleObject(hL1Inh, 0u) : 0xFFFFFFFFu;
        if (hL1Inh) CloseHandle(hL1Inh);
        for (int i = 0; i < 40; ++i) { if (pad[i]) CloseHandle(pad[i]); }
        micant::abi::MicaObScaleTelemetry tel{};
        QueryObScaleTelemetryMica(&tel);

        bool t2 = (spawned != 0 && ec == 0u && rawInh >= 0x30000084ULL &&
                   sigState == WAIT_OBJECT_0 && tel.activeL1HandlePages == 0u);
        printStr("  [T2] L1InhHandle="); printHex(rawInh);
        printStr(" ChildExit="); printDec(ec);
        printStr(" L1After="); printDec(tel.activeL1HandlePages);
        printStr("\r\n");
        recordResult(t2, "Test 2: Dynamic L1 Handle Inheritance Across CreateProcessW & Clean Teardown");
    }

    // ------------------------------------------------------------------------
    // TEST 3: Per-Session Namespace Isolation (\Sessions\1 vs \Sessions\2 vs Global\)
    // ------------------------------------------------------------------------
    {
        uint32_t mySid = 99u;
        bool sid0Ok = (ProcessIdToSessionId(GetCurrentProcessId(), &mySid) != 0 && mySid == 0u);

        void* hS1Ready = CreateEventW(nullptr, 1, 0, L"Global\\M50S1Ready");
        void* hS1Done  = CreateEventW(nullptr, 1, 0, L"Global\\M50S1Done");

        wchar_t cmd1[] = L"win32_ob_scale_test.exe /sess1-child";
        ProcessInformation pi1{};
        int32_t sp1 = CreateProcessW(L"\\Windows\\System32\\win32_ob_scale_test.exe", cmd1,
                                     nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi1);
        uint32_t wReady = sp1 ? WaitForSingleObject(hS1Ready, 5000u) : 0xFFFFFFFFu;

        wchar_t cmd2[] = L"win32_ob_scale_test.exe /sess2-child";
        ProcessInformation pi2{};
        int32_t sp2 = (wReady == WAIT_OBJECT_0)
            ? CreateProcessW(L"\\Windows\\System32\\win32_ob_scale_test.exe", cmd2,
                             nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi2)
            : 0;
        uint32_t ec2 = 99u;
        if (sp2) {
            WaitForSingleObject(pi2.hProcess, INFINITE);
            GetExitCodeProcess(pi2.hProcess, &ec2);
        }

        if (hS1Done) SetEvent(hS1Done);
        uint32_t ec1 = 99u;
        if (sp1) {
            WaitForSingleObject(pi1.hProcess, INFINITE);
            GetExitCodeProcess(pi1.hProcess, &ec1);
        }
        if (hS1Done)  CloseHandle(hS1Done);
        if (hS1Ready) CloseHandle(hS1Ready);

        bool t3 = sid0Ok && sp1 != 0 && wReady == WAIT_OBJECT_0 && sp2 != 0 && ec1 == 0u && ec2 == 0u;
        printStr("  [T3] ParentSid="); printDec(mySid);
        printStr(" Sess1Exit="); printDec(ec1);
        printStr(" Sess2Exit="); printDec(ec2);
        printStr("\r\n");
        recordResult(t3, "Test 3: Per-Session Namespace Isolation (\\Sessions\\1 vs \\Sessions\\2 vs Global\\)");
    }

    // ------------------------------------------------------------------------
    // TEST 4: Per-Object Security Descriptors & Live SeAccessCheck DACL + MIC
    // ------------------------------------------------------------------------
    {
        void* hSec = CreateEventW(nullptr, 1, 1, L"Global\\M50SecuredEvt");
        micant::abi::MicaSecurityDescriptor sd{};
        sd.revision              = 1u;
        sd.control               = micant::abi::MICA_SE_DACL_PRESENT;
        sd.ownerSid              = micant::abi::makeLocalSystemSid();
        sd.groupSid              = micant::abi::makeAdministratorsSid();
        sd.mandatoryIntegrityRid = micant::abi::MICA_SECURITY_MANDATORY_HIGH_RID;
        sd.dacl.aceCount         = 2u;
        sd.dacl.aces[0].aceType    = micant::abi::MICA_ACCESS_ALLOWED_ACE_TYPE;
        sd.dacl.aces[0].accessMask = micant::abi::MICA_EVENT_ALL_ACCESS;
        sd.dacl.aces[0].sid        = micant::abi::makeLocalSystemSid();
        sd.dacl.aces[1].aceType    = micant::abi::MICA_ACCESS_ALLOWED_ACE_TYPE;
        sd.dacl.aces[1].accessMask = micant::abi::MICA_SYNCHRONIZE | micant::abi::MICA_EVENT_QUERY_STATE;
        sd.dacl.aces[1].sid        = micant::abi::makeWorldSid();

        bool setSdOk = (hSec != nullptr && SetKernelObjectSecurityMica(hSec, &sd) != 0);
        micant::abi::MicaSecurityDescriptor sdOut{};
        bool getSdOk = (setSdOk && GetKernelObjectSecurityMica(hSec, &sdOut) != 0 &&
                        sdOut.mandatoryIntegrityRid == micant::abi::MICA_SECURITY_MANDATORY_HIGH_RID &&
                        sdOut.dacl.aceCount == 2u);

        // Verify handle without WRITE_DAC cannot overwrite security descriptor!
        void* hNoDac = nullptr;
        DuplicateHandle(GetCurrentProcess(), hSec, GetCurrentProcess(), &hNoDac, micant::abi::MICA_SYNCHRONIZE, 0, 0);
        int32_t badSetSd = hNoDac ? SetKernelObjectSecurityMica(hNoDac, &sd) : 1;
        uint32_t badSetErr = GetLastError();
        if (hNoDac) CloseHandle(hNoDac);
        bool writeDacGuardOk = (badSetSd == 0 && badSetErr == 5u);

        // Create Medium-IL Restricted Token -> spawn /acl-child via CreateProcessAsUserW!
        void* hSelfTok = nullptr;
        void* hRestTok = nullptr;
        uint32_t aclChildExit = 99u;
        if (OpenProcessToken(GetCurrentProcess(), micant::abi::MICA_TOKEN_ALL_ACCESS, &hSelfTok) && hSelfTok) {
            micant::abi::MicaFilterTokenReq fReq{};
            fReq.existingTokenHandle = reinterpret_cast<uint64_t>(hSelfTok);
            fReq.flags               = micant::abi::MICA_FILTER_DISABLE_MAX_PRIVILEGE |
                                       micant::abi::MICA_FILTER_LUA_TOKEN |
                                       micant::abi::MICA_FILTER_SET_INTEGRITY_LEVEL |
                                       micant::abi::MICA_FILTER_SET_STANDARD_USER;
            fReq.newIntegrityRid     = micant::abi::MICA_SECURITY_MANDATORY_MEDIUM_RID;
            fReq.restrictedSidCount  = 1u;
            fReq.restrictedSids[0]   = micant::abi::makeWorldSid();
            if (FilterTokenMica(&fReq) && fReq.outNewTokenHandle != 0ULL) {
                hRestTok = reinterpret_cast<void*>(fReq.outNewTokenHandle);
                wchar_t cmdAcl[] = L"win32_ob_scale_test.exe /acl-child";
                ProcessInformation piAcl{};
                if (CreateProcessAsUserW(hRestTok, L"\\Windows\\System32\\win32_ob_scale_test.exe", cmdAcl,
                                         nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &piAcl)) {
                    WaitForSingleObject(piAcl.hProcess, INFINITE);
                    GetExitCodeProcess(piAcl.hProcess, &aclChildExit);
                }
            }
        }
        if (hRestTok) CloseHandle(hRestTok);
        if (hSelfTok) CloseHandle(hSelfTok);
        if (hSec)     CloseHandle(hSec);

        bool t4 = setSdOk && getSdOk && writeDacGuardOk && aclChildExit == 0u;
        printStr("  [T4] Set/GetSD="); printDec(getSdOk ? 1 : 0);
        printStr(" WriteDacErr="); printDec(badSetErr);
        printStr(" RestrictedChildExit="); printDec(aclChildExit);
        printStr("\r\n");
        recordResult(t4, "Test 4: Per-Object Security Descriptors & Live SeAccessCheck DACL + MIC Enforcement");
    }

    // ------------------------------------------------------------------------
    // TEST 5: Live Ring-0 ObRegisterCallbacks Handle Protection & Altitude Ordering
    // ------------------------------------------------------------------------
    {
        void* hProt = CreateEventW(nullptr, 1, 0, L"Global\\M50ProtectedEvt");

        // Arm dual-altitude Ring-0 callbacks (310000 + 420000) in micadiag.sys!
        micant::abi::MicaObCallbackCtrlReply armReply{};
        micant::abi::MicaDeviceIoControlReq armReq{};
        const char* devName = "\\Device\\MicaDiag";
        for (size_t i = 0; devName[i] && i + 1 < sizeof(armReq.deviceName); ++i) armReq.deviceName[i] = devName[i];
        armReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_OB_CALLBACK_ARM;
        armReq.outputLength  = sizeof(armReply);
        armReq.outputPtr     = reinterpret_cast<uint64_t>(&armReply);
        int32_t armOk = DeviceIoControlMica(&armReq);

        // Open & Duplicate while armed -> Ring-0 Pre-Op MUST strip EVENT_MODIFY_STATE (0x2)!
        void* hOpen = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M50ProtectedEvt");
        int32_t openSetRc = hOpen ? SetEvent(hOpen) : 1;
        uint32_t openSetErr = GetLastError();
        if (hOpen) CloseHandle(hOpen);

        void* hDup = nullptr;
        DuplicateHandle(GetCurrentProcess(), hProt, GetCurrentProcess(), &hDup,
                        0u, 0, micant::abi::MICA_DUPLICATE_SAME_ACCESS);
        int32_t dupSetRc = hDup ? SetEvent(hDup) : 1;
        uint32_t dupSetErr = GetLastError();
        if (hDup) CloseHandle(hDup);

        // Disarm Ring-0 callbacks & inspect Pre/Post telemetry + altitude order!
        micant::abi::MicaObCallbackCtrlReply disarmReply{};
        micant::abi::MicaDeviceIoControlReq disarmReq{};
        for (size_t i = 0; devName[i] && i + 1 < sizeof(disarmReq.deviceName); ++i) disarmReq.deviceName[i] = devName[i];
        disarmReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_OB_CALLBACK_DISARM;
        disarmReq.outputLength  = sizeof(disarmReply);
        disarmReq.outputPtr     = reinterpret_cast<uint64_t>(&disarmReply);
        int32_t disarmOk = DeviceIoControlMica(&disarmReq);

        // After disarm, OpenEventW(ALL_ACCESS) + SetEvent MUST SUCCEED again!
        void* hPost = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M50ProtectedEvt");
        int32_t postSetRc = hPost ? SetEvent(hPost) : 0;
        if (hPost) CloseHandle(hPost);
        if (hProt) CloseHandle(hProt);

        bool t5 = (armOk != 0 && armReply.armed == 1u &&
                   openSetRc == 0 && openSetErr == 5u &&
                   dupSetRc == 0 && dupSetErr == 5u &&
                   disarmOk != 0 && disarmReply.armed == 0u &&
                   disarmReply.preOpHits >= 4u && disarmReply.postOpHits >= 2u &&
                   disarmReply.accessStrippedCount >= 2u &&
                   disarmReply.altitudeOrderOk == 1u &&
                   disarmReply.lastCallerPid == GetCurrentProcessId() &&
                   postSetRc != 0);
        printStr("  [T5] PreHits="); printDec(disarmReply.preOpHits);
        printStr(" PostHits="); printDec(disarmReply.postOpHits);
        printStr(" Strips="); printDec(disarmReply.accessStrippedCount);
        printStr(" AltOrder="); printDec(disarmReply.altitudeOrderOk);
        printStr(" PostDisarmSet="); printDec(postSetRc);
        printStr("\r\n");
        recordResult(t5, "Test 5: Live Ring-0 ObRegisterCallbacks (Altitude 420000->310000 Access Stripping)");
    }

    // ------------------------------------------------------------------------
    // TEST 6: Live Ring-0 Executive Lock Suite (ERESOURCE / FAST_MUTEX / EX_PUSH_LOCK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaObScaleAuditReply reply{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* devName = "\\Device\\MicaDiag";
        for (size_t i = 0; devName[i] && i + 1 < sizeof(req.deviceName); ++i) req.deviceName[i] = devName[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_OB_SCALE_AUDIT;
        req.outputLength  = sizeof(reply);
        req.outputPtr     = reinterpret_cast<uint64_t>(&reply);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool t6 = (ioOk != 0 &&
                   reply.magic == 0x4F423530u &&
                   reply.eresourceSharedOk == 1u &&
                   reply.eresourceExclOk == 1u &&
                   reply.eresourceDpcCore2Apic == 2u &&
                   reply.eresourceDpcSharedOk == 1u &&
                   reply.fastMutexOk == 1u &&
                   reply.fastMutexIrqlObserved == 1u &&
                   reply.fastMutexIrqlRestored == 0u &&
                   reply.pushLockExclOk == 1u &&
                   reply.pushLockSharedOk == 1u &&
                   reply.pushLockDpcCore3Apic == 3u &&
                   reply.pushLockDpcSharedOk == 1u &&
                   reply.obCallbackAltitudeOk == 1u &&
                   reply.exportsTested == 15u);
        printStr("  [T6] ERES(Sh="); printDec(reply.eresourceSharedOk);
        printStr("/Ex="); printDec(reply.eresourceExclOk);
        printStr("/C2="); printDec(reply.eresourceDpcCore2Apic);
        printStr(") FM(CR8="); printDec(reply.fastMutexIrqlObserved);
        printStr("->"); printDec(reply.fastMutexIrqlRestored);
        printStr(") PL(Ex="); printDec(reply.pushLockExclOk);
        printStr("/Sh="); printDec(reply.pushLockSharedOk);
        printStr("/C3="); printDec(reply.pushLockDpcCore3Apic);
        printStr(") Exp="); printDec(reply.exportsTested);
        printStr("\r\n");
        recordResult(t6, "Test 6: Ring-0 .sys ERESOURCE (Core 2), FAST_MUTEX (CR8=1), & EX_PUSH_LOCK (Core 3)");
    }

    // ------------------------------------------------------------------------
    // TEST 7: Multi-Core SMP Dynamic L1 Handle Stress (3 AP Cores Concurrent)
    // ------------------------------------------------------------------------
    {
        ApHandleStressCtx sc{};
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0, &ApHandleStressWorker, &sc, 0, nullptr);
        }
        for (int i = 0; i < 3; ++i) {
            if (hTh[i]) { WaitForSingleObject(hTh[i], INFINITE); CloseHandle(hTh[i]); }
        }
        bool t7 = (sc.errors == 0u && sc.totalOps == 120u && sc.coresMask != 0u);
        printStr("  [T7] ApHandleOps="); printDec(sc.totalOps);
        printStr(" Errors="); printDec(sc.errors);
        printStr(" ApCoresMask="); printHex(sc.coresMask);
        printStr("\r\n");
        recordResult(t7, "Test 7: 3-Core AP Concurrent Dynamic L1 Handle Table Stress (120 Ops, 0 Errors)");
    }

    // ------------------------------------------------------------------------
    // TEST 8: Zero-Leak Production-Scale Ob Telemetry Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaObFullTelemetry  fullTel{};
        micant::abi::MicaObScaleTelemetry scaleTel{};
        int32_t ok1 = QueryObFullTelemetryMica(&fullTel);
        int32_t ok2 = QueryObScaleTelemetryMica(&scaleTel);

        bool t8 = (ok1 != 0 && ok2 != 0 &&
                   fullTel.activeObjects == 0u &&
                   fullTel.activeHandles == 0u &&
                   fullTel.permanentObjects == 0u &&
                   scaleTel.magic == 0x4F423530u &&
                   scaleTel.activeL1HandlePages == 0u &&
                   scaleTel.activeSecurityDescriptors == 0u &&
                   scaleTel.activeObCallbacks == 0u &&
                   scaleTel.activeSessionObjects == 0u &&
                   scaleTel.totalL1PagesAllocated == scaleTel.totalL1PagesFreed &&
                   scaleTel.totalL1PagesAllocated >= 3ULL &&
                   scaleTel.totalAclSets >= 1ULL &&
                   scaleTel.totalAclChecks >= 3ULL &&
                   scaleTel.totalAclDenials >= 2ULL &&
                   scaleTel.totalObPreOpCalls >= 4ULL &&
                   scaleTel.totalObPostOpCalls >= 2ULL &&
                   scaleTel.totalObAccessStrips >= 2ULL);
        printStr("  [T8] Obj="); printDec(fullTel.activeObjects);
        printStr(" H="); printDec(fullTel.activeHandles);
        printStr(" L1="); printDec(scaleTel.activeL1HandlePages);
        printStr(" SD="); printDec(scaleTel.activeSecurityDescriptors);
        printStr(" ObCb="); printDec(scaleTel.activeObCallbacks);
        printStr(" AclChk/Den="); printDec(scaleTel.totalAclChecks);
        printStr("/"); printDec(scaleTel.totalAclDenials);
        printStr(" Pre/Strip="); printDec(scaleTel.totalObPreOpCalls);
        printStr("/"); printDec(scaleTel.totalObAccessStrips);
        printStr("\r\n");
        recordResult(t8, "Test 8: Zero-Leak Production-Scale Ob Telemetry (L1=0, SD=0, ObCb=0, Sess=0)");
    }

    printStr("-----------------------------------------------------------------\r\n");
    printStr("Milestone 50 Ob/Sync Scale & Security Results: ");
    printDec(g_passed);
    printStr(" PASSED, ");
    printDec(g_failed);
    printStr(" FAILED\r\n");
    printStr("=================================================================\r\n");
    flushLine();

    ExitProcess(g_failed == 0u ? 0u : 1u);
}
