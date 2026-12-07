/**
 * @file win32_ob_sync_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Object Manager (Ob) & Kernel Dispatcher
 *        Synchronization Suite (Milestone 35).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Per-Process Handle Table Isolation, DuplicateHandle (access narrowing,
 *           anti-escalation, DUPLICATE_CLOSE_SOURCE), HANDLE_FLAG_PROTECT_FROM_CLOSE,
 *           & true anonymous Handle Inheritance (HANDLE_FLAG_INHERIT) across CR3s.
 *   Test 2: Cross-CR3 Named Manual-Reset & Auto-Reset Events + WaitForMultipleObjects
 *           (WaitAny exact index & atomic WaitAll + duplicate-handle rejection).
 *   Test 3: Cross-CR3 Named Mutex Ownership, Recursive Re-Entry, Non-Owner Rejection,
 *           & Hardware Crash-Isolated Abandoned Mutex (WAIT_ABANDONED_0 = 0x80).
 *   Test 4: Cross-CR3 Named Semaphore Max-Bound Enforcement & Producer/Consumer
 *           Throttling + Hardware HPET Waitable Timer + Real Millisecond Timeout.
 *   Test 5: Zero-Leak Object Manager Telemetry Verification (activeObjects=0,
 *           activeHandles=0, created==destroyed, opened==closed).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sync.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t INFINITE_MS       = 0xFFFFFFFFu;
static constexpr uint32_t WAIT_OBJECT_0     = 0x00000000u;
static constexpr uint32_t WAIT_ABANDONED_0  = 0x00000080u;
static constexpr uint32_t WAIT_TIMEOUT_VAL  = 0x00000102u;
static constexpr uint32_t WAIT_FAILED_VAL   = 0xFFFFFFFFu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct SecurityAttributes {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOverlapped) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* lpApplicationName, wchar_t* lpCommandLine, void* lpProcessAttributes,
    void* lpThreadAttributes, int32_t bInheritHandles, uint32_t dwCreationFlags,
    void* lpEnvironment, const wchar_t* lpCurrentDirectory, void* lpStartupInfo,
    ProcessInformation* lpProcessInformation
) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) uint32_t    WaitForMultipleObjects(uint32_t nCount, void* const* lpHandles, int32_t bWaitAll, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void*       CreateEventW(void* lpAttrs, int32_t bManualReset, int32_t bInitialState, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenEventW(uint32_t dwDesiredAccess, int32_t bInheritHandle, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     SetEvent(void* hEvent) noexcept;
__declspec(dllimport) int32_t     ResetEvent(void* hEvent) noexcept;
__declspec(dllimport) void*       CreateMutexW(void* lpAttrs, int32_t bInitialOwner, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenMutexW(uint32_t dwDesiredAccess, int32_t bInheritHandle, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     ReleaseMutex(void* hMutex) noexcept;
__declspec(dllimport) void*       CreateSemaphoreW(void* lpAttrs, int32_t lInitialCount, int32_t lMaximumCount, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenSemaphoreW(uint32_t dwDesiredAccess, int32_t bInheritHandle, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     ReleaseSemaphore(void* hSemaphore, int32_t lReleaseCount, int32_t* lpPreviousCount) noexcept;
__declspec(dllimport) void*       CreateWaitableTimerW(void* lpAttrs, int32_t bManualReset, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     SetWaitableTimer(void* hTimer, const int64_t* lpDueTime, int32_t lPeriod, void* pfnComp, void* lpArg, int32_t fResume) noexcept;
__declspec(dllimport) int32_t     CancelWaitableTimer(void* hTimer) noexcept;
__declspec(dllimport) int32_t     DuplicateHandle(
    void* hSrcProc, void* hSrcHandle, void* hDstProc, void** lpDstHandle,
    uint32_t dwDesiredAccess, int32_t bInheritHandle, uint32_t dwOptions
) noexcept;
__declspec(dllimport) int32_t     SetHandleInformation(void* hObject, uint32_t dwMask, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     GetHandleInformation(void* hObject, uint32_t* lpdwFlags) noexcept;
__declspec(dllimport) int32_t     QueryObjectInfoMica(void* hObject, void* outBasicInfo) noexcept;
__declspec(dllimport) int32_t     QueryObTelemetryMica(void* outTelemetry) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceCounter(uint64_t* lpCount) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceFrequency(uint64_t* lpFreq) noexcept;

} // extern "C"

namespace {

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool ContainsSubstr(const char* hay, const char* needle) noexcept {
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

static const char* FindSubstr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return nullptr;
    size_t nlen = StrLen(needle);
    if (nlen == 0) return hay;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) ++j;
        if (j == nlen) return hay + i;
    }
    return nullptr;
}

static uint64_t ParseHex64(const char* s) noexcept {
    if (!s) return 0;
    while (*s == ' ') ++s;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    uint64_t v = 0;
    while (*s) {
        char c = *s;
        uint64_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<uint64_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<uint64_t>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<uint64_t>(c - 'A' + 10);
        else break;
        v = (v << 4) | d;
        ++s;
    }
    return v;
}

static void AppendStr(char* dst, size_t cap, const char* s) noexcept {
    if (!dst || !s || cap == 0) return;
    size_t len = StrLen(dst);
    for (size_t i = 0; s[i] && len + 1 < cap; ++i) dst[len++] = s[i];
    dst[len] = '\0';
}

static void AppendDec(char* dst, size_t cap, uint64_t v) noexcept {
    char tmp[24]{};
    int t = 0;
    if (v == 0) tmp[t++] = '0';
    else while (v > 0) { tmp[t++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    char buf[24]{};
    int p = 0;
    while (t > 0) buf[p++] = tmp[--t];
    buf[p] = '\0';
    AppendStr(dst, cap, buf);
}

static void PrintStr(const char* s) noexcept {
    if (!s) return;
    uint32_t written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, static_cast<uint32_t>(StrLen(s)), &written, nullptr);
}

static void PrintDec(uint64_t v) noexcept {
    char buf[24]{};
    int p = 0;
    if (v == 0) { buf[p++] = '0'; }
    else {
        char tmp[24]{};
        int t = 0;
        while (v > 0) { tmp[t++] = static_cast<char>('0' + (v % 10)); v /= 10; }
        while (t > 0) buf[p++] = tmp[--t];
    }
    buf[p] = '\0';
    PrintStr(buf);
}

static void PrintHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) {
        buf[9 - i] = kHex[(v >> (i * 4)) & 0xFu];
    }
    PrintStr(buf);
}

static void FormatHexWide(wchar_t* dst, uint64_t val) noexcept {
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    dst[0] = L'0';
    dst[1] = L'x';
    for (int i = 0; i < 8; ++i) {
        dst[9 - i] = kHex[(val >> (i * 4)) & 0xFu];
    }
    dst[10] = 0;
}

static uint64_t NowMsQpc() noexcept {
    uint64_t c = 0, f = 0;
    if (QueryPerformanceCounter(&c) && QueryPerformanceFrequency(&f) && f >= 1000ULL) {
        return c / (f / 1000ULL);
    }
    return 0;
}

// ============================================================================
// Child Process Entry Modes (Each Runs in Its Own Isolated Hardware CR3!)
// ============================================================================

static int RunInheritCheckChild(const char* cmd) noexcept {
    const char* pPriv = FindSubstr(cmd, "PRIV=");
    const char* pInh  = FindSubstr(cmd, "INH=");
    if (!pPriv || !pInh) return 10;

    void* hPriv = reinterpret_cast<void*>(ParseHex64(pPriv + 5));
    void* hInh  = reinterpret_cast<void*>(ParseHex64(pInh + 4));

    // 1. Per-process handle table isolation: Parent's non-inheritable handle MUST be rejected!
    if (SetEvent(hPriv) != 0) return 11;
    if (GetLastError() != 6u) return 12; // ERROR_INVALID_HANDLE
    if (CloseHandle(hPriv) != 0) return 13;

    // 2. Authentic Handle Inheritance: Parent's anonymous OBJ_INHERIT event works at exact handle value!
    if (SetEvent(hInh) == 0) return 14;
    if (CloseHandle(hInh) == 0) return 15;
    return 0;
}

static int RunMultiSignalerChild() noexcept {
    void* hEvA  = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_EvA");
    void* hEvB  = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_EvB");
    void* hGate = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_Auto");
    if (!hEvA || !hEvB || !hGate) return 20;

    // Signal EvA first so Parent wakes from WaitForMultipleObjects(WaitAny) at exact index 1
    if (!SetEvent(hEvA)) return 21;

    // Wait for Parent to confirm WaitAny woke & enter WaitAll before signaling EvB
    if (WaitForSingleObject(hGate, 5000u) != WAIT_OBJECT_0) return 22;
    if (!SetEvent(hEvB)) return 23;

    CloseHandle(hEvA);
    CloseHandle(hEvB);
    CloseHandle(hGate);
    return 0;
}

static int RunCrashAbandonMutexChild() noexcept {
    void* hMtx   = OpenMutexW(micant::abi::MICA_MUTANT_ALL_ACCESS, 0, L"Global\\MicaM35_Mtx");
    void* hOwns  = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_ChildOwns");
    void* hCrash = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_CrashNow");
    if (!hMtx || !hOwns || !hCrash) return 30;

    // Acquire named mutex ownership across CR3 boundary
    if (WaitForSingleObject(hMtx, 5000u) != WAIT_OBJECT_0) return 31;

    // Tell Parent we now own the mutex, then wait for Parent's green light to crash
    if (!SetEvent(hOwns)) return 32;
    if (WaitForSingleObject(hCrash, 5000u) != WAIT_OBJECT_0) return 33;

    // Deliberately crash with unhandled Ring-3 NULL-pointer write #PF (0xC0000005)
    // WITHOUT releasing hMtx -> kernel Ob MUST abandon mutex & wake Parent with WAIT_ABANDONED_0 (0x80)!
    volatile uint64_t* nullPtr = nullptr;
    *nullPtr = 0xDEAD0035ULL;
    return 39; // Never reached
}

static int RunSemWorkerChild() noexcept {
    void* hSem   = OpenSemaphoreW(micant::abi::MICA_SEMAPHORE_ALL_ACCESS, 0, L"Global\\MicaM35_Sem");
    void* hStage = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_SemStage");
    void* hDone  = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\MicaM35_SemDone");
    if (!hSem || !hStage || !hDone) return 40;

    // Consume 2 available permits immediately
    if (WaitForSingleObject(hSem, 0u) != WAIT_OBJECT_0) return 41;
    if (WaitForSingleObject(hSem, 0u) != WAIT_OBJECT_0) return 42;
    // 3rd non-blocking poll must timeout
    if (WaitForSingleObject(hSem, 0u) != WAIT_TIMEOUT_VAL) return 43;

    // Notify Parent we drained the semaphore, then block on 3rd permit!
    if (!SetEvent(hStage)) return 44;
    if (WaitForSingleObject(hSem, 5000u) != WAIT_OBJECT_0) return 45;

    if (!SetEvent(hDone)) return 46;
    CloseHandle(hSem);
    CloseHandle(hStage);
    CloseHandle(hDone);
    return 0;
}

// ============================================================================
// Parent Suite (Tests 1-5)
// ============================================================================

static bool RunTest1HandleIsolationAndDup() noexcept {
    void* hEv = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_Event");
    if (!hEv || GetLastError() != 0u) { PrintStr("[Test 1] FAIL: CreateEventW\r\n"); return false; }

    // Opening existing named object returns ERROR_ALREADY_EXISTS (183)
    void* hEv2 = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_Event");
    if (!hEv2 || GetLastError() != 183u) { PrintStr("[Test 1] FAIL: ERROR_ALREADY_EXISTS\r\n"); return false; }

    micant::abi::MicaObjectBasicInfo info{};
    if (!QueryObjectInfoMica(hEv, &info) || info.handleCount != 2u || info.pointerCount != 2u) {
        PrintStr("[Test 1] FAIL: QueryObjectInfoMica refcount\r\n");
        return false;
    }
    if (!CloseHandle(hEv2)) { PrintStr("[Test 1] FAIL: CloseHandle hEv2\r\n"); return false; }

    // HANDLE_FLAG_PROTECT_FROM_CLOSE enforcement
    if (!SetHandleInformation(hEv, micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE,
                              micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE)) {
        PrintStr("[Test 1] FAIL: SetHandleInformation protect\r\n");
        return false;
    }
    uint32_t hFlags = 0;
    if (!GetHandleInformation(hEv, &hFlags) || (hFlags & micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE) == 0) {
        PrintStr("[Test 1] FAIL: GetHandleInformation\r\n");
        return false;
    }
    if (CloseHandle(hEv) != 0 || GetLastError() != 6u) {
        PrintStr("[Test 1] FAIL: CloseHandle allowed on protected handle!\r\n");
        return false;
    }
    if (!SetHandleInformation(hEv, micant::abi::MICA_HANDLE_FLAG_PROTECT_FROM_CLOSE, 0u)) {
        PrintStr("[Test 1] FAIL: Clear protect flag\r\n");
        return false;
    }

    // DuplicateHandle with narrowed access (SYNCHRONIZE only) + anti-escalation check
    void* hDupRO = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), hEv, GetCurrentProcess(), &hDupRO,
                         micant::abi::MICA_SYNCHRONIZE, 0, 0) || !hDupRO) {
        PrintStr("[Test 1] FAIL: DuplicateHandle narrow\r\n");
        return false;
    }
    if (SetEvent(hDupRO) != 0 || GetLastError() != 5u) { // ERROR_ACCESS_DENIED
        PrintStr("[Test 1] FAIL: Narrowed handle allowed SetEvent!\r\n");
        return false;
    }
    void* hEsc = nullptr;
    if (DuplicateHandle(GetCurrentProcess(), hDupRO, GetCurrentProcess(), &hEsc,
                        micant::abi::MICA_EVENT_ALL_ACCESS, 0, 0) != 0 || GetLastError() != 5u) {
        PrintStr("[Test 1] FAIL: DuplicateHandle allowed privilege escalation!\r\n");
        return false;
    }
    if (!SetEvent(hEv) || WaitForSingleObject(hDupRO, 0u) != WAIT_OBJECT_0) {
        PrintStr("[Test 1] FAIL: Narrowed handle WaitForSingleObject\r\n");
        return false;
    }

    // DUPLICATE_CLOSE_SOURCE
    void* hDup2 = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), hDupRO, GetCurrentProcess(), &hDup2, 0, 0,
                         micant::abi::MICA_DUPLICATE_CLOSE_SOURCE | micant::abi::MICA_DUPLICATE_SAME_ACCESS) || !hDup2) {
        PrintStr("[Test 1] FAIL: DUPLICATE_CLOSE_SOURCE\r\n");
        return false;
    }
    if (WaitForSingleObject(hDupRO, 0u) != WAIT_FAILED_VAL) {
        PrintStr("[Test 1] FAIL: Source handle still alive after DUPLICATE_CLOSE_SOURCE!\r\n");
        return false;
    }
    if (WaitForSingleObject(hDup2, 0u) != WAIT_OBJECT_0 || !CloseHandle(hDup2)) {
        PrintStr("[Test 1] FAIL: Duplicated target handle\r\n");
        return false;
    }

    // True anonymous Handle Inheritance (OBJ_INHERIT) + uninherited Handle Table Isolation across CR3s
    SecurityAttributes sa{sizeof(SecurityAttributes), nullptr, 1};
    void* hInherit = CreateEventW(&sa, 0, 0, nullptr); // Unnamed, inheritable auto-reset event!
    if (!hInherit) { PrintStr("[Test 1] FAIL: CreateEventW inheritable\r\n"); return false; }

    wchar_t cmd[128]{};
    const wchar_t prefix[] = L"win32_ob_sync_test.exe /inherit-check PRIV=";
    size_t p = 0;
    for (size_t i = 0; prefix[i]; ++i) cmd[p++] = prefix[i];
    FormatHexWide(cmd + p, reinterpret_cast<uint64_t>(hEv)); p += 10;
    const wchar_t mid[] = L" INH=";
    for (size_t i = 0; mid[i]; ++i) cmd[p++] = mid[i];
    FormatHexWide(cmd + p, reinterpret_cast<uint64_t>(hInherit)); p += 10;
    cmd[p] = 0;

    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ob_sync_test.exe", cmd, nullptr, nullptr, 1, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintStr("[Test 1] FAIL: CreateProcessW /inherit-check\r\n");
        return false;
    }
    if (WaitForSingleObject(hInherit, 5000u) != WAIT_OBJECT_0) {
        PrintStr("[Test 1] FAIL: Parent did not wake from inherited anonymous event!\r\n");
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t exitCode = 999u;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(hInherit);
    CloseHandle(hEv);
    if (exitCode != 0u) {
        PrintStr("[Test 1] FAIL: /inherit-check child exit="); PrintDec(exitCode); PrintStr("\r\n");
        return false;
    }

    PrintStr("[Test 1] Handle Isolation + DuplicateHandle + ProtectFromClose + Inheritance PASS!\r\n");
    return true;
}

static bool RunTest2EventsAndWaitMultiple() noexcept {
    void* hEvA  = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_EvA");
    void* hEvB  = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_EvB");
    void* hAuto = CreateEventW(nullptr, 0, 1, L"Global\\MicaM35_Auto");
    if (!hEvA || !hEvB || !hAuto) { PrintStr("[Test 2] FAIL: CreateEventW\r\n"); return false; }

    // Auto-reset event wakes once and resets atomically
    if (WaitForSingleObject(hAuto, 0u) != WAIT_OBJECT_0 ||
        WaitForSingleObject(hAuto, 0u) != WAIT_TIMEOUT_VAL) {
        PrintStr("[Test 2] FAIL: Auto-reset semantics\r\n");
        return false;
    }

    // Authentic NT WaitAll duplicate-object rejection
    void* dupArr[2] = {hEvA, hEvA};
    if (WaitForMultipleObjects(2u, dupArr, 1, 0u) != WAIT_FAILED_VAL || GetLastError() != 87u) {
        PrintStr("[Test 2] FAIL: WaitAll accepted duplicate objects!\r\n");
        return false;
    }

    wchar_t cmd[] = L"win32_ob_sync_test.exe /multi-signaler";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ob_sync_test.exe", cmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintStr("[Test 2] FAIL: CreateProcessW /multi-signaler\r\n");
        return false;
    }

    // WaitAny over {hEvB, hEvA} -> Child signals hEvA first -> must return WAIT_OBJECT_0 + 1!
    void* anyArr[2] = {hEvB, hEvA};
    uint32_t rAny = WaitForMultipleObjects(2u, anyArr, 0, 5000u);
    if (rAny != WAIT_OBJECT_0 + 1u) {
        PrintStr("[Test 2] FAIL: WaitAny expected 1 got "); PrintHex32(rAny); PrintStr("\r\n");
        return false;
    }

    // Unblock child so it signals hEvB, then block in WaitAll over {hEvA, hEvB}
    SetEvent(hAuto);
    void* allArr[2] = {hEvA, hEvB};
    uint32_t rAll = WaitForMultipleObjects(2u, allArr, 1, 5000u);
    if (rAll != WAIT_OBJECT_0) {
        PrintStr("[Test 2] FAIL: WaitAll expected 0 got "); PrintHex32(rAll); PrintStr("\r\n");
        return false;
    }

    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t exitCode = 999u;
    GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(hEvA);
    CloseHandle(hEvB);
    CloseHandle(hAuto);
    if (exitCode != 0u) {
        PrintStr("[Test 2] FAIL: /multi-signaler exit="); PrintDec(exitCode); PrintStr("\r\n");
        return false;
    }

    PrintStr("[Test 2] Cross-CR3 Events + WaitForMultipleObjects (WaitAny=1 & WaitAll=0) PASS!\r\n");
    return true;
}

static bool RunTest3MutexAndCrashAbandonment() noexcept {
    void* hMtx = CreateMutexW(nullptr, 1, L"Global\\MicaM35_Mtx");
    if (!hMtx) { PrintStr("[Test 3] FAIL: CreateMutexW\r\n"); return false; }

    // Recursive acquisition (depth -> 2)
    if (WaitForSingleObject(hMtx, 0u) != WAIT_OBJECT_0) {
        PrintStr("[Test 3] FAIL: Recursive Mutex acquire\r\n");
        return false;
    }
    micant::abi::MicaObjectBasicInfo info{};
    if (!QueryObjectInfoMica(hMtx, &info) || info.recursionCount != 2u || info.ownerPid != GetCurrentProcessId()) {
        PrintStr("[Test 3] FAIL: Mutex recursion metadata\r\n");
        return false;
    }
    if (!ReleaseMutex(hMtx) || !ReleaseMutex(hMtx)) {
        PrintStr("[Test 3] FAIL: ReleaseMutex x2\r\n");
        return false;
    }
    // Excess release by non-owner MUST fail with ERROR_NOT_OWNER (288)
    if (ReleaseMutex(hMtx) != 0 || GetLastError() != 288u) {
        PrintStr("[Test 3] FAIL: Excess ReleaseMutex not rejected!\r\n");
        return false;
    }

    void* hOwns  = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_ChildOwns");
    void* hCrash = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_CrashNow");
    if (!hOwns || !hCrash) return false;

    wchar_t cmd[] = L"win32_ob_sync_test.exe /crash-abandon-mutex";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ob_sync_test.exe", cmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintStr("[Test 3] FAIL: CreateProcessW /crash-abandon-mutex\r\n");
        return false;
    }

    // Wait for child to acquire mutex ownership
    if (WaitForSingleObject(hOwns, 5000u) != WAIT_OBJECT_0) {
        PrintStr("[Test 3] FAIL: Child did not acquire mutex\r\n");
        return false;
    }
    // Verify Parent cannot acquire or release child-owned mutex
    if (WaitForSingleObject(hMtx, 0u) != WAIT_TIMEOUT_VAL || ReleaseMutex(hMtx) != 0 || GetLastError() != 288u) {
        PrintStr("[Test 3] FAIL: Parent bypassed child mutex ownership!\r\n");
        return false;
    }

    // Trigger child crash while holding hMtx, then block on hMtx -> MUST wake with WAIT_ABANDONED_0 (0x80)!
    SetEvent(hCrash);
    uint32_t wAb = WaitForSingleObject(hMtx, 5000u);
    if (wAb != WAIT_ABANDONED_0) {
        PrintStr("[Test 3] FAIL: Expected WAIT_ABANDONED_0 (0x80) got "); PrintHex32(wAb); PrintStr("\r\n");
        return false;
    }

    // Confirm Parent now owns the mutex and abandoned flag cleared upon takeover
    if (!QueryObjectInfoMica(hMtx, &info) || info.ownerPid != GetCurrentProcessId() || info.abandoned != 0u) {
        PrintStr("[Test 3] FAIL: Post-abandonment ownership transfer\r\n");
        return false;
    }
    if (!ReleaseMutex(hMtx)) { PrintStr("[Test 3] FAIL: ReleaseMutex after abandonment\r\n"); return false; }

    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t childExit = 0;
    GetExitCodeProcess(pi.hProcess, &childExit);
    CloseHandle(hMtx);
    CloseHandle(hOwns);
    CloseHandle(hCrash);
    if (childExit != 0xC0000005u) {
        PrintStr("[Test 3] FAIL: Crashing child exit expected 0xC0000005 got "); PrintHex32(childExit); PrintStr("\r\n");
        return false;
    }

    PrintStr("[Test 3] Mutex Ownership + Recursion + Crash-Isolated WAIT_ABANDONED_0 (0x80) PASS!\r\n");
    return true;
}

static bool RunTest4SemaphoreAndHardwareTimer() noexcept {
    void* hSem = CreateSemaphoreW(nullptr, 1, 3, L"Global\\MicaM35_Sem");
    if (!hSem) { PrintStr("[Test 4] FAIL: CreateSemaphoreW\r\n"); return false; }

    if (WaitForSingleObject(hSem, 0u) != WAIT_OBJECT_0 ||
        WaitForSingleObject(hSem, 0u) != WAIT_TIMEOUT_VAL) {
        PrintStr("[Test 4] FAIL: Semaphore initial acquire\r\n");
        return false;
    }
    int32_t prev = -1;
    // Exceeding maximumCount=3 must fail with ERROR_TOO_MANY_POSTS (298)
    if (ReleaseSemaphore(hSem, 4, &prev) != 0 || GetLastError() != 298u) {
        PrintStr("[Test 4] FAIL: Semaphore max-count limit not enforced!\r\n");
        return false;
    }
    if (!ReleaseSemaphore(hSem, 2, &prev) || prev != 0) {
        PrintStr("[Test 4] FAIL: ReleaseSemaphore(2)\r\n");
        return false;
    }

    void* hStage = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_SemStage");
    void* hDone  = CreateEventW(nullptr, 1, 0, L"Global\\MicaM35_SemDone");
    if (!hStage || !hDone) return false;

    wchar_t cmd[] = L"win32_ob_sync_test.exe /sem-worker";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ob_sync_test.exe", cmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintStr("[Test 4] FAIL: CreateProcessW /sem-worker\r\n");
        return false;
    }

    if (WaitForSingleObject(hStage, 5000u) != WAIT_OBJECT_0) {
        PrintStr("[Test 4] FAIL: SemStage wait\r\n");
        return false;
    }
    // Release 1 permit to wake blocked child
    if (!ReleaseSemaphore(hSem, 1, &prev) || prev != 0) {
        PrintStr("[Test 4] FAIL: ReleaseSemaphore wake child\r\n");
        return false;
    }
    if (WaitForSingleObject(hDone, 5000u) != WAIT_OBJECT_0) {
        PrintStr("[Test 4] FAIL: SemDone wait\r\n");
        return false;
    }
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t childExit = 999u;
    GetExitCodeProcess(pi.hProcess, &childExit);
    CloseHandle(hSem);
    CloseHandle(hStage);
    CloseHandle(hDone);
    if (childExit != 0u) {
        PrintStr("[Test 4] FAIL: /sem-worker exit="); PrintDec(childExit); PrintStr("\r\n");
        return false;
    }

    // Hardware HPET Waitable Timer (40 ms relative auto-reset)
    void* hTimer = CreateWaitableTimerW(nullptr, 0, L"Global\\MicaM35_Timer");
    if (!hTimer) { PrintStr("[Test 4] FAIL: CreateWaitableTimerW\r\n"); return false; }
    int64_t dueRel = -40LL * 10000LL; // 40 ms in 100-ns NT units
    uint64_t t0 = NowMsQpc();
    if (!SetWaitableTimer(hTimer, &dueRel, 0, nullptr, nullptr, 0)) {
        PrintStr("[Test 4] FAIL: SetWaitableTimer\r\n");
        return false;
    }
    if (WaitForSingleObject(hTimer, 0u) != WAIT_TIMEOUT_VAL) {
        PrintStr("[Test 4] FAIL: Timer fired prematurely\r\n");
        return false;
    }
    if (WaitForSingleObject(hTimer, 5000u) != WAIT_OBJECT_0) {
        PrintStr("[Test 4] FAIL: WaitableTimer did not fire!\r\n");
        return false;
    }
    uint64_t timerElapsed = NowMsQpc() - t0;
    if (timerElapsed < 25ULL) {
        PrintStr("[Test 4] FAIL: Timer elapsed too short="); PrintDec(timerElapsed); PrintStr("ms\r\n");
        return false;
    }
    // Auto-reset timer must reset after wake
    if (WaitForSingleObject(hTimer, 0u) != WAIT_TIMEOUT_VAL) {
        PrintStr("[Test 4] FAIL: Auto-reset timer stayed signaled\r\n");
        return false;
    }
    CancelWaitableTimer(hTimer);
    CloseHandle(hTimer);

    // Real Hardware Millisecond Wait Timeout on Unsignaled Event (30 ms)
    void* hTimeoutEv = CreateEventW(nullptr, 1, 0, nullptr);
    if (!hTimeoutEv) return false;
    uint64_t t1 = NowMsQpc();
    uint32_t rTo = WaitForSingleObject(hTimeoutEv, 30u);
    uint64_t toElapsed = NowMsQpc() - t1;
    CloseHandle(hTimeoutEv);
    if (rTo != WAIT_TIMEOUT_VAL || toElapsed < 20ULL) {
        PrintStr("[Test 4] FAIL: Timed wait status="); PrintHex32(rTo);
        PrintStr(" elapsed="); PrintDec(toElapsed); PrintStr("ms\r\n");
        return false;
    }

    char line[160]{};
    AppendStr(line, sizeof(line), "[Test 4] Cross-CR3 Semaphore + HPET WaitableTimer (");
    AppendDec(line, sizeof(line), timerElapsed);
    AppendStr(line, sizeof(line), "ms) + WaitTimeout (");
    AppendDec(line, sizeof(line), toElapsed);
    AppendStr(line, sizeof(line), "ms) PASS!\r\n");
    PrintStr(line);
    return true;
}

static bool RunTest5ZeroLeakObAudit() noexcept {
    micant::abi::MicaObTelemetry tel{};
    if (!QueryObTelemetryMica(&tel)) {
        PrintStr("[Test 5] FAIL: QueryObTelemetryMica\r\n");
        return false;
    }
    if (tel.activeObjects != 0u || tel.activeHandles != 0u ||
        tel.totalCreated != tel.totalDestroyed ||
        tel.totalHandlesOpened != tel.totalHandlesClosed ||
        tel.totalCreated < 10ULL || tel.totalDuplicated < 2ULL ||
        tel.totalInherited < 1ULL || tel.totalAbandoned < 1ULL ||
        tel.totalTimerFires < 1ULL || tel.totalTimeouts < 1ULL) {
        PrintStr("[Test 5] FAIL: Ob leak or counter mismatch! ActiveObj="); PrintDec(tel.activeObjects);
        PrintStr(" ActiveH="); PrintDec(tel.activeHandles);
        PrintStr(" Created="); PrintDec(tel.totalCreated);
        PrintStr("/"); PrintDec(tel.totalDestroyed);
        PrintStr(" Open="); PrintDec(tel.totalHandlesOpened);
        PrintStr("/"); PrintDec(tel.totalHandlesClosed);
        PrintStr("\r\n");
        return false;
    }
    char line[192]{};
    AppendStr(line, sizeof(line), "[Test 5] Zero-Leak Ob Audit PASS! (Obj=");
    AppendDec(line, sizeof(line), tel.totalDestroyed);
    AppendStr(line, sizeof(line), "/");
    AppendDec(line, sizeof(line), tel.totalCreated);
    AppendStr(line, sizeof(line), " H=");
    AppendDec(line, sizeof(line), tel.totalHandlesClosed);
    AppendStr(line, sizeof(line), "/");
    AppendDec(line, sizeof(line), tel.totalHandlesOpened);
    AppendStr(line, sizeof(line), " Dup=");
    AppendDec(line, sizeof(line), tel.totalDuplicated);
    AppendStr(line, sizeof(line), " Inh=");
    AppendDec(line, sizeof(line), tel.totalInherited);
    AppendStr(line, sizeof(line), " Aband=");
    AppendDec(line, sizeof(line), tel.totalAbandoned);
    AppendStr(line, sizeof(line), " Tmr=");
    AppendDec(line, sizeof(line), tel.totalTimerFires);
    AppendStr(line, sizeof(line), ")\r\n");
    PrintStr(line);
    return true;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    const char* cmd = GetCommandLineA();
    if (ContainsSubstr(cmd, "/inherit-check")) {
        ExitProcess(static_cast<uint32_t>(RunInheritCheckChild(cmd)));
    }
    if (ContainsSubstr(cmd, "/multi-signaler")) {
        ExitProcess(static_cast<uint32_t>(RunMultiSignalerChild()));
    }
    if (ContainsSubstr(cmd, "/crash-abandon-mutex")) {
        ExitProcess(static_cast<uint32_t>(RunCrashAbandonMutexChild()));
    }
    if (ContainsSubstr(cmd, "/sem-worker")) {
        ExitProcess(static_cast<uint32_t>(RunSemWorkerChild()));
    }

    PrintStr("=== MicaNT Milestone 35: Unified Ob + Per-Process Handle Tables + Ke Dispatcher Suite ===\r\n");
    bool ok1 = RunTest1HandleIsolationAndDup();
    bool ok2 = ok1 && RunTest2EventsAndWaitMultiple();
    bool ok3 = ok2 && RunTest3MutexAndCrashAbandonment();
    bool ok4 = ok3 && RunTest4SemaphoreAndHardwareTimer();
    bool ok5 = ok4 && RunTest5ZeroLeakObAudit();

    if (ok1 && ok2 && ok3 && ok4 && ok5) {
        PrintStr("[win32_ob_sync_test] ALL MILESTONE 35 OBJECT MANAGER & DISPATCHER SYNC TESTS PASSED!\r\n");
        ExitProcess(0);
    }
    PrintStr("[win32_ob_sync_test] FAILED!\r\n");
    ExitProcess(1);
}
