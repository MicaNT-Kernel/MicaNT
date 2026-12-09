/**
 * @file win32_job_apc_test.cpp
 * @brief Authentic 0-Syscall Native Win32 NT Job Objects (PsJob) & User-Mode
 *        Asynchronous Procedure Calls (KeApc) Suite (Milestone 41).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: NT Job Object Accounting, ACTIVE_PROCESS Quota (limit=2), Automatic
 *           Child Process Inheritance, Spawn Denial (ERROR_NOT_ENOUGH_QUOTA=1816),
 *           & Job-to-IOCP Notifications (NEW_PROCESS, ACTIVE_PROCESS_LIMIT,
 *           EXIT_PROCESS, ACTIVE_PROCESS_ZERO).
 *   Test 2: Live Process Memory Commitment Quota (128 KiB limit on VirtualAlloc,
 *           VirtualFree quota credit, PROCESS_MEMORY_LIMIT IOCP msg), Crash-Exit
 *           ABNORMAL_EXIT_PROCESS IOCP msg, & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
 *           auto-terminating active worker child on final CloseHandle(hJob)!
 *   Test 3: BSP FIFO User-Mode APCs via QueueUserAPC -> KiUserApcDispatcher ->
 *           NtContinue(ctx, testAlert=1): non-alertable WaitForSingleObject skips
 *           APCs, alertable SleepEx & WaitForSingleObjectEx return WAIT_IO_COMPLETION
 *           (192), NtTestAlert drains queued APCs in strict FIFO order + HPET Sleep.
 *   Test 4: Cross-Core Physical AP Core 2 Alertable SleepEx(5000, TRUE) woken
 *           immediately by BSP QueueUserAPC x2 executing directly on AP Core 2!
 *   Test 5: Zero-Leak PsJob & KeApc Executive Telemetry Audit.
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/sched.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/job_apc.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t INFINITE_MS             = 0xFFFFFFFFu;
static constexpr uint32_t WAIT_OBJECT_0           = 0x00000000u;
static constexpr uint32_t WAIT_IO_COMPLETION_VAL  = 0x000000C0u; // 192
static constexpr uint32_t WAIT_TIMEOUT_VAL        = 0x00000102u; // 258
static constexpr uint32_t STILL_ACTIVE_VAL        = 259u;
static constexpr uint32_t MEM_COMMIT_VAL          = 0x00001000u;
static constexpr uint32_t MEM_RESERVE_VAL         = 0x00002000u;
static constexpr uint32_t MEM_RELEASE_VAL         = 0x00008000u;
static constexpr uint32_t PAGE_READWRITE_VAL      = 0x00000004u;
static constexpr uint32_t ERROR_NOT_ENOUGH_QUOTA  = 1816u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) int32_t     QueryPerformanceCounter(int64_t* lpCount) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceFrequency(int64_t* lpFreq) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) uint32_t    SleepEx(uint32_t dwMilliseconds, int32_t bAlertable) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObjectEx(void* hHandle, uint32_t dwMilliseconds, int32_t bAlertable) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     GetExitCodeThread(void* hThread, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) void*       CreateThread(void* lpSec, size_t stackSize, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* outTid) noexcept;
__declspec(dllimport) uint64_t    SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) uint32_t    ResumeThread(void* hThread) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) void*       CreateEventW(void* lpSec, int32_t bManual, int32_t bInit, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenEventW(uint32_t dwAcc, int32_t bInh, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     SetEvent(void* hEvent) noexcept;
__declspec(dllimport) void*       CreateIoCompletionPort(void* FileHandle, void* ExistingCompletionPort, uint64_t CompletionKey, uint32_t NumberOfConcurrentThreads) noexcept;
__declspec(dllimport) int32_t     GetQueuedCompletionStatus(void* CompletionPort, uint32_t* lpBytes, uint64_t* lpKey, micant::abi::MicaOverlapped** lpOv, uint32_t dwMs) noexcept;
__declspec(dllimport) void*       CreateJobObjectW(void* lpJobAttr, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenJobObjectW(uint32_t dwAcc, int32_t bInh, const wchar_t* lpName) noexcept;
__declspec(dllimport) int32_t     AssignProcessToJobObject(void* hJob, void* hProcess) noexcept;
__declspec(dllimport) int32_t     SetInformationJobObject(void* hJob, uint32_t infoClass, const void* lpInfo, uint32_t cbLen) noexcept;
__declspec(dllimport) int32_t     QueryInformationJobObject(void* hJob, uint32_t infoClass, void* lpInfo, uint32_t cbLen, uint32_t* lpRet) noexcept;
__declspec(dllimport) int32_t     TerminateJobObject(void* hJob, uint32_t uExitCode) noexcept;
__declspec(dllimport) uint32_t    QueueUserAPC(void (*pfnAPC)(uint64_t), void* hThread, uint64_t dwData) noexcept;
__declspec(dllimport) int32_t     TestAlertMica() noexcept;
__declspec(dllimport) int32_t     QueryJobApcTelemetryMica(micant::abi::MicaJobApcTelemetry* outTel) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = reinterpret_cast<volatile uint8_t*>(dst);
    const uint8_t* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static void* g_hOut = nullptr;
static int64_t g_qpf = 10000000;

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool StrContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

static void OutStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    uint32_t w = 0;
    WriteFile(g_hOut, s, static_cast<uint32_t>(StrLen(s)), &w, nullptr);
}

static void OutDec(uint64_t v) noexcept {
    char buf[32];
    int p = 0;
    if (v == 0) buf[p++] = '0';
    else {
        char rev[32];
        int r = 0;
        while (v > 0) { rev[r++] = static_cast<char>('0' + (v % 10)); v /= 10; }
        while (r > 0) buf[p++] = rev[--r];
    }
    buf[p] = '\0';
    OutStr(buf);
}

static void OutHex(uint64_t v) noexcept {
    const char* hex = "0123456789ABCDEF";
    char buf[20];
    buf[0] = '0'; buf[1] = 'x';
    int p = 2;
    bool started = false;
    for (int sh = 60; sh >= 0; sh -= 4) {
        uint8_t nib = static_cast<uint8_t>((v >> sh) & 0xFu);
        if (nib != 0 || started || sh == 0) {
            buf[p++] = hex[nib];
            started = true;
        }
    }
    buf[p] = '\0';
    OutStr(buf);
}

static uint64_t QueryNowMs() noexcept {
    int64_t c = 0;
    QueryPerformanceCounter(&c);
    if (g_qpf <= 0) return 0;
    return static_cast<uint64_t>((c * 1000LL) / g_qpf);
}

// --- BSP APC Test State ---
static volatile uint32_t g_bspApcCount = 0;
static volatile uint64_t g_bspApcOrder = 0;

static void BspApcCallback(uint64_t data) noexcept {
    g_bspApcOrder = (g_bspApcOrder << 4) | (data & 0xFULL);
    g_bspApcCount = g_bspApcCount + 1u;
}

// --- Physical AP Core 2 APC Test State ---
static volatile uint32_t g_apReady      = 0;
static volatile uint32_t g_apApcCount   = 0;
static volatile uint64_t g_apApcOrder   = 0;
static volatile uint32_t g_apApcCoreId  = 0xFFFFFFFFu;
static volatile uint32_t g_apSleepRet   = 0;

static void ApApcCallback(uint64_t data) noexcept {
    uint32_t cpu = GetCurrentProcessorNumber();
    __atomic_store_n(&g_apApcCoreId, cpu, __ATOMIC_RELEASE);
    uint64_t prev = __atomic_load_n(&g_apApcOrder, __ATOMIC_RELAXED);
    __atomic_store_n(&g_apApcOrder, (prev << 8) | (data & 0xFFULL), __ATOMIC_RELEASE);
    __atomic_fetch_add(&g_apApcCount, 1u, __ATOMIC_ACQ_REL);
}

static uint32_t ApAlertableWorkerThread(void* /*param*/) noexcept {
    __atomic_store_n(&g_apReady, 1u, __ATOMIC_RELEASE);
    uint32_t ret = SleepEx(5000u, 1);
    __atomic_store_n(&g_apSleepRet, ret, __ATOMIC_RELEASE);
    return ret;
}

static constexpr const wchar_t* SELF_EXE_PATH = L"\\Windows\\System32\\win32_job_apc_test.exe";

// ============================================================================
// Child Sub-Modes
// ============================================================================

static void RunChildGrandchild() noexcept {
    void* hReady = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M41JobReady");
    if (hReady) {
        WaitForSingleObject(hReady, 3000u);
        CloseHandle(hReady);
    }
    void* hHold = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M41GrandHold");

    // 1. Spawn grandchild (inherits Job automatically -> ActiveProcesses reaches limit 2!)
    wchar_t cmdGrand[] = L"win32_job_apc_test.exe --child-exit-ok";
    ProcessInformation piGrand{};
    int32_t okGrand = CreateProcessW(SELF_EXE_PATH, cmdGrand, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &piGrand);
    if (!okGrand) {
        if (hHold) CloseHandle(hHold);
        ExitProcess(11u);
    }

    // 2. Attempt spawning 3rd active process -> MUST BE DENIED by ACTIVE_PROCESS_LIMIT (2)!
    wchar_t cmdThird[] = L"win32_job_apc_test.exe --child-exit-ok";
    ProcessInformation piThird{};
    int32_t okThird = CreateProcessW(SELF_EXE_PATH, cmdThird, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &piThird);
    uint32_t errThird = GetLastError();

    // Release grandchild so it exits cleanly
    if (hHold) {
        SetEvent(hHold);
        CloseHandle(hHold);
    }
    WaitForSingleObject(piGrand.hProcess, 3000u);

    if (okThird != 0) {
        WaitForSingleObject(piThird.hProcess, 3000u);
        ExitProcess(12u); // Should have been denied!
    }
    if (errThird != ERROR_NOT_ENOUGH_QUOTA) {
        ExitProcess(13u);
    }
    ExitProcess(0u);
}

static void RunChildExitOk() noexcept {
    void* hHold = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M41GrandHold");
    if (hHold) {
        WaitForSingleObject(hHold, 3000u);
        CloseHandle(hHold);
    }
    ExitProcess(0u);
}

static void RunChildMemQuota() noexcept {
    void* hGo = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M41MemGo");
    if (hGo) {
        WaitForSingleObject(hGo, 3000u);
        CloseHandle(hGo);
    }
    // 64 KiB within 128 KiB ProcessMemoryLimit -> MUST SUCCEED
    void* p1 = VirtualAlloc(nullptr, 65536u, MEM_COMMIT_VAL | MEM_RESERVE_VAL, PAGE_READWRITE_VAL);
    if (!p1) ExitProcess(21u);
    reinterpret_cast<volatile uint32_t*>(p1)[0] = 0x41414141u;

    // 256 KiB exceeds 128 KiB ProcessMemoryLimit -> MUST BE DENIED (posts PROCESS_MEMORY_LIMIT to IOCP)
    void* p2 = VirtualAlloc(nullptr, 262144u, MEM_COMMIT_VAL | MEM_RESERVE_VAL, PAGE_READWRITE_VAL);
    if (p2 != nullptr) {
        VirtualFree(p2, 0, MEM_RELEASE_VAL);
        VirtualFree(p1, 0, MEM_RELEASE_VAL);
        ExitProcess(22u);
    }

    // Free 64 KiB -> credits Job quota back; subsequent 96 KiB MUST SUCCEED!
    VirtualFree(p1, 0, MEM_RELEASE_VAL);
    void* p3 = VirtualAlloc(nullptr, 98304u, MEM_COMMIT_VAL | MEM_RESERVE_VAL, PAGE_READWRITE_VAL);
    if (!p3) ExitProcess(23u);
    reinterpret_cast<volatile uint32_t*>(p3)[0] = 0x52525252u;
    VirtualFree(p3, 0, MEM_RELEASE_VAL);
    ExitProcess(0u);
}

static void RunChildSleepForever() noexcept {
    void* hAlive = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M41WorkerAlive");
    if (hAlive) {
        SetEvent(hAlive);
        CloseHandle(hAlive);
    }
    while (true) {
        Sleep(200u);
    }
}

static void RunChildCrash() noexcept {
    void* hGo = OpenEventW(micant::abi::MICA_EVENT_ALL_ACCESS, 0, L"Global\\M41CrashGo");
    if (hGo) {
        WaitForSingleObject(hGo, 3000u);
        CloseHandle(hGo);
    }
    // Deliberate unmapped write -> Ring-3 #PF STATUS_ACCESS_VIOLATION -> JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS!
    *reinterpret_cast<volatile uint32_t*>(0x0000000012340000ULL) = 0xDEADBEEFu;
    ExitProcess(0u);
}

} // namespace

extern "C" void WinMainEntry() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    QueryPerformanceFrequency(&g_qpf);

    const char* cmd = GetCommandLineA();
    if (StrContains(cmd, "--child-grandchild"))    RunChildGrandchild();
    if (StrContains(cmd, "--child-exit-ok"))       RunChildExitOk();
    if (StrContains(cmd, "--child-mem-quota"))     RunChildMemQuota();
    if (StrContains(cmd, "--child-sleep-forever")) RunChildSleepForever();
    if (StrContains(cmd, "--child-crash"))         RunChildCrash();

    OutStr("\r\n====================================================================\r\n");
    OutStr("  MicaNT Authentic NT Job Objects (PsJob) & User-Mode APC (KeApc)\r\n");
    OutStr("  0-Syscall Dynamic Win32 Test Suite (Milestone 41)\r\n");
    OutStr("====================================================================\r\n");

    uint32_t passed = 0;

    // ------------------------------------------------------------------------
    // TEST 1: Job Object Accounting, ACTIVE_PROCESS Quota, Inheritance & IOCP
    // ------------------------------------------------------------------------
    {
        void* hIocp = CreateIoCompletionPort(reinterpret_cast<void*>(-1), nullptr, 0, 0);
        void* hJob  = CreateJobObjectW(nullptr, L"MicaM41QuotaJob");
        void* hReady = CreateEventW(nullptr, 1, 0, L"Global\\M41JobReady");
        void* hHold  = CreateEventW(nullptr, 1, 0, L"Global\\M41GrandHold");

        micant::abi::MicaJobAssociateCompletionPort assoc{0x4101ULL, reinterpret_cast<uint64_t>(hIocp)};
        int32_t okAssoc = SetInformationJobObject(hJob, micant::abi::MICA_JobObjectAssociateCompletionPortInformation, &assoc, sizeof(assoc));

        micant::abi::MicaJobBasicLimitInfo lim{};
        lim.limitFlags         = micant::abi::MICA_JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        lim.activeProcessLimit = 2u;
        int32_t okLim = SetInformationJobObject(hJob, micant::abi::MICA_JobObjectBasicLimitInformation, &lim, sizeof(lim));

        wchar_t childCmd[] = L"win32_job_apc_test.exe --child-grandchild";
        ProcessInformation pi1{};
        int32_t okSpawn = CreateProcessW(SELF_EXE_PATH, childCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi1);
        int32_t okAssign = okSpawn ? AssignProcessToJobObject(hJob, pi1.hProcess) : 0;
        if (hReady) SetEvent(hReady);

        uint32_t waitSt = okSpawn ? WaitForSingleObject(pi1.hProcess, 5000u) : 0xFFFFFFFFu;
        uint32_t childExit = 999u;
        if (okSpawn) GetExitCodeProcess(pi1.hProcess, &childExit);

        micant::abi::MicaJobBasicAccountingInfo acct{};
        uint32_t retLen = 0;
        int32_t okAcct = QueryInformationJobObject(hJob, micant::abi::MICA_JobObjectBasicAccountingInformation, &acct, sizeof(acct), &retLen);

        uint32_t msgNew = 0, msgExit = 0, msgLimit = 0, msgZero = 0;
        for (int i = 0; i < 16; ++i) {
            uint32_t msgId = 0;
            uint64_t key = 0;
            micant::abi::MicaOverlapped* ov = nullptr;
            if (!GetQueuedCompletionStatus(hIocp, &msgId, &key, &ov, 0u)) break;
            if (key != 0x4101ULL) continue;
            if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_NEW_PROCESS)          ++msgNew;
            else if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_EXIT_PROCESS)    ++msgExit;
            else if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT) ++msgLimit;
            else if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)  ++msgZero;
        }

        CloseHandle(hJob);
        CloseHandle(hIocp);
        CloseHandle(hReady);
        CloseHandle(hHold);

        bool t1 = (hIocp && hJob && okAssoc && okLim && okSpawn && okAssign &&
                   waitSt == WAIT_OBJECT_0 && childExit == 0u && okAcct &&
                   acct.totalProcesses == 2u && acct.activeProcesses == 0u &&
                   msgNew >= 2u && msgExit >= 2u && msgLimit >= 1u && msgZero >= 1u);
        OutStr("[Test 1] Job Object ActiveProcess=2 + Inheritance + IOCP: Total=");
        OutDec(acct.totalProcesses);
        OutStr(" Active="); OutDec(acct.activeProcesses);
        OutStr(" ChildExit="); OutDec(childExit);
        OutStr(" IOCP(New="); OutDec(msgNew);
        OutStr(",Lim="); OutDec(msgLimit);
        OutStr(",Exit="); OutDec(msgExit);
        OutStr(",Zero="); OutDec(msgZero);
        OutStr(t1 ? ") -> PASS\r\n" : ") -> FAIL\r\n");
        if (t1) ++passed;
    }

    // ------------------------------------------------------------------------
    // TEST 2: ProcessMemoryLimit=128KiB + ABNORMAL_EXIT + KILL_ON_JOB_CLOSE
    // ------------------------------------------------------------------------
    {
        void* hIocp  = CreateIoCompletionPort(reinterpret_cast<void*>(-1), nullptr, 0, 0);
        void* hJob   = CreateJobObjectW(nullptr, L"MicaM41MemKillJob");
        void* hMemGo = CreateEventW(nullptr, 1, 0, L"Global\\M41MemGo");
        void* hCrGo  = CreateEventW(nullptr, 1, 0, L"Global\\M41CrashGo");
        void* hAlive = CreateEventW(nullptr, 1, 0, L"Global\\M41WorkerAlive");

        micant::abi::MicaJobAssociateCompletionPort assoc{0x4102ULL, reinterpret_cast<uint64_t>(hIocp)};
        SetInformationJobObject(hJob, micant::abi::MICA_JobObjectAssociateCompletionPortInformation, &assoc, sizeof(assoc));

        micant::abi::MicaJobExtendedLimitInfo elim{};
        elim.basicLimitInfo.limitFlags = micant::abi::MICA_JOB_OBJECT_LIMIT_PROCESS_MEMORY |
                                         micant::abi::MICA_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        elim.processMemoryLimit = 131072ULL; // 128 KiB
        int32_t okLim = SetInformationJobObject(hJob, micant::abi::MICA_JobObjectExtendedLimitInformation, &elim, sizeof(elim));

        // 2a. Memory quota child
        wchar_t memCmd[] = L"win32_job_apc_test.exe --child-mem-quota";
        ProcessInformation piMem{};
        int32_t okMem = CreateProcessW(SELF_EXE_PATH, memCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &piMem);
        if (okMem) AssignProcessToJobObject(hJob, piMem.hProcess);
        SetEvent(hMemGo);
        uint32_t memExit = 999u;
        if (okMem) {
            WaitForSingleObject(piMem.hProcess, 4000u);
            GetExitCodeProcess(piMem.hProcess, &memExit);
        }

        // 2b. Crash-exit child -> ABNORMAL_EXIT_PROCESS
        wchar_t crCmd[] = L"win32_job_apc_test.exe --child-crash";
        ProcessInformation piCr{};
        int32_t okCr = CreateProcessW(SELF_EXE_PATH, crCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &piCr);
        if (okCr) AssignProcessToJobObject(hJob, piCr.hProcess);
        SetEvent(hCrGo);
        uint32_t crExit = 0u;
        if (okCr) {
            WaitForSingleObject(piCr.hProcess, 4000u);
            GetExitCodeProcess(piCr.hProcess, &crExit);
        }

        // 2c. Long-running worker killed automatically by KILL_ON_JOB_CLOSE on final CloseHandle(hJob)!
        wchar_t wrkCmd[] = L"win32_job_apc_test.exe --child-sleep-forever";
        ProcessInformation piWrk{};
        int32_t okWrk = CreateProcessW(SELF_EXE_PATH, wrkCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &piWrk);
        if (okWrk) AssignProcessToJobObject(hJob, piWrk.hProcess);
        uint32_t aliveSt = WaitForSingleObject(hAlive, 3000u);

        micant::abi::MicaJobProcessIdList pidList{};
        uint32_t retLen = 0;
        int32_t okList = QueryInformationJobObject(hJob, micant::abi::MICA_JobObjectBasicProcessIdList, &pidList, sizeof(pidList), &retLen);

        // Close the final Job handle -> MUST IMMEDIATELY kill piWrk!
        CloseHandle(hJob);
        uint32_t wrkWait = okWrk ? WaitForSingleObject(piWrk.hProcess, 1000u) : 0xFFFFFFFFu;
        uint32_t wrkExit = STILL_ACTIVE_VAL;
        if (okWrk) GetExitCodeProcess(piWrk.hProcess, &wrkExit);

        // Verify Job Object is completely destroyed after KILL_ON_JOB_CLOSE
        void* hReopen = OpenJobObjectW(micant::abi::MICA_JOB_OBJECT_QUERY, 0, L"MicaM41MemKillJob");
        bool destroyed = (hReopen == nullptr);
        if (hReopen) CloseHandle(hReopen);

        uint32_t msgMemLim = 0, msgAbn = 0, msgZero = 0;
        for (int i = 0; i < 24; ++i) {
            uint32_t msgId = 0;
            uint64_t key = 0;
            micant::abi::MicaOverlapped* ov = nullptr;
            if (!GetQueuedCompletionStatus(hIocp, &msgId, &key, &ov, 0u)) break;
            if (key != 0x4102ULL) continue;
            if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT)  ++msgMemLim;
            else if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS) ++msgAbn;
            else if (msgId == micant::abi::MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO)   ++msgZero;
        }

        CloseHandle(hIocp);
        CloseHandle(hMemGo);
        CloseHandle(hCrGo);
        CloseHandle(hAlive);

        bool t2 = (okLim && okMem && memExit == 0u && okCr && crExit == 0xC0000005u &&
                   okWrk && aliveSt == WAIT_OBJECT_0 && okList &&
                   pidList.numberOfProcessIdsInList == 1u && pidList.processIdList[0] == piWrk.dwProcessId &&
                   wrkWait == WAIT_OBJECT_0 && wrkExit != STILL_ACTIVE_VAL && destroyed &&
                   msgMemLim >= 1u && msgAbn >= 1u && msgZero >= 1u);
        OutStr("[Test 2] Job MemQuota=128KiB + CrashAbn + KILL_ON_JOB_CLOSE: MemExit=");
        OutDec(memExit);
        OutStr(" CrExit="); OutHex(crExit);
        OutStr(" WrkKilled="); OutDec(wrkWait == WAIT_OBJECT_0 ? 1u : 0u);
        OutStr(" IOCP(MemLim="); OutDec(msgMemLim);
        OutStr(",Abn="); OutDec(msgAbn);
        OutStr(",Zero="); OutDec(msgZero);
        OutStr(t2 ? ") -> PASS\r\n" : ") -> FAIL\r\n");
        if (t2) ++passed;
    }

    // ------------------------------------------------------------------------
    // TEST 3: BSP FIFO User-Mode APCs (QueueUserAPC + SleepEx + TestAlert + WaitEx)
    // ------------------------------------------------------------------------
    {
        g_bspApcCount = 0;
        g_bspApcOrder = 0;
        void* hUnsig = CreateEventW(nullptr, 1, 0, nullptr);

        QueueUserAPC(BspApcCallback, GetCurrentThread(), 1u);
        QueueUserAPC(BspApcCallback, GetCurrentThread(), 2u);
        QueueUserAPC(BspApcCallback, GetCurrentThread(), 3u);

        // Non-alertable wait MUST NOT deliver queued user-mode APCs!
        uint32_t nonAlertSt = WaitForSingleObject(hUnsig, 15u);
        uint32_t cntAfterNonAlert = g_bspApcCount;

        // Alertable SleepEx(500, TRUE) MUST immediately drain all 3 APCs in FIFO order & return 192!
        uint64_t t0 = QueryNowMs();
        uint32_t sleepExRet = SleepEx(500u, 1);
        uint64_t sleepExMs  = QueryNowMs() - t0;
        uint32_t cntAfterSleepEx = g_bspApcCount;
        uint64_t ordAfterSleepEx = g_bspApcOrder;

        // NtTestAlert drains newly queued APCs (4, 5)
        QueueUserAPC(BspApcCallback, GetCurrentThread(), 4u);
        QueueUserAPC(BspApcCallback, GetCurrentThread(), 5u);
        int32_t alerted = TestAlertMica();
        uint32_t cntAfterAlert = g_bspApcCount;

        // Alertable WaitForSingleObjectEx wakes immediately on queued APC (6)
        QueueUserAPC(BspApcCallback, GetCurrentThread(), 6u);
        uint32_t waitExRet = WaitForSingleObjectEx(hUnsig, 500u, 1);

        // Non-alertable HPET Sleep(25) accurately waits >= 15 ms
        uint64_t s0 = QueryNowMs();
        Sleep(25u);
        uint64_t sMs = QueryNowMs() - s0;

        CloseHandle(hUnsig);

        bool t3 = (nonAlertSt == WAIT_TIMEOUT_VAL && cntAfterNonAlert == 0u &&
                   sleepExRet == WAIT_IO_COMPLETION_VAL && sleepExMs < 200u &&
                   cntAfterSleepEx == 3u && ordAfterSleepEx == 0x123ULL &&
                   alerted == 1 && cntAfterAlert == 5u &&
                   waitExRet == WAIT_IO_COMPLETION_VAL &&
                   g_bspApcCount == 6u && g_bspApcOrder == 0x123456ULL &&
                   sMs >= 15u);
        OutStr("[Test 3] BSP FIFO User APCs (KiUserApcDispatcher + SleepEx/WaitEx/TestAlert): Order=");
        OutHex(g_bspApcOrder);
        OutStr(" Count="); OutDec(g_bspApcCount);
        OutStr(" SleepExMs="); OutDec(sleepExMs);
        OutStr(" HpetSleep25Ms="); OutDec(sMs);
        OutStr(t3 ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (t3) ++passed;
    }

    // ------------------------------------------------------------------------
    // TEST 4: Cross-Core Physical AP Core 2 Alertable SleepEx + QueueUserAPC!
    // ------------------------------------------------------------------------
    {
        __atomic_store_n(&g_apReady, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_apApcCount, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_apApcOrder, 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_apApcCoreId, 0xFFFFFFFFu, __ATOMIC_RELEASE);
        __atomic_store_n(&g_apSleepRet, 0u, __ATOMIC_RELEASE);

        uint32_t apTid = 0;
        void* hAp = CreateThread(nullptr, 0, ApAlertableWorkerThread, nullptr, micant::abi::MICA_CREATE_SUSPENDED, &apTid);
        uint64_t prevMask = hAp ? SetThreadAffinityMask(hAp, 1ULL << 2) : 0ULL;
        if (hAp) ResumeThread(hAp);

        // Wait until AP Core 2 enters Ring 3 and settles inside SleepEx(5000, TRUE)
        uint64_t spinStart = QueryNowMs();
        while (__atomic_load_n(&g_apReady, __ATOMIC_ACQUIRE) == 0u && (QueryNowMs() - spinStart) < 2000u) {
            Sleep(1u);
        }
        Sleep(20u);

        uint64_t q0 = QueryNowMs();
        uint32_t q1 = hAp ? QueueUserAPC(ApApcCallback, hAp, 0xA1u) : 0u;
        uint32_t q2 = hAp ? QueueUserAPC(ApApcCallback, hAp, 0xA2u) : 0u;

        uint32_t joinSt = hAp ? WaitForSingleObject(hAp, 3000u) : 0xFFFFFFFFu;
        uint64_t wakeMs = QueryNowMs() - q0;
        uint32_t apExit = 0;
        if (hAp) {
            GetExitCodeThread(hAp, &apExit);
            CloseHandle(hAp);
        }

        uint32_t apCnt   = __atomic_load_n(&g_apApcCount, __ATOMIC_ACQUIRE);
        uint64_t apOrd   = __atomic_load_n(&g_apApcOrder, __ATOMIC_ACQUIRE);
        uint32_t apCore  = __atomic_load_n(&g_apApcCoreId, __ATOMIC_ACQUIRE);
        uint32_t apSRet  = __atomic_load_n(&g_apSleepRet, __ATOMIC_ACQUIRE);

        bool t4 = (hAp != nullptr && prevMask != 0ULL && q1 == 1u && q2 == 1u &&
                   joinSt == WAIT_OBJECT_0 && apExit == WAIT_IO_COMPLETION_VAL &&
                   apSRet == WAIT_IO_COMPLETION_VAL && apCnt == 2u &&
                   apOrd == 0xA1A2ULL && apCore == 2u && wakeMs < 500u);
        OutStr("[Test 4] Physical AP Core 2 Alertable SleepEx + QueueUserAPC: Core=");
        OutDec(apCore);
        OutStr(" Count="); OutDec(apCnt);
        OutStr(" Order="); OutHex(apOrd);
        OutStr(" WakeMs="); OutDec(wakeMs);
        OutStr(" Ret="); OutDec(apSRet);
        OutStr(t4 ? " -> PASS\r\n" : " -> FAIL\r\n");
        if (t4) ++passed;
    }

    // ------------------------------------------------------------------------
    // TEST 5: Zero-Leak PsJob & KeApc Executive Telemetry Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaJobApcTelemetry tel{};
        int32_t okTel = QueryJobApcTelemetryMica(&tel);
        bool t5 = (okTel != 0 &&
                   tel.activeJobs == 0u && tel.activeJobHandles == 0u && tel.pendingApcsCount == 0u &&
                   tel.totalJobsCreated >= 2u && tel.totalJobsDestroyed == tel.totalJobsCreated &&
                   tel.totalJobAssignments >= 4u && tel.totalJobInherited >= 1u &&
                   tel.totalKillOnCloseTriggered >= 1u && tel.totalQuotaDenials >= 2u &&
                   tel.totalJobIocpMessages >= 6u &&
                   tel.totalApcsQueued >= 8u && tel.totalApcsDelivered == tel.totalApcsQueued &&
                   tel.apApcsDelivered >= 2u);
        OutStr("[Test 5] Zero-Leak PsJob/KeApc Audit: ActiveJobs=");
        OutDec(tel.activeJobs);
        OutStr(" Handles="); OutDec(tel.activeJobHandles);
        OutStr(" Destroyed="); OutDec(tel.totalJobsDestroyed);
        OutStr("/"); OutDec(tel.totalJobsCreated);
        OutStr(" KillOnClose="); OutDec(tel.totalKillOnCloseTriggered);
        OutStr(" QuotaDenials="); OutDec(tel.totalQuotaDenials);
        OutStr(" IocpMsgs="); OutDec(tel.totalJobIocpMessages);
        OutStr(" APCs="); OutDec(tel.totalApcsDelivered);
        OutStr("/"); OutDec(tel.totalApcsQueued);
        OutStr(" (AP="); OutDec(tel.apApcsDelivered);
        OutStr(t5 ? ") -> PASS\r\n" : ") -> FAIL\r\n");
        if (t5) ++passed;
    }

    OutStr("====================================================================\r\n");
    if (passed == 5u) {
        OutStr("  ALL 5 JOB OBJECT & USER-MODE APC TESTS PASSED (5/5)!\r\n");
        OutStr("====================================================================\r\n");
        ExitProcess(0u);
    } else {
        OutStr("  JOB OBJECT / APC TEST FAILURES: ");
        OutDec(passed);
        OutStr("/5 passed\r\n");
        OutStr("====================================================================\r\n");
        ExitProcess(1u);
    }
}
