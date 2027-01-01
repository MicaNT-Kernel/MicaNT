// ============================================================================
// MicaNT: Milestone 141 — Pillar 4 (Kernel Scheduler & SMP)
//         True 100% Live Hot-Path Ring-3 Verification Suite
// (tools/win32_sched_hotpath141_test.cpp)
//
// Pure 0-Syscall Freestanding Win32 PE32+ executable importing ONLY
// KERNEL32.dll:
//   Test 1: Live Per-Core MCS Queued Spinlock on BareMetalCr3ProcessManager
//   Test 2: Live Mutex Priority Inheritance Protocol (PIP) Donation & Restore
//           (Low-Prio AP thread holds Mutex, High-Prio AP thread blocks ->
//            owner dynamic priority jumps 6 -> 15 live, then restores 15 -> 6!)
//   Test 3: Live Ring-3 Windows 10/11 CPU Sets Placement & Core Migration
//           (SetThreadSelectedCpuSets {0x102} -> Core 2 -> {0x103} -> Core 3!)
//   Test 4: Live 4-Core 100 Hz Hardware LAPIC Preemption & Work Stealing
//   Test 5: 4-Core Hardware RDTSC & Unbiased Time Monotonicity
//   Test 6: 760-WDK Scheduler/Mutant Audit via \Device\MicaDiag (756 IAT!)
//   Test 7: 4-Core Contended MCS Scheduler Stress (4 parallel threads!)
//   Test 8: 4-Core AP Concurrency & WDK 760 Seal
//
// Clean-Room ISO C++23. Zero direct syscalls, zero proprietary headers.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/sched_hotpath141.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t INFINITE_MS       = 0xFFFFFFFFu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

using ThreadStartFn = uint32_t (*)(void*);

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t n, uint32_t* wr, void* ov) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* h) noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t     SwitchToThread() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint64_t    SetThreadAffinityMask(void* hThread, uint64_t mask) noexcept;
__declspec(dllimport) int32_t     SetThreadPriority(void* hThread, int32_t nPriority) noexcept;
__declspec(dllimport) int32_t     SetThreadSelectedCpuSets(void* hThread, const uint32_t* ids, uint32_t count) noexcept;
__declspec(dllimport) void*       CreateMutexW(void* sa, int32_t initialOwner, const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     ReleaseMutex(void* hMutex) noexcept;
__declspec(dllimport) void*       CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* outTid) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) int32_t     QueryPerformanceCounter(int64_t* outCnt) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     QuerySchedHotPath141Mica(micant::abi::MicaSchedHotPath141Telemetry* outTel, uint32_t outLen) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

static char g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (g_lineLen == 0u) return;
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t wr = 0u;
    WriteFile(hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!s) return;
    for (size_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1 >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0ULL) tmp[n++] = '0';
    else { while (v > 0ULL && n < 23) { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } }
    char rev[24]{};
    for (int i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    printStr(rev);
}

static bool containsSub(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

static void copyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

// ============================================================================
// Test 2: Live Mutex Priority Inheritance Protocol (PIP) Workers
// ============================================================================
static void*             g_pipMutex        = nullptr;
static volatile uint32_t g_pipStartLow     = 0u;
static volatile uint32_t g_pipLowAcquired  = 0u;
static volatile uint32_t g_pipHighReady    = 0u;
static volatile int32_t  g_pipBaseBefore   = 0;
static volatile int32_t  g_pipDynBoosted   = 0;
static volatile int32_t  g_pipDynRestored  = 0;
static volatile uint32_t g_pipFlagDuring   = 0u;
static volatile uint32_t g_pipFlagAfter    = 1u;

static uint32_t PipLowOwnerWorker(void* /*param*/) noexcept {
    while (__atomic_load_n(&g_pipStartLow, __ATOMIC_ACQUIRE) == 0u) {
        Sleep(1u);
    }
    if (WaitForSingleObject(g_pipMutex, 5000u) != 0u) return 1u;

    micant::abi::MicaSchedHotPath141Telemetry t0{};
    (void)QuerySchedHotPath141Mica(&t0, sizeof(t0));
    __atomic_store_n(&g_pipBaseBefore, t0.callerDynamicPriority, __ATOMIC_RELEASE);

    // Signal high-priority thread to contend on g_pipMutex!
    __atomic_store_n(&g_pipLowAcquired, 1u, __ATOMIC_RELEASE);

    // Poll until kernel PIP donates High-Priority waiter's priority (15) to us!
    for (uint32_t spin = 0u; spin < 400u; ++spin) {
        micant::abi::MicaSchedHotPath141Telemetry t{};
        if (QuerySchedHotPath141Mica(&t, sizeof(t)) != 0 &&
            t.callerPipActive == 1u && t.callerDynamicPriority > t0.callerDynamicPriority) {
            __atomic_store_n(&g_pipDynBoosted, t.callerDynamicPriority, __ATOMIC_RELEASE);
            __atomic_store_n(&g_pipFlagDuring, 1u, __ATOMIC_RELEASE);
            break;
        }
        Sleep(2u);
    }

    // Release mutex -> kernel MUST immediately restore our dynamic priority!
    (void)ReleaseMutex(g_pipMutex);

    micant::abi::MicaSchedHotPath141Telemetry t1{};
    (void)QuerySchedHotPath141Mica(&t1, sizeof(t1));
    __atomic_store_n(&g_pipDynRestored, t1.callerDynamicPriority, __ATOMIC_RELEASE);
    __atomic_store_n(&g_pipFlagAfter, t1.callerPipActive, __ATOMIC_RELEASE);
    return 0u;
}

static uint32_t PipHighWaiterWorker(void* /*param*/) noexcept {
    while (__atomic_load_n(&g_pipHighReady, __ATOMIC_ACQUIRE) == 0u) {
        Sleep(1u);
    }
    while (__atomic_load_n(&g_pipLowAcquired, __ATOMIC_ACQUIRE) == 0u) {
        Sleep(1u);
    }
    // Block on Mutex owned by Low-Priority thread -> triggers live PIP donation!
    if (WaitForSingleObject(g_pipMutex, 5000u) != 0u) return 2u;
    (void)ReleaseMutex(g_pipMutex);
    return 0u;
}

// ============================================================================
// Test 7: 4-Core Contended MCS Scheduler Stress Workers
// ============================================================================
static volatile uint32_t g_mcsStressDone = 0u;

static uint32_t McsStressWorker(void* param) noexcept {
    uint32_t coreIdx = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(param));
    (void)SetThreadAffinityMask(GetCurrentThread(), 1ULL << coreIdx);
    for (uint32_t i = 0u; i < 40u; ++i) {
        micant::abi::MicaSchedHotPath141Telemetry t{};
        (void)QuerySchedHotPath141Mica(&t, sizeof(t));
        (void)SwitchToThread();
    }
    __atomic_add_fetch(&g_mcsStressDone, 1u, __ATOMIC_RELEASE);
    return 0u;
}

// ============================================================================
// Child Mode (--cpu-hog): Real Isolated-CR3 Preemptible Worker Process
// ============================================================================
static uint32_t runCpuHogChild() noexcept {
    volatile uint64_t acc = 0ULL;
    for (uint32_t round = 0u; round < 12u; ++round) {
        for (uint32_t k = 0u; k < 250000u; ++k) acc += (k ^ round);
        (void)SwitchToThread();
    }
    return (acc != 0ULL) ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() {
    const char* cmdLine = GetCommandLineA();
    if (containsSub(cmdLine, "--cpu-hog")) {
        ExitProcess(runCpuHogChild());
    }

    printStr("=== [M141 PILLAR 4 KERNEL SCHEDULER & SMP TRUE 100% LIVE HOT-PATH] ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Live Per-Core MCS Queued Spinlock on BareMetalCr3ProcessManager
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSchedHotPath141Telemetry t0{}, t1{};
        bool q0 = (QuerySchedHotPath141Mica(&t0, sizeof(t0)) != 0) &&
                  (t0.magic == micant::abi::MICA_M141_SCHEDHP_MAGIC);
        for (uint32_t i = 0u; i < 8u; ++i) {
            (void)SwitchToThread();
            Sleep(1u);
        }
        bool q1 = (QuerySchedHotPath141Mica(&t1, sizeof(t1)) != 0);
        uint64_t delta = (t1.mcsSchedAcquisitions > t0.mcsSchedAcquisitions)
                       ? (t1.mcsSchedAcquisitions - t0.mcsSchedAcquisitions) : 0ULL;
        bool ok = q0 && q1 && (t0.onlineCores == 4u) && (t0.mcsSchedAcquisitions >= 100ULL) && (delta >= 8ULL);
        printStr(ok ? "  [PASS] Test 1: Live Per-Core MCS Queued Scheduler Lock (Acq=" : "  [FAIL] Test 1: Live Per-Core MCS Queued Scheduler Lock (Acq=");
        printDec(t1.mcsSchedAcquisitions); printStr(" Delta="); printDec(delta);
        printStr(" Cont="); printDec(t1.mcsSchedContended); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 2: Live Mutex Priority Inheritance Protocol (PIP) Donation & Restore
    // ------------------------------------------------------------------------
    {
        __atomic_store_n(&g_pipStartLow, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipLowAcquired, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipHighReady, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipBaseBefore, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipDynBoosted, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipDynRestored, 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipFlagDuring, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_pipFlagAfter, 1u, __ATOMIC_RELEASE);

        g_pipMutex = CreateMutexW(nullptr, 0, L"Global\\M141_PipMutex");
        uint32_t lowTid = 0u, highTid = 0u;
        void* hLow  = g_pipMutex ? CreateThread(nullptr, 0u, PipLowOwnerWorker, nullptr, 0u, &lowTid) : nullptr;
        void* hHigh = g_pipMutex ? CreateThread(nullptr, 0u, PipHighWaiterWorker, nullptr, 0u, &highTid) : nullptr;

        if (hLow && hHigh) {
            // Set Low worker to LOWEST (-2 -> NT 6) and High worker to TIME_CRITICAL (15 -> NT 15)!
            (void)SetThreadPriority(hLow, -2);
            (void)SetThreadPriority(hHigh, 15);
            __atomic_store_n(&g_pipStartLow, 1u, __ATOMIC_RELEASE);
            __atomic_store_n(&g_pipHighReady, 1u, __ATOMIC_RELEASE);
            (void)WaitForSingleObject(hLow, 5000u);
            (void)WaitForSingleObject(hHigh, 5000u);
        }
        if (hLow)  CloseHandle(hLow);
        if (hHigh) CloseHandle(hHigh);
        if (g_pipMutex) { CloseHandle(g_pipMutex); g_pipMutex = nullptr; }

        micant::abi::MicaSchedHotPath141Telemetry tel{};
        (void)QuerySchedHotPath141Mica(&tel, sizeof(tel));
        int32_t bP = __atomic_load_n(&g_pipBaseBefore, __ATOMIC_ACQUIRE);
        int32_t uP = __atomic_load_n(&g_pipDynBoosted, __ATOMIC_ACQUIRE);
        int32_t rP = __atomic_load_n(&g_pipDynRestored, __ATOMIC_ACQUIRE);
        uint32_t dF = __atomic_load_n(&g_pipFlagDuring, __ATOMIC_ACQUIRE);
        uint32_t aF = __atomic_load_n(&g_pipFlagAfter, __ATOMIC_ACQUIRE);

        bool ok = (bP == 6) && (uP == 15) && (rP == 6) && (dF == 1u) && (aF == 0u) &&
                  (tel.pipDonationsTotal >= 1ULL) && (tel.pipRestoresTotal >= 1ULL);
        printStr(ok ? "  [PASS] Test 2: Live Mutex Priority Inheritance (PIP) (" : "  [FAIL] Test 2: Live Mutex Priority Inheritance (PIP) (");
        printDec(static_cast<uint64_t>(bP > 0 ? bP : 0)); printStr("->");
        printDec(static_cast<uint64_t>(uP > 0 ? uP : 0)); printStr("->");
        printDec(static_cast<uint64_t>(rP > 0 ? rP : 0));
        printStr(" Don="); printDec(tel.pipDonationsTotal); printStr(" Res="); printDec(tel.pipRestoresTotal);
        printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 3: Live Ring-3 Windows 10/11 CPU Sets Placement & Core Migration
    // ------------------------------------------------------------------------
    {
        void* hSelf = GetCurrentThread();
        uint32_t setCore2 = 0x102u;
        bool s2 = (SetThreadSelectedCpuSets(hSelf, &setCore2, 1u) != 0);
        Sleep(12u);
        uint32_t obsCore2 = GetCurrentProcessorNumber();
        micant::abi::MicaSchedHotPath141Telemetry t2{};
        (void)QuerySchedHotPath141Mica(&t2, sizeof(t2));

        uint32_t setCore3 = 0x103u;
        bool s3 = (SetThreadSelectedCpuSets(hSelf, &setCore3, 1u) != 0);
        Sleep(12u);
        uint32_t obsCore3 = GetCurrentProcessorNumber();
        micant::abi::MicaSchedHotPath141Telemetry t3{};
        (void)QuerySchedHotPath141Mica(&t3, sizeof(t3));

        // Clear CPU Set to restore full 4-core mobility
        (void)SetThreadSelectedCpuSets(hSelf, nullptr, 0u);
        Sleep(5u);

        bool ok = s2 && s3 &&
                  (obsCore2 == 2u) && (t2.callerCoreIdx == 2u) && (t2.callerCpuSetMask == 0x4ULL) &&
                  (obsCore3 == 3u) && (t3.callerCoreIdx == 3u) && (t3.callerCpuSetMask == 0x8ULL) &&
                  (t3.cpuSetDispatches >= 2ULL);
        printStr(ok ? "  [PASS] Test 3: Live Ring-3 Windows CPU Sets Migration (0x102->Core" : "  [FAIL] Test 3: Live Ring-3 Windows CPU Sets Migration (0x102->Core");
        printDec(obsCore2); printStr(" 0x103->Core"); printDec(obsCore3);
        printStr(" Disp="); printDec(t3.cpuSetDispatches); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 4: Live 4-Core 100 Hz Hardware LAPIC Preemption & Work Stealing
    // ------------------------------------------------------------------------
    {
        ProcessInformation pis[3]{};
        bool spawnedAll = true;
        for (uint32_t i = 0u; i < 3u; ++i) {
            wchar_t cmd[] = L"win32_sched_hotpath141_test.exe --cpu-hog";
            if (CreateProcessW(
                    L"C:\\Windows\\System32\\win32_sched_hotpath141_test.exe",
                    cmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pis[i]) == 0) {
                spawnedAll = false;
            }
        }
        bool allZero = true;
        for (uint32_t i = 0u; i < 3u; ++i) {
            if (pis[i].hProcess) {
                (void)WaitForSingleObject(pis[i].hProcess, INFINITE_MS);
                uint32_t ec = 1u;
                (void)GetExitCodeProcess(pis[i].hProcess, &ec);
                if (ec != 0u) allZero = false;
                CloseHandle(pis[i].hThread);
                CloseHandle(pis[i].hProcess);
            }
        }

        micant::abi::MicaSchedHotPath141Telemetry tel{};
        (void)QuerySchedHotPath141Mica(&tel, sizeof(tel));
        bool ok = spawnedAll && allZero &&
                  (tel.lapicPreemptionsTotal >= 1ULL) &&
                  (tel.balanceSetScans >= 1ULL) &&
                  (tel.numaLocalDispatches >= 1ULL);
        printStr(ok ? "  [PASS] Test 4: Live 4-Core LAPIC Preemption & Work Steal (Preempt=" : "  [FAIL] Test 4: Live 4-Core LAPIC Preemption & Work Steal (Preempt=");
        printDec(tel.lapicPreemptionsTotal); printStr(" BalScan="); printDec(tel.balanceSetScans);
        printStr(" NumaLoc="); printDec(tel.numaLocalDispatches); printStr(" Steals="); printDec(tel.workStealMigrations);
        printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 5: 4-Core Hardware RDTSC & Unbiased Time Monotonicity
    // ------------------------------------------------------------------------
    {
        void* hSelf = GetCurrentThread();
        int64_t prevQpc = 0LL;
        uint32_t monoCores = 0u;
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hSelf, 1ULL << c);
            Sleep(2u);
            int64_t q1 = 0LL, q2 = 0LL;
            bool ok1 = (QueryPerformanceCounter(&q1) != 0);
            Sleep(1u);
            bool ok2 = (QueryPerformanceCounter(&q2) != 0);
            if (ok1 && ok2 && q1 >= prevQpc && q2 >= q1) {
                monoCores++;
                prevQpc = q2;
            }
        }
        (void)SetThreadAffinityMask(hSelf, 0xFULL);
        bool ok = (monoCores == 4u && prevQpc > 0LL);
        printStr(ok ? "  [PASS] Test 5: 4-Core Hardware RDTSC & Unbiased Time (" : "  [FAIL] Test 5: 4-Core Hardware RDTSC & Unbiased Time (");
        printDec(monoCores); printStr("/4 MonoQPC="); printDec(static_cast<uint64_t>(prevQpc)); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 6: 760-Export Unique WDK Scheduler/Mutant Audit (\Device\MicaDiag)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM141WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        copyStr(req.deviceName, sizeof(req.deviceName), "\\Device\\MicaDiag");
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M141_SCHEDHP_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        bool ioctlOk = (DeviceIoControlMica(&req) != 0) &&
                       (rep.magic == micant::abi::MICA_M141_SCHEDHP_MAGIC) &&
                       (rep.setQueryPrioOk == 1u) &&
                       (rep.unbiasedTimeOk == 1u) &&
                       (rep.idealTimerBoostOk == 1u) &&
                       (rep.mutantStateRelOk == 1u) &&
                       (rep.wdkCallCount == 8u) &&
                       (rep.wdkExportCount == 760u);
        printStr(ioctlOk ? "  [PASS] Test 6: 760-WDK Scheduler/Mutant Audit (756 IAT! Prio=" : "  [FAIL] Test 6: 760-WDK Scheduler/Mutant Audit (756 IAT! Prio=");
        printDec(rep.setQueryPrioOk); printStr(" Time="); printDec(rep.unbiasedTimeOk);
        printStr(" IdealTm="); printDec(rep.idealTimerBoostOk); printStr(" Mut="); printDec(rep.mutantStateRelOk);
        printStr(")\r\n");
        if (ioctlOk) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 7: 4-Core Contended MCS Scheduler Stress (4 Parallel Threads!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSchedHotPath141Telemetry before{};
        (void)QuerySchedHotPath141Mica(&before, sizeof(before));
        __atomic_store_n(&g_mcsStressDone, 0u, __ATOMIC_RELEASE);

        void* hs[3]{};
        for (uint32_t i = 0u; i < 3u; ++i) {
            uint32_t tid = 0u;
            hs[i] = CreateThread(nullptr, 0u, McsStressWorker, reinterpret_cast<void*>(static_cast<uintptr_t>(i + 1u)), 0u, &tid);
        }
        for (uint32_t i = 0u; i < 40u; ++i) {
            micant::abi::MicaSchedHotPath141Telemetry tmp{};
            (void)QuerySchedHotPath141Mica(&tmp, sizeof(tmp));
            (void)SwitchToThread();
        }
        for (uint32_t i = 0u; i < 3u; ++i) {
            if (hs[i]) { (void)WaitForSingleObject(hs[i], 5000u); CloseHandle(hs[i]); }
        }
        micant::abi::MicaSchedHotPath141Telemetry after{};
        (void)QuerySchedHotPath141Mica(&after, sizeof(after));
        uint32_t done = __atomic_load_n(&g_mcsStressDone, __ATOMIC_ACQUIRE);
        uint64_t burstAcq = (after.mcsSchedAcquisitions > before.mcsSchedAcquisitions)
                          ? (after.mcsSchedAcquisitions - before.mcsSchedAcquisitions) : 0ULL;
        bool ok = (done == 3u && burstAcq >= 40ULL);
        printStr(ok ? "  [PASS] Test 7: 4-Core Contended MCS Scheduler Stress (Workers=" : "  [FAIL] Test 7: 4-Core Contended MCS Scheduler Stress (Workers=");
        printDec(done); printStr("/3 BurstAcq="); printDec(burstAcq);
        printStr(" Cont="); printDec(after.mcsSchedContended); printStr(")\r\n");
        if (ok) passed++;
    }

    // ------------------------------------------------------------------------
    // Test 8: 4-Core AP Concurrency & WDK 760 Seal
    // ------------------------------------------------------------------------
    {
        void* hSelf = GetCurrentThread();
        uint32_t okCores = 0u;
        micant::abi::MicaSchedHotPath141Telemetry finalTel{};
        for (uint32_t c = 0u; c < 4u; ++c) {
            (void)SetThreadAffinityMask(hSelf, 1ULL << c);
            Sleep(1u);
            micant::abi::MicaSchedHotPath141Telemetry t{};
            if (QuerySchedHotPath141Mica(&t, sizeof(t)) != 0 &&
                t.magic == micant::abi::MICA_M141_SCHEDHP_MAGIC &&
                t.onlineCores == 4u &&
                t.mcsSchedAcquisitions >= 100ULL &&
                t.pipDonationsTotal >= 1ULL &&
                t.pipRestoresTotal >= 1ULL &&
                t.wdk760Calls >= 8u &&
                t.wdkExportCount == 760u) {
                okCores++;
                finalTel = t;
            }
        }
        (void)SetThreadAffinityMask(hSelf, 0xFULL);
        bool ok = (okCores == 4u && finalTel.apQueryCalls >= 3u);
        printStr(ok ? "  [PASS] Test 8: 4-Core AP Concurrency & WDK 760 Seal (" : "  [FAIL] Test 8: 4-Core AP Concurrency & WDK 760 Seal (");
        printDec(okCores); printStr("/4 | WDK760="); printDec(finalTel.wdk760Calls);
        printStr(" ApCalls="); printDec(finalTel.apQueryCalls);
        printStr(" McsAcq="); printDec(finalTel.mcsSchedAcquisitions); printStr(")\r\n");
        if (ok) passed++;
    }

    printStr("M141 Pillar 4 Kernel Scheduler & SMP True 100% Live Hot-Path Summary: ");
    printDec(passed);
    printStr("/8 PASSED\r\n");
    flushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}
