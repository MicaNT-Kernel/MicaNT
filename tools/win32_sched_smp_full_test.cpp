/**
 * @file win32_sched_smp_full_test.cpp
 * @brief Authentic 0-Syscall Native Win32 100% Clean-Room Windows NT x64
 *        Kernel Scheduler (Ke) & Symmetric Multiprocessing (SMP) Suite (Milestone 47).
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: Hardware CPU / Cache / NUMA Topology (SystemLogicalProcessorInformation 0x49)
 *           & Per-CPU Performance Counters (SystemProcessorPerformanceInformation 0x08).
 *   Test 2: Win32 Process Priority Classes (IDLE=4..REALTIME=24) & Live Real-Time (24)
 *           vs Normal (8) Preemptive Priority Ordering on Physical AP Core 2.
 *   Test 3: Authentic Windows NT Balance Set Manager (KeBalanceSetManager) Priority-15
 *           Starvation Anti-Inversion Boost (BELOW_NORMAL=6 rescued behind HIGH=13 hog
 *           strictly pinned on the same Physical AP Core 1!).
 *   Test 4: Ideal Processor Soft-Affinity (SetThreadIdealProcessor Core 2) +
 *           Cross-Core Idle Work-Stealing onto Sibling AP Core when Ideal Core is Busy.
 *   Test 5: SwitchToThread() (STATUS_SUCCESS=1 vs STATUS_NO_YIELD_PERFORMED=0),
 *           GetSystemTimes(), GetProcessTimes(), QueryProcessCycleTime(), &
 *           Per-AP 100 Hz Hardware Clock DPC Retirement across AP Cores 1..3.
 *   Test 6: Busy-AP Verified Hardware TLB Shootdown IPI Proof (broadcastTlbShootdownToAps
 *           interrupts active Ring-3 workers spinning on AP Cores 2 & 3 during .sys hot-unload!).
 *   Test 7: Ring-0 .sys Driver KeAcquireSpinLockRaiseToDpc (CR8 0->2->0) & All-4-Core
 *           KeIpiGenericCall Synchronized Barrier at Hardware CR8 == IPI_LEVEL (14).
 *   Test 8: Ring-0 .sys Driver Targeted Cross-Core KeSetTargetProcessorDpc firing live
 *           on AP Core 2 (APIC=2, CR8=2) & AP Core 3 (APIC=3, CR8=2).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/mm.hpp"
#include "micant/shared/abi/sched_smp.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t PAGE_READWRITE_VAL      = 0x00000004u;
static constexpr uint32_t FILE_MAP_ALL_ACCESS_VAL = 0x000F001Fu;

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
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) void*       GetCurrentThread() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) void*       CreateFileMappingW(void* hFile, void* lpAttr, uint32_t flProt, uint32_t maxHi, uint32_t maxLo, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       OpenFileMappingW(uint32_t dwAcc, int32_t bInh, const wchar_t* lpName) noexcept;
__declspec(dllimport) void*       MapViewOfFile(void* hMap, uint32_t dwAcc, uint32_t offHi, uint32_t offLo, size_t bytes) noexcept;
__declspec(dllimport) int32_t     UnmapViewOfFile(const void* lpBase) noexcept;
__declspec(dllimport) int32_t     SetProcessAffinityMask(void* hProcess, uint64_t dwMask) noexcept;
__declspec(dllimport) int32_t     SetPriorityClass(void* hProcess, uint32_t dwPriorityClass) noexcept;
__declspec(dllimport) uint32_t    GetPriorityClass(void* hProcess) noexcept;
__declspec(dllimport) uint32_t    SetThreadIdealProcessor(void* hThread, uint32_t dwIdealProcessor) noexcept;
__declspec(dllimport) int32_t     SwitchToThread() noexcept;
__declspec(dllimport) int32_t     GetSystemTimes(uint64_t* lpIdleTime, uint64_t* lpKernelTime, uint64_t* lpUserTime) noexcept;
__declspec(dllimport) int32_t     GetProcessTimes(void* hProcess, uint64_t* lpCreate, uint64_t* lpExit, uint64_t* lpKernel, uint64_t* lpUser) noexcept;
__declspec(dllimport) int32_t     QueryProcessCycleTime(void* hProcess, uint64_t* lpCycleTime) noexcept;
__declspec(dllimport) int32_t     GetLogicalProcessorInformationMica(micant::abi::MicaLogicalProcessorInfo* outInfo) noexcept;
__declspec(dllimport) int32_t     QueryProcessorPerfMica(micant::abi::MicaProcessorPerfInfo* outArr, uint32_t maxCores, uint32_t* outCoreCount) noexcept;
__declspec(dllimport) int32_t     QuerySchedulerSmpMica(micant::abi::MicaSchedulerSmpTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;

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

static constexpr const wchar_t* SHM_NAME = L"Global\\MicaSchedSmpM47";
static constexpr const wchar_t* SELF_EXE = L"C:\\Windows\\System32\\win32_sched_smp_full_test.exe";

struct SchedSharedBlock {
    // Test 2: RT vs Normal on Core 2
    volatile uint32_t normStarted;
    volatile uint32_t stopNorm;
    volatile uint32_t rtDone;
    volatile uint32_t rtCore;
    volatile uint32_t rtIters;
    // Test 3: Balance Set Manager Starvation Rescue on Core 1
    volatile uint32_t hogStarted;
    volatile uint32_t stopHog;
    volatile uint32_t lowRanAfterBoost;
    volatile uint32_t lowCore;
    // Test 4: Ideal Processor + Work Stealing
    volatile uint32_t w1Started;
    volatile uint32_t w1Core;
    volatile uint32_t w2Started;
    volatile uint32_t w2Core;
    volatile uint32_t stopSteal;
    // Test 5: SwitchToThread peer
    volatile uint32_t yieldPeerRan;
    volatile uint32_t stopYieldPeer;
    // Test 6: Busy-AP TLB Shootdown
    volatile uint32_t busyAp2Running;
    volatile uint32_t busyAp3Running;
    volatile uint32_t stopBusyAp;
};

static void*    g_hOut = nullptr;
static char     g_lineBuf[256]{};
static uint32_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t written = 0;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &written, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (uint32_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printU64(uint64_t v) noexcept {
    char buf[24];
    int i = 0;
    if (v == 0) {
        buf[i++] = '0';
    } else {
        char rev[24];
        int n = 0;
        while (v > 0 && n < 22) {
            rev[n++] = static_cast<char>('0' + (v % 10));
            v /= 10;
        }
        while (n > 0) buf[i++] = rev[--n];
    }
    buf[i] = '\0';
    printStr(buf);
}

static void printHex(uint64_t v) noexcept {
    static constexpr char HEX[] = "0123456789ABCDEF";
    char buf[20];
    int i = 0;
    buf[i++] = '0';
    buf[i++] = 'x';
    if (v == 0) {
        buf[i++] = '0';
    } else {
        int started = 0;
        for (int shift = 60; shift >= 0; shift -= 4) {
            uint32_t nib = static_cast<uint32_t>((v >> shift) & 0xFULL);
            if (nib != 0 || started) {
                started = 1;
                buf[i++] = HEX[nib];
            }
        }
    }
    buf[i] = '\0';
    printStr(buf);
}

static bool containsSubstr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !needle[0]) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

static SchedSharedBlock* openShared(void** outMap) noexcept {
    void* hMap = OpenFileMappingW(FILE_MAP_ALL_ACCESS_VAL, 0, SHM_NAME);
    if (!hMap) return nullptr;
    void* view = MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_VAL, 0, 0, sizeof(SchedSharedBlock));
    if (!view) {
        CloseHandle(hMap);
        return nullptr;
    }
    *outMap = hMap;
    return reinterpret_cast<SchedSharedBlock*>(view);
}

static void closeShared(void* hMap, SchedSharedBlock* view) noexcept {
    if (view) UnmapViewOfFile(view);
    if (hMap) CloseHandle(hMap);
}

static int runChildMode(const char* cmd) noexcept {
    void* hMap = nullptr;
    SchedSharedBlock* shm = openShared(&hMap);
    if (!shm) return 99;

    if (containsSubstr(cmd, "/norm-worker")) {
        __atomic_store_n(&shm->normStarted, 1u, __ATOMIC_RELEASE);
        volatile uint64_t acc = 0;
        for (uint64_t i = 0; i < 400000000ULL; ++i) {
            if (__atomic_load_n(&shm->stopNorm, __ATOMIC_ACQUIRE) != 0u) break;
            acc = acc + 1ULL;
            if ((i & 0xFFFu) == 0ULL) __asm__ __volatile__("pause" ::: "memory");
        }
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/rt-worker")) {
        uint32_t c = GetCurrentProcessorNumber();
        __atomic_store_n(&shm->rtCore, c, __ATOMIC_RELEASE);
        volatile uint32_t count = 0;
        for (uint32_t i = 0; i < 100000u; ++i) {
            count = count + 1u;
        }
        __atomic_store_n(&shm->rtIters, count, __ATOMIC_RELEASE);
        __atomic_store_n(&shm->rtDone, 1u, __ATOMIC_RELEASE);
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/starve-hog")) {
        __atomic_store_n(&shm->hogStarted, 1u, __ATOMIC_RELEASE);
        volatile uint64_t acc = 0;
        for (uint64_t i = 0; i < 600000000ULL; ++i) {
            if (__atomic_load_n(&shm->stopHog, __ATOMIC_ACQUIRE) != 0u) break;
            acc = acc + 1ULL;
            if ((i & 0xFFFu) == 0ULL) __asm__ __volatile__("pause" ::: "memory");
        }
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/starve-low")) {
        uint32_t c = GetCurrentProcessorNumber();
        __atomic_store_n(&shm->lowCore, c, __ATOMIC_RELEASE);
        __atomic_store_n(&shm->lowRanAfterBoost, 1u, __ATOMIC_RELEASE);
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/steal-w1")) {
        // After openShared() (which may bounce NtMapViewOfSection onto BSP Core 0),
        // allow the scheduler to dispatch W1 onto its ideal AP Core 2 once BSP resumes Parent.
        uint32_t c = GetCurrentProcessorNumber();
        for (uint32_t r = 0; r < 60u && c == 0u; ++r) {
            for (uint32_t sp = 0; sp < 80000u; ++sp) __asm__ __volatile__("pause" ::: "memory");
            SwitchToThread();
            c = GetCurrentProcessorNumber();
        }
        __atomic_store_n(&shm->w1Core, c, __ATOMIC_RELEASE);
        __atomic_store_n(&shm->w1Started, 1u, __ATOMIC_RELEASE);
        for (uint64_t i = 0; i < 400000000ULL; ++i) {
            if (__atomic_load_n(&shm->stopSteal, __ATOMIC_ACQUIRE) != 0u) break;
            if ((i & 0xFFFu) == 0ULL) __asm__ __volatile__("pause" ::: "memory");
        }
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/steal-w2")) {
        uint32_t c = GetCurrentProcessorNumber();
        for (uint32_t r = 0; r < 60u && c == 0u; ++r) {
            for (uint32_t sp = 0; sp < 80000u; ++sp) __asm__ __volatile__("pause" ::: "memory");
            SwitchToThread();
            c = GetCurrentProcessorNumber();
        }
        __atomic_store_n(&shm->w2Core, c, __ATOMIC_RELEASE);
        __atomic_store_n(&shm->w2Started, 1u, __ATOMIC_RELEASE);
        for (uint64_t i = 0; i < 400000000ULL; ++i) {
            if (__atomic_load_n(&shm->stopSteal, __ATOMIC_ACQUIRE) != 0u) break;
            if ((i & 0xFFFu) == 0ULL) __asm__ __volatile__("pause" ::: "memory");
        }
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/yield-peer")) {
        __atomic_store_n(&shm->yieldPeerRan, 1u, __ATOMIC_RELEASE);
        for (uint32_t i = 0; i < 40000000u; ++i) {
            if (__atomic_load_n(&shm->stopYieldPeer, __ATOMIC_ACQUIRE) != 0u) break;
            if ((i & 0xFFFu) == 0u) SwitchToThread();
        }
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/busy-ap2")) {
        __atomic_store_n(&shm->busyAp2Running, 1u, __ATOMIC_RELEASE);
        for (uint64_t i = 0; i < 500000000ULL; ++i) {
            if (__atomic_load_n(&shm->stopBusyAp, __ATOMIC_ACQUIRE) != 0u) break;
            if ((i & 0xFFFu) == 0ULL) __asm__ __volatile__("pause" ::: "memory");
        }
        closeShared(hMap, shm);
        return 0;
    }

    if (containsSubstr(cmd, "/busy-ap3")) {
        __atomic_store_n(&shm->busyAp3Running, 1u, __ATOMIC_RELEASE);
        for (uint64_t i = 0; i < 500000000ULL; ++i) {
            if (__atomic_load_n(&shm->stopBusyAp, __ATOMIC_ACQUIRE) != 0u) break;
            if ((i & 0xFFFu) == 0ULL) __asm__ __volatile__("pause" ::: "memory");
        }
        closeShared(hMap, shm);
        return 0;
    }

    closeShared(hMap, shm);
    return 1;
}

static bool spawnChild(wchar_t* cmdLineW, ProcessInformation& pi) noexcept {
    pi = ProcessInformation{};
    return CreateProcessW(SELF_EXE, cmdLineW, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0;
}

static bool waitFlag(volatile uint32_t* flag, uint32_t maxMs) noexcept {
    for (uint32_t elapsed = 0; elapsed < maxMs; elapsed += 10u) {
        if (__atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0u) return true;
        Sleep(10u);
    }
    return __atomic_load_n(flag, __ATOMIC_ACQUIRE) != 0u;
}

} // namespace

extern "C" void WinMainEntry() {
    const char* cmd = GetCommandLineA();
    if (cmd && (containsSubstr(cmd, "/norm-worker") || containsSubstr(cmd, "/rt-worker") ||
                containsSubstr(cmd, "/starve-hog")  || containsSubstr(cmd, "/starve-low") ||
                containsSubstr(cmd, "/steal-w1")    || containsSubstr(cmd, "/steal-w2") ||
                containsSubstr(cmd, "/yield-peer")  || containsSubstr(cmd, "/busy-ap2") ||
                containsSubstr(cmd, "/busy-ap3"))) {
        ExitProcess(static_cast<uint32_t>(runChildMode(cmd)));
    }

    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("================================================================================\n");
    printStr("  MicaNT Milestone 47: 100% Clean-Room NT x64 Scheduler (Ke) & SMP Suite\n");
    printStr("================================================================================\n");

    void* hMap = CreateFileMappingW(
        reinterpret_cast<void*>(~0ULL), nullptr, PAGE_READWRITE_VAL, 0, sizeof(SchedSharedBlock), SHM_NAME
    );
    if (!hMap) {
        printStr("[FATAL] CreateFileMappingW failed!\n");
        flushLine();
        ExitProcess(99);
    }
    auto* shm = reinterpret_cast<SchedSharedBlock*>(
        MapViewOfFile(hMap, FILE_MAP_ALL_ACCESS_VAL, 0, 0, sizeof(SchedSharedBlock))
    );
    if (!shm) {
        CloseHandle(hMap);
        printStr("[FATAL] MapViewOfFile failed!\n");
        flushLine();
        ExitProcess(99);
    }
    memset(shm, 0, sizeof(SchedSharedBlock));

    int passed = 0;
    const int total = 8;

    // ------------------------------------------------------------------------
    // Test 1: Hardware CPU / Cache / NUMA Topology & Per-CPU Perf Counters
    // ------------------------------------------------------------------------
    micant::abi::MicaLogicalProcessorInfo topo{};
    micant::abi::MicaProcessorPerfInfo perf[micant::abi::MICA_SCHED_SMP_MAX_CORES]{};
    uint32_t nPerf = 0u;
    micant::abi::MicaSchedulerSmpTelemetry tel0{};
    bool t1 = (GetLogicalProcessorInformationMica(&topo) != 0) &&
              (QueryProcessorPerfMica(perf, micant::abi::MICA_SCHED_SMP_MAX_CORES, &nPerf) != 0) &&
              (QuerySchedulerSmpMica(&tel0) != 0) &&
              (topo.logicalCoreCount == 4u) &&
              (topo.physicalCoreCount == 4u) &&
              (topo.activeProcessorMask == 0xFULL) &&
              (topo.numaNodeCount >= 1u) &&
              (topo.cacheLineBytes >= 64u) &&
              (nPerf == 4u) &&
              (tel0.onlineCores == 4u) &&
              (tel0.perCpu[0].hwCr8 == 0u) &&
              (tel0.perCpu[0].clockDpcCount > 0ULL);
    for (uint32_t i = 0; t1 && i < 4u; ++i) {
        if (tel0.perCpu[i].online != 1u) t1 = false;
        for (uint32_t j = i + 1u; j < 4u; ++j) {
            if (topo.apicIds[i] == topo.apicIds[j]) t1 = false;
        }
    }
    printStr("[Test 1] Topology & Per-CPU Perf: Cores="); printU64(topo.logicalCoreCount);
    printStr(" Mask="); printHex(topo.activeProcessorMask);
    printStr(" NUMA="); printU64(topo.numaNodeCount);
    printStr(" L1d="); printU64(topo.l1dCacheBytes / 1024u);
    printStr("K L2="); printU64(topo.l2CacheBytes / 1024u);
    printStr("K L3="); printU64(topo.l3CacheBytes / 1024u);
    printStr("K Line="); printU64(topo.cacheLineBytes);
    printStr("B CR8[0]="); printU64(tel0.perCpu[0].hwCr8);
    printStr(t1 ? " -> PASS\n" : " -> FAIL\n");
    if (t1) passed++;

    // ------------------------------------------------------------------------
    // Test 2: Win32 Process Priority Classes + Real-Time (24) vs Normal (8) Preemption
    // ------------------------------------------------------------------------
    bool clsOk = true;
    const uint32_t classes[] = {
        micant::abi::MICA_IDLE_PRIORITY_CLASS,
        micant::abi::MICA_BELOW_NORMAL_PRIORITY_CLASS,
        micant::abi::MICA_ABOVE_NORMAL_PRIORITY_CLASS,
        micant::abi::MICA_HIGH_PRIORITY_CLASS,
        micant::abi::MICA_REALTIME_PRIORITY_CLASS,
        micant::abi::MICA_NORMAL_PRIORITY_CLASS
    };
    int32_t rtBaseObserved = 0;
    for (uint32_t i = 0; i < 6u; ++i) {
        if (SetPriorityClass(GetCurrentProcess(), classes[i]) == 0 ||
            GetPriorityClass(GetCurrentProcess()) != classes[i]) {
            clsOk = false;
        }
        if (classes[i] == micant::abi::MICA_REALTIME_PRIORITY_CLASS) {
            micant::abi::MicaSchedulerSmpTelemetry tCheck{};
            if (QuerySchedulerSmpMica(&tCheck) != 0) rtBaseObserved = tCheck.callerBasePriority;
        }
    }

    micant::abi::MicaSchedulerSmpTelemetry tel2Before{};
    QuerySchedulerSmpMica(&tel2Before);
    wchar_t cmdNorm[] = L"win32_sched_smp_full_test.exe /norm-worker";
    wchar_t cmdRt[]   = L"win32_sched_smp_full_test.exe /rt-worker";
    ProcessInformation piNorm{}, piRt{};
    bool normSpawned = spawnChild(cmdNorm, piNorm);
    if (normSpawned) {
        SetProcessAffinityMask(piNorm.hProcess, 0x4ULL); // Pin to Physical AP Core 2
        waitFlag(&shm->normStarted, 2000u);
    }
    bool rtSpawned = false;
    SetPriorityClass(GetCurrentProcess(), micant::abi::MICA_ABOVE_NORMAL_PRIORITY_CLASS);
    rtSpawned = spawnChild(cmdRt, piRt);
    if (rtSpawned) {
        SetProcessAffinityMask(piRt.hProcess, 0x4ULL); // Pin strictly to Physical AP Core 2 FIRST!
        SetPriorityClass(piRt.hProcess, micant::abi::MICA_REALTIME_PRIORITY_CLASS); // THEN boost to RT Priority 24!
    }
    SetPriorityClass(GetCurrentProcess(), micant::abi::MICA_NORMAL_PRIORITY_CLASS);
    if (rtSpawned) {
        WaitForSingleObject(piRt.hProcess, 4000u);
    }
    __atomic_store_n(&shm->stopNorm, 1u, __ATOMIC_RELEASE);
    if (normSpawned) {
        WaitForSingleObject(piNorm.hProcess, 4000u);
        CloseHandle(piNorm.hProcess);
        CloseHandle(piNorm.hThread);
    }
    if (rtSpawned) {
        CloseHandle(piRt.hProcess);
        CloseHandle(piRt.hThread);
    }
    micant::abi::MicaSchedulerSmpTelemetry tel2After{};
    QuerySchedulerSmpMica(&tel2After);

    bool t2 = clsOk && (rtBaseObserved == 24) &&
              (shm->rtDone == 1u) && (shm->rtCore == 2u) && (shm->rtIters == 100000u) &&
              (tel2After.priorityClassChanges >= 6ULL) &&
              (tel2After.realtimePreemptions > tel2Before.realtimePreemptions);
    printStr("[Test 2] Priority Classes & RT Preemption: RtBase="); printU64(static_cast<uint64_t>(rtBaseObserved));
    printStr(" RtCore="); printU64(shm->rtCore);
    printStr(" RtIters="); printU64(shm->rtIters);
    printStr(" RtPreempts="); printU64(tel2After.realtimePreemptions);
    printStr(t2 ? " -> PASS\n" : " -> FAIL\n");
    if (t2) passed++;

    // ------------------------------------------------------------------------
    // Test 3: Balance Set Manager (KeBalanceSetManager) Starvation Boost (Prio 15)
    // ------------------------------------------------------------------------
    micant::abi::MicaSchedulerSmpTelemetry tel3Before{};
    QuerySchedulerSmpMica(&tel3Before);
    wchar_t cmdHog[] = L"win32_sched_smp_full_test.exe /starve-hog";
    wchar_t cmdLow[] = L"win32_sched_smp_full_test.exe /starve-low";
    ProcessInformation piHog{}, piLow{};
    // Raise parent briefly to ABOVE_NORMAL (10 > 8) so newly spawned children do not preempt parent
    // on BSP before SetPriorityClass / SetProcessAffinityMask complete!
    SetPriorityClass(GetCurrentProcess(), micant::abi::MICA_ABOVE_NORMAL_PRIORITY_CLASS);
    bool hogSpawned = spawnChild(cmdHog, piHog);
    if (hogSpawned) {
        SetProcessAffinityMask(piHog.hProcess, 0x2ULL); // Pin strictly to Physical AP Core 1 FIRST!
        SetPriorityClass(piHog.hProcess, micant::abi::MICA_HIGH_PRIORITY_CLASS); // Prio 13
        waitFlag(&shm->hogStarted, 2000u);
    }
    bool lowSpawned = spawnChild(cmdLow, piLow);
    if (lowSpawned) {
        SetProcessAffinityMask(piLow.hProcess, 0x2ULL); // Strictly SAME Physical AP Core 1 FIRST!
        SetPriorityClass(piLow.hProcess, micant::abi::MICA_BELOW_NORMAL_PRIORITY_CLASS); // Prio 6
    }
    SetPriorityClass(GetCurrentProcess(), micant::abi::MICA_NORMAL_PRIORITY_CLASS);
    if (lowSpawned) {
        WaitForSingleObject(piLow.hProcess, 4000u);
    }
    __atomic_store_n(&shm->stopHog, 1u, __ATOMIC_RELEASE);
    if (hogSpawned) {
        WaitForSingleObject(piHog.hProcess, 4000u);
        CloseHandle(piHog.hProcess);
        CloseHandle(piHog.hThread);
    }
    if (lowSpawned) {
        CloseHandle(piLow.hProcess);
        CloseHandle(piLow.hThread);
    }
    micant::abi::MicaSchedulerSmpTelemetry tel3After{};
    QuerySchedulerSmpMica(&tel3After);

    bool t3 = (shm->lowRanAfterBoost == 1u) && (shm->lowCore == 1u) &&
              (tel3After.balanceSetScans > tel3Before.balanceSetScans) &&
              (tel3After.starvationBoosts > tel3Before.starvationBoosts);
    printStr("[Test 3] Balance Set Starvation Boost: LowCore="); printU64(shm->lowCore);
    printStr(" Scans="); printU64(tel3After.balanceSetScans);
    printStr(" StarvationBoosts="); printU64(tel3After.starvationBoosts);
    printStr(t3 ? " -> PASS\n" : " -> FAIL\n");
    if (t3) passed++;

    // ------------------------------------------------------------------------
    // Test 4: Ideal Processor Soft-Affinity & Cross-Core Idle Work-Stealing
    // ------------------------------------------------------------------------
    micant::abi::MicaSchedulerSmpTelemetry tel4Before{};
    QuerySchedulerSmpMica(&tel4Before);
    wchar_t cmdW1[] = L"win32_sched_smp_full_test.exe /steal-w1";
    wchar_t cmdW2[] = L"win32_sched_smp_full_test.exe /steal-w2";
    ProcessInformation piW1{}, piW2{};
    // Raise parent briefly to HIGH (13) and give W1 ABOVE_NORMAL (10 > W2 NORMAL 8) so W1
    // holds its soft Ideal Core 2 across quantum boundaries without W2 round-robin preempting it,
    // guaranteeing deterministic cross-core idle work-stealing of W2 onto AP Core 1 or 3!
    SetPriorityClass(GetCurrentProcess(), micant::abi::MICA_HIGH_PRIORITY_CLASS);
    bool w1Ok = spawnChild(cmdW1, piW1);
    uint32_t prevIdeal1 = 0xFFFFFFFFu;
    if (w1Ok) {
        prevIdeal1 = SetThreadIdealProcessor(piW1.hThread, 2u); // Soft Ideal Core 2 (full affinity 0xF!)
        SetPriorityClass(piW1.hProcess, micant::abi::MICA_ABOVE_NORMAL_PRIORITY_CLASS);
        waitFlag(&shm->w1Started, 2000u);
    }
    bool w2Ok = spawnChild(cmdW2, piW2);
    uint32_t prevIdeal2 = 0xFFFFFFFFu;
    if (w2Ok) {
        prevIdeal2 = SetThreadIdealProcessor(piW2.hThread, 2u); // Also prefers Core 2 -> Core 2 busy -> stolen!
        waitFlag(&shm->w2Started, 2000u);
    }
    SetPriorityClass(GetCurrentProcess(), micant::abi::MICA_NORMAL_PRIORITY_CLASS);
    __atomic_store_n(&shm->stopSteal, 1u, __ATOMIC_RELEASE);
    if (w1Ok) {
        WaitForSingleObject(piW1.hProcess, 4000u);
        CloseHandle(piW1.hProcess);
        CloseHandle(piW1.hThread);
    }
    if (w2Ok) {
        WaitForSingleObject(piW2.hProcess, 4000u);
        CloseHandle(piW2.hProcess);
        CloseHandle(piW2.hThread);
    }
    micant::abi::MicaSchedulerSmpTelemetry tel4After{};
    QuerySchedulerSmpMica(&tel4After);

    bool t4 = (prevIdeal1 != 0xFFFFFFFFu) && (prevIdeal2 != 0xFFFFFFFFu) &&
              (shm->w1Started == 1u) && (shm->w1Core == 2u) &&
              (shm->w2Started == 1u) && (shm->w2Core != 2u) && (shm->w2Core >= 1u) &&
              (tel4After.idealProcessorHits > tel4Before.idealProcessorHits) &&
              (tel4After.workStealMigrations > tel4Before.workStealMigrations);
    printStr("[Test 4] Ideal Processor & Work-Stealing: W1Core="); printU64(shm->w1Core);
    printStr(" W2StolenCore="); printU64(shm->w2Core);
    printStr(" IdealHits="); printU64(tel4After.idealProcessorHits);
    printStr(" Steals="); printU64(tel4After.workStealMigrations);
    printStr(t4 ? " -> PASS\n" : " -> FAIL\n");
    if (t4) passed++;

    // ------------------------------------------------------------------------
    // Test 5: SwitchToThread(), GetSystemTimes(), GetProcessTimes(),
    //         QueryProcessCycleTime(), & AP-Core 100 Hz Clock DPC Retirement
    // ------------------------------------------------------------------------
    int32_t swAlone = SwitchToThread();
    wchar_t cmdYld[] = L"win32_sched_smp_full_test.exe /yield-peer";
    ProcessInformation piYld{};
    int32_t swWithPeer = 0;
    if (spawnChild(cmdYld, piYld)) {
        swWithPeer = SwitchToThread();
        if (swWithPeer == 0) swWithPeer = SwitchToThread();
        __atomic_store_n(&shm->stopYieldPeer, 1u, __ATOMIC_RELEASE);
        WaitForSingleObject(piYld.hProcess, 3000u);
        CloseHandle(piYld.hProcess);
        CloseHandle(piYld.hThread);
    }
    uint64_t idle0 = 0, kern0 = 0, user0 = 0, idle1 = 0, kern1 = 0, user1 = 0;
    uint64_t cTime = 0, eTime = 0, pk0 = 0, pu0 = 0, pk1 = 0, pu1 = 0;
    uint64_t cyc0 = 0, cyc1 = 0;
    bool timesOk0 = (GetSystemTimes(&idle0, &kern0, &user0) != 0) &&
                    (GetProcessTimes(GetCurrentProcess(), &cTime, &eTime, &pk0, &pu0) != 0) &&
                    (QueryProcessCycleTime(GetCurrentProcess(), &cyc0) != 0);
    volatile uint64_t spinAcc = 0;
    for (uint32_t k = 0; k < 250000u; ++k) spinAcc = spinAcc + 1ULL;
    Sleep(30u);
    bool timesOk1 = (GetSystemTimes(&idle1, &kern1, &user1) != 0) &&
                    (GetProcessTimes(GetCurrentProcess(), &cTime, &eTime, &pk1, &pu1) != 0) &&
                    (QueryProcessCycleTime(GetCurrentProcess(), &cyc1) != 0);
    micant::abi::MicaSchedulerSmpTelemetry tel5{};
    QuerySchedulerSmpMica(&tel5);
    bool apDpcsOk = (tel5.apClockDpcsTotal > 0ULL) &&
                    (tel5.perCpu[1].clockDpcCount > 0ULL) &&
                    (tel5.perCpu[2].clockDpcCount > 0ULL);

    bool t5 = (swAlone == 0) && (swWithPeer == 1) && (shm->yieldPeerRan == 1u) &&
              timesOk0 && timesOk1 && (kern1 >= idle1) && (user1 > 0ULL) &&
              (cTime > 0ULL) && (eTime == 0ULL) && (pk1 >= pk0) && (cyc1 > cyc0) && apDpcsOk;
    printStr("[Test 5] SwitchToThread/Times/ApClockDPC: Sw="); printU64(static_cast<uint64_t>(swAlone));
    printStr("/"); printU64(static_cast<uint64_t>(swWithPeer));
    printStr(" dCycles="); printU64(cyc1 - cyc0);
    printStr(" ApClockDpcs="); printU64(tel5.apClockDpcsTotal);
    printStr(" [C1="); printU64(tel5.perCpu[1].clockDpcCount);
    printStr(" C2="); printU64(tel5.perCpu[2].clockDpcCount);
    printStr(" C3="); printU64(tel5.perCpu[3].clockDpcCount);
    printStr("]");
    printStr(t5 ? " -> PASS\n" : " -> FAIL\n");
    if (t5) passed++;

    // ------------------------------------------------------------------------
    // Test 6: Busy-AP Verified Hardware TLB Shootdown IPI Proof
    // ------------------------------------------------------------------------
    micant::abi::MicaSchedulerSmpTelemetry tel6Before{};
    QuerySchedulerSmpMica(&tel6Before);
    wchar_t cmdBusy2[] = L"win32_sched_smp_full_test.exe /busy-ap2";
    wchar_t cmdBusy3[] = L"win32_sched_smp_full_test.exe /busy-ap3";
    ProcessInformation piB2{}, piB3{};
    bool b2Ok = spawnChild(cmdBusy2, piB2);
    if (b2Ok) {
        SetProcessAffinityMask(piB2.hProcess, 0x4ULL); // Core 2
        waitFlag(&shm->busyAp2Running, 2000u);
    }
    bool b3Ok = spawnChild(cmdBusy3, piB3);
    if (b3Ok) {
        SetProcessAffinityMask(piB3.hProcess, 0x8ULL); // Core 3
        waitFlag(&shm->busyAp3Running, 2000u);
    }

    // Load & hot-unload micacrypto.sys WHILE AP Cores 2 & 3 actively spin in Ring 3!
    int32_t drvLoadOk   = LoadDriverMica("C:\\Windows\\System32\\drivers\\micacrypto.sys", "micacrypto.sys");
    int32_t drvUnloadOk = UnloadDriverMica("micacrypto.sys");

    __atomic_store_n(&shm->stopBusyAp, 1u, __ATOMIC_RELEASE);
    if (b2Ok) {
        WaitForSingleObject(piB2.hProcess, 4000u);
        CloseHandle(piB2.hProcess);
        CloseHandle(piB2.hThread);
    }
    if (b3Ok) {
        WaitForSingleObject(piB3.hProcess, 4000u);
        CloseHandle(piB3.hProcess);
        CloseHandle(piB3.hThread);
    }
    micant::abi::MicaSchedulerSmpTelemetry tel6After{};
    QuerySchedulerSmpMica(&tel6After);

    uint64_t tlbDelta = tel6After.tlbShootdownCoreAcks - tel6Before.tlbShootdownCoreAcks;
    bool t6 = (shm->busyAp2Running == 1u) && (shm->busyAp3Running == 1u) &&
              (drvLoadOk != 0) && (drvUnloadOk != 0) &&
              (tlbDelta >= 3ULL) &&
              (tel6After.perCpu[2].tlbFlushCount > tel6Before.perCpu[2].tlbFlushCount) &&
              (tel6After.perCpu[3].tlbFlushCount > tel6Before.perCpu[3].tlbFlushCount);
    printStr("[Test 6] Busy-AP Hardware TLB Shootdown: CoreAcksDelta="); printU64(tlbDelta);
    printStr(" C2Flush="); printU64(tel6After.perCpu[2].tlbFlushCount);
    printStr(" C3Flush="); printU64(tel6After.perCpu[3].tlbFlushCount);
    printStr(t6 ? " -> PASS\n" : " -> FAIL\n");
    if (t6) passed++;

    // ------------------------------------------------------------------------
    // Test 7 & Test 8: Live Ring-0 .sys Driver (\Device\MicaDiag) SMP/Ke Audit
    //   Test 7: KeAcquireSpinLockRaiseToDpc (CR8 0->2->0) + KeIpiGenericCall (4/4 @ CR8=14)
    //   Test 8: Targeted Cross-Core KeSetTargetProcessorDpc -> AP Core 2 & Core 3 (CR8=2)
    // ------------------------------------------------------------------------
    micant::abi::MicaSchedulerSmpTelemetry tel7Before{};
    QuerySchedulerSmpMica(&tel7Before);

    micant::abi::MicaSmpSchedAuditReply reply{};
    micant::abi::MicaDeviceIoControlReq req{};
    const char devName[] = "\\Device\\MicaDiag";
    for (size_t i = 0; devName[i] && i + 1 < sizeof(req.deviceName); ++i) req.deviceName[i] = devName[i];
    req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_SMP_SCHED_AUDIT;
    req.outputLength  = sizeof(reply);
    req.outputPtr     = reinterpret_cast<uint64_t>(&reply);
    int32_t ioctlOk = DeviceIoControlMica(&req);

    micant::abi::MicaSchedulerSmpTelemetry tel7After{};
    QuerySchedulerSmpMica(&tel7After);

    bool t7 = (ioctlOk != 0) &&
              (reply.magic == 0x534D5037u) &&
              (reply.activeProcessors == 4u) &&
              (reply.activeAffinityMask == 0xFULL) &&
              (reply.callerCore == 0u) &&
              (reply.spinLockIrqlObserved == 2u) &&
              (reply.spinLockRestoredIrql == 0u) &&
              (reply.ipiCoresMask == 0xFULL) &&
              (reply.ipiCallbackCount == 4u) &&
              (reply.ipiIrqlObserved == 14u) &&
              (tel7After.ipiGenericCallsTotal > tel7Before.ipiGenericCallsTotal) &&
              (tel7After.ipiGenericCoreExecs >= tel7Before.ipiGenericCoreExecs + 4ULL);
    printStr("[Test 7] Ring-0 .sys SpinLock & KeIpiGenericCall: SpinCR8="); printU64(reply.spinLockIrqlObserved);
    printStr("->"); printU64(reply.spinLockRestoredIrql);
    printStr(" IpiMask="); printHex(reply.ipiCoresMask);
    printStr(" Count="); printU64(reply.ipiCallbackCount);
    printStr("/4 IpiCR8="); printU64(reply.ipiIrqlObserved);
    printStr(t7 ? " -> PASS\n" : " -> FAIL\n");
    if (t7) passed++;

    bool t8 = (ioctlOk != 0) &&
              (reply.targetedDpcCore2Ok == 1u) && (reply.targetedDpcCore2Apic == 2u) && (reply.targetedDpcCore2Irql == 2u) &&
              (reply.targetedDpcCore3Ok == 1u) && (reply.targetedDpcCore3Apic == 3u) && (reply.targetedDpcCore3Irql == 2u) &&
              (tel7After.crossCoreDpcsQueued >= 2ULL) &&
              (tel7After.crossCoreDpcsRetired >= 2ULL) &&
              (tel7After.perCpu[2].crossCoreDpcCount >= 1ULL) &&
              (tel7After.perCpu[3].crossCoreDpcCount >= 1ULL);
    printStr("[Test 8] Ring-0 .sys Targeted Cross-Core KDPC: C2=(OK="); printU64(reply.targetedDpcCore2Ok);
    printStr(" APIC="); printU64(reply.targetedDpcCore2Apic);
    printStr(" CR8="); printU64(reply.targetedDpcCore2Irql);
    printStr(") C3=(OK="); printU64(reply.targetedDpcCore3Ok);
    printStr(" APIC="); printU64(reply.targetedDpcCore3Apic);
    printStr(" CR8="); printU64(reply.targetedDpcCore3Irql);
    printStr(") Retired="); printU64(tel7After.crossCoreDpcsRetired);
    printStr(t8 ? " -> PASS\n" : " -> FAIL\n");
    if (t8) passed++;

    UnmapViewOfFile(shm);
    CloseHandle(hMap);

    printStr("--------------------------------------------------------------------------------\n");
    printStr("  M47 SCHEDULER & SMP VERDICT: ");
    printU64(static_cast<uint64_t>(passed));
    printStr("/");
    printU64(static_cast<uint64_t>(total));
    printStr(passed == total ? " PASSED (100% CLEAN-ROOM NT x64 KE/SMP PARITY!)\n" : " FAILED!\n");
    printStr("================================================================================\n");
    flushLine();

    ExitProcess(passed == total ? 0u : 1u);
}
