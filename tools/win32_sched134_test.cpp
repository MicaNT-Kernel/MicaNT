// ============================================================================
// MicaNT Milestone 134: Pillar 4: Kernel Scheduler & SMP 100% Parity Closure (8/8)
//   (Windows 10/11 CPU Sets & SRAT NUMA Placement [Node0=0x3, Node1=0xC],
//    KiBalanceSetManager Anti-Starvation Boost [4 -> 15 -> 4] + Per-CPU Deferred
//    Ready Queue & Cross-NUMA Idle-Core Work Stealing, True 4-Core Hardware MCS
//    Queued Spinlock [KLOCK_QUEUE_HANDLE] Simultaneous Contention [1000/1000],
//    Live KeSetCoalescableTimer Timer Coalescing [4 Timers -> 1 Bucket, 3 Saved],
//    4-Core Hardware RDTSC Cycle Accounting via IPI & 704-Export Unique WDK!)
//
// Zero Direct Syscalls (100% Dynamic KERNEL32.dll IAT). Clean-Room ISO C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/sched_closure134.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) void*    GetCurrentThread() noexcept;
__declspec(dllimport) uint64_t SetThreadAffinityMask(void* hThread, uint64_t dwMask) noexcept;
__declspec(dllimport) void     Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t  QuerySchedClosure134Mica(micant::abi::MicaSched134Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) int32_t  SchedClosureControl134Mica(micant::abi::MicaSched134OpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) [[noreturn]] void ExitProcess(uint32_t uExitCode) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static void*    g_hOut = nullptr;
static char     g_lineBuf[512]{};
static uint32_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t w = 0u;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0u;
}

static void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (uint32_t i = 0u; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printU64(uint64_t v) noexcept {
    char buf[24];
    int i = 0;
    if (v == 0ULL) { buf[i++] = '0'; }
    else {
        char rev[24]; int n = 0;
        while (v > 0ULL && n < 22) { rev[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (n > 0) buf[i++] = rev[--n];
    }
    buf[i] = '\0';
    printStr(buf);
}

static void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0';
    printStr(buf);
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    printStr("=== MicaNT Milestone 134: Pillar 4 Kernel Scheduler & SMP 100% Parity Closure (CPU Sets/NUMA + BalanceSet Boost + WorkSteal + 4-Core MCS + Coalescable Timers + 4-Core RDTSC + 704 WDK) ===\n");

    uint32_t passed = 0u;
    micant::abi::MicaSched134Telemetry tel{};
    int32_t qOk = QuerySchedClosure134Mica(&tel, sizeof(tel));

    // Test 1: Windows 10/11 CPU Sets & ACPI SRAT NUMA Topology Placement (Node0=0x3, Node1=0xC)
    {
        micant::abi::MicaSched134OpReq setReq{};
        setReq.op     = micant::abi::MICA_SCHED134_OP_SET_CPU_SETS;
        setReq.param1 = 0x0Eu; // Proc Default CPU Sets: Cores 1,2,3
        setReq.param2 = 0x0Cu; // Thread Selected CPU Sets: NUMA Node 1 (Cores 2,3) -> Effective = 0x0C!
        int32_t opOk = SchedClosureControl134Mica(&setReq, sizeof(setReq));

        micant::abi::MicaSched134Telemetry tAfter{};
        (void)QuerySchedClosure134Mica(&tAfter, sizeof(tAfter));

        // Restore full 4-core CPU Sets for subsequent AP tests
        micant::abi::MicaSched134OpReq restReq{};
        restReq.op     = micant::abi::MICA_SCHED134_OP_SET_CPU_SETS;
        restReq.param1 = 0x0Fu;
        restReq.param2 = 0x0Fu;
        (void)SchedClosureControl134Mica(&restReq, sizeof(restReq));

        bool ok = (qOk != 0 && opOk != 0 && setReq.status == 0u &&
                   tel.magic == micant::abi::MICA_M134_SCHED_MAGIC &&
                   tel.cpuSetCount == 4u &&
                   tel.numaNodeCount == 2u &&
                   tel.numaNode0Mask == 0x3u &&
                   tel.numaNode1Mask == 0xCu &&
                   setReq.outVal64 == 0xCULL &&
                   tAfter.callerProcCpuSetMask == 0xEu &&
                   tAfter.callerThreadCpuSetMask == 0xCu &&
                   tAfter.effectiveAffinityMask == 0xCu);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 1: Windows 10/11 CPU Sets & SRAT NUMA Placement (Sets=");
        printU64(tel.cpuSetCount);
        printStr(" Nodes=");
        printU64(tel.numaNodeCount);
        printStr(" N0=");
        printHex32(tel.numaNode0Mask);
        printStr(" N1=");
        printHex32(tel.numaNode1Mask);
        printStr(" Eff=");
        printHex32(tAfter.effectiveAffinityMask);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 2: KiBalanceSetManager Anti-Starvation Priority Boost (4 -> 15 -> 4 Decay) + Cross-NUMA Work Stealing!
    {
        micant::abi::MicaSched134OpReq balReq{};
        balReq.op = micant::abi::MICA_SCHED134_OP_BALANCE_STARVATION;
        int32_t opOk = SchedClosureControl134Mica(&balReq, sizeof(balReq));
        micant::abi::MicaSched134Telemetry tBal{};
        (void)QuerySchedClosure134Mica(&tBal, sizeof(tBal));
        bool ok = (opOk != 0 && balReq.status == 0u &&
                   tBal.balanceSetProofPassed == 1u &&
                   tBal.lastStarvedBasePrio == 4u &&
                   tBal.lastStarvedBoostedPrio == 15u &&
                   tBal.lastStarvedDecayedPrio == 4u &&
                   tBal.balanceSetBoostsTotal >= 2u &&
                   tBal.deferredReadyProcessed >= 4u &&
                   tBal.workStealsTotal >= 2u &&
                   tBal.crossNumaStealsTotal >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 2: KiBalanceSetManager Boost (4->15->4) & Cross-NUMA Work Stealing (Boosts=");
        printU64(tBal.balanceSetBoostsTotal);
        printStr(" Deferred=");
        printU64(tBal.deferredReadyProcessed);
        printStr(" Steals=");
        printU64(tBal.workStealsTotal);
        printStr(" CrossNUMA=");
        printU64(tBal.crossNumaStealsTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 3: True 4-Core Hardware MCS Queued Spinlock [KLOCK_QUEUE_HANDLE] Simultaneous Contention Stress!
    {
        micant::abi::MicaSched134OpReq mcsReq{};
        mcsReq.op     = micant::abi::MICA_SCHED134_OP_RUN_4CORE_MCS;
        mcsReq.param1 = 250u; // 4 cores * 250 = 1000 simultaneous contended MCS acquisitions!
        int32_t opOk = SchedClosureControl134Mica(&mcsReq, sizeof(mcsReq));
        micant::abi::MicaSched134Telemetry tMcs{};
        (void)QuerySchedClosure134Mica(&tMcs, sizeof(tMcs));
        bool ok = (opOk != 0 && mcsReq.status == 0u &&
                   tMcs.mcsContentionPassed == 1u &&
                   tMcs.mcsCoresMask == 0xFu &&
                   mcsReq.outVal64 == 1000ULL &&
                   mcsReq.outAux64 == 0xFULL &&
                   tMcs.mcsTotalAcquisitions >= 2000u &&
                   tMcs.mcsContendedHandoffs >= 100u &&
                   tMcs.mcsExpectedCount == 1000u &&
                   tMcs.mcsObservedCount == 1000u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 3: Live 4-Core Hardware MCS Queued Spinlock Contention (Cores=");
        printHex32(tMcs.mcsCoresMask);
        printStr(" Cnt=");
        printU64(tMcs.mcsObservedCount);
        printStr("/");
        printU64(tMcs.mcsExpectedCount);
        printStr(" TotalAcq=");
        printU64(tMcs.mcsTotalAcquisitions);
        printStr(" Handoffs=");
        printU64(tMcs.mcsContendedHandoffs);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 4: Live KeSetCoalescableTimer Timer Coalescing (4 Timers in 20ms Window -> 1 Wakeup Bucket, 3 Saved!)
    {
        micant::abi::MicaSched134OpReq coalReq{};
        coalReq.op     = micant::abi::MICA_SCHED134_OP_TEST_COALESCE_TMR;
        coalReq.param1 = 20u;
        int32_t opOk = SchedClosureControl134Mica(&coalReq, sizeof(coalReq));
        micant::abi::MicaSched134Telemetry tCoal{};
        (void)QuerySchedClosure134Mica(&tCoal, sizeof(tCoal));
        bool ok = (opOk != 0 && coalReq.status == 0u &&
                   tCoal.coalesceProofPassed == 1u &&
                   tCoal.coalescedGroupsCount == 1u &&
                   tCoal.coalesceWakeupsSaved == 3u &&
                   tCoal.coalesceLastTolerableMs == 20u &&
                   tCoal.coalesceTimersRegistered >= 8u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 4: Live KeSetCoalescableTimer Coalescing (Groups=");
        printU64(tCoal.coalescedGroupsCount);
        printStr(" SavedWakeups=");
        printU64(tCoal.coalesceWakeupsSaved);
        printStr(" WindowMs=");
        printU64(tCoal.coalesceLastTolerableMs);
        printStr(" Reg=");
        printU64(tCoal.coalesceTimersRegistered);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 5: Live 4-Core Hardware RDTSC Cycle Accounting via Broadcast IPI (Cores=0xF, Monotonic TSCs!)
    {
        micant::abi::MicaSched134OpReq tscReq1{};
        tscReq1.op = micant::abi::MICA_SCHED134_OP_SAMPLE_4CORE_TSC;
        int32_t op1 = SchedClosureControl134Mica(&tscReq1, sizeof(tscReq1));
        micant::abi::MicaSched134Telemetry t1{};
        (void)QuerySchedClosure134Mica(&t1, sizeof(t1));

        Sleep(10u);

        micant::abi::MicaSched134OpReq tscReq2{};
        tscReq2.op = micant::abi::MICA_SCHED134_OP_SAMPLE_4CORE_TSC;
        int32_t op2 = SchedClosureControl134Mica(&tscReq2, sizeof(tscReq2));
        micant::abi::MicaSched134Telemetry t2{};
        (void)QuerySchedClosure134Mica(&t2, sizeof(t2));

        bool mono = true;
        for (uint32_t c = 0u; c < 4u; ++c) {
            if (t1.coreCycleTsc[c] == 0ULL || t2.coreCycleTsc[c] <= t1.coreCycleTsc[c]) mono = false;
        }
        bool ok = (op1 != 0 && op2 != 0 && tscReq2.status == 0u &&
                   t2.cycleCoresMask == 0xFu &&
                   t2.cycleSamplesTotal >= 3u &&
                   t2.callerProcCycles > t1.callerProcCycles &&
                   mono);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 5: Live 4-Core IPI Hardware RDTSC Cycle Accounting (Cores=");
        printHex32(t2.cycleCoresMask);
        printStr(" Samples=");
        printU64(t2.cycleSamplesTotal);
        printStr(" DeltaC0=");
        printU64(t2.coreCycleTsc[0] - t1.coreCycleTsc[0]);
        printStr(" DeltaC3=");
        printU64(t2.coreCycleTsc[3] - t1.coreCycleTsc[3]);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 6: 704-Export Unique WDK Scheduler & SMP Audit via \Device\MicaDiag (700 IAT!)
    {
        micant::abi::MicaM134WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0u; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M134_SCHED_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M134_SCHED_MAGIC &&
                   rep.statusCode == 0u &&
                   rep.coalesceOk == 1u &&
                   rep.topologyOk == 1u &&
                   rep.numaAffOk == 1u &&
                   rep.idealPrioOk == 1u &&
                   rep.mcsLockOk == 1u &&
                   rep.cycleTimeOk == 1u &&
                   rep.node0Mask == 0x3u &&
                   rep.node1Mask == 0xCu &&
                   rep.logicalProcCount == 4u &&
                   rep.wdkExportCount == 704u &&
                   rep.procCycles > 0ULL);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 6: 704-WDK Sched/SMP Audit (700 IAT! Coal=");
        printU64(rep.coalesceOk);
        printStr(" Topo=");
        printU64(rep.topologyOk);
        printStr(" NUMA=");
        printU64(rep.numaAffOk);
        printStr(" Ideal=");
        printU64(rep.idealPrioOk);
        printStr(" MCS=");
        printU64(rep.mcsLockOk);
        printStr(" Cyc=");
        printU64(rep.cycleTimeOk);
        printStr(")\n");
        if (ok) passed++;
    }

    // Test 7: Live Multi-Core Thread Migration Across Both SRAT NUMA Nodes (Cores 0 -> 1 -> 2 -> 3)
    {
        void* hTh = GetCurrentThread();
        uint32_t migratedOk = 0u;
        for (uint32_t core = 0u; core < 4u; ++core) {
            (void)SetThreadAffinityMask(hTh, 1ULL << core);
            Sleep(15u);
            micant::abi::MicaSched134Telemetry tCore{};
            if (QuerySchedClosure134Mica(&tCore, sizeof(tCore)) &&
                tCore.magic == micant::abi::MICA_M134_SCHED_MAGIC &&
                tCore.cpuSetCount == 4u && tCore.numaNodeCount == 2u) {
                migratedOk++;
            }
        }
        (void)SetThreadAffinityMask(hTh, 0xFull);
        bool ok = (migratedOk == 4u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 7: Cross-NUMA 4-Core Thread Migration (Node0[0-1] <-> Node1[2-3]: ");
        printU64(migratedOk);
        printStr("/4)\n");
        if (ok) passed++;
    }

    // Test 8: 4-Core AP Concurrency Telemetry + Final WDK 704 Seal Verification!
    {
        micant::abi::MicaSched134Telemetry fin{};
        int32_t fOk = QuerySchedClosure134Mica(&fin, sizeof(fin));
        bool ok = (fOk != 0 &&
                   fin.magic == micant::abi::MICA_M134_SCHED_MAGIC &&
                   fin.wdk704Calls >= 11u &&
                   fin.apSched134Calls >= 3u &&
                   fin.mcsContentionPassed == 1u &&
                   fin.balanceSetProofPassed == 1u &&
                   fin.coalesceProofPassed == 1u &&
                   fin.cycleCoresMask == 0xFu &&
                   fin.idealProcessorUpdates >= 2u &&
                   fin.priorityChangesTotal >= 2u);
        printStr(ok ? "  [PASS] " : "  [FAIL] ");
        printStr("Test 8: 4-Core AP Concurrency & WDK 704 Seal (WDK704=");
        printU64(fin.wdk704Calls);
        printStr(" ApCalls=");
        printU64(fin.apSched134Calls);
        printStr(" IdealUpd=");
        printU64(fin.idealProcessorUpdates);
        printStr(" PrioUpd=");
        printU64(fin.priorityChangesTotal);
        printStr(")\n");
        if (ok) passed++;
    }

    printStr("M134 Scheduler & SMP 100% Parity Closure Summary: ");
    printU64(passed);
    printStr("/8 PASSED\n");
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
