// ============================================================================
// MicaNT: Canonical 100% Clean-Room Windows NT x64 Kernel Scheduler (Ke) &
//         Symmetric Multiprocessing (SMP) ABI
// (include/micant/shared/abi/sched_smp.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across ntoskrnl.exe, ntdll.dll,
//   kernel32.dll, and Win32 diagnostic tools:
//     - Process Priority Classes (IDLE / BELOW_NORMAL / NORMAL / ABOVE_NORMAL /
//       HIGH / REALTIME) & Real-Time (16..31) vs Dynamic (1..15) NT priorities
//     - Thread Ideal Processor soft affinity (ThreadIdealProcessor = 0x04)
//     - Per-CPU Processor Performance Counters (SystemProcessorPerformanceInformation 0x08)
//     - Hardware CPU / Cache / NUMA Topology (SystemLogicalProcessorInformation 0x49)
//     - Per-Process / System Times & RDTSC Cycle Time accounting
//     - Comprehensive SMP & O(1) ReadySummary Scheduler Telemetry (SSN 0xB7)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_SCHED_SMP_MAX_CORES = 16u;

// Additional NtQueryInformationProcess / NtSetInformationProcess Classes
inline constexpr uint32_t MICA_PROCESS_INFO_TIMES          = 0x04u; // ProcessTimes (40 B)
inline constexpr uint32_t MICA_PROCESS_INFO_PRIORITY_CLASS = 0x12u; // ProcessPriorityClass (uint32_t)
inline constexpr uint32_t MICA_PROCESS_INFO_GROUP_AFFINITY = 0x16u; // ProcessGroupInformation (MicaGroupAffinity)

// Additional NtSetInformationThread / NtQueryInformationThread Classes
inline constexpr uint32_t MICA_THREAD_INFO_IDEAL_PROCESSOR = 0x04u; // ThreadIdealProcessor (uint32_t)
inline constexpr uint32_t MICA_THREAD_INFO_GROUP_AFFINITY  = 0x15u; // ThreadGroupInformation (MicaGroupAffinity)

// Additional NtQuerySystemInformation Classes
inline constexpr uint32_t MICA_SYSINFO_PROCESSOR_PERFORMANCE = 0x08u; // SystemProcessorPerformanceInformation
inline constexpr uint32_t MICA_SYSINFO_LOGICAL_PROCESSOR     = 0x49u; // SystemLogicalProcessorInformation
inline constexpr uint32_t MICA_SYSINFO_NUMA_TOPOLOGY         = 0x4Au; // SystemNumaTopologyInformation (MicaNumaTopologyInfo)

inline constexpr uint16_t MICA_ALL_PROCESSOR_GROUPS          = 0xFFFFu;

// Authentic Win32 Process Priority Class Constants
inline constexpr uint32_t MICA_IDLE_PRIORITY_CLASS         = 0x00000040u; // NT Base Priority 4
inline constexpr uint32_t MICA_BELOW_NORMAL_PRIORITY_CLASS = 0x00004000u; // NT Base Priority 6
inline constexpr uint32_t MICA_NORMAL_PRIORITY_CLASS       = 0x00000020u; // NT Base Priority 8
inline constexpr uint32_t MICA_ABOVE_NORMAL_PRIORITY_CLASS = 0x00008000u; // NT Base Priority 10
inline constexpr uint32_t MICA_HIGH_PRIORITY_CLASS         = 0x00000080u; // NT Base Priority 13
inline constexpr uint32_t MICA_REALTIME_PRIORITY_CLASS     = 0x00000100u; // NT Base Priority 24 (16..31 RT!)

inline constexpr int8_t   MICA_NT_REALTIME_MIN             = 16;

inline constexpr int8_t win32PriorityClassToNtBase(uint32_t cls) noexcept {
    switch (cls) {
        case MICA_IDLE_PRIORITY_CLASS:         return 4;
        case MICA_BELOW_NORMAL_PRIORITY_CLASS: return 6;
        case MICA_NORMAL_PRIORITY_CLASS:       return 8;
        case MICA_ABOVE_NORMAL_PRIORITY_CLASS: return 10;
        case MICA_HIGH_PRIORITY_CLASS:         return 13;
        case MICA_REALTIME_PRIORITY_CLASS:     return 24;
        default:                               return -1;
    }
}

inline constexpr uint32_t ntBaseToWin32PriorityClass(int8_t basePrio) noexcept {
    if (basePrio >= 16) return MICA_REALTIME_PRIORITY_CLASS;
    if (basePrio >= 13) return MICA_HIGH_PRIORITY_CLASS;
    if (basePrio >= 10) return MICA_ABOVE_NORMAL_PRIORITY_CLASS;
    if (basePrio >= 8)  return MICA_NORMAL_PRIORITY_CLASS;
    if (basePrio >= 6)  return MICA_BELOW_NORMAL_PRIORITY_CLASS;
    return MICA_IDLE_PRIORITY_CLASS;
}

// Per-Process Creation/Exit/Kernel/User Times (100-ns NT ticks) + RDTSC Cycles
struct MicaProcessTimes {
    uint64_t creationTime100ns{0};
    uint64_t exitTime100ns{0};
    uint64_t kernelTime100ns{0};
    uint64_t userTime100ns{0};
    uint64_t cycleTimeTsc{0};
};
static_assert(sizeof(MicaProcessTimes) == 40, "MicaProcessTimes must be 40 bytes");

// Authentic Windows NT SYSTEM_PROCESSOR_PERFORMANCE_INFORMATION (48 bytes per CPU)
struct MicaProcessorPerfInfo {
    uint64_t idleTime100ns{0};
    uint64_t kernelTime100ns{0};
    uint64_t userTime100ns{0};
    uint64_t dpcTime100ns{0};
    uint64_t interruptTime100ns{0};
    uint32_t interruptCount{0};
    uint32_t dpcCount{0};
};
static_assert(sizeof(MicaProcessorPerfInfo) == 48, "MicaProcessorPerfInfo must be 48 bytes");

// Hardware CPU Topology Snapshot (CPUID + ACPI MADT + SRAT)
struct MicaLogicalProcessorInfo {
    uint32_t logicalCoreCount{0};
    uint32_t physicalCoreCount{0};
    uint32_t packageCount{0};
    uint32_t numaNodeCount{0};
    uint64_t activeProcessorMask{0};
    uint32_t l1dCacheBytes{0};
    uint32_t l1iCacheBytes{0};
    uint32_t l2CacheBytes{0};
    uint32_t l3CacheBytes{0};
    uint32_t cacheLineBytes{64};
    uint32_t apicModeX2{0};
    uint32_t apicIds[MICA_SCHED_SMP_MAX_CORES]{};
};
static_assert(sizeof(MicaLogicalProcessorInfo) == 112, "MicaLogicalProcessorInfo must be 112 bytes");

// Per-CPU Live Scheduler & SMP State Snapshot (96 bytes)
struct MicaPerCpuSchedSnapshot {
    uint32_t logicalCoreIdx{0};
    uint32_t hardwareApicId{0};
    uint32_t online{0};
    uint32_t currentPid{0};
    uint32_t currentIrql{0};
    uint32_t hwCr8{0};
    uint64_t idleTicks{0};
    uint64_t kernelTicks{0};
    uint64_t userTicks{0};
    uint64_t dpcCount{0};
    uint64_t clockDpcCount{0};
    uint64_t crossCoreDpcCount{0};
    uint64_t ipiGenericCount{0};
    uint64_t tlbFlushCount{0};
    uint64_t contextSwitches{0};
};
static_assert(sizeof(MicaPerCpuSchedSnapshot) == 96, "MicaPerCpuSchedSnapshot must be 96 bytes");

// Comprehensive 100% Clean-Room NT x64 Scheduler & SMP Telemetry (SSN 0xB7)
struct MicaSchedulerSmpTelemetry {
    uint32_t onlineCores{0};
    uint32_t numaNodeCount{0};
    uint32_t apicModeX2{0};
    uint32_t readySummaryMask{0};       // Live 32-bit O(1) priority ReadySummary bitmask!
    uint64_t activeProcessorMask{0};
    uint64_t balanceSetScans{0};        // KeBalanceSetManager periodic starvation scans
    uint64_t starvationBoosts{0};       // Anti-inversion priority 15 starvation boosts applied
    uint64_t priorityClassChanges{0};   // SetPriorityClass transitions
    uint64_t realtimePreemptions{0};    // Immediate RT (16..31) priority preemptions
    uint64_t idealProcessorHits{0};     // Soft-affinity Ideal Processor matches
    uint64_t workStealMigrations{0};    // Idle-core work-stealing dispatches
    uint64_t ipiGenericCallsTotal{0};   // KeIpiGenericCall all-cores synchronized barriers
    uint64_t ipiGenericCoreExecs{0};    // Total per-core callbacks executed at IPI_LEVEL (14)
    uint64_t tlbShootdownsTotal{0};     // Cross-core TLB shootdown broadcasts (incl. busy Ring-3 APs!)
    uint64_t tlbShootdownCoreAcks{0};   // Per-AP verified hardware TLB flush acknowledgments
    uint64_t crossCoreDpcsQueued{0};    // KeSetTargetProcessorDpc cross-core DPCs queued
    uint64_t crossCoreDpcsRetired{0};   // Cross-core DPCs retired on target AP at CR8 == 2
    uint64_t apClockDpcsTotal{0};       // AP-core 100 Hz Clock DPCs retired at CR8 == 2
    uint32_t callerPriorityClass{0};    // Calling process Win32 priority class
    int32_t  callerBasePriority{0};     // Calling process NT base priority (1..31)
    uint32_t callerIdealProcessor{0};   // Calling process ideal processor
    uint32_t reserved0{0};
    MicaPerCpuSchedSnapshot perCpu[MICA_SCHED_SMP_MAX_CORES]{};
};

// Milestone 51: Authentic Windows NT x64 Processor Groups (KAFFINITY_EX / GROUP_AFFINITY / PROCESSOR_NUMBER)
struct MicaGroupAffinity {
    uint64_t mask{0};
    uint16_t group{0};
    uint16_t reserved[3]{};
};
static_assert(sizeof(MicaGroupAffinity) == 16, "MicaGroupAffinity must match WinNT GROUP_AFFINITY (16 B)");

struct MicaProcessorNumber {
    uint16_t group{0};
    uint8_t  number{0};
    uint8_t  reserved{0};
};
static_assert(sizeof(MicaProcessorNumber) == 4, "MicaProcessorNumber must match WinNT PROCESSOR_NUMBER (4 B)");

// Milestone 51: Authentic Windows 10/11 SYSTEM_CPU_SET_INFORMATION Descriptor (32 B)
struct MicaCpuSetInfo {
    uint32_t id{0};                    // Canonical CPU Set ID (0x100 + logicalCoreIdx)
    uint16_t group{0};                 // Processor Group (0..N-1)
    uint8_t  logicalProcessorIndex{0}; // Logical CPU within group
    uint8_t  coreIndex{0};             // Physical core index
    uint8_t  lastLevelCacheIndex{0};   // LLC domain index
    uint8_t  numaNodeIndex{0};         // Hardware ACPI SRAT NUMA node index
    uint8_t  efficiencyClass{0};       // Heterogeneous efficiency class
    uint8_t  schedulingClass{0};       // Heterogeneous scheduling class
    uint32_t allFlags{0};              // Bit 0: Parked, Bit 1: Allocated, Bit 2: AllocatedToTargetProcess
    uint64_t allocationTag{0};
    uint64_t reserved{0};
};
static_assert(sizeof(MicaCpuSetInfo) == 32, "MicaCpuSetInfo must be 32 bytes");

// Milestone 51: NtSetCpuSetInformation (SSN 0xC9) Request Block
struct MicaSetCpuSetsReq {
    uint64_t targetHandle{0};          // 0 / -1 / -2 = self, or process/thread handle
    uint32_t isThread{0};              // 0 = ProcessDefaultCpuSets, 1 = ThreadSelectedCpuSets
    uint32_t count{0};                 // 0 = clear CPU sets; 1..8 = set CPU Set IDs
    uint32_t cpuSetIds[8]{};
};
static_assert(sizeof(MicaSetCpuSetsReq) == 48, "MicaSetCpuSetsReq must be 48 bytes");

// Milestone 51: Hardware ACPI SRAT NUMA Topology Info (Class 0x4A)
struct MicaNumaTopologyInfo {
    uint32_t          highestNodeNumber{0};
    uint32_t          nodeCount{1};
    MicaGroupAffinity nodeProcessorMasks[4]{};
    uint64_t          nodeBasePhys[4]{};
    uint64_t          nodeLengthBytes[4]{};
};
static_assert(sizeof(MicaNumaTopologyInfo) == 136, "MicaNumaTopologyInfo must be 136 bytes");

} // namespace micant::abi
