// ============================================================================
// MicaNT: Canonical Per-CPU KPRCB, Parallel Multi-Core CR3 Scheduling,
//         Process Affinity & Reschedule IPI ABI
// (include/micant/shared/abi/kprcb.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, and native Win32 applications for authentic
//   Windows NT Symmetric Multiprocessing (SMP):
//     - Process Information Classes:
//         * MICA_PROCESS_INFO_EXIT_CODE     = 0  (ProcessBasicInformation / ExitCode)
//         * MICA_PROCESS_INFO_AFFINITY_MASK = 21 (ProcessAffinityMask)
//     - Optional CreateProcessW flag MICA_CREATE_SMP_PARALLEL (0x02000000)
//       mapped via MicaStartupStdio::flags |= MICA_STARTF_SMP_PARALLEL (0x800)
//     - Per-CPU KPRCB telemetry snapshot (MicaCpuPrcbSnapshot & MicaKprcbTelemetry)
//       queried via NtQueryKprcbTelemetry (SSN 0xB2)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// Canonical NT Process Information Classes (NtQueryInformationProcess 0x19 / NtSetInformationProcess 0x1C)
inline constexpr uint32_t MICA_PROCESS_INFO_EXIT_CODE      = 0u;
inline constexpr uint32_t MICA_PROCESS_INFO_AFFINITY_MASK  = 21u;
inline constexpr uint32_t MICA_PROCESS_INFO_SESSION_ID     = 24u; // ProcessSessionInformation

// Win32 CreateProcessW creation flag & MicaStartupStdio::flags bit for immediate SMP AP dispatch
inline constexpr uint32_t MICA_CREATE_SMP_PARALLEL         = 0x02000000u;
inline constexpr uint32_t MICA_STARTF_SMP_PARALLEL         = 0x00000800u;

inline constexpr uint32_t MICA_MAX_KPRCB_REPORTED_CPUS     = 8u;

struct MicaProcessAffinityInfo {
    uint64_t processAffinityMask{0};
    uint64_t systemAffinityMask{0};
};
static_assert(sizeof(MicaProcessAffinityInfo) == 16, "MicaProcessAffinityInfo must be 16 bytes");

struct MicaCpuPrcbSnapshot {
    uint32_t logicalCoreIdx{0};
    uint32_t hardwareApicId{0};
    uint32_t online{0};
    uint32_t currentPid{0};
    uint64_t cr3Switches{0};
    uint64_t processDispatches{0};
    uint64_t rescheduleIpis{0};
    uint64_t apClockTicks{0};
    uint64_t apPreemptions{0};
    uint64_t syscallMigrationsToBsp{0};
    uint64_t crossCoreMigrations{0};
    uint64_t r3SyscallsHandled{0};
};
static_assert(sizeof(MicaCpuPrcbSnapshot) == 80, "MicaCpuPrcbSnapshot must be 80 bytes");

struct MicaKprcbTelemetry {
    uint32_t            onlineCores{0};
    uint32_t            activeCoresMask{0};
    uint64_t            totalApCr3Dispatches{0};
    uint64_t            totalApCr3Switches{0};
    uint64_t            totalApPreemptions{0};
    uint64_t            totalRescheduleIpisSent{0};
    uint64_t            totalSyscallMigrations{0};
    uint64_t            totalCrossCoreMigrations{0};
    MicaCpuPrcbSnapshot cpus[MICA_MAX_KPRCB_REPORTED_CPUS]{};
};
static_assert(sizeof(MicaKprcbTelemetry) == 696, "MicaKprcbTelemetry must be 696 bytes");

} // namespace micant::abi
