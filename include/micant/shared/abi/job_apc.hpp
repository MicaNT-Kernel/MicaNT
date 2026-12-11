// ============================================================================
// MicaNT: Canonical NT Job Objects (PsJob) & User-Mode Asynchronous Procedure
//         Calls (KeApc) ABI
// (include/micant/shared/abi/job_apc.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, and native Win32 applications for authentic
//   Windows NT Job Objects & User-Mode Alertable APC Delivery:
//     - Isolated per-process Job Object handles (MICA_JOB_HANDLE_TAG = 0x36000000)
//     - Named / anonymous Job Objects (\BaseNamedObjects\...)
//     - Authentic Windows NT Job Limit Flags:
//         * JOB_OBJECT_LIMIT_ACTIVE_PROCESS
//         * JOB_OBJECT_LIMIT_PROCESS_MEMORY
//         * JOB_OBJECT_LIMIT_JOB_MEMORY
//         * JOB_OBJECT_LIMIT_BREAKAWAY_OK / SILENT_BREAKAWAY_OK
//         * JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
//     - Automatic child process Job inheritance on NtCreateUserProcess (0x58)
//     - Authentic Job-to-IOCP completion packet notifications (NEW_PROCESS,
//       EXIT_PROCESS, ABNORMAL_EXIT_PROCESS, ACTIVE_PROCESS_LIMIT,
//       ACTIVE_PROCESS_ZERO, PROCESS_MEMORY_LIMIT, JOB_MEMORY_LIMIT)
//     - Per-thread FIFO User-Mode APC queues (NtQueueApcThread 0xAD,
//       NtTestAlert 0xAE, NtDelayExecution 0xAF, alertable WaitForSingle/Multiple)
//     - Ring-3 ntdll!KiUserApcDispatcher(MicaApcCallFrame*, MicaContext64*)
//       chaining FIFO APCs via NtContinue(ctx, testAlert=1) on BSP & AP cores!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// Unique 8-bit handle tag for per-process NT Job Object handles (disjoint from
// 0x30=Ob, 0x34=Pipe, 0x38=ALPC, 0x3C=Token, 0x3E=IOCP, 0x40=SMP Thread,
// 0x50=RegKey, 0x5E=Section, 0x60=TCP, 0x61=UDP, 0x70=Audio)
inline constexpr uint64_t MICA_JOB_HANDLE_TAG = 0x36000000ULL;

// Startup flags extension for CREATE_BREAKAWAY_FROM_JOB on MicaStartupStdio::flags
inline constexpr uint32_t MICA_STARTF_BREAKAWAY_JOB = 0x00000400u;

// Canonical NT Job & Alertable APC Status Codes
inline constexpr uint32_t MICA_STATUS_USER_APC          = 0x000000C0u; // Win32 WAIT_IO_COMPLETION (192)
inline constexpr uint32_t MICA_STATUS_ALERTED           = 0x00000101u;
inline constexpr uint32_t MICA_STATUS_QUOTA_EXCEEDED    = 0xC0000044u; // Win32 ERROR_NOT_ENOUGH_QUOTA (1816)
inline constexpr uint32_t MICA_STATUS_COMMITMENT_LIMIT  = 0xC000012Du; // Win32 ERROR_COMMITMENT_LIMIT (1455)

// Canonical Windows NT Job Access Rights
inline constexpr uint32_t MICA_JOB_OBJECT_ASSIGN_PROCESS        = 0x00000001u;
inline constexpr uint32_t MICA_JOB_OBJECT_SET_ATTRIBUTES        = 0x00000002u;
inline constexpr uint32_t MICA_JOB_OBJECT_QUERY                 = 0x00000004u;
inline constexpr uint32_t MICA_JOB_OBJECT_TERMINATE             = 0x00000008u;
inline constexpr uint32_t MICA_JOB_OBJECT_ALL_ACCESS            = 0x001F001Fu;

// Canonical Windows NT JOB_OBJECT_LIMIT_* Flags
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_WORKINGSET                 = 0x00000001u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_PROCESS_TIME               = 0x00000002u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_JOB_TIME                   = 0x00000004u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_ACTIVE_PROCESS             = 0x00000008u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_AFFINITY                   = 0x00000010u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_PRIORITY_CLASS             = 0x00000020u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_PROCESS_MEMORY             = 0x00000100u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_JOB_MEMORY                 = 0x00000200u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_BREAKAWAY_OK               = 0x00000800u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK        = 0x00001000u;
inline constexpr uint32_t MICA_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE          = 0x00002000u;

// Canonical Windows NT JOBOBJECTINFOCLASS Values
inline constexpr uint32_t MICA_JobObjectBasicAccountingInformation         = 1u;
inline constexpr uint32_t MICA_JobObjectBasicLimitInformation              = 2u;
inline constexpr uint32_t MICA_JobObjectBasicProcessIdList                 = 3u;
inline constexpr uint32_t MICA_JobObjectAssociateCompletionPortInformation = 7u;
inline constexpr uint32_t MICA_JobObjectExtendedLimitInformation           = 9u;
inline constexpr uint32_t MICA_JobObjectCpuRateControlInformation          = 15u;

// Canonical Windows NT JOB_OBJECT_CPU_RATE_CONTROL_* Flags
inline constexpr uint32_t MICA_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE          = 0x00000001u;
inline constexpr uint32_t MICA_JOB_OBJECT_CPU_RATE_CONTROL_WEIGHT_BASED    = 0x00000002u;
inline constexpr uint32_t MICA_JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP        = 0x00000004u;
inline constexpr uint32_t MICA_JOB_OBJECT_CPU_RATE_CONTROL_NOTIFY          = 0x00000008u;

// Canonical Windows NT JOB_OBJECT_MSG_* IOCP Notification Codes
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_END_OF_JOB_TIME              = 1u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_END_OF_PROCESS_TIME          = 2u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_LIMIT         = 3u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_ACTIVE_PROCESS_ZERO          = 4u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_NEW_PROCESS                  = 6u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_EXIT_PROCESS                 = 7u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_ABNORMAL_EXIT_PROCESS        = 8u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_PROCESS_MEMORY_LIMIT         = 9u;
inline constexpr uint32_t MICA_JOB_OBJECT_MSG_JOB_MEMORY_LIMIT             = 10u;

// ============================================================================
// 1. Canonical NT Job Object Information Structures
// ============================================================================

struct MicaJobBasicAccountingInfo {
    uint64_t totalUserTime{0};
    uint64_t totalKernelTime{0};
    uint32_t totalProcesses{0};
    uint32_t activeProcesses{0};
    uint32_t totalTerminatedProcesses{0};
    uint32_t totalPageFaultCount{0};
    uint64_t peakProcessMemoryUsed{0};
    uint64_t peakJobMemoryUsed{0};
};
static_assert(sizeof(MicaJobBasicAccountingInfo) == 48, "MicaJobBasicAccountingInfo must be 48 bytes");

struct MicaJobBasicLimitInfo {
    uint32_t limitFlags{0};
    uint32_t activeProcessLimit{0};
    uint32_t priorityClass{0};
    uint32_t reserved0{0};
    uint64_t affinity{0};
    uint64_t perProcessUserTimeLimit{0};
};
static_assert(sizeof(MicaJobBasicLimitInfo) == 32, "MicaJobBasicLimitInfo must be 32 bytes");

struct MicaJobExtendedLimitInfo {
    MicaJobBasicLimitInfo basicLimitInfo{};
    uint64_t              processMemoryLimit{0};
    uint64_t              jobMemoryLimit{0};
    uint64_t              peakProcessMemoryUsed{0};
    uint64_t              peakJobMemoryUsed{0};
};
static_assert(sizeof(MicaJobExtendedLimitInfo) == 64, "MicaJobExtendedLimitInfo must be 64 bytes");

struct MicaJobAssociateCompletionPort {
    uint64_t completionKey{0};
    uint64_t completionPort{0};
};
static_assert(sizeof(MicaJobAssociateCompletionPort) == 16, "MicaJobAssociateCompletionPort must be 16 bytes");

struct MicaJobProcessIdList {
    uint32_t numberOfAssignedProcesses{0};
    uint32_t numberOfProcessIdsInList{0};
    uint32_t processIdList[16]{};
};
static_assert(sizeof(MicaJobProcessIdList) == 72, "MicaJobProcessIdList must be 72 bytes");

// Milestone 51: Canonical Windows NT JOBOBJECT_CPU_RATE_CONTROL_INFORMATION (Class 15)
struct MicaJobCpuRateControlInfo {
    uint32_t controlFlags{0};     // MICA_JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | HARD_CAP / WEIGHT_BASED
    uint32_t cpuRate{0};          // 1..10000 (hundredths of a percent; e.g. 2500 = 25% hard cap) or weight 1..9
    uint32_t outThrottleCount{0}; // Observed hard-cap throttle events on query
    uint32_t outThrottledTicks{0};// Total 10ms timer ticks spent throttled on query
};
static_assert(sizeof(MicaJobCpuRateControlInfo) == 16, "MicaJobCpuRateControlInfo must be 16 bytes");

// ============================================================================
// 2. Syscall Parameter Blocks (SSNs 0xA8..0xAF, 0xB1)
// ============================================================================

struct MicaCreateJobReq {
    char     name[64]{};
    uint32_t desiredAccess{MICA_JOB_OBJECT_ALL_ACCESS};
    uint32_t openExistingOnly{0};
    uint64_t outJobHandle{0};
};
static_assert(sizeof(MicaCreateJobReq) == 80, "MicaCreateJobReq must be 80 bytes");

struct MicaJobInfoReq {
    uint64_t jobHandle{0};
    uint32_t infoClass{0};
    uint32_t bufLen{0};
    uint64_t bufVa{0};
    uint32_t outReturnLen{0};
    uint32_t reserved{0};
};
static_assert(sizeof(MicaJobInfoReq) == 32, "MicaJobInfoReq must be 32 bytes");

struct MicaQueueApcReq {
    uint64_t threadHandle{0}; // 0 or -2 = current thread, 0x4000000x = AP thread, else TID
    uint64_t apcRoutineVa{0};
    uint64_t arg1{0};
    uint64_t arg2{0};
    uint64_t arg3{0};
};
static_assert(sizeof(MicaQueueApcReq) == 40, "MicaQueueApcReq must be 40 bytes");

// Pushed onto Ring-3 user stack by kernel before entering ntdll!KiUserApcDispatcher(apc, ctx)
struct MicaApcCallFrame {
    uint64_t routineVa{0};
    uint64_t arg1{0};
    uint64_t arg2{0};
    uint64_t arg3{0};
};
static_assert(sizeof(MicaApcCallFrame) == 32, "MicaApcCallFrame must be 32 bytes");

struct MicaJobApcTelemetry {
    uint32_t activeJobs{0};
    uint32_t activeJobHandles{0};
    uint64_t totalJobsCreated{0};
    uint64_t totalJobsDestroyed{0};
    uint64_t totalJobAssignments{0};
    uint64_t totalJobInherited{0};
    uint64_t totalJobTerminations{0};
    uint64_t totalKillOnCloseTriggered{0};
    uint64_t totalQuotaDenials{0};
    uint64_t totalJobIocpMessages{0};
    uint64_t totalApcsQueued{0};
    uint64_t totalApcsDelivered{0};
    uint32_t pendingApcsCount{0};
    uint32_t apApcsDelivered{0};
};
static_assert(sizeof(MicaJobApcTelemetry) == 96, "MicaJobApcTelemetry must be 96 bytes");

} // namespace micant::abi
