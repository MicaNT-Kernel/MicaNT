// ============================================================================
// MicaNT: Canonical NT Scheduler, Thread Priority/Affinity, Per-Thread TLS,
//         Software IRQL & Kernel DPC ABI (include/micant/shared/abi/sched.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, and native multi-threaded Win32 applications:
//     - Authentic Windows NT IRQL levels (PASSIVE_LEVEL=0 .. HIGH_LEVEL=15)
//       mapped directly onto x86_64 hardware CR8 (LAPIC Task Priority Register)
//     - NT Thread creation flags (CREATE_SUSPENDED=0x4), priorities (0..31),
//       Win32 relative thread priorities (-15..+15), affinity masks
//     - Canonical TEB/PEB TLS offsets (PEB+0x80 64-bit atomic TlsBitmap,
//       TEB+0x800 64-slot TlsSlots[64]) & Win32 CRITICAL_SECTION layout
//     - NtSetInformationThread (0x63) / NtQueryInformationThread (0x5C) classes
//       & NtQuerySchedulerIrqlInfo (0x64) hardware telemetry struct
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

// Authentic Windows NT Software & Hardware IRQL Levels (x86_64 CR8 TPR Class)
inline constexpr uint8_t MICA_PASSIVE_LEVEL  = 0u;
inline constexpr uint8_t MICA_APC_LEVEL      = 1u;
inline constexpr uint8_t MICA_DISPATCH_LEVEL = 2u;
inline constexpr uint8_t MICA_CLOCK_LEVEL    = 13u;
inline constexpr uint8_t MICA_IPI_LEVEL      = 14u;
inline constexpr uint8_t MICA_HIGH_LEVEL     = 15u;

// Authentic Win32 Thread Creation & Priority Constants
inline constexpr uint32_t MICA_CREATE_SUSPENDED             = 0x00000004u;
inline constexpr int32_t  MICA_THREAD_PRIORITY_IDLE         = -15;
inline constexpr int32_t  MICA_THREAD_PRIORITY_LOWEST       = -2;
inline constexpr int32_t  MICA_THREAD_PRIORITY_BELOW_NORMAL = -1;
inline constexpr int32_t  MICA_THREAD_PRIORITY_NORMAL       = 0;
inline constexpr int32_t  MICA_THREAD_PRIORITY_ABOVE_NORMAL = 1;
inline constexpr int32_t  MICA_THREAD_PRIORITY_HIGHEST      = 2;
inline constexpr int32_t  MICA_THREAD_PRIORITY_TIME_CRITICAL = 15;
inline constexpr int32_t  MICA_THREAD_PRIORITY_ERROR_RETURN = 0x7FFFFFFF;

// NT Priority Scale (1..31, Normal Base = 8)
inline constexpr int8_t   MICA_NT_PRIORITY_MIN    = 1;
inline constexpr int8_t   MICA_NT_PRIORITY_NORMAL = 8;
inline constexpr int8_t   MICA_NT_PRIORITY_MAX    = 31;

// Per-Process PEB & Per-Thread TEB TLS Offsets (Zero-Syscall GS: Access!)
inline constexpr uint32_t MICA_PEB_TLS_BITMAP_OFFSET = 0x0080u; // uint64_t atomic bitmap (64 slots)
inline constexpr uint32_t MICA_TEB_TLS_SLOTS_OFFSET  = 0x0800u; // uint64_t TlsSlots[64] (512 bytes)
inline constexpr uint32_t MICA_TLS_MAX_SLOTS         = 64u;
inline constexpr uint32_t MICA_TLS_OUT_OF_INDEXES    = 0xFFFFFFFFu;

// NtQueryInformationThread (0x5C) / NtSetInformationThread (0x63) Info Classes
inline constexpr uint32_t MICA_THREAD_INFO_EXIT_CODE = 0u; // Query: uint32_t exitCode
inline constexpr uint32_t MICA_THREAD_INFO_PRIORITY  = 1u; // Query/Set: int32_t Win32 priority
inline constexpr uint32_t MICA_THREAD_INFO_AFFINITY  = 2u; // Query/Set: uint64_t affinityMask (returns previous)
inline constexpr uint32_t MICA_THREAD_INFO_BASIC     = 3u; // Query: MicaThreadBasicInfo

// Win32 CRITICAL_SECTION (40 bytes, user-mode atomic fast-path + kernel Event slow-path)
struct MicaCriticalSection {
    volatile int32_t  lockCount{0};      // 0 = unlocked, >0 = locked + waiters hint
    volatile uint32_t ownerTid{0};       // Owning thread TID (0 = unowned)
    volatile uint32_t recursionCount{0}; // Re-entrant lock depth for ownerTid
    uint32_t          spinCount{2000u};  // Multi-core spin iterations before kernel Event block
    void*             lockEvent{nullptr};// Lazily created Auto-Reset Event handle
    volatile uint32_t contendedWaits{0}; // Diagnostic counter of contended acquisitions
    uint32_t          reserved{0};
};
static_assert(sizeof(MicaCriticalSection) == 32);

struct MicaThreadBasicInfo {
    uint32_t threadId{0};
    uint32_t ownerPid{0};
    int32_t  basePriority{MICA_NT_PRIORITY_NORMAL};
    int32_t  dynamicPriority{MICA_NT_PRIORITY_NORMAL};
    uint64_t affinityMask{0};
    uint32_t suspendCount{0};
    uint32_t executedOnApicId{0xFFFFFFFFu};
    uint32_t exitCode{259u};
    uint32_t state{0};
};
static_assert(sizeof(MicaThreadBasicInfo) == 40);

struct MicaSchedulerIrqlInfo {
    uint32_t currentIrql{0};            // Current executing core IRQL (0 at Ring-3 return)
    uint32_t hwCr8Verified{0};          // 1 if hardware x86_64 CR8 read/write transitions verified
    uint32_t dpcSelfTestPassed{0};      // 1 if live DISPATCH_LEVEL DPC queued & retired on KeLowerIrql
    uint32_t onlineCores{0};
    uint64_t totalIrqlRaises{0};
    uint64_t totalIrqlLowers{0};
    uint64_t totalDpcsQueued{0};
    uint64_t totalDpcsRetired{0};
    uint64_t totalClockDpcs{0};
    uint64_t totalPrioritySwitches{0};
    uint64_t totalPriorityBoosts{0};
    uint64_t totalThreadsCreated{0};
    uint64_t totalThreadsSuspended{0};
    uint64_t totalThreadsResumed{0};
};
static_assert(sizeof(MicaSchedulerIrqlInfo) == 96);

inline constexpr int8_t win32PriorityToNt(int32_t win32Prio) noexcept {
    if (win32Prio <= MICA_THREAD_PRIORITY_IDLE) return 1;
    if (win32Prio >= MICA_THREAD_PRIORITY_TIME_CRITICAL) return 15;
    int32_t nt = static_cast<int32_t>(MICA_NT_PRIORITY_NORMAL) + win32Prio;
    if (nt < MICA_NT_PRIORITY_MIN) nt = MICA_NT_PRIORITY_MIN;
    if (nt > MICA_NT_PRIORITY_MAX) nt = MICA_NT_PRIORITY_MAX;
    return static_cast<int8_t>(nt);
}

inline constexpr int32_t ntPriorityToWin32(int8_t ntPrio) noexcept {
    if (ntPrio <= 1) return MICA_THREAD_PRIORITY_IDLE;
    if (ntPrio >= 15) return MICA_THREAD_PRIORITY_TIME_CRITICAL;
    return static_cast<int32_t>(ntPrio) - static_cast<int32_t>(MICA_NT_PRIORITY_NORMAL);
}

} // namespace micant::abi
