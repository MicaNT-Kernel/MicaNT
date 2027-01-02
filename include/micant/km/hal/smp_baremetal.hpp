// ============================================================================
// MicaNT: Sovereign Freestanding Multi-Core x86_64 SMP Engine
// (smp_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal Symmetric Multiprocessing
//   bring-up and multi-core Ring-3 thread dispatch engine compiled directly into
//   ntoskrnl.exe.
//
//   Implements authentic hardware multi-core execution on x86_64 silicon:
//     - Real ACPI 2.0 RSDP -> XSDT/RSDT -> MADT ("APIC") hardware processor parser
//     - Real 16-bit Real Mode -> 32-bit Protected Mode -> 64-bit Long Mode AP
//       bootstrap trampoline copied to physical 0x00008000 (SIPI Vector 0x08)
//     - Real Local APIC INIT - SIPI - SIPI hardware startup protocol (xAPIC + x2APIC)
//     - Per-CPU cache-line-aligned KPCR bound to hardware IA32_GS_BASE (0xC0000101)
//     - Per-CPU 64-bit GDT + TSS64 + SYSCALL MSRs (STAR/LSTAR/SFMASK) on EVERY AP
//     - True Multi-Core Ring-3 Win32 Thread Dispatch (CreateThread -> AP IRETQ CPL=3)
//     - Hardware Ticket Spinlock (atomic lock xadd) & multi-core contention benchmark
//     - Real Inter-Processor Interrupt (IPI Vector 0x3E) waking halted APs out of HLT
//
// Clean-Room ISO C++23. Zero mocks, zero third-party dependencies.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/hal/cpu.hpp"
#include "micant/km/hal/idt.hpp"
#include "micant/km/hal/irql_dpc_baremetal.hpp"
#include "micant/km/hal/smap_uaccess.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/shared/abi/sched.hpp"
#include "micant/shared/abi/sched_smp.hpp"
#include "micant/shared/abi/kprcb.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/shared/abi/ddk.hpp"

namespace micant::km::smp_baremetal {

inline constexpr size_t   MAX_HW_CORES             = 16;
inline constexpr size_t   MAX_SMP_THREADS          = 32;
inline constexpr uint64_t SMP_WORKER_STACK_BASE    = 0x00000080'20000000ULL; // 32 slots x 128 KiB = 4 MiB
inline constexpr uint64_t SMP_WORKER_STACK_STRIDE  = 0x00000000'00020000ULL; // 128 KiB per worker stack
inline constexpr uint64_t SMP_WORKER_TEB_BASE      = 0x00000080'20800000ULL; // 32 slots x 16 KiB (4K TEB + 8K TLS)
inline constexpr uint64_t SMP_WORKER_TEB_STRIDE    = 0x00000000'00004000ULL; // 16 KiB stride per worker
inline constexpr size_t   MAX_SYS_THREADS          = 8;
inline constexpr uint64_t SYS_THREAD_HANDLE_TAG    = 0x44000000ULL;
inline constexpr uint64_t AP_TRAMPOLINE_PHYS       = 0x00008000ULL;
inline constexpr uint8_t  AP_TRAMPOLINE_VECTOR     = 0x08;
inline constexpr uint64_t AP_MAILBOX_PHYS          = 0x00008200ULL;
inline constexpr uint8_t  VECTOR_AP_CLOCK_TIMER    = 0x32;
inline constexpr uint8_t  VECTOR_SMP_IPI           = 0x3E;
inline constexpr uint32_t BENCH_ITERS_PER_CORE     = 25000;
inline constexpr uint64_t INVALID_THREAD_SLOT      = ~0ULL;
inline constexpr uint64_t INVALID_PROC_SLOT        = ~0ULL;
inline constexpr uint64_t SMP_THREAD_HANDLE_TAG    = 0x40000000ULL;
inline constexpr uint32_t SMP_STILL_ACTIVE         = 259u;

// ============================================================================
// 1. Hardware Ticket Spinlock (True Atomic x86_64 Serialization)
// ============================================================================

class TicketSpinLock {
private:
    alignas(64) volatile uint32_t m_nextTicket{0};
    alignas(64) volatile uint32_t m_nowServing{0};

public:
    void reset() noexcept {
        __atomic_store_n(&m_nextTicket, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_nowServing, 0u, __ATOMIC_RELAXED);
    }

    void lock() noexcept {
        uint32_t myTicket = __atomic_fetch_add(&m_nextTicket, 1u, __ATOMIC_RELAXED);
        while (__atomic_load_n(&m_nowServing, __ATOMIC_ACQUIRE) != myTicket) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    void unlock() noexcept {
        uint32_t cur = __atomic_load_n(&m_nowServing, __ATOMIC_RELAXED);
        __atomic_store_n(&m_nowServing, cur + 1u, __ATOMIC_RELEASE);
    }
};

// ============================================================================
// 2. Per-CPU Kernel Processor Control Region (KPCR64 + KPRCB64, Cache-Line Aligned)
// ============================================================================

struct alignas(64) KprcbBareMetal64 {
    volatile uint64_t activeProcessSlot{INVALID_PROC_SLOT};
    volatile uint32_t currentPid{0};
    volatile uint32_t currentTid{0};
    volatile uint32_t reschedulePending{0};
    volatile uint32_t apTimerArmed{0};
    volatile uint32_t quantumCounter{0};
    volatile uint32_t reserved0{0};
    volatile uint64_t cr3Switches{0};
    volatile uint64_t processDispatches{0};
    volatile uint64_t rescheduleIpisReceived{0};
    volatile uint64_t apClockTicks{0};
    volatile uint64_t apPreemptions{0};
    volatile uint64_t syscallMigrationsToBsp{0};
    volatile uint64_t crossCoreMigrations{0};
    // Milestone 47: Per-CPU Time Accounting, KeIpiGenericCall & Verified TLB Shootdowns
    volatile uint64_t idleTicks{0};
    volatile uint64_t kernelTicks{0};
    volatile uint64_t userTicks{0};
    volatile uint64_t ipiGenericCount{0};
    volatile uint64_t tlbFlushCount{0};
    volatile uint64_t lastIpiCallSeq{0};
    volatile uint64_t lastTlbGen{0};
};

struct alignas(64) KpcrBareMetal64 {
    uint64_t self{0};                       // +0x00: GS:[0x00] self pointer
    uint64_t kernelStackTop{0};             // +0x08: GS:[0x08] Dedicated 48 KB Ring-0 SYSCALL/IRQ stack top
    uint32_t logicalCoreIdx{0};             // +0x10: 0=BSP, 1..N-1=APs
    uint32_t hardwareApicId{0};             // +0x14: GS:[0x14] Hardware LAPIC ID read on this core
    uint64_t bootTsc{0};                    // +0x18: RDTSC captured on this core at Long Mode entry
    volatile uint32_t onlineFlag{0};        // +0x20: 1 once AP reached 64-bit Long Mode + KPCR bound
    volatile uint32_t verifiedGsApic{0};    // +0x24: Hardware APIC ID read back via GS:[0x14]
    volatile uint32_t benchItersDone{0};    // +0x28: Completed spinlock benchmark iterations
    volatile uint32_t ipiReceived{0};       // +0x2C: Live hardware IPIs (Vector 0x3E) handled on this core
    uint8_t  isBsp{0};                      // +0x30
    uint8_t  madtApicId{0};                 // +0x31
    volatile uint8_t r3Armed{0};            // +0x32: 1 once per-CPU GDT64 + TSS64 + SYSCALL MSRs armed
    uint8_t  pad0[5]{};                     // +0x33..+0x37
    uint64_t savedUserRsp{0};               // +0x38: GS:[0x38] per-CPU Ring-3 RSP saved on SWAPGS SYSCALL
    uint64_t savedReturnRip{0};             // +0x40: GS:[0x40] Ring-0 return RIP after AP thread/proc exits
    uint64_t savedReturnRsp{0};             // +0x48: GS:[0x48] Ring-0 return RSP after AP thread/proc exits
    uint64_t savedGprs[8]{};                // +0x50..+0x8F: rbx,rbp,rdi,rsi,r12,r13,r14,r15
    volatile uint32_t r3ThreadsExecuted{0}; // +0x90: Total Ring-3 Win32 threads executed on this core
    volatile uint32_t r3SyscallsHandled{0}; // +0x94: Total Ring-3 SYSCALLs handled via SWAPGS on this core
    volatile uint64_t activeThreadSlot{INVALID_THREAD_SLOT};  // +0x98
    volatile uint64_t pendingThreadSlot{INVALID_THREAD_SLOT}; // +0xA0
    volatile uint64_t activeSysThreadSlot{INVALID_THREAD_SLOT}; // +0xA8
    // Per-CPU KPRCB (Kernel Processor Control Block) for Parallel Multi-Core CR3 Scheduling!
    KprcbBareMetal64  prcb{};
    // Per-CPU hardware GDT64 + TSS64 + GDTR64 (Intel SDM: each CPU core owns its own TSS descriptor!)
    alignas(16) micant::cpu::GdtTable64         gdt{};
    alignas(16) micant::cpu::TaskStateSegment64 tss{};
    micant::cpu::Gdtr64                         gdtr{};
};
static_assert(offsetof(KpcrBareMetal64, self) == 0x00);
static_assert(offsetof(KpcrBareMetal64, kernelStackTop) == 0x08);
static_assert(offsetof(KpcrBareMetal64, hardwareApicId) == 0x14);
static_assert(offsetof(KpcrBareMetal64, ipiReceived) == 0x2C);
static_assert(offsetof(KpcrBareMetal64, savedUserRsp) == 0x38);
static_assert(offsetof(KpcrBareMetal64, savedReturnRip) == 0x40);
static_assert(offsetof(KpcrBareMetal64, savedReturnRsp) == 0x48);
static_assert(offsetof(KpcrBareMetal64, savedGprs) == 0x50);

// Dedicated 64 KB stacks (16 KB idle + 48 KB SYSCALL/IRQ) + disjoint 8 KB IST1 (#DF), IST2 (NMI), IST3 (#MC) stacks for up to 16 hardware cores
alignas(4096) inline uint8_t s_apKernelStacks[MAX_HW_CORES][65536]{};
alignas(4096) inline uint8_t s_apIst1Stacks[MAX_HW_CORES][8192]{};
alignas(4096) inline uint8_t s_apIst2Stacks[MAX_HW_CORES][8192]{};
alignas(4096) inline uint8_t s_apIst3Stacks[MAX_HW_CORES][8192]{};

// ============================================================================
// 2b. Hardware Multi-Core Ring-3 Worker Thread Descriptor
// ============================================================================

enum class SmpThreadState : uint32_t {
    Free        = 0,
    Dispatched  = 1,
    Running     = 2,
    Terminated  = 3,
    Suspended   = 4,
    ReadyQueued = 5
};

struct alignas(64) SmpThreadSlot {
    volatile uint32_t state{0};          // SmpThreadState
    uint32_t          ownerPid{0};
    uint32_t          threadId{0};
    uint32_t          targetCoreIdx{0};
    volatile uint32_t executedOnApicId{0};
    volatile uint32_t exitCode{SMP_STILL_ACTIVE};
    volatile uint32_t syscallsExecuted{0};
    uint32_t          pagesMapped{0};
    uint64_t          cr3Phys{0};
    uint64_t          startAddress{0};
    uint64_t          parameter{0};
    uint64_t          exitThunkAddress{0};
    uint64_t          userStackTop{0};
    uint64_t          tebVa{0};
    int8_t            basePriority{micant::abi::MICA_NT_PRIORITY_NORMAL};
    int8_t            dynamicPriority{micant::abi::MICA_NT_PRIORITY_NORMAL};
    uint8_t           pipBoostActive{0};
    int8_t            pipSavedPriority{0};
    volatile uint32_t suspendCount{0};
    volatile uint32_t forceTerminate{0};
    uint32_t          idealCoreIdx{0xFFFFFFFFu};
    uint64_t          affinityMask{0xFULL};
};

// ============================================================================
// 3. Real ACPI 2.0 RSDP -> XSDT/RSDT -> MADT ("APIC") Structures
// ============================================================================

#pragma pack(push, 1)
struct AcpiRsdp20 {
    char     signature[8]; // "RSD PTR "
    uint8_t  checksum;
    char     oemId[6];
    uint8_t  revision;
    uint32_t rsdtAddress;
    uint32_t length;
    uint64_t xsdtAddress;
    uint8_t  extChecksum;
    uint8_t  reserved[3];
};

struct AcpiSdtHeader {
    uint32_t signature;
    uint32_t length;
    uint8_t  revision;
    uint8_t  checksum;
    char     oemId[6];
    char     oemTableId[8];
    uint32_t oemRevision;
    uint32_t creatorId;
    uint32_t creatorRevision;
};

struct ApBootstrapMailbox {
    uint64_t cr3Phys;          // 0x8200
    uint64_t entryRip;         // 0x8208 (&KiApSystemStartup64)
    uint64_t stackTop;         // 0x8210 (per-AP stack top)
    uint64_t logicalCoreIdx;   // 0x8218 (arg1 passed in RCX)
    uint64_t reserved0;        // 0x8220
    uint64_t reserved1;        // 0x8228
    uint16_t gdtrLimit;        // 0x8230
    uint32_t gdtrBase;         // 0x8232
    uint16_t gdtrPad[5];       // 0x8236..0x823F
    uint64_t gdtEntries[4];    // 0x8240..0x825F: 0x00 Null, 0x08 Code32, 0x10 Code64, 0x18 Data
    uint16_t idtrLimit;        // 0x8260
    uint64_t idtrBase;         // 0x8262
};
#pragma pack(pop)
static_assert(offsetof(ApBootstrapMailbox, cr3Phys) == 0x00);
static_assert(offsetof(ApBootstrapMailbox, entryRip) == 0x08);
static_assert(offsetof(ApBootstrapMailbox, stackTop) == 0x10);
static_assert(offsetof(ApBootstrapMailbox, logicalCoreIdx) == 0x18);
static_assert(offsetof(ApBootstrapMailbox, gdtrLimit) == 0x30);
static_assert(offsetof(ApBootstrapMailbox, gdtEntries) == 0x40);
static_assert(offsetof(ApBootstrapMailbox, idtrLimit) == 0x60);

// ============================================================================
// 4. Bare-Metal Multi-Core SMP Executive & Ring-3 Thread Dispatch Engine
// ============================================================================

extern "C" void KiApSystemStartup64(uint64_t logicalCoreIdx);
extern "C" void KiApIpiHandler();
extern "C" void KiApSystemCall64Entry();

struct ApLaunchArgs {
    uint64_t kpcrAddr;   // +0x00
    uint64_t tebVa;      // +0x08
    uint64_t userRsp;    // +0x10
    uint64_t entryRip;   // +0x18
    uint64_t arg1Rcx;    // +0x20
    uint64_t arg2Rdx;    // +0x28
    uint64_t launchCr3;  // +0x30
};

struct ApCr3LaunchArgs {
    uint64_t kpcrAddr;     // +0x00
    uint64_t tebVa;        // +0x08
    uint64_t procCr3;      // +0x10
    uint64_t trapFramePtr; // +0x18
    uint64_t fxStatePtr;   // +0x20
    uint64_t fsBase;       // +0x28
};

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
extern "C" void KiKvaLaunchApThreadRing3(const ApLaunchArgs* la) noexcept;
extern "C" void KiKvaLaunchApProcessRing3(const ApCr3LaunchArgs* la) noexcept;
#else
extern "C" inline void KiKvaLaunchApThreadRing3(const ApLaunchArgs*) noexcept {}
extern "C" inline void KiKvaLaunchApProcessRing3(const ApCr3LaunchArgs*) noexcept {}
#endif

class BareMetalSmpEngine {
public:
    struct KernelSystemThreadSlot {
        volatile uint32_t                 state{0};         // 0=Free, 1=Queued, 2=Running, 3=Completed
        uint32_t                          targetCoreIdx{1};
        volatile uint32_t                 executedApicId{0};
        volatile int32_t                  exitStatus{0};
        micant::abi::MicaSysThreadRoutineFn startRoutine{nullptr};
        void*                             startContext{nullptr};
    };

private:
    KpcrBareMetal64        m_kpcrs[MAX_HW_CORES]{};
    SmpThreadSlot          m_threads[MAX_SMP_THREADS]{};
    KernelSystemThreadSlot m_sysThreads[MAX_SYS_THREADS]{};
    volatile uint32_t      m_sysThreadsCreated{0};
    volatile uint32_t      m_sysThreadsCompleted{0};
    volatile uint32_t      m_sysThreadsActive{0};
    uint32_t               m_sysRrNextAp{1};
    TicketSpinLock         m_threadAllocLock{};
    uint32_t        m_nextThreadId{5001};
    uint32_t        m_rrNextApIdx{1};
    uint32_t        m_madtCoreCount{1};
    uint32_t        m_onlineCoreCount{1};
    uint32_t        m_bspApicId{0};
    uint64_t        m_lapicPhysBase{micant::hal::idt::LAPIC_DEFAULT_PHYSICAL_BASE};
    uint64_t        m_kernelCr3Phys{0};
    uint64_t        m_apSyscallEntryRip{0};
    volatile uint32_t m_wpCoresMask{0};
    volatile uint32_t m_nxeCoresMask{0};
    volatile uint32_t m_osxmmexcptCoresMask{0};
    volatile uint32_t m_smepCoresMask{0};
    volatile uint32_t m_smapCoresMask{0};
    volatile uint32_t m_umipCoresMask{0};
    volatile uint32_t m_fsgsbaseCoresMask{0};
    volatile uint32_t m_pceLockedCoresMask{0};
    volatile uint32_t m_dr7CleanCoresMask{0};
    volatile uint32_t m_ist123ArmedCoresMask{0};
    volatile uint32_t m_specCtrlCoresMask{0};
    volatile uint32_t m_osxsaveCoresMask{0};
    volatile uint32_t m_pkeCoresMask{0};
    volatile uint32_t m_pksCoresMask{0};
    volatile uint32_t m_pcideCoresMask{0};
    volatile uint32_t m_x2ApicCoresMask{0};
    volatile uint32_t m_cetCoresMask{0};
    volatile uint32_t m_patWcCoresMask{0};
    volatile uint32_t m_mceCoresMask{0};
    uint32_t          m_cpuSecurityCaps{0};
    uint32_t          m_extCpuSecurityCaps{0};
    uint64_t          m_archCapabilitiesMsr{0};
    micant::abi::MicaCoreSecuritySnapshot m_coreSecSnapshots[MAX_HW_CORES]{};
    using KptiUserCr3ResolverFn = uint64_t (*)(uint64_t kernelCr3Phys) noexcept;
    KptiUserCr3ResolverFn m_kptiUserCr3Resolver{nullptr};
    volatile uint32_t m_tlbShootdownCount{0};
    volatile uint64_t m_tlbGen{0};
    volatile uint64_t m_tlbShootdownCoreAcks{0};
    // Milestone 47: All-Cores Synchronized KeIpiGenericCall Barrier State (IPI_LEVEL 14)
    TicketSpinLock                     m_ipiCallLock{};
    micant::abi::MicaIpiBroadcastFn    m_ipiCallFn{nullptr};
    uint64_t                           m_ipiCallCtx{0};
    volatile uint64_t                  m_ipiCallSeq{0};
    volatile uint32_t                  m_ipiCallDoneMask{0};
    volatile uint64_t                  m_ipiGenericCallsTotal{0};
    volatile uint64_t                  m_ipiGenericCoreExecs{0};
    bool            m_isX2Apic{false};
    bool            m_madtParsed{false};
    bool            m_trampolineInstalled{false};

    // Multi-core hardware Ticket Spinlock benchmark state
    TicketSpinLock    m_benchLock{};
    volatile uint32_t m_benchGo{0};
    volatile uint32_t m_benchDoneCount{0};
    volatile uint64_t m_sharedProtectedCounter{0};
    uint64_t          m_benchExpectedTotal{0};
    bool              m_benchPassed{false};

    // Global Ring-3 multi-core telemetry & Milestone 42 Per-CPU KPRCB runner hook
    volatile uint32_t m_totalApR3ThreadsDispatched{0};
    volatile uint32_t m_totalApR3ThreadsQueued{0};
    volatile uint32_t m_totalApR3ThreadsCompleted{0};
    volatile uint32_t m_totalPerThreadTlsClones{0};
    volatile uint64_t m_totalThreadsSuspended{0};
    volatile uint64_t m_totalThreadsResumed{0};
    volatile uint64_t m_totalRescheduleIpisSent{0};
    uint32_t          m_apLapicBusHz{100000000u};
    using ApProcessRunnerFn = bool (*)(KpcrBareMetal64&);
    ApProcessRunnerFn m_apProcessRunner{nullptr};

    static inline uint64_t readTsc() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 0;
#endif
    }

    static inline void spinDelayCycles(uint64_t cycles) noexcept {
        uint64_t start = readTsc();
        while ((readTsc() - start) < cycles) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    void writeLapicReg(uint32_t regOff, uint32_t val) const noexcept {
        auto* lapic = reinterpret_cast<volatile uint32_t*>(m_lapicPhysBase);
        lapic[regOff / 4] = val;
        (void)lapic[micant::hal::idt::LAPIC_REG_ID / 4]; // Memory fence readback
    }

    uint32_t readLapicReg(uint32_t regOff) const noexcept {
        auto* lapic = reinterpret_cast<volatile uint32_t*>(m_lapicPhysBase);
        return lapic[regOff / 4];
    }

    void waitIcrIdle() const noexcept {
        for (uint32_t i = 0; i < 1000000; ++i) {
            if ((readLapicReg(micant::hal::idt::LAPIC_REG_ICR_LOW) & (1u << 12)) == 0) return;
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
    }

    static constexpr uint32_t X2APIC_MSR_ID  = 0x802u;
    static constexpr uint32_t X2APIC_MSR_TPR = 0x808u;
    static constexpr uint32_t X2APIC_MSR_EOI = 0x80Bu;
    static constexpr uint32_t X2APIC_MSR_SVR = 0x80Fu;
    static constexpr uint32_t X2APIC_MSR_ICR = 0x830u;

    void enableSelfLapic() const noexcept {
        if (m_isX2Apic) {
            uint64_t base = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_APIC_BASE);
            micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_APIC_BASE, base | (1ULL << 11) | (1ULL << 10));
            micant::cpu::cpuWrmsr(X2APIC_MSR_SVR, 0x1FFu);
            micant::cpu::cpuWrmsr(X2APIC_MSR_TPR, 0x00u);
        } else {
            writeLapicReg(micant::hal::idt::LAPIC_REG_SVR, 0x1FFu);
            writeLapicReg(micant::hal::idt::LAPIC_REG_TPR, 0x00u);
        }
    }

    void sendSelfEoi() const noexcept {
        if (m_isX2Apic) {
            micant::cpu::cpuWrmsr(X2APIC_MSR_EOI, 0);
        } else {
            writeLapicReg(micant::hal::idt::LAPIC_REG_EOI, 0);
        }
    }

    void sendIpiRaw(uint32_t targetApicId, uint32_t icrLow) const noexcept {
        if (m_isX2Apic) {
            uint64_t icr = (static_cast<uint64_t>(targetApicId) << 32) | static_cast<uint64_t>(icrLow);
            micant::cpu::cpuWrmsr(X2APIC_MSR_ICR, icr);
            return;
        }
        waitIcrIdle();
        writeLapicReg(micant::hal::idt::LAPIC_REG_ICR_HIGH, targetApicId << 24);
        writeLapicReg(micant::hal::idt::LAPIC_REG_ICR_LOW, icrLow);
        waitIcrIdle();
    }

    /**
     * @brief Arm an Application Processor with its own private 64-bit GDT (Ring 0 + Ring 3),
     *        its own private TSS64 (RSP0 = AP kernel stack), and hardware SYSCALL/SYSRET MSRs!
     */
    void armApForRing3(KpcrBareMetal64& kpcr) noexcept {
        std::memset(&kpcr.tss, 0, sizeof(kpcr.tss));
        kpcr.tss.rsp0 = kpcr.kernelStackTop;
        size_t coreIdx = (kpcr.logicalCoreIdx < MAX_HW_CORES) ? kpcr.logicalCoreIdx : 0;
        kpcr.tss.ist1 = (reinterpret_cast<uint64_t>(&s_apIst1Stacks[coreIdx][0]) + sizeof(s_apIst1Stacks[0])) & ~0xFULL;
        kpcr.tss.ist2 = (reinterpret_cast<uint64_t>(&s_apIst2Stacks[coreIdx][0]) + sizeof(s_apIst2Stacks[0])) & ~0xFULL;
        kpcr.tss.ist3 = (reinterpret_cast<uint64_t>(&s_apIst3Stacks[coreIdx][0]) + sizeof(s_apIst3Stacks[0])) & ~0xFULL;
        kpcr.tss.ioMapBase = sizeof(micant::cpu::TaskStateSegment64);

        std::memset(&kpcr.gdt, 0, sizeof(kpcr.gdt));
        kpcr.gdt.kernelCode.limitLow = 0xFFFF;
        kpcr.gdt.kernelCode.access = 0x9A;
        kpcr.gdt.kernelCode.limitHighAndFlags = 0xAF;

        kpcr.gdt.kernelData.limitLow = 0xFFFF;
        kpcr.gdt.kernelData.access = 0x92;
        kpcr.gdt.kernelData.limitHighAndFlags = 0xCF;

        kpcr.gdt.userCmCode.limitLow = 0xFFFF;
        kpcr.gdt.userCmCode.access = 0xFA;
        kpcr.gdt.userCmCode.limitHighAndFlags = 0xCF;

        kpcr.gdt.userData.limitLow = 0xFFFF;
        kpcr.gdt.userData.access = 0xF2;
        kpcr.gdt.userData.limitHighAndFlags = 0xCF;

        kpcr.gdt.userCode.limitLow = 0xFFFF;
        kpcr.gdt.userCode.access = 0xFA;
        kpcr.gdt.userCode.limitHighAndFlags = 0xAF;

        uint64_t tssBase = reinterpret_cast<uint64_t>(&kpcr.tss);
        kpcr.gdt.tssDesc.limitLow = sizeof(micant::cpu::TaskStateSegment64) - 1;
        kpcr.gdt.tssDesc.baseLow = static_cast<uint16_t>(tssBase & 0xFFFF);
        kpcr.gdt.tssDesc.baseMiddle = static_cast<uint8_t>((tssBase >> 16) & 0xFF);
        kpcr.gdt.tssDesc.access = 0x89; // Available 64-bit TSS
        kpcr.gdt.tssDesc.limitHighAndFlags = 0x00;
        kpcr.gdt.tssDesc.baseHigh = static_cast<uint8_t>((tssBase >> 24) & 0xFF);
        kpcr.gdt.tssDesc.baseUpper = static_cast<uint32_t>((tssBase >> 32) & 0xFFFFFFFF);
        kpcr.gdt.tssDesc.reserved = 0;

        kpcr.gdtr.limit = sizeof(micant::cpu::GdtTable64) - 1;
        kpcr.gdtr.base = reinterpret_cast<uint64_t>(&kpcr.gdt);

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint16_t tssSel = micant::cpu::SELECTOR_TSS64;
        __asm__ __volatile__(
            "lgdt %0\n\t"
            "pushq $0x10\n\t"
            "leaq 1f(%%rip), %%rax\n\t"
            "pushq %%rax\n\t"
            "lretq\n\t"
            "1:\n\t"
            "movw $0x18, %%ax\n\t"
            "movw %%ax, %%ds\n\t"
            "movw %%ax, %%es\n\t"
            "movw %%ax, %%ss\n\t"
            "xorw %%ax, %%ax\n\t"
            "movw %%ax, %%fs\n\t"
            "movw %%ax, %%gs\n\t"
            "ltr %1\n\t"
            :
            : "m"(kpcr.gdtr), "r"(tssSel)
            : "rax", "memory"
        );
#endif
        // Reloading GS resets IA32_GS_BASE to 0 -> re-bind private KPCR immediately!
        micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, kpcr.self);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0);

        // Program per-AP SYSCALL/EFER hardware MSRs (matching BSP EFER including SVME for KPP parity!)
        uint64_t efer = micant::cpu::cpuRdmsr(micant::cpu::MSR_EFER) | micant::cpu::EFER_SCE | micant::cpu::EFER_NXE;
        if (micant::cpu::hasSvmSupport()) {
            uint64_t vmCr = micant::cpu::cpuRdmsr(micant::cpu::MSR_AMD_VM_CR);
            if ((vmCr & (1ULL << 4)) == 0ULL) efer |= micant::cpu::EFER_SVME;
        }
        micant::cpu::cpuWrmsr(micant::cpu::MSR_EFER, efer);
        uint64_t star = (static_cast<uint64_t>(micant::cpu::KGDT64_R3_CMCODE) << 48) |
                        (static_cast<uint64_t>(micant::cpu::KGDT64_R0_CODE) << 32);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_STAR, star);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_LSTAR, m_apSyscallEntryRip ? m_apSyscallEntryRip : reinterpret_cast<uint64_t>(&KiApSystemCall64Entry));
        micant::cpu::cpuWrmsr(micant::cpu::MSR_SFMASK, micant::cpu::SFMASK_DEFAULT | 0x40000ULL); // Clear RFLAGS.AC on SYSCALL for SMAP!
        __atomic_store_n(&kpcr.r3Armed, static_cast<uint8_t>(1), __ATOMIC_RELEASE);
    }

    /**
     * @brief Transition THIS physical AP core into Ring 3 (CPL=3) inside the parent process's
     *        private CR3 address space to execute a live Win32 thread!
     *        Returns cleanly back to Ring 0 when the thread invokes NtTerminateThread (SSN 0x5B).
     */
    void executeRing3ThreadOnAp(KpcrBareMetal64& kpcr, uint64_t slotIdx) noexcept {
        if (slotIdx >= MAX_SMP_THREADS) return;
        auto& th = m_threads[slotIdx];
        __atomic_store_n(&th.executedOnApicId, kpcr.hardwareApicId, __ATOMIC_RELAXED);
        __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Running), __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr.activeThreadSlot, slotIdx, __ATOMIC_RELEASE);

        uint64_t entryRip = th.exitThunkAddress ? th.exitThunkAddress : th.startAddress;
        uint64_t arg1Rcx  = th.parameter;
        uint64_t arg2Rdx  = th.startAddress;
        uint64_t userRsp  = th.userStackTop;
        uint64_t tebVa    = th.tebVa;
        uint64_t procCr3  = th.cr3Phys;
        uint64_t kpcrAddr = kpcr.self;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Load parent process's hardware KPTI shadow User CR3 & IRETQ strictly inside .kvacode!
        uint64_t launchCr3 = m_kptiUserCr3Resolver ? m_kptiUserCr3Resolver(procCr3) : procCr3;
        ApLaunchArgs la{kpcrAddr, tebVa, userRsp, entryRip, arg1Rcx, arg2Rdx, launchCr3};
        KiKvaLaunchApThreadRing3(&la);
#else
        (void)entryRip; (void)arg1Rcx; (void)arg2Rdx; (void)userRsp; (void)tebVa; (void)procCr3; (void)kpcrAddr;
#endif
    }

    bool parseMadt(uint64_t rsdpPhys) noexcept {
        if (rsdpPhys == 0) return false;
        const auto* rsdp = reinterpret_cast<const AcpiRsdp20*>(rsdpPhys);
        if (std::memcmp(rsdp->signature, "RSD PTR ", 8) != 0) return false;

        const AcpiSdtHeader* madt = nullptr;
        constexpr uint32_t SIG_APIC = 0x43495041u; // "APIC"

        if (rsdp->revision >= 2 && rsdp->xsdtAddress != 0) {
            const auto* xsdt = reinterpret_cast<const AcpiSdtHeader*>(rsdp->xsdtAddress);
            if (xsdt->length >= sizeof(AcpiSdtHeader)) {
                size_t entries = (xsdt->length - sizeof(AcpiSdtHeader)) / sizeof(uint64_t);
                const auto* ptrs = reinterpret_cast<const uint64_t*>(rsdp->xsdtAddress + sizeof(AcpiSdtHeader));
                for (size_t i = 0; i < entries && i < 64; ++i) {
                    if (ptrs[i] == 0) continue;
                    const auto* hdr = reinterpret_cast<const AcpiSdtHeader*>(ptrs[i]);
                    if (hdr->signature == SIG_APIC) { madt = hdr; break; }
                }
            }
        }
        if (!madt && rsdp->rsdtAddress != 0) {
            const auto* rsdt = reinterpret_cast<const AcpiSdtHeader*>(static_cast<uint64_t>(rsdp->rsdtAddress));
            if (rsdt->length >= sizeof(AcpiSdtHeader)) {
                size_t entries = (rsdt->length - sizeof(AcpiSdtHeader)) / sizeof(uint32_t);
                const auto* ptrs = reinterpret_cast<const uint32_t*>(static_cast<uint64_t>(rsdp->rsdtAddress) + sizeof(AcpiSdtHeader));
                for (size_t i = 0; i < entries && i < 64; ++i) {
                    if (ptrs[i] == 0) continue;
                    const auto* hdr = reinterpret_cast<const AcpiSdtHeader*>(static_cast<uint64_t>(ptrs[i]));
                    if (hdr->signature == SIG_APIC) { madt = hdr; break; }
                }
            }
        }
        if (!madt || madt->length < 44) return false;

        const auto* base = reinterpret_cast<const uint8_t*>(madt);
        uint32_t lapicAddr = 0;
        std::memcpy(&lapicAddr, base + 36, sizeof(uint32_t));
        if (lapicAddr != 0) m_lapicPhysBase = lapicAddr;

        uint32_t count = 0;
        size_t pos = 44;
        while (pos + 2 <= madt->length && count < MAX_HW_CORES) {
            uint8_t type = base[pos];
            uint8_t rlen = base[pos + 1];
            if (rlen < 2 || pos + rlen > madt->length) break;
            if (type == 0 && rlen >= 8) { // Processor Local APIC
                uint8_t apicId = base[pos + 3];
                uint32_t flags = 0;
                std::memcpy(&flags, base + pos + 4, sizeof(uint32_t));
                if ((flags & 0x03u) != 0) {
                    m_kpcrs[count] = KpcrBareMetal64{};
                    m_kpcrs[count].logicalCoreIdx = count;
                    m_kpcrs[count].madtApicId = apicId;
                    m_kpcrs[count].isBsp = (apicId == m_bspApicId) ? 1 : 0;
                    count++;
                }
            }
            pos += rlen;
        }
        if (count == 0) return false;

        for (uint32_t i = 1; i < count; ++i) {
            if (m_kpcrs[i].isBsp) {
                KpcrBareMetal64 tmp = m_kpcrs[0];
                m_kpcrs[0] = m_kpcrs[i];
                m_kpcrs[i] = tmp;
                m_kpcrs[0].logicalCoreIdx = 0;
                m_kpcrs[i].logicalCoreIdx = i;
                break;
            }
        }

        m_madtCoreCount = count;
        m_madtParsed = true;
        return true;
    }

    void installTrampolineCode(uint64_t bspCr3Phys) noexcept {
        constexpr uint64_t AP_BOOT_PML4_PHYS = 0x9000ULL;
        micant::km::mm_baremetal::BareMetalPaging::mapVirtualPage(
            bspCr3Phys,
            AP_TRAMPOLINE_PHYS,
            AP_TRAMPOLINE_PHYS,
            micant::km::mm_baremetal::PTE_PRESENT | micant::km::mm_baremetal::PTE_WRITABLE
        );
        micant::km::mm_baremetal::BareMetalPaging::mapVirtualPage(
            bspCr3Phys,
            AP_BOOT_PML4_PHYS,
            AP_BOOT_PML4_PHYS,
            micant::km::mm_baremetal::PTE_PRESENT | micant::km::mm_baremetal::PTE_WRITABLE
        );

        auto* page = reinterpret_cast<uint8_t*>(AP_TRAMPOLINE_PHYS);
        std::memset(page, 0x90, 0x200);
        std::memset(page + 0x200, 0x00, 0x200);

        // Stage A: 16-bit Real Mode Entry at 0x8000 (SIPI Vector 0x08 -> CS=0x0800, IP=0x0000)
        static const uint8_t kStage16[] = {
            0xFA,                                           // cli
            0xFC,                                           // cld
            0x31, 0xC0,                                     // xor ax, ax
            0x8E, 0xD8,                                     // mov ds, ax
            0x8E, 0xC0,                                     // mov es, ax
            0x8E, 0xD0,                                     // mov ss, ax
            0x66, 0x0F, 0x01, 0x16, 0x30, 0x82,             // lgdtd [0x8230]
            0x0F, 0x20, 0xC0,                               // mov eax, cr0
            0x66, 0x83, 0xC8, 0x01,                         // or eax, 1 (CR0.PE)
            0x0F, 0x22, 0xC0,                               // mov cr0, eax
            0x66, 0xEA, 0x40, 0x80, 0x00, 0x00, 0x08, 0x00  // ljmp 0x08:0x00008040
        };
        std::memcpy(page + 0x00, kStage16, sizeof(kStage16));

        // Stage B: 32-bit Protected Mode at 0x8040 (CS=0x08)
        static const uint8_t kStage32[] = {
            0x66, 0xB8, 0x18, 0x00,                         // mov ax, 0x18
            0x8E, 0xD8,                                     // mov ds, ax
            0x8E, 0xC0,                                     // mov es, ax
            0x8E, 0xD0,                                     // mov ss, ax
            0x0F, 0x20, 0xE0,                               // mov eax, cr4
            0x0D, 0x20, 0x06, 0x00, 0x00,                   // or eax, 0x620 (PAE | OSFXSR | OSXMMEXCPT)
            0x0F, 0x22, 0xE0,                               // mov cr4, eax
            0xA1, 0x00, 0x82, 0x00, 0x00,                   // mov eax, [0x00008200] (CR3)
            0x0F, 0x22, 0xD8,                               // mov cr3, eax
            0xB9, 0x80, 0x00, 0x00, 0xC0,                   // mov ecx, 0xC0000080 (MSR_EFER)
            0x0F, 0x32,                                     // rdmsr
            0x0D, 0x01, 0x09, 0x00, 0x00,                   // or eax, 0x901 (SCE | LME | NXE)
            0x0F, 0x30,                                     // wrmsr
            0x0F, 0x20, 0xC0,                               // mov eax, cr0
            0x0D, 0x02, 0x00, 0x01, 0x80,                   // or eax, 0x80010002 (PG | WP | MP)
            0x25, 0xFB, 0xFF, 0xFF, 0xFF,                   // and eax, ~4 (clear CR0.EM)
            0x0F, 0x22, 0xC0,                               // mov cr0, eax
            0xEA, 0xA0, 0x80, 0x00, 0x00, 0x10, 0x00        // ljmp 0x10:0x000080A0
        };
        std::memcpy(page + 0x40, kStage32, sizeof(kStage32));

        // Stage C: 64-bit Long Mode at 0x80A0 (CS=0x10 == SELECTOR_KCODE64)
        static const uint8_t kStage64[] = {
            0x66, 0xB8, 0x18, 0x00,                         // mov ax, 0x18
            0x8E, 0xD8,                                     // mov ds, ax
            0x8E, 0xC0,                                     // mov es, ax
            0x8E, 0xD0,                                     // mov ss, ax
            0x66, 0x31, 0xC0,                               // xor ax, ax
            0x8E, 0xE0,                                     // mov fs, ax
            0x8E, 0xE8,                                     // mov gs, ax
            0x48, 0xB8, 0x10, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0x8210
            0x48, 0x8B, 0x20,                               // mov rsp, [rax]
            0x48, 0x83, 0xEC, 0x20,                         // sub rsp, 32
            0x48, 0xB8, 0x60, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0x8260
            0x0F, 0x01, 0x18,                               // lidt [rax]
            0x48, 0xB8, 0x18, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0x8218
            0x48, 0x8B, 0x08,                               // mov rcx, [rax]
            0x48, 0xB8, 0x08, 0x82, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0x8208
            0x48, 0x8B, 0x00,                               // mov rax, [rax]
            0xFF, 0xD0,                                     // call rax
            0xF4,                                           // hlt
            0xEB, 0xFD                                      // jmp -3
        };
        std::memcpy(page + 0xA0, kStage64, sizeof(kStage64));

        auto* mb = reinterpret_cast<ApBootstrapMailbox*>(AP_MAILBOX_PHYS);
        if (bspCr3Phys >= 0x100000000ULL) {
            // Mirror top-level PML4 into <4 GiB low-RAM page 0x9000 for 32-bit AP trampoline CR3 load;
            // onApEntry64 immediately reloads full 64-bit m_kernelCr3Phys upon entering Long Mode!
            std::memcpy(reinterpret_cast<void*>(AP_BOOT_PML4_PHYS), reinterpret_cast<const void*>(bspCr3Phys), 4096);
            mb->cr3Phys = AP_BOOT_PML4_PHYS;
        } else {
            mb->cr3Phys = bspCr3Phys;
        }
        mb->entryRip = reinterpret_cast<uint64_t>(&KiApSystemStartup64);
        mb->stackTop = 0;
        mb->logicalCoreIdx = 0;
        mb->gdtrLimit = 31;
        mb->gdtrBase = static_cast<uint32_t>(AP_MAILBOX_PHYS + offsetof(ApBootstrapMailbox, gdtEntries));
        mb->gdtEntries[0] = 0x0000000000000000ULL;
        mb->gdtEntries[1] = 0x00CF9A000000FFFFULL;
        mb->gdtEntries[2] = 0x00AF9A000000FFFFULL;
        mb->gdtEntries[3] = 0x00CF92000000FFFFULL;

        #pragma pack(push, 1)
        struct RawIdtr { uint16_t lim; uint64_t base; } idtr{};
        #pragma pack(pop)
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("sidt %0" : "=m"(idtr));
#endif
        mb->idtrLimit = idtr.lim;
        mb->idtrBase = idtr.base;
        m_trampolineInstalled = true;
    }

    void armCoreSecurityControls(uint32_t logicalCoreIdx) noexcept {
        if (logicalCoreIdx >= 32) return;
        uint32_t bit = (1u << logicalCoreIdx);
        if (micant::cpu::enableWriteProtect()) {
            __atomic_fetch_or(&m_wpCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableNxeIfSupported()) {
            __atomic_fetch_or(&m_nxeCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableOsXmmExcpt()) {
            __atomic_fetch_or(&m_osxmmexcptCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableSmepIfSupported()) {
            __atomic_fetch_or(&m_smepCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::km::smap::enableSmapIfSupported()) {
            __atomic_fetch_or(&m_smapCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableUmipIfSupported()) {
            __atomic_fetch_or(&m_umipCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableFsGsBaseIfSupported()) {
            __atomic_fetch_or(&m_fsgsbaseCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enforcePceDisabled()) {
            __atomic_fetch_or(&m_pceLockedCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::sanitizeDebugRegisters()) {
            __atomic_fetch_or(&m_dr7CleanCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableSpecCtrlMitigationsIfSupported()) {
            __atomic_fetch_or(&m_specCtrlCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableOsXsaveIfSupported()) {
            __atomic_fetch_or(&m_osxsaveCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enablePkeIfSupported()) {
            __atomic_fetch_or(&m_pkeCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enablePksIfSupported()) {
            __atomic_fetch_or(&m_pksCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enablePcideIfSupported()) {
            __atomic_fetch_or(&m_pcideCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::programPatWriteCombining()) {
            __atomic_fetch_or(&m_patWcCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (micant::cpu::enableMceIfSupported()) {
            __atomic_fetch_or(&m_mceCoresMask, bit, __ATOMIC_ACQ_REL);
        }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        {
            uint64_t ab = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_APIC_BASE);
            if ((ab & (1ULL << 10)) != 0ULL) {
                __atomic_fetch_or(&m_x2ApicCoresMask, bit, __ATOMIC_ACQ_REL);
            }
            // Milestone 52: Probe CET_SS (CPUID 7.0 ECX[7]) and arm CR4.CET (bit 23) when supported
            uint32_t maxLeaf = 0, b0 = 0, c0 = 0, d0 = 0;
            __asm__ __volatile__("cpuid" : "=a"(maxLeaf), "=b"(b0), "=c"(c0), "=d"(d0) : "a"(0u), "c"(0u));
            if (maxLeaf >= 7u) {
                uint32_t a7 = 7u, b7 = 0u, c7 = 0u, d7 = 0u;
                __asm__ __volatile__("cpuid" : "+a"(a7), "=b"(b7), "+c"(c7), "=d"(d7));
                if ((c7 & (1u << 7)) != 0u) {
                    uint64_t cr4Val = 0;
                    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4Val));
                    cr4Val |= (1ULL << 23); // CR4.CET
                    __asm__ __volatile__("mov %0, %%cr4" : : "r"(cr4Val) : "memory");
                    __asm__ __volatile__("mov %%cr4, %0" : "=r"(cr4Val));
                    if ((cr4Val & (1ULL << 23)) != 0ULL) {
                        __atomic_fetch_or(&m_cetCoresMask, bit, __ATOMIC_ACQ_REL);
                    }
                }
            }
        }
#endif
        bool istOk = false;
        if (logicalCoreIdx == 0) {
            istOk = micant::cpu::CpuHardwareEngine::get().hasDisjointIst123();
            m_cpuSecurityCaps    = micant::cpu::probeCpuSecurityCaps();
            m_extCpuSecurityCaps = micant::cpu::probeExtendedCpuSecurityCaps();
            m_archCapabilitiesMsr = micant::cpu::readArchCapabilitiesMsr();
        } else if (logicalCoreIdx < MAX_HW_CORES) {
            const auto& tss = m_kpcrs[logicalCoreIdx].tss;
            istOk = (tss.ist1 != 0 && tss.ist2 != 0 && tss.ist3 != 0 &&
                     tss.ist1 != tss.ist2 && tss.ist2 != tss.ist3 &&
                     tss.ist1 != tss.ist3 && tss.ist1 != tss.rsp0);
        }
        if (istOk) {
            __atomic_fetch_or(&m_ist123ArmedCoresMask, bit, __ATOMIC_ACQ_REL);
        }
        if (logicalCoreIdx < MAX_HW_CORES) {
            uint32_t apicId = (logicalCoreIdx < m_madtCoreCount) ? m_kpcrs[logicalCoreIdx].hardwareApicId : logicalCoreIdx;
            micant::cpu::captureCoreSecuritySnapshot(apicId, m_coreSecSnapshots[logicalCoreIdx]);
        }
    }

public:
    static BareMetalSmpEngine& get() noexcept {
        static BareMetalSmpEngine instance;
        return instance;
    }

    uint32_t readSelfApicId() const noexcept {
        if (m_isX2Apic) {
            return static_cast<uint32_t>(micant::cpu::cpuRdmsr(X2APIC_MSR_ID));
        }
        return (readLapicReg(micant::hal::idt::LAPIC_REG_ID) >> 24) & 0xFFu;
    }

    /**
     * @brief Lock-free, GS-independent lookup of THIS physical core's logical index (0=BSP, 1..N-1=APs).
     */
    [[nodiscard]] uint32_t getCurrentLogicalCoreIdx() const noexcept {
        if (m_onlineCoreCount <= 1) return 0u;
        uint32_t selfApic = readSelfApicId();
        for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
            if (m_kpcrs[i].hardwareApicId == selfApic) return i;
        }
        return 0u;
    }

    void setApSyscallEntry(uint64_t entryRip) noexcept {
        m_apSyscallEntryRip = entryRip;
    }

    uint32_t bringUpAllHardwareCores(uint64_t acpiRsdpPhys, uint64_t lapicPhysBase) noexcept {
        uint64_t apicBaseMsr = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_APIC_BASE);
        m_isX2Apic = (apicBaseMsr & (1ULL << 10)) != 0;
        if (!m_isX2Apic && (apicBaseMsr & 0xFFFFF000ULL) != 0) {
            m_lapicPhysBase = apicBaseMsr & 0xFFFFF000ULL;
        } else {
            m_lapicPhysBase = lapicPhysBase ? lapicPhysBase : micant::hal::idt::LAPIC_DEFAULT_PHYSICAL_BASE;
        }
        m_bspApicId = readSelfApicId();
        m_madtCoreCount = 1;
        m_onlineCoreCount = 1;
        m_madtParsed = false;
        m_threadAllocLock.reset();
        for (size_t i = 0; i < MAX_SMP_THREADS; ++i) {
            m_threads[i] = SmpThreadSlot{};
        }

        if (!parseMadt(acpiRsdpPhys)) {
            m_kpcrs[0] = KpcrBareMetal64{};
            m_kpcrs[0].logicalCoreIdx = 0;
            m_kpcrs[0].madtApicId = static_cast<uint8_t>(m_bspApicId);
            m_kpcrs[0].isBsp = 1;
            m_madtCoreCount = 1;
        }

        auto& bsp = m_kpcrs[0];
        bsp.self = reinterpret_cast<uint64_t>(&bsp);
        bsp.kernelStackTop = reinterpret_cast<uint64_t>(&s_apKernelStacks[0][65536]);
        bsp.hardwareApicId = m_bspApicId;
        bsp.bootTsc = readTsc();
        micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, bsp.self);
        uint32_t gsApic = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("movl %%gs:0x14, %0" : "=r"(gsApic));
#endif
        bsp.verifiedGsApic = gsApic;
        __atomic_store_n(&m_wpCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_nxeCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_osxmmexcptCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_smepCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_smapCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_umipCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_fsgsbaseCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_pceLockedCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_dr7CleanCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_ist123ArmedCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_specCtrlCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_osxsaveCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_pkeCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_pksCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_pcideCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_x2ApicCoresMask, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_cetCoresMask, 0u, __ATOMIC_RELAXED);
        m_cpuSecurityCaps = 0u;
        m_extCpuSecurityCaps = 0u;
        m_archCapabilitiesMsr = 0ULL;
        armCoreSecurityControls(0);
        __atomic_store_n(&bsp.onlineFlag, 1u, __ATOMIC_RELEASE);

        uint64_t bspCr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(bspCr3));
#endif
        uint64_t bspCr3Phys = bspCr3 & micant::km::mm_baremetal::PTE_PHYS_MASK;
        m_kernelCr3Phys = bspCr3Phys;
        if (bspCr3Phys == 0 || m_madtCoreCount <= 1) {
            return m_onlineCoreCount;
        }

        m_benchLock.reset();
        __atomic_store_n(&m_benchGo, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&m_benchDoneCount, 0u, __ATOMIC_RELAXED);
        m_sharedProtectedCounter = 0;

        installTrampolineCode(bspCr3Phys);
        auto* mb = reinterpret_cast<ApBootstrapMailbox*>(AP_MAILBOX_PHYS);

        for (uint32_t i = 1; i < m_madtCoreCount; ++i) {
            auto& ap = m_kpcrs[i];
            uint32_t targetApic = ap.madtApicId;
            ap.self = reinterpret_cast<uint64_t>(&ap);
            ap.kernelStackTop = reinterpret_cast<uint64_t>(&s_apKernelStacks[i][65536]);
            __atomic_store_n(&ap.onlineFlag, 0u, __ATOMIC_RELAXED);
            __atomic_store_n(&ap.pendingThreadSlot, INVALID_THREAD_SLOT, __ATOMIC_RELAXED);
            __atomic_store_n(&ap.activeThreadSlot, INVALID_THREAD_SLOT, __ATOMIC_RELAXED);

            // Disjoint AP stack split: bottom 16 KB = idle/launcher stack, top 48 KB = Ring-3 SYSCALL/IRQ stack!
            mb->stackTop = reinterpret_cast<uint64_t>(&s_apKernelStacks[i][16384]);
            mb->logicalCoreIdx = i;
            __atomic_thread_fence(__ATOMIC_SEQ_CST);

            if (m_isX2Apic) {
                micant::cpu::cpuWrmsr(0x828u, 0);
            } else {
                writeLapicReg(0x280, 0);
            }

            sendIpiRaw(targetApic, 0x00004500u);
            spinDelayCycles(15000000ULL);

            sendIpiRaw(targetApic, 0x00004600u | AP_TRAMPOLINE_VECTOR);
            spinDelayCycles(1000000ULL);

            if (__atomic_load_n(&ap.onlineFlag, __ATOMIC_ACQUIRE) == 0) {
                sendIpiRaw(targetApic, 0x00004600u | AP_TRAMPOLINE_VECTOR);
            }

            for (uint32_t spin = 0; spin < 500000; ++spin) {
                if (__atomic_load_n(&ap.onlineFlag, __ATOMIC_ACQUIRE) != 0) break;
#if defined(__x86_64__)
                __asm__ __volatile__("pause");
#endif
            }

            if (__atomic_load_n(&ap.onlineFlag, __ATOMIC_ACQUIRE) != 0) {
                m_onlineCoreCount++;
            }
        }

        m_benchExpectedTotal = static_cast<uint64_t>(m_onlineCoreCount) * BENCH_ITERS_PER_CORE;
        __atomic_store_n(&m_benchGo, 1u, __ATOMIC_RELEASE);

        for (uint32_t k = 0; k < BENCH_ITERS_PER_CORE; ++k) {
            m_benchLock.lock();
            m_sharedProtectedCounter = m_sharedProtectedCounter + 1;
            m_benchLock.unlock();
        }
        __atomic_store_n(&bsp.benchItersDone, BENCH_ITERS_PER_CORE, __ATOMIC_RELEASE);
        __atomic_fetch_add(&m_benchDoneCount, 1u, __ATOMIC_ACQ_REL);

        for (uint32_t wait = 0; wait < 20000000; ++wait) {
            if (__atomic_load_n(&m_benchDoneCount, __ATOMIC_ACQUIRE) >= m_onlineCoreCount) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
        m_benchPassed = (m_sharedProtectedCounter == m_benchExpectedTotal) &&
                        (__atomic_load_n(&m_benchDoneCount, __ATOMIC_ACQUIRE) == m_onlineCoreCount);

        spinDelayCycles(5000000ULL);
        broadcastIpiToAps();
        micant::km::irql_dpc::BareMetalIrqlDpcEngine::get().setDpcIpiKickCallback(&sendDpcIpiStatic);
        return m_onlineCoreCount;
    }

    static void sendDpcIpiStatic(uint32_t targetCore) noexcept {
        BareMetalSmpEngine::get().sendDpcIpiToCore(targetCore);
    }

    /**
     * @brief Fire a real hardware Vector 0x3E DPC-IPI to targetCore so it wakes and
     *        retires cross-core KDPCs at DISPATCH_LEVEL (CR8 == 2).
     */
    bool sendDpcIpiToCore(uint32_t targetCore) noexcept {
        if (targetCore >= m_madtCoreCount || targetCore >= MAX_HW_CORES) return false;
        auto& cpu = m_kpcrs[targetCore];
        if (__atomic_load_n(&cpu.onlineFlag, __ATOMIC_ACQUIRE) == 0u) return false;
        sendIpiRaw(cpu.hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
        return true;
    }

    uint32_t broadcastIpiToAps() noexcept {
        uint32_t acked = 0;
        for (uint32_t i = 1; i < m_madtCoreCount; ++i) {
            auto& ap = m_kpcrs[i];
            if (__atomic_load_n(&ap.onlineFlag, __ATOMIC_ACQUIRE) == 0) continue;
            if (__atomic_load_n(&ap.activeThreadSlot, __ATOMIC_ACQUIRE) != INVALID_THREAD_SLOT ||
                __atomic_load_n(&ap.prcb.activeProcessSlot, __ATOMIC_ACQUIRE) != INVALID_PROC_SLOT) continue;
            uint32_t before = __atomic_load_n(&ap.ipiReceived, __ATOMIC_ACQUIRE);
            sendIpiRaw(ap.hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
            for (uint32_t spin = 0; spin < 2000000; ++spin) {
                if (__atomic_load_n(&ap.ipiReceived, __ATOMIC_ACQUIRE) > before) {
                    acked++;
                    break;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause");
#endif
            }
        }
        return acked;
    }

    /**
     * @brief Broadcast a verified cross-core hardware TLB shootdown IPI across EVERY
     *        online core != caller (INCLUDING busy Ring-3 AP cores!) and wait for
     *        hardware CR3 flush acknowledgment on every target core.
     */
    uint32_t broadcastTlbShootdownToAps() noexcept {
        __atomic_fetch_add(&m_tlbShootdownCount, 1u, __ATOMIC_ACQ_REL);
        if (m_onlineCoreCount <= 1u) return 0u;

        uint32_t callerCore = getCurrentLogicalCoreIdx();
        uint64_t targetGen = __atomic_add_fetch(&m_tlbGen, 1ULL, __ATOMIC_ACQ_REL);
        uint32_t targetMask = 0u;

        for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
            if (i == callerCore) continue;
            auto& cpu = m_kpcrs[i];
            if (__atomic_load_n(&cpu.onlineFlag, __ATOMIC_ACQUIRE) == 0u) continue;
            targetMask |= (1u << i);
            sendIpiRaw(cpu.hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
        }

        if (targetMask == 0u) return 0u;

        uint32_t ackedMask = 0u;
        for (uint32_t spin = 0; spin < 25000000u; ++spin) {
            for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
                uint32_t bit = (1u << i);
                if ((targetMask & bit) == 0u || (ackedMask & bit) != 0u) continue;
                if (__atomic_load_n(&m_kpcrs[i].prcb.lastTlbGen, __ATOMIC_ACQUIRE) >= targetGen) {
                    ackedMask |= bit;
                }
            }
            if (ackedMask == targetMask) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }

        uint32_t acked = 0u;
        for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
            if (ackedMask & (1u << i)) acked++;
        }
        return acked;
    }

    /**
     * @brief Authentic Windows NT KeIpiGenericCall:
     *        Executes fn(ctx) synchronously on ALL online physical cores at hardware
     *        IRQL == IPI_LEVEL (CR8 = 14) with an all-cores completion barrier.
     */
    uint64_t executeIpiGenericCall(micant::abi::MicaIpiBroadcastFn fn, uint64_t ctx) noexcept {
        if (!fn) return 0ULL;
        uint32_t callerCore = getCurrentLogicalCoreIdx();
        auto& irql = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();

        m_ipiCallLock.lock();
        __atomic_fetch_add(&m_ipiGenericCallsTotal, 1ULL, __ATOMIC_RELAXED);

        uint32_t targetMask = 0u;
        for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
            if (i == callerCore) continue;
            if (__atomic_load_n(&m_kpcrs[i].onlineFlag, __ATOMIC_ACQUIRE) != 0u) {
                targetMask |= (1u << i);
            }
        }

        __atomic_store_n(&m_ipiCallFn, fn, __ATOMIC_RELEASE);
        __atomic_store_n(&m_ipiCallCtx, ctx, __ATOMIC_RELEASE);
        __atomic_store_n(&m_ipiCallDoneMask, 0u, __ATOMIC_RELEASE);
        uint64_t seq = __atomic_add_fetch(&m_ipiCallSeq, 1ULL, __ATOMIC_ACQ_REL);
        __atomic_store_n(&m_kpcrs[callerCore].prcb.lastIpiCallSeq, seq, __ATOMIC_RELEASE);

        for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
            if (targetMask & (1u << i)) {
                sendIpiRaw(m_kpcrs[i].hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
            }
        }

        // Execute fn(ctx) on the initiating core at hardware CR8 == IPI_LEVEL (14)
        uint8_t savedIrql = irql.raiseIrql(micant::abi::MICA_IPI_LEVEL, callerCore);
        uint64_t selfResult = fn(ctx);
        __atomic_fetch_add(&m_kpcrs[callerCore].prcb.ipiGenericCount, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&m_ipiGenericCoreExecs, 1ULL, __ATOMIC_RELAXED);

        // Wait for all target online cores to complete fn(ctx) at IPI_LEVEL (14)
        if (targetMask != 0u) {
            for (uint32_t spin = 0; spin < 25000000u; ++spin) {
                if ((__atomic_load_n(&m_ipiCallDoneMask, __ATOMIC_ACQUIRE) & targetMask) == targetMask) {
                    break;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }

        irql.lowerIrql(savedIrql, callerCore);
        __atomic_store_n(&m_ipiCallFn, static_cast<micant::abi::MicaIpiBroadcastFn>(nullptr), __ATOMIC_RELEASE);
        m_ipiCallLock.unlock();
        return selfResult;
    }

    /**
     * @brief Register the Ring-0 KPRCB parallel CR3 scheduler runner invoked by idle AP cores
     *        and configure calibrated LAPIC bus frequency for per-AP 100 Hz timer preemption.
     */
    void setApProcessRunner(ApProcessRunnerFn fn, uint32_t lapicBusHz) noexcept {
        if (lapicBusHz >= 1000000u) m_apLapicBusHz = lapicBusHz;
        __atomic_store_n(&m_apProcessRunner, fn, __ATOMIC_RELEASE);
    }

    /**
     * @brief Arm THIS physical AP core's Local APIC Periodic Timer on Vector 0x32 (100 Hz)
     *        for true hardware multi-core preemptive CR3 scheduling!
     */
    void armApLapicTimer(KpcrBareMetal64& kpcr, uint32_t hz = 100u) const noexcept {
        if (hz == 0) hz = 100u;
        uint32_t initCount = (m_apLapicBusHz / 16u) / hz;
        if (initCount < 1000u) initCount = 1000u;
        if (m_isX2Apic) {
            micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_TDCR, 0x03u);
            micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_LVT_TIMER, (1u << 17) | VECTOR_AP_CLOCK_TIMER);
            micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_TICR, initCount);
        } else {
            writeLapicReg(micant::hal::idt::LAPIC_REG_TDCR, 0x03u);
            writeLapicReg(micant::hal::idt::LAPIC_REG_LVT_TIMER, (1u << 17) | VECTOR_AP_CLOCK_TIMER);
            writeLapicReg(micant::hal::idt::LAPIC_REG_TICR, initCount);
        }
        __atomic_store_n(&kpcr.prcb.apTimerArmed, 1u, __ATOMIC_RELEASE);
    }

    /**
     * @brief Mask THIS physical AP core's Local APIC timer while halted in the idle loop.
     */
    void disarmApLapicTimer(KpcrBareMetal64& kpcr) const noexcept {
        if (m_isX2Apic) {
            micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_LVT_TIMER, (1u << 16) | VECTOR_AP_CLOCK_TIMER);
            micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_TICR, 0u);
        } else {
            writeLapicReg(micant::hal::idt::LAPIC_REG_LVT_TIMER, (1u << 16) | VECTOR_AP_CLOCK_TIMER);
            writeLapicReg(micant::hal::idt::LAPIC_REG_TICR, 0u);
        }
        __atomic_store_n(&kpcr.prcb.apTimerArmed, 0u, __ATOMIC_RELEASE);
    }

    void sendSelfLapicEoi() const noexcept { sendSelfEoi(); }

    /**
     * @brief Send a real hardware Reschedule IPI (Vector 0x3E) to a specific online AP core!
     */
    bool sendRescheduleIpiToCore(uint32_t coreIdx) noexcept {
        if (coreIdx == 0 || coreIdx >= m_madtCoreCount) return false;
        auto& ap = m_kpcrs[coreIdx];
        if (__atomic_load_n(&ap.onlineFlag, __ATOMIC_ACQUIRE) == 0 ||
            __atomic_load_n(&ap.r3Armed, __ATOMIC_ACQUIRE) == 0) {
            return false;
        }
        __atomic_store_n(&ap.prcb.reschedulePending, 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&m_totalRescheduleIpisSent, 1ULL, __ATOMIC_RELAXED);
        sendIpiRaw(ap.hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
        return true;
    }

    [[nodiscard]] bool isApCoreIdleForProcess(uint32_t coreIdx) const noexcept {
        if (coreIdx == 0 || coreIdx >= m_madtCoreCount) return false;
        const auto& ap = m_kpcrs[coreIdx];
        return __atomic_load_n(&ap.onlineFlag, __ATOMIC_ACQUIRE) != 0 &&
               __atomic_load_n(&ap.r3Armed, __ATOMIC_ACQUIRE) != 0 &&
               __atomic_load_n(&ap.activeThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
               __atomic_load_n(&ap.pendingThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
               __atomic_load_n(&ap.prcb.activeProcessSlot, __ATOMIC_ACQUIRE) == INVALID_PROC_SLOT;
    }

    /**
     * @brief Launch or resume a full isolated CR3 process (160B TrapFrame64 + 512B FXSAVE)
     *        directly in Ring 3 (CPL=3) on THIS physical AP core!
     *        Returns cleanly to the AP idle loop when the process exits or migrates off this core.
     */
    void executeCr3FrameOnAp(
        KpcrBareMetal64& kpcr,
        uint64_t procCr3,
        uint64_t tebVa,
        const void* trapFrame160,
        const uint8_t* fxState512,
        bool fxValid,
        uint64_t fsBase = 0ULL
    ) noexcept {
        if (procCr3 == 0 || !trapFrame160) return;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Switch hardware CR3 to KPTI shadow User CR3 & IRETQ strictly inside .kvacode!
        uint64_t launchCr3 = m_kptiUserCr3Resolver ? m_kptiUserCr3Resolver(procCr3) : procCr3;
        ApCr3LaunchArgs la{
            kpcr.self,
            tebVa,
            launchCr3,
            reinterpret_cast<uint64_t>(trapFrame160),
            fxValid ? reinterpret_cast<uint64_t>(fxState512) : 0ULL,
            fsBase
        };
        KiKvaLaunchApProcessRing3(&la);
#else
        (void)kpcr; (void)tebVa; (void)fxState512; (void)fxValid; (void)fsBase;
#endif
    }

    /**
     * @brief Allocate a Ring-3 stack + private TEB inside the parent process's private CR3,
     *        assign an idle physical AP core (1..N-1), and fire a real Vector 0x3E IPI to launch
     *        the thread into Ring 3 (CPL=3) in true parallel execution alongside BSP!
     */
    bool dispatchRing3ThreadToAp(
        uint32_t ownerPid,
        uint64_t procCr3Phys,
        uint64_t pebVa,
        uint64_t startAddress,
        uint64_t parameter,
        uint64_t exitThunkAddress,
        uint32_t preferredCoreIdx,
        uint64_t& outThreadHandle,
        uint32_t& outThreadId,
        uint32_t& outTargetApicId,
        bool createSuspended = false,
        uint64_t tlsTemplateVa = 0ULL,
        uint32_t tlsTemplateSize = 0u
    ) noexcept {
        outThreadHandle = 0;
        outThreadId = 0;
        outTargetApicId = 0;
        if (m_onlineCoreCount <= 1 || procCr3Phys == 0 || startAddress == 0) return false;

        m_threadAllocLock.lock();

        // 1. Choose an idle online AP core if available; if all AP cores are currently busy,
        //    we gracefully queue the thread in ReadyQueued so APs drain it automatically!
        uint32_t chosenCore = 0;
        if (!createSuspended) {
            if (preferredCoreIdx >= 1 && preferredCoreIdx < m_madtCoreCount) {
                auto& cand = m_kpcrs[preferredCoreIdx];
                if (__atomic_load_n(&cand.onlineFlag, __ATOMIC_ACQUIRE) != 0 &&
                    __atomic_load_n(&cand.r3Armed, __ATOMIC_ACQUIRE) != 0 &&
                    __atomic_load_n(&cand.activeThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                    __atomic_load_n(&cand.pendingThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                    __atomic_load_n(&cand.prcb.activeProcessSlot, __ATOMIC_ACQUIRE) == INVALID_PROC_SLOT) {
                    chosenCore = preferredCoreIdx;
                }
            }
            if (chosenCore == 0) {
                for (uint32_t tries = 0; tries < m_madtCoreCount - 1; ++tries) {
                    uint32_t idx = 1 + ((m_rrNextApIdx - 1 + tries) % (m_madtCoreCount - 1));
                    auto& cand = m_kpcrs[idx];
                    if (__atomic_load_n(&cand.onlineFlag, __ATOMIC_ACQUIRE) != 0 &&
                        __atomic_load_n(&cand.r3Armed, __ATOMIC_ACQUIRE) != 0 &&
                        __atomic_load_n(&cand.activeThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                        __atomic_load_n(&cand.pendingThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                        __atomic_load_n(&cand.prcb.activeProcessSlot, __ATOMIC_ACQUIRE) == INVALID_PROC_SLOT) {
                        chosenCore = idx;
                        m_rrNextApIdx = 1 + (idx % (m_madtCoreCount - 1));
                        break;
                    }
                }
            }
        }

        // 2. Allocate an SmpThreadSlot (slot indices 1..MAX_SMP_THREADS-1 so stack/TEB offsets stay clean)
        size_t slotIdx = 0;
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            if (__atomic_load_n(&m_threads[i].state, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(SmpThreadState::Free)) {
                slotIdx = i;
                break;
            }
        }
        if (slotIdx == 0) {
            // Reclaim any already-terminated slot if all slots were used
            for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
                if (__atomic_load_n(&m_threads[i].state, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(SmpThreadState::Terminated)) {
                    reclaimThreadPages(i);
                    slotIdx = i;
                    break;
                }
            }
        }
        if (slotIdx == 0) {
            m_threadAllocLock.unlock();
            return false;
        }

        // 3. Map a fresh 128 KB Ring-3 stack + 4 KB private TEB + 8 KB per-thread Static .tls block
        //    inside parent process's private CR3 (0x80'20000000 worker arena, disjoint from main/heap/DLLs!):
        uint64_t stackBaseVa = SMP_WORKER_STACK_BASE + (static_cast<uint64_t>(slotIdx) * SMP_WORKER_STACK_STRIDE);
        uint64_t stackTopVa  = stackBaseVa + SMP_WORKER_STACK_STRIDE - 0x48ULL; // Win64 ABI: RSP % 16 == 8 + 64B shadow space
        uint64_t tebVa       = SMP_WORKER_TEB_BASE + (static_cast<uint64_t>(slotIdx) * SMP_WORKER_TEB_STRIDE);
        uint64_t tlsDataVa   = tebVa + 0x1000ULL; // 8 KiB (2 pages) per-thread static .tls block!

        auto& pfn = micant::km::mm_baremetal::BareMetalPfnAllocator::get();
        uint64_t flags = micant::km::mm_baremetal::PTE_PRESENT |
                         micant::km::mm_baremetal::PTE_WRITABLE |
                         micant::km::mm_baremetal::PTE_USER |
                         micant::km::mm_baremetal::PTE_NO_EXECUTE;
        for (uint64_t p = 0; p < 32; ++p) {
            uint64_t phys = pfn.allocatePage();
            if (!phys) {
                for (uint64_t u = 0; u < p; ++u) {
                    micant::km::mm_baremetal::BareMetalPaging::unmapVirtualPage(procCr3Phys, stackBaseVa + u * 4096ULL, true);
                }
                m_threadAllocLock.unlock();
                return false;
            }
            micant::km::mm_baremetal::BareMetalPaging::mapVirtualPage(procCr3Phys, stackBaseVa + p * 4096ULL, phys, flags);
        }
        uint64_t tebPhys  = pfn.allocatePage();
        uint64_t tlsPhys0 = pfn.allocatePage();
        uint64_t tlsPhys1 = pfn.allocatePage();
        if (!tebPhys || !tlsPhys0 || !tlsPhys1) {
            for (uint64_t u = 0; u < 32; ++u) {
                micant::km::mm_baremetal::BareMetalPaging::unmapVirtualPage(procCr3Phys, stackBaseVa + u * 4096ULL, true);
            }
            if (tebPhys)  pfn.freePage(tebPhys);
            if (tlsPhys0) pfn.freePage(tlsPhys0);
            if (tlsPhys1) pfn.freePage(tlsPhys1);
            m_threadAllocLock.unlock();
            return false;
        }
        micant::km::mm_baremetal::BareMetalPaging::mapVirtualPage(procCr3Phys, tebVa, tebPhys, flags);
        micant::km::mm_baremetal::BareMetalPaging::mapVirtualPage(procCr3Phys, tlsDataVa, tlsPhys0, flags);
        micant::km::mm_baremetal::BareMetalPaging::mapVirtualPage(procCr3Phys, tlsDataVa + 4096ULL, tlsPhys1, flags);

        // Populate canonical Windows x64 TEB + per-thread Static .tls (TEB+0x58) via physical addresses!
        uint32_t tid = m_nextThreadId++;
        auto* tebMem  = reinterpret_cast<uint8_t*>(tebPhys);
        auto* tlsMem0 = reinterpret_cast<uint8_t*>(tlsPhys0);
        auto* tlsMem1 = reinterpret_cast<uint8_t*>(tlsPhys1);
        std::memset(tebMem, 0, 4096);
        std::memset(tlsMem0, 0, 4096);
        std::memset(tlsMem1, 0, 4096);

        *reinterpret_cast<uint64_t*>(tebMem + 0x08) = stackTopVa;  // NtTib.StackBase
        *reinterpret_cast<uint64_t*>(tebMem + 0x10) = stackBaseVa; // NtTib.StackLimit
        *reinterpret_cast<uint64_t*>(tebMem + 0x170) = stackBaseVa; // DeallocationStack low limit
        *reinterpret_cast<uint64_t*>(tebMem + 0x30) = tebVa;       // NtTib.Self
        *reinterpret_cast<uint32_t*>(tebMem + 0x40) = ownerPid;    // ClientId.UniqueProcess
        *reinterpret_cast<uint32_t*>(tebMem + 0x48) = tid;         // ClientId.UniqueThread
        *reinterpret_cast<uint64_t*>(tebMem + 0x58) = tebVa + 0x80ULL; // ThreadLocalStoragePointer!
        *reinterpret_cast<uint64_t*>(tebMem + 0x60) = pebVa;       // ProcessEnvironmentBlock
        *reinterpret_cast<uint64_t*>(tebMem + 0x80) = tlsDataVa;   // Module 0 static .tls pointer

        if (tlsTemplateVa != 0ULL && tlsTemplateSize > 0u) {
            uint32_t copyLen = (tlsTemplateSize <= 8192u) ? tlsTemplateSize : 8192u;
            uint32_t copied = 0u;
            while (copied < copyLen) {
                uint64_t srcVa   = tlsTemplateVa + copied;
                uint64_t srcPhys = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(procCr3Phys, srcVa);
                uint32_t pageRem = 4096u - static_cast<uint32_t>(srcVa & 0xFFFULL);
                uint32_t dstRem  = (copied < 4096u) ? (4096u - copied) : (8192u - copied);
                uint32_t chunk   = copyLen - copied;
                if (chunk > pageRem) chunk = pageRem;
                if (chunk > dstRem)  chunk = dstRem;
                if (srcPhys != 0ULL) {
                    uint8_t* dstPtr = (copied < 4096u) ? (tlsMem0 + copied) : (tlsMem1 + (copied - 4096u));
                    std::memcpy(dstPtr, reinterpret_cast<const uint8_t*>(srcPhys), chunk);
                }
                copied += chunk;
            }
            __atomic_fetch_add(&m_totalPerThreadTlsClones, 1u, __ATOMIC_RELAXED);
        }

        auto& th = m_threads[slotIdx];
        th.ownerPid = ownerPid;
        th.threadId = tid;
        th.targetCoreIdx = chosenCore;
        th.executedOnApicId = 0xFFFFFFFFu;
        th.exitCode = SMP_STILL_ACTIVE;
        th.syscallsExecuted = 0;
        th.pagesMapped = 1;
        th.cr3Phys = procCr3Phys;
        th.startAddress = startAddress;
        th.parameter = parameter;
        th.exitThunkAddress = exitThunkAddress;
        th.userStackTop = stackTopVa;
        th.tebVa = tebVa;
        th.basePriority = micant::abi::MICA_NT_PRIORITY_NORMAL;
        th.dynamicPriority = micant::abi::MICA_NT_PRIORITY_NORMAL;
        th.idealCoreIdx = (preferredCoreIdx >= 1 && preferredCoreIdx < m_madtCoreCount)
            ? preferredCoreIdx
            : 0xFFFFFFFFu;
        th.affinityMask = (preferredCoreIdx >= 1 && preferredCoreIdx < m_madtCoreCount)
            ? (1ULL << preferredCoreIdx)
            : ((1ULL << m_madtCoreCount) - 1ULL);
        th.suspendCount = createSuspended ? 1u : 0u;
        __atomic_store_n(&th.forceTerminate, 0u, __ATOMIC_RELEASE);

        outThreadHandle = SMP_THREAD_HANDLE_TAG | static_cast<uint64_t>(slotIdx);
        outThreadId = tid;

        bool queuedForAp = false;
        if (createSuspended) {
            __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Suspended), __ATOMIC_RELEASE);
            __atomic_fetch_add(&m_totalThreadsSuspended, 1ULL, __ATOMIC_RELAXED);
            outTargetApicId = 0xFFFFFFFFu;
        } else if (chosenCore != 0u) {
            __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Dispatched), __ATOMIC_RELEASE);
            auto& targetAp = m_kpcrs[chosenCore];
            __atomic_store_n(&targetAp.pendingThreadSlot, static_cast<uint64_t>(slotIdx), __ATOMIC_RELEASE);
            __atomic_fetch_add(&m_totalApR3ThreadsDispatched, 1u, __ATOMIC_ACQ_REL);
            outTargetApicId = targetAp.hardwareApicId;
            // Fire real hardware Vector 0x3E IPI to wake targetAp out of HLT into Ring 3!
            sendIpiRaw(targetAp.hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
        } else {
            // All AP cores busy: enter ReadyQueued and nudge APs so the first free AP drains it!
            __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::ReadyQueued), __ATOMIC_RELEASE);
            __atomic_fetch_add(&m_totalApR3ThreadsQueued, 1u, __ATOMIC_ACQ_REL);
            __atomic_fetch_add(&m_totalApR3ThreadsDispatched, 1u, __ATOMIC_ACQ_REL);
            outTargetApicId = 0xFFFFFFFEu;
            queuedForAp = true;
        }

        m_threadAllocLock.unlock();
        if (queuedForAp) {
            for (uint32_t idx = 1; idx < m_madtCoreCount; ++idx) {
                if (__atomic_load_n(&m_kpcrs[idx].onlineFlag, __ATOMIC_ACQUIRE) != 0) {
                    sendIpiRaw(m_kpcrs[idx].hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
                }
            }
        }
        return true;
    }

    uint64_t claimNextQueuedThreadForAp(uint32_t logicalCoreIdx) noexcept {
        if (logicalCoreIdx == 0 || logicalCoreIdx >= m_madtCoreCount) return INVALID_THREAD_SLOT;
        m_threadAllocLock.lock();
        uint64_t coreBit = (1ULL << logicalCoreIdx);
        uint64_t chosenSlot = INVALID_THREAD_SLOT;
        // Prefer exact idealCoreIdx match first, then any affinity-compatible ReadyQueued thread
        for (size_t pass = 0; pass < 2 && chosenSlot == INVALID_THREAD_SLOT; ++pass) {
            for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
                auto& th = m_threads[i];
                if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) != static_cast<uint32_t>(SmpThreadState::ReadyQueued)) continue;
                if ((th.affinityMask & coreBit) == 0ULL && (th.affinityMask & ~1ULL) != 0ULL) continue;
                if (pass == 0 && th.idealCoreIdx != logicalCoreIdx) continue;
                th.targetCoreIdx = logicalCoreIdx;
                __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Dispatched), __ATOMIC_RELEASE);
                chosenSlot = static_cast<uint64_t>(i);
                break;
            }
        }
        m_threadAllocLock.unlock();
        return chosenSlot;
    }

    bool suspendThreadHandle(uint64_t hThread, uint32_t& outPrevCount) noexcept {
        outPrevCount = 0;
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        m_threadAllocLock.lock();
        auto& th = m_threads[slotIdx];
        uint32_t st = __atomic_load_n(&th.state, __ATOMIC_ACQUIRE);
        if (st == static_cast<uint32_t>(SmpThreadState::Free) ||
            st == static_cast<uint32_t>(SmpThreadState::Terminated)) {
            m_threadAllocLock.unlock();
            return false;
        }
        outPrevCount = __atomic_fetch_add(&th.suspendCount, 1u, __ATOMIC_ACQ_REL);
        __atomic_fetch_add(&m_totalThreadsSuspended, 1ULL, __ATOMIC_RELAXED);
        m_threadAllocLock.unlock();
        return true;
    }

    bool resumeThreadHandle(uint64_t hThread, uint32_t& outPrevCount, uint32_t& outDispatchedApic) noexcept {
        outPrevCount = 0;
        outDispatchedApic = 0xFFFFFFFFu;
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        m_threadAllocLock.lock();
        auto& th = m_threads[slotIdx];
        uint32_t st = __atomic_load_n(&th.state, __ATOMIC_ACQUIRE);
        if (st == static_cast<uint32_t>(SmpThreadState::Free) ||
            st == static_cast<uint32_t>(SmpThreadState::Terminated)) {
            m_threadAllocLock.unlock();
            return false;
        }
        uint32_t prev = __atomic_load_n(&th.suspendCount, __ATOMIC_ACQUIRE);
        outPrevCount = prev;
        if (prev == 0) {
            m_threadAllocLock.unlock();
            return true;
        }
        uint32_t nextCnt = prev - 1u;
        __atomic_store_n(&th.suspendCount, nextCnt, __ATOMIC_RELEASE);
        __atomic_fetch_add(&m_totalThreadsResumed, 1ULL, __ATOMIC_RELAXED);

        if (nextCnt == 0 && st == static_cast<uint32_t>(SmpThreadState::Suspended)) {
            // Select an idle online AP core: prefer Ideal Processor first, then affinityMask!
            uint32_t chosenCore = 0;
            if (th.idealCoreIdx >= 1 && th.idealCoreIdx < m_madtCoreCount &&
                (th.affinityMask & (1ULL << th.idealCoreIdx)) != 0) {
                auto& cand = m_kpcrs[th.idealCoreIdx];
                if (__atomic_load_n(&cand.onlineFlag, __ATOMIC_ACQUIRE) != 0 &&
                    __atomic_load_n(&cand.r3Armed, __ATOMIC_ACQUIRE) != 0 &&
                    __atomic_load_n(&cand.activeThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                    __atomic_load_n(&cand.pendingThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                    __atomic_load_n(&cand.prcb.activeProcessSlot, __ATOMIC_ACQUIRE) == INVALID_PROC_SLOT) {
                    chosenCore = th.idealCoreIdx;
                }
            }
            if (chosenCore == 0) {
                for (uint32_t idx = 1; idx < m_madtCoreCount; ++idx) {
                    if ((th.affinityMask & (1ULL << idx)) == 0) continue;
                    auto& cand = m_kpcrs[idx];
                    if (__atomic_load_n(&cand.onlineFlag, __ATOMIC_ACQUIRE) != 0 &&
                        __atomic_load_n(&cand.r3Armed, __ATOMIC_ACQUIRE) != 0 &&
                        __atomic_load_n(&cand.activeThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                        __atomic_load_n(&cand.pendingThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                        __atomic_load_n(&cand.prcb.activeProcessSlot, __ATOMIC_ACQUIRE) == INVALID_PROC_SLOT) {
                        chosenCore = idx;
                        break;
                    }
                }
            }
            if (chosenCore == 0) {
                for (uint32_t idx = 1; idx < m_madtCoreCount; ++idx) {
                    auto& cand = m_kpcrs[idx];
                    if (__atomic_load_n(&cand.onlineFlag, __ATOMIC_ACQUIRE) != 0 &&
                        __atomic_load_n(&cand.r3Armed, __ATOMIC_ACQUIRE) != 0 &&
                        __atomic_load_n(&cand.activeThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT &&
                        __atomic_load_n(&cand.pendingThreadSlot, __ATOMIC_ACQUIRE) == INVALID_THREAD_SLOT) {
                        chosenCore = idx;
                        break;
                    }
                }
            }
            if (chosenCore == 0) {
                __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::ReadyQueued), __ATOMIC_RELEASE);
                __atomic_fetch_add(&m_totalApR3ThreadsQueued, 1u, __ATOMIC_ACQ_REL);
                __atomic_fetch_add(&m_totalApR3ThreadsDispatched, 1u, __ATOMIC_ACQ_REL);
                outDispatchedApic = 0xFFFFFFFEu;
                m_threadAllocLock.unlock();
                for (uint32_t idx = 1; idx < m_madtCoreCount; ++idx) {
                    if (__atomic_load_n(&m_kpcrs[idx].onlineFlag, __ATOMIC_ACQUIRE) != 0) {
                        sendIpiRaw(m_kpcrs[idx].hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
                    }
                }
                return true;
            }
            th.targetCoreIdx = chosenCore;
            __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Dispatched), __ATOMIC_RELEASE);
            auto& targetAp = m_kpcrs[chosenCore];
            __atomic_store_n(&targetAp.pendingThreadSlot, static_cast<uint64_t>(slotIdx), __ATOMIC_RELEASE);
            __atomic_fetch_add(&m_totalApR3ThreadsDispatched, 1u, __ATOMIC_ACQ_REL);
            outDispatchedApic = targetAp.hardwareApicId;
            sendIpiRaw(targetAp.hardwareApicId, 0x00004000u | VECTOR_SMP_IPI);
        }

        m_threadAllocLock.unlock();
        return true;
    }

    bool setThreadPriorityHandle(uint64_t hThread, int32_t win32Prio) noexcept {
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(SmpThreadState::Free)) return false;
        int8_t nt = micant::abi::win32PriorityToNt(win32Prio);
        th.basePriority = nt;
        th.dynamicPriority = nt;
        return true;
    }

    bool getThreadPriorityHandle(uint64_t hThread, int32_t& outWin32Prio) noexcept {
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(SmpThreadState::Free)) return false;
        outWin32Prio = micant::abi::ntPriorityToWin32(th.basePriority);
        return true;
    }

    // Milestone 150: Non-blocking signaled probe for mixed WaitForMultipleObjects (Process + Thread + Ob)!
    bool isThreadHandleSignaled(uint64_t hThread) const noexcept {
        if ((hThread & 0xFF000000ULL) == SMP_THREAD_HANDLE_TAG) {
            size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
            if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return true;
            uint32_t st = __atomic_load_n(&m_threads[slotIdx].state, __ATOMIC_ACQUIRE);
            return (st == static_cast<uint32_t>(SmpThreadState::Terminated) ||
                    st == static_cast<uint32_t>(SmpThreadState::Free));
        }
        return false;
    }

    // Milestone 141: Live Mutex Priority Inheritance Protocol (PIP) on AP Ring-3 Threads!
    bool queryThreadPriorityByTid(uint32_t tid, int8_t& outBase, int8_t& outDyn, bool& outPip) const noexcept {
        if (tid == 0u) return false;
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            const auto& th = m_threads[i];
            if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) != static_cast<uint32_t>(SmpThreadState::Free) &&
                th.threadId == tid) {
                outBase = th.basePriority;
                outDyn  = th.dynamicPriority;
                outPip  = (th.pipBoostActive != 0u);
                return true;
            }
        }
        return false;
    }

    bool donatePipToThreadByTid(uint32_t ownerTid, int8_t donorPrio) noexcept {
        if (ownerTid == 0u) return false;
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            auto& th = m_threads[i];
            if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) != static_cast<uint32_t>(SmpThreadState::Free) &&
                th.threadId == ownerTid) {
                if (donorPrio > th.dynamicPriority) {
                    if (th.pipBoostActive == 0u) {
                        th.pipSavedPriority = th.dynamicPriority;
                        th.pipBoostActive   = 1u;
                    }
                    th.dynamicPriority = donorPrio;
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    bool restorePipForThreadByTid(uint32_t ownerTid) noexcept {
        if (ownerTid == 0u) return false;
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            auto& th = m_threads[i];
            if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) != static_cast<uint32_t>(SmpThreadState::Free) &&
                th.threadId == ownerTid) {
                if (th.pipBoostActive != 0u) {
                    th.dynamicPriority  = th.pipSavedPriority;
                    th.pipBoostActive   = 0u;
                    th.pipSavedPriority = 0;
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    bool setThreadAffinityHandle(uint64_t hThread, uint64_t newMask, uint64_t& outPrevMask) noexcept {
        outPrevMask = 0;
        if (newMask == 0 || (hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(SmpThreadState::Free)) return false;
        outPrevMask = th.affinityMask;
        th.affinityMask = newMask;
        return true;
    }

    bool setThreadIdealProcessorHandle(uint64_t hThread, uint32_t newIdeal, uint32_t& outPrevIdeal) noexcept {
        outPrevIdeal = 0u;
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        if (__atomic_load_n(&th.state, __ATOMIC_ACQUIRE) == static_cast<uint32_t>(SmpThreadState::Free)) return false;
        outPrevIdeal = (th.idealCoreIdx < m_madtCoreCount) ? th.idealCoreIdx : th.targetCoreIdx;
        if (newIdeal < m_madtCoreCount) {
            th.idealCoreIdx = newIdeal;
        }
        return true;
    }

    bool queryThreadBasicInfo(uint64_t hThread, micant::abi::MicaThreadBasicInfo& out) noexcept {
        out = micant::abi::MicaThreadBasicInfo{};
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        uint32_t st = __atomic_load_n(&th.state, __ATOMIC_ACQUIRE);
        if (st == static_cast<uint32_t>(SmpThreadState::Free)) return false;
        out.threadId         = th.threadId;
        out.ownerPid         = th.ownerPid;
        out.basePriority     = th.basePriority;
        out.dynamicPriority  = th.dynamicPriority;
        out.affinityMask     = th.affinityMask;
        out.suspendCount     = __atomic_load_n(&th.suspendCount, __ATOMIC_ACQUIRE);
        out.executedOnApicId = __atomic_load_n(&th.executedOnApicId, __ATOMIC_ACQUIRE);
        out.exitCode         = __atomic_load_n(&th.exitCode, __ATOMIC_ACQUIRE);
        out.state            = st;
        return true;
    }

    [[nodiscard]] uint64_t getTotalThreadsSuspended() const noexcept { return __atomic_load_n(&m_totalThreadsSuspended, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getTotalThreadsResumed() const noexcept { return __atomic_load_n(&m_totalThreadsResumed, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getTotalThreadsQueued() const noexcept { return __atomic_load_n(&m_totalApR3ThreadsQueued, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getTotalPerThreadTlsClones() const noexcept { return __atomic_load_n(&m_totalPerThreadTlsClones, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getActiveThreadCount() const noexcept {
        uint32_t cnt = 0u;
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            uint32_t st = __atomic_load_n(&m_threads[i].state, __ATOMIC_ACQUIRE);
            if (st == static_cast<uint32_t>(SmpThreadState::Dispatched) ||
                st == static_cast<uint32_t>(SmpThreadState::Running) ||
                st == static_cast<uint32_t>(SmpThreadState::ReadyQueued)) {
                ++cnt;
            }
        }
        return cnt;
    }

    [[nodiscard]] bool hasActiveThreadsForProcess(uint32_t ownerPid) const noexcept {
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            if (m_threads[i].ownerPid == ownerPid) {
                uint32_t st = __atomic_load_n(&m_threads[i].state, __ATOMIC_ACQUIRE);
                if (st == static_cast<uint32_t>(SmpThreadState::Dispatched) ||
                    st == static_cast<uint32_t>(SmpThreadState::Running) ||
                    st == static_cast<uint32_t>(SmpThreadState::ReadyQueued)) {
                    return true;
                }
            }
        }
        return false;
    }

    bool waitForThreadHandle(uint64_t hThread) noexcept {
        if ((hThread & SMP_THREAD_HANDLE_TAG) == 0) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        for (uint64_t spin = 0; spin < 500000000ULL; ++spin) {
            uint32_t st = __atomic_load_n(&th.state, __ATOMIC_ACQUIRE);
            if (st == static_cast<uint32_t>(SmpThreadState::Terminated) ||
                st == static_cast<uint32_t>(SmpThreadState::Free)) {
                return true;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return false;
    }

    void reclaimThreadPages(size_t slotIdx) noexcept {
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return;
        auto& th = m_threads[slotIdx];
        if (!th.pagesMapped || th.cr3Phys == 0) return;
        uint64_t stackBaseVa = SMP_WORKER_STACK_BASE + (static_cast<uint64_t>(slotIdx) * SMP_WORKER_STACK_STRIDE);
        uint64_t tebVa       = SMP_WORKER_TEB_BASE + (static_cast<uint64_t>(slotIdx) * SMP_WORKER_TEB_STRIDE);
        for (uint64_t p = 0; p < 32; ++p) {
            micant::km::mm_baremetal::BareMetalPaging::unmapVirtualPage(th.cr3Phys, stackBaseVa + p * 4096ULL, true);
        }
        micant::km::mm_baremetal::BareMetalPaging::unmapVirtualPage(th.cr3Phys, tebVa, true);
        micant::km::mm_baremetal::BareMetalPaging::unmapVirtualPage(th.cr3Phys, tebVa + 0x1000ULL, true);
        micant::km::mm_baremetal::BareMetalPaging::unmapVirtualPage(th.cr3Phys, tebVa + 0x2000ULL, true);
        th.pagesMapped = 0;
        th.cr3Phys = 0;
    }

    void requestTerminateAllThreadsForProcess(uint32_t ownerPid) noexcept {
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            if (m_threads[i].ownerPid == ownerPid) {
                __atomic_store_n(&m_threads[i].forceTerminate, 1u, __ATOMIC_RELEASE);
                __atomic_store_n(&m_threads[i].suspendCount, 0u, __ATOMIC_RELEASE);
                uint32_t st = __atomic_load_n(&m_threads[i].state, __ATOMIC_ACQUIRE);
                if (st == static_cast<uint32_t>(SmpThreadState::ReadyQueued) ||
                    st == static_cast<uint32_t>(SmpThreadState::Suspended)) {
                    __atomic_compare_exchange_n(
                        &m_threads[i].state, &st,
                        static_cast<uint32_t>(SmpThreadState::Terminated),
                        false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE
                    );
                }
            }
        }
    }

    void waitAllThreadsForProcess(uint32_t ownerPid) noexcept {
        requestTerminateAllThreadsForProcess(ownerPid);
        for (size_t i = 1; i < MAX_SMP_THREADS; ++i) {
            if (m_threads[i].ownerPid == ownerPid) {
                uint32_t st = __atomic_load_n(&m_threads[i].state, __ATOMIC_ACQUIRE);
                if (st == static_cast<uint32_t>(SmpThreadState::Dispatched) ||
                    st == static_cast<uint32_t>(SmpThreadState::Running) ||
                    st == static_cast<uint32_t>(SmpThreadState::ReadyQueued)) {
                    waitForThreadHandle(SMP_THREAD_HANDLE_TAG | i);
                }
                // Parent CR3 destroyProcessPml4() reclaims all PML4[1..255] pages right after this call
                m_threads[i].pagesMapped = 0;
                m_threads[i].cr3Phys = 0;
                __atomic_store_n(&m_threads[i].forceTerminate, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&m_threads[i].state, static_cast<uint32_t>(SmpThreadState::Free), __ATOMIC_RELEASE);
                m_threads[i].ownerPid = 0;
            }
        }
    }

    bool queryThreadExitCode(uint64_t hThread, uint32_t& outExitCode) noexcept {
        outExitCode = SMP_STILL_ACTIVE;
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        uint32_t st = __atomic_load_n(&th.state, __ATOMIC_ACQUIRE);
        if (st == static_cast<uint32_t>(SmpThreadState::Free)) return false;
        outExitCode = (st == static_cast<uint32_t>(SmpThreadState::Terminated))
            ? __atomic_load_n(&th.exitCode, __ATOMIC_ACQUIRE)
            : SMP_STILL_ACTIVE;
        return true;
    }

    bool closeThreadHandle(uint64_t hThread) noexcept {
        if ((hThread & 0xFF000000ULL) != SMP_THREAD_HANDLE_TAG) return false;
        size_t slotIdx = static_cast<size_t>(hThread & ~SMP_THREAD_HANDLE_TAG);
        if (slotIdx == 0 || slotIdx >= MAX_SMP_THREADS) return false;
        auto& th = m_threads[slotIdx];
        uint32_t st = __atomic_load_n(&th.state, __ATOMIC_ACQUIRE);
        if (st == static_cast<uint32_t>(SmpThreadState::Terminated) ||
            st == static_cast<uint32_t>(SmpThreadState::Suspended)) {
            reclaimThreadPages(slotIdx);
            th.ownerPid = 0;
            th.suspendCount = 0;
            __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Free), __ATOMIC_RELEASE);
        }
        return true;
    }

    /**
     * @brief Complete an AP Ring-3 thread cleanly on NtTerminateThread (SSN 0x5B).
     *        Restores kernel CR3 BEFORE publishing Terminated state so parent can safely tear down CR3!
     */
    void completeApRing3Thread(KpcrBareMetal64* kpcr, uint32_t exitCode) noexcept {
        if (!kpcr) return;
        uint64_t slotIdx = __atomic_load_n(&kpcr->activeThreadSlot, __ATOMIC_ACQUIRE);
        // Switch back to kernel CR3 FIRST while still in Ring 0!
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (m_kernelCr3Phys != 0) {
            __asm__ __volatile__("mov %0, %%cr3" : : "r"(m_kernelCr3Phys) : "memory");
        }
#endif
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0);
        __atomic_store_n(&kpcr->activeThreadSlot, INVALID_THREAD_SLOT, __ATOMIC_RELEASE);
        __atomic_fetch_add(&kpcr->r3ThreadsExecuted, 1u, __ATOMIC_ACQ_REL);
        __atomic_fetch_add(&m_totalApR3ThreadsCompleted, 1u, __ATOMIC_ACQ_REL);

        if (slotIdx > 0 && slotIdx < MAX_SMP_THREADS) {
            auto& th = m_threads[slotIdx];
            __atomic_store_n(&th.exitCode, exitCode, __ATOMIC_RELEASE);
            __atomic_store_n(&th.state, static_cast<uint32_t>(SmpThreadState::Terminated), __ATOMIC_RELEASE);
        }
    }

    /**
     * @brief Invoked directly by each newly awakened Application Processor in 64-bit Long Mode!
     */
    void onApEntry64(uint64_t logicalCoreIdx) noexcept {
        if (logicalCoreIdx == 0 || logicalCoreIdx >= MAX_HW_CORES) {
            while (true) { __asm__ __volatile__("cli; hlt"); }
        }
        auto& kpcr = m_kpcrs[logicalCoreIdx];

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Switch from <4 GiB trampoline PML4 mirror to the canonical 64-bit BSP kernel CR3!
        if (m_kernelCr3Phys != 0) {
            __asm__ __volatile__("mov %0, %%cr3" : : "r"(m_kernelCr3Phys) : "memory");
        }
#endif

        // 1. Enable this AP's own Local APIC (SVR = 0x1FF, TPR = 0x00)
        enableSelfLapic();

        // 2. Read this AP's OWN physical Local APIC ID and TSC
        uint32_t hwApic = readSelfApicId();
        kpcr.hardwareApicId = hwApic;
        kpcr.bootTsc = readTsc();

        // 3. Arm private per-AP GDT64 (Ring 0 + Ring 3), TSS64, SYSCALL MSRs, IRQL CR8=0, & full CPU security controls
        armApForRing3(kpcr);
        micant::km::irql_dpc::BareMetalIrqlDpcEngine::get().initializeCore(static_cast<uint32_t>(logicalCoreIdx));
        armCoreSecurityControls(static_cast<uint32_t>(logicalCoreIdx));
        uint32_t gsReadBack = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("movl %%gs:0x14, %0" : "=r"(gsReadBack));
#endif
        kpcr.verifiedGsApic = gsReadBack;

        // 4. Signal BSP that this physical core is ONLINE & Ring-3 ARMED in 64-bit Long Mode!
        __atomic_store_n(&kpcr.onlineFlag, 1u, __ATOMIC_RELEASE);

        // 5. Wait at multi-core barrier until BSP starts the concurrent Ticket Spinlock test
        while (__atomic_load_n(&m_benchGo, __ATOMIC_ACQUIRE) == 0) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }

        // 6. Race all other physical cores on the hardware Ticket Spinlock!
        for (uint32_t k = 0; k < BENCH_ITERS_PER_CORE; ++k) {
            m_benchLock.lock();
            m_sharedProtectedCounter = m_sharedProtectedCounter + 1;
            m_benchLock.unlock();
        }
        __atomic_store_n(&kpcr.benchItersDone, BENCH_ITERS_PER_CORE, __ATOMIC_RELEASE);
        __atomic_fetch_add(&m_benchDoneCount, 1u, __ATOMIC_ACQ_REL);

        // 7. Zero-lost-wakeup multi-purpose AP loop:
        //    Services Vector 0x3E IPIs, intra-process Win32 worker threads, AND independent isolated CR3 processes!
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        while (true) {
            __asm__ __volatile__("cli" ::: "memory");
            uint64_t pendingSlot = __atomic_load_n(&kpcr.pendingThreadSlot, __ATOMIC_ACQUIRE);
            if (pendingSlot != INVALID_THREAD_SLOT) {
                __atomic_store_n(&kpcr.pendingThreadSlot, INVALID_THREAD_SLOT, __ATOMIC_RELAXED);
                executeRing3ThreadOnAp(kpcr, pendingSlot);
                continue;
            }
            uint64_t queuedSlot = claimNextQueuedThreadForAp(kpcr.logicalCoreIdx);
            if (queuedSlot != INVALID_THREAD_SLOT) {
                executeRing3ThreadOnAp(kpcr, queuedSlot);
                continue;
            }
            if (tryExecutePendingSystemThreadOnAp(kpcr)) {
                continue;
            }
            ApProcessRunnerFn runner = __atomic_load_n(&m_apProcessRunner, __ATOMIC_ACQUIRE);
            if (runner && runner(kpcr)) {
                continue;
            }
            __atomic_fetch_add(&kpcr.prcb.idleTicks, 1ULL, __ATOMIC_RELAXED);
            __asm__ __volatile__("sti; hlt" ::: "memory");
        }
#endif
    }

    /**
     * @brief Invoked by KiApIpiStub when Vector 0x3E hardware IPI arrives on ANY core:
     *        1. Verified hardware CR3 TLB shootdown (even on busy Ring-3 AP cores!)
     *        2. Synchronized KeIpiGenericCall execution at hardware CR8 == IPI_LEVEL (14)
     *        3. Reschedule IPI accounting + LAPIC EOI
     *        4. Cross-core KDPC retirement at hardware CR8 == DISPATCH_LEVEL (2)
     */
    void onApIpiInterrupt() noexcept {
        micant::km::smap::clacIfSmap();
        uint32_t coreIdx = getCurrentLogicalCoreIdx();
        KpcrBareMetal64* kpcr = (coreIdx < MAX_HW_CORES) ? &m_kpcrs[coreIdx] : nullptr;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // 1. Flush this core's local TLB on every Vector 0x3E shootdown IPI
        uint64_t cr3Cur = 0;
        __asm__ __volatile__("mov %%cr3, %0; mov %0, %%cr3" : "=&r"(cr3Cur) :: "memory");
#endif

        auto& irql = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();

        if (kpcr) {
            __atomic_fetch_add(&kpcr->ipiReceived, 1u, __ATOMIC_ACQ_REL);

            // Acknowledge verified hardware TLB shootdown generation
            uint64_t curTlbGen = __atomic_load_n(&m_tlbGen, __ATOMIC_ACQUIRE);
            if (curTlbGen > __atomic_load_n(&kpcr->prcb.lastTlbGen, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&kpcr->prcb.lastTlbGen, curTlbGen, __ATOMIC_RELEASE);
                __atomic_fetch_add(&kpcr->prcb.tlbFlushCount, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&m_tlbShootdownCoreAcks, 1ULL, __ATOMIC_RELAXED);
            }

            if (__atomic_load_n(&kpcr->prcb.reschedulePending, __ATOMIC_ACQUIRE) != 0u) {
                __atomic_fetch_add(&kpcr->prcb.rescheduleIpisReceived, 1ULL, __ATOMIC_RELAXED);
            }

            // 2. Service pending all-cores KeIpiGenericCall at hardware CR8 == IPI_LEVEL (14)
            uint64_t curIpiSeq = __atomic_load_n(&m_ipiCallSeq, __ATOMIC_ACQUIRE);
            if (curIpiSeq != 0ULL && curIpiSeq > __atomic_load_n(&kpcr->prcb.lastIpiCallSeq, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&kpcr->prcb.lastIpiCallSeq, curIpiSeq, __ATOMIC_RELEASE);
                auto fn = __atomic_load_n(&m_ipiCallFn, __ATOMIC_ACQUIRE);
                uint64_t ctx = __atomic_load_n(&m_ipiCallCtx, __ATOMIC_ACQUIRE);
                uint8_t savedIrql = irql.raiseIrql(micant::abi::MICA_IPI_LEVEL, coreIdx);
                if (fn) {
                    (void)fn(ctx);
                }
                __atomic_fetch_add(&kpcr->prcb.ipiGenericCount, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&m_ipiGenericCoreExecs, 1ULL, __ATOMIC_RELAXED);
                irql.restoreIrqlNoDpc(savedIrql, coreIdx);
                __atomic_fetch_or(&m_ipiCallDoneMask, (1u << coreIdx), __ATOMIC_ACQ_REL);
            }
        }

        // 3. Clear LAPIC In-Service Register BEFORE retiring cross-core DPCs
        sendSelfEoi();

        // 4. Retire any cross-core KDPCs queued onto THIS core at DISPATCH_LEVEL (CR8 == 2)
        if (irql.hasPendingDpcs(coreIdx) && irql.getCurrentIrql(coreIdx) < micant::abi::MICA_DISPATCH_LEVEL) {
            irql.retireDpcList(coreIdx);
        }
    }

    /**
     * @brief Probe real hardware logical processor, cache (CPUID Leaf 0x04 / 0x80000005-6),
     *        ACPI MADT APIC IDs, and SRAT NUMA topology.
     */
    void probeLogicalProcessorTopology(uint32_t sratNumaNodes, micant::abi::MicaLogicalProcessorInfo& out) const noexcept {
        out = micant::abi::MicaLogicalProcessorInfo{};
        out.logicalCoreCount  = m_onlineCoreCount;
        out.physicalCoreCount = m_onlineCoreCount;
        out.packageCount      = 1u;
        out.numaNodeCount     = (sratNumaNodes > 0u) ? sratNumaNodes : 1u;
        out.activeProcessorMask = getActiveProcessorMask();
        out.cacheLineBytes    = 64u;
        out.apicModeX2        = m_isX2Apic ? 1u : 0u;
        for (uint32_t i = 0; i < m_madtCoreCount && i < micant::abi::MICA_SCHED_SMP_MAX_CORES; ++i) {
            out.apicIds[i] = m_kpcrs[i].hardwareApicId;
        }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t eax = 0, ebx = 0, ecx = 0, edx = 0;
        __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0u), "c"(0u));
        uint32_t maxBasic = eax;
        if (maxBasic >= 4u) {
            for (uint32_t sub = 0; sub < 16u; ++sub) {
                __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(4u), "c"(sub));
                uint32_t cType = eax & 0x1Fu;
                if (cType == 0u) break;
                uint32_t level = (eax >> 5) & 0x7u;
                uint32_t lineSz = (ebx & 0xFFFu) + 1u;
                uint32_t parts  = ((ebx >> 12) & 0x3FFu) + 1u;
                uint32_t ways   = ((ebx >> 22) & 0x3FFu) + 1u;
                uint32_t sets   = ecx + 1u;
                uint32_t bytes  = lineSz * parts * ways * sets;
                if (lineSz >= 16u) out.cacheLineBytes = lineSz;
                if (level == 1u && cType == 1u) out.l1dCacheBytes = bytes;
                else if (level == 1u && cType == 2u) out.l1iCacheBytes = bytes;
                else if (level == 2u && cType == 3u) out.l2CacheBytes  = bytes;
                else if (level == 3u && cType == 3u) out.l3CacheBytes  = bytes;
            }
        }
        if (out.l1dCacheBytes == 0u || out.l2CacheBytes == 0u) {
            __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000000u), "c"(0u));
            uint32_t maxExt = eax;
            if (maxExt >= 0x80000005u) {
                __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000005u), "c"(0u));
                if (out.l1dCacheBytes == 0u) out.l1dCacheBytes = ((ecx >> 24) & 0xFFu) * 1024u;
                if (out.l1iCacheBytes == 0u) out.l1iCacheBytes = ((edx >> 24) & 0xFFu) * 1024u;
                uint32_t cl = ecx & 0xFFu;
                if (cl >= 16u) out.cacheLineBytes = cl;
            }
            if (maxExt >= 0x80000006u) {
                __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(0x80000006u), "c"(0u));
                if (out.l2CacheBytes == 0u) out.l2CacheBytes = ((ecx >> 16) & 0xFFFFu) * 1024u;
                if (out.l3CacheBytes == 0u) out.l3CacheBytes = ((edx >> 18) & 0x3FFFu) * 512u * 1024u;
            }
        }
#endif
    }

    // Telemetry Accessors
    [[nodiscard]] uint32_t getMadtCoreCount() const noexcept { return m_madtCoreCount; }
    [[nodiscard]] uint32_t getOnlineCoreCount() const noexcept { return m_onlineCoreCount; }
    [[nodiscard]] uint32_t getBspApicId() const noexcept { return m_bspApicId; }
    [[nodiscard]] uint64_t getLapicPhysBase() const noexcept { return m_lapicPhysBase; }
    [[nodiscard]] uint64_t getKernelCr3Phys() const noexcept { return m_kernelCr3Phys; }
    [[nodiscard]] bool     isX2Apic() const noexcept { return m_isX2Apic; }
    [[nodiscard]] uint32_t getX2ApicCoresMask() const noexcept {
        return __atomic_load_n(&m_x2ApicCoresMask, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint32_t getCetCoresMask() const noexcept {
        return __atomic_load_n(&m_cetCoresMask, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint32_t getPatWcCoresMask() const noexcept {
        return __atomic_load_n(&m_patWcCoresMask, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint32_t getMceCoresMask() const noexcept {
        return __atomic_load_n(&m_mceCoresMask, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] bool     isMadtParsed() const noexcept { return m_madtParsed; }
    [[nodiscard]] bool     isBenchPassed() const noexcept { return m_benchPassed; }
    [[nodiscard]] uint64_t getSharedProtectedCounter() const noexcept { return m_sharedProtectedCounter; }
    [[nodiscard]] uint64_t getBenchExpectedTotal() const noexcept { return m_benchExpectedTotal; }
    [[nodiscard]] uint32_t getTotalApR3ThreadsDispatched() const noexcept { return m_totalApR3ThreadsDispatched; }
    [[nodiscard]] uint32_t getTotalApR3ThreadsCompleted() const noexcept { return m_totalApR3ThreadsCompleted; }
    [[nodiscard]] uint32_t getWpCoresMask() const noexcept { return __atomic_load_n(&m_wpCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getNxeCoresMask() const noexcept { return __atomic_load_n(&m_nxeCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getOsXmmExcptCoresMask() const noexcept { return __atomic_load_n(&m_osxmmexcptCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getSmepCoresMask() const noexcept { return __atomic_load_n(&m_smepCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getSmapCoresMask() const noexcept { return __atomic_load_n(&m_smapCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getUmipCoresMask() const noexcept { return __atomic_load_n(&m_umipCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getFsGsBaseCoresMask() const noexcept { return __atomic_load_n(&m_fsgsbaseCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getPceLockedCoresMask() const noexcept { return __atomic_load_n(&m_pceLockedCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getDr7CleanCoresMask() const noexcept { return __atomic_load_n(&m_dr7CleanCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getIst123ArmedCoresMask() const noexcept { return __atomic_load_n(&m_ist123ArmedCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getSpecCtrlCoresMask() const noexcept { return __atomic_load_n(&m_specCtrlCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getOsXsaveCoresMask() const noexcept { return __atomic_load_n(&m_osxsaveCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getPkeCoresMask() const noexcept { return __atomic_load_n(&m_pkeCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getPksCoresMask() const noexcept { return __atomic_load_n(&m_pksCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getPcideCoresMask() const noexcept { return __atomic_load_n(&m_pcideCoresMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getCpuSecurityCaps() const noexcept { return m_cpuSecurityCaps; }
    [[nodiscard]] uint32_t getExtCpuSecurityCaps() const noexcept { return m_extCpuSecurityCaps; }
    [[nodiscard]] uint64_t getArchCapabilitiesMsr() const noexcept { return m_archCapabilitiesMsr; }
    [[nodiscard]] const micant::abi::MicaCoreSecuritySnapshot* getCoreSecuritySnapshot(uint32_t idx) const noexcept {
        return (idx < MAX_HW_CORES) ? &m_coreSecSnapshots[idx] : nullptr;
    }
    void refreshBspCoreSecuritySnapshot() noexcept {
        m_extCpuSecurityCaps = micant::cpu::probeExtendedCpuSecurityCaps();
        micant::cpu::captureCoreSecuritySnapshot(0u, m_coreSecSnapshots[0]);
    }
    void setKptiUserCr3Resolver(KptiUserCr3ResolverFn fn) noexcept {
        __atomic_store_n(&m_kptiUserCr3Resolver, fn, __ATOMIC_RELEASE);
    }
    [[nodiscard]] uint32_t getTotalTlbShootdowns() const noexcept { return __atomic_load_n(&m_tlbShootdownCount, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getTlbShootdownCoreAcks() const noexcept { return __atomic_load_n(&m_tlbShootdownCoreAcks, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getIpiGenericCallsTotal() const noexcept { return __atomic_load_n(&m_ipiGenericCallsTotal, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getIpiGenericCoreExecs() const noexcept { return __atomic_load_n(&m_ipiGenericCoreExecs, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getActiveProcessorMask() const noexcept {
        uint64_t mask = 0ULL;
        for (uint32_t i = 0; i < m_madtCoreCount && i < MAX_HW_CORES; ++i) {
            if (__atomic_load_n(&m_kpcrs[i].onlineFlag, __ATOMIC_ACQUIRE) != 0u) {
                mask |= (1ULL << i);
            }
        }
        return mask ? mask : 1ULL;
    }
    [[nodiscard]] uint64_t getTotalRescheduleIpisSent() const noexcept { return __atomic_load_n(&m_totalRescheduleIpisSent, __ATOMIC_ACQUIRE); }
    [[nodiscard]] const KpcrBareMetal64* getKpcr(uint32_t idx) const noexcept {
        return (idx < m_madtCoreCount) ? &m_kpcrs[idx] : nullptr;
    }
    [[nodiscard]] KpcrBareMetal64* getKpcrMut(uint32_t idx) noexcept {
        return (idx < m_madtCoreCount) ? &m_kpcrs[idx] : nullptr;
    }
    [[nodiscard]] SmpThreadSlot* getThreadSlot(size_t slotIdx) noexcept {
        return (slotIdx > 0 && slotIdx < MAX_SMP_THREADS) ? &m_threads[slotIdx] : nullptr;
    }

    // Milestone 64: Authentic Ring-0 PsCreateSystemThread / PsTerminateSystemThread on Physical AP Cores!
    int32_t createKernelSystemThread(
        void** outHandle,
        micant::abi::MicaSysThreadRoutineFn startRoutine,
        void* startContext
    ) noexcept {
        if (!outHandle || !startRoutine) return static_cast<int32_t>(0xC000000Du);
        *outHandle = nullptr;
        size_t chosen = MAX_SYS_THREADS;
        for (size_t i = 0; i < MAX_SYS_THREADS; ++i) {
            uint32_t cur = __atomic_load_n(&m_sysThreads[i].state, __ATOMIC_ACQUIRE);
            if (cur == 0u || cur == 3u) {
                uint32_t expected = cur;
                if (__atomic_compare_exchange_n(&m_sysThreads[i].state, &expected, 4u /*Reserving*/, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    chosen = i;
                    break;
                }
            }
        }
        if (chosen >= MAX_SYS_THREADS) return static_cast<int32_t>(0xC000009Au);

        uint32_t targetCore = 0u;
        if (m_onlineCoreCount > 1u) {
            uint32_t rr = m_sysRrNextAp++;
            targetCore = 1u + (rr % (m_onlineCoreCount - 1u));
            if (targetCore >= m_madtCoreCount || __atomic_load_n(&m_kpcrs[targetCore].onlineFlag, __ATOMIC_ACQUIRE) == 0u) {
                targetCore = 1u;
            }
        }
        auto& st = m_sysThreads[chosen];
        st.targetCoreIdx  = targetCore;
        st.executedApicId = 0u;
        st.exitStatus     = 0;
        st.startRoutine   = startRoutine;
        st.startContext   = startContext;
        __atomic_fetch_add(&m_sysThreadsCreated, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&m_sysThreadsActive, 1u, __ATOMIC_RELAXED);
        __atomic_store_n(&st.state, 1u /*Queued*/, __ATOMIC_RELEASE);

        *outHandle = reinterpret_cast<void*>(SYS_THREAD_HANDLE_TAG | static_cast<uint64_t>(chosen + 1u));
        if (targetCore > 0u) {
            sendDpcIpiToCore(targetCore);
        } else {
            // Single-core fallback: execute inline cleanly on BSP
            uint32_t expected = 1u;
            if (__atomic_compare_exchange_n(&st.state, &expected, 2u, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                st.executedApicId = m_kpcrs[0].hardwareApicId;
                __atomic_store_n(&m_kpcrs[0].activeSysThreadSlot, chosen, __ATOMIC_RELEASE);
                startRoutine(startContext);
                __atomic_store_n(&m_kpcrs[0].activeSysThreadSlot, INVALID_THREAD_SLOT, __ATOMIC_RELEASE);
                __atomic_store_n(&st.state, 3u, __ATOMIC_RELEASE);
                __atomic_fetch_add(&m_sysThreadsCompleted, 1u, __ATOMIC_RELAXED);
                __atomic_fetch_sub(&m_sysThreadsActive, 1u, __ATOMIC_RELAXED);
            }
        }
        return 0;
    }

    int32_t terminateCurrentSystemThread(int32_t exitStatus) noexcept {
        uint32_t coreIdx = getCurrentLogicalCoreIdx();
        if (coreIdx < MAX_HW_CORES) {
            uint64_t slot = __atomic_load_n(&m_kpcrs[coreIdx].activeSysThreadSlot, __ATOMIC_ACQUIRE);
            if (slot < MAX_SYS_THREADS) {
                __atomic_store_n(&m_sysThreads[slot].exitStatus, exitStatus, __ATOMIC_RELEASE);
                return 0;
            }
        }
        return 0;
    }

    bool tryExecutePendingSystemThreadOnAp(KpcrBareMetal64& kpcr) noexcept {
        for (size_t i = 0; i < MAX_SYS_THREADS; ++i) {
            if (__atomic_load_n(&m_sysThreads[i].state, __ATOMIC_ACQUIRE) != 1u) continue;
            if (m_sysThreads[i].targetCoreIdx != kpcr.logicalCoreIdx) continue;
            uint32_t expected = 1u;
            if (!__atomic_compare_exchange_n(&m_sysThreads[i].state, &expected, 2u /*Running*/, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                continue;
            }
            auto fn = m_sysThreads[i].startRoutine;
            void* ctx = m_sysThreads[i].startContext;
            __atomic_store_n(&m_sysThreads[i].executedApicId, kpcr.hardwareApicId, __ATOMIC_RELEASE);
            __atomic_store_n(&kpcr.activeSysThreadSlot, i, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (m_kernelCr3Phys != 0) {
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(m_kernelCr3Phys) : "memory");
            }
            __asm__ __volatile__("sti" ::: "memory");
#endif
            if (fn) {
                fn(ctx);
            }
            __atomic_store_n(&kpcr.activeSysThreadSlot, INVALID_THREAD_SLOT, __ATOMIC_RELEASE);
            __atomic_store_n(&m_sysThreads[i].state, 3u /*Completed*/, __ATOMIC_RELEASE);
            __atomic_fetch_add(&m_sysThreadsCompleted, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_sub(&m_sysThreadsActive, 1u, __ATOMIC_RELAXED);
            return true;
        }
        return false;
    }

    [[nodiscard]] uint64_t getKpcrArrayBase() const noexcept { return reinterpret_cast<uint64_t>(&m_kpcrs[0]); }
    [[nodiscard]] uint64_t getKpcrStride() const noexcept { return sizeof(KpcrBareMetal64); }
    [[nodiscard]] uint32_t getSysThreadsCreated() const noexcept { return __atomic_load_n(&m_sysThreadsCreated, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getSysThreadsCompleted() const noexcept { return __atomic_load_n(&m_sysThreadsCompleted, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getSysThreadsActive() const noexcept { return __atomic_load_n(&m_sysThreadsActive, __ATOMIC_ACQUIRE); }
};

extern "C" inline __attribute__((used)) void KiApSystemStartup64(uint64_t logicalCoreIdx) {
    BareMetalSmpEngine::get().onApEntry64(logicalCoreIdx);
}

} // namespace micant::km::smp_baremetal
