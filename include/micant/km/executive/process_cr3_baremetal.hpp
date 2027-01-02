// ============================================================================
// MicaNT: Sovereign Freestanding Per-Process CR3 & Preemptive Scheduler Engine
// (process_cr3_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal multi-process executive
//   compiled directly into ntoskrnl.exe.
//
//   Implements genuine Dave Cutler Windows NT virtual memory, loader & scheduling:
//     - Isolated per-process 4-level x86_64 page tables (distinct hardware CR3)
//     - Identical canonical user virtual layout across all processes in PML4[1]:
//         0x00000080'00000000 (256 KB) : PE32+ Executable Image (.reloc applied)
//         0x00000080'00100000 (512 KB) : Per-Process System32 DLL Arena (PEB.Ldr)
//         0x00000080'00200000 ( 64 KB) : Private Ring-3 User Stack
//         0x00000080'00300000 ( 16 KB) : Private PEB (+0x000) & TEB (+0x200)
//         0x00000080'00400000+         : Private PFN-backed VirtualAlloc Heap
//     - Unified 20-qword (160-byte) KTRAP_FRAME (TrapFrame64) shared across both
//       Local APIC Timer interrupts (Vector 0x30) and KiSystemCall64Entry
//     - Real hardware preemptive CR3 + MSR_GS_BASE + VAD context switching
//     - Real blocking synchronization: Running -> Waiting -> Ready transitions
//       for NtWaitForSingleObject (SSN 0x04) + NtQueryInformationProcess (0x19)
//     - Runtime dynamic DLL loading into the calling process's private CR3 arena
//       via NtLoadDll (SSN 0x60) -> LoadLibraryW / GetModuleHandleW
//     - Live NtCreateUserProcess (SSN 0x58) spawning isolated child PE32+ processes
//       directly off the mounted NTFS 3.1 volume via AHCI Bus-Master DMA
//
// Zero mocks, zero host STL, zero external dependencies.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/hal/cpu.hpp"
#include "micant/km/hal/smap_uaccess.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/executive/dispatcher_baremetal.hpp"
#include "micant/shared/abi/sched.hpp"
#include "micant/shared/abi/sched_smp.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/seh.hpp"
#include "micant/shared/abi/job_apc.hpp"
#include "micant/shared/abi/dbg_etw.hpp"
#include "micant/shared/abi/kprcb.hpp"
#include "micant/km/executive/wow64_baremetal.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/km/hal/cpu_sec_baremetal.hpp"
#include "micant/km/executive/pnp_po_fltmgr_baremetal.hpp"
#include "micant/km/executive/cm_baremetal.hpp"
#include "micant/shared/abi/cm_ldr.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/shared/abi/proc_env.hpp"
#include "micant/km/executive/srm_baremetal.hpp"
#include "micant/km/executive/job_apc_baremetal.hpp"
#include "micant/km/executive/pe_loader_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

namespace micant::km::ps_baremetal {

// ============================================================================
// 1. Canonical Per-Process Virtual Address Layout (Private PML4[1])
// ============================================================================

inline constexpr uint64_t PROC_VA_IMAGE_BASE       = 0x00000080'00000000ULL;
inline constexpr size_t   PROC_IMAGE_SIZE          = 1536 * 1024;           // 1.5 MiB standard EXE window (below 0x1F0000 stack guard!)
inline constexpr uint64_t PROC_VA_LARGE_IMAGE_BASE = 0x00000080'08000000ULL;
inline constexpr size_t   PROC_LARGE_IMAGE_SIZE    = 128 * 1024 * 1024;     // 128 MiB large PE32+ EXE window (cc1.exe 38 MiB, node/ffmpeg/clang)

inline constexpr uint64_t PROC_VA_DLL_BASE         = 0x00000080'10000000ULL;
inline constexpr size_t   PROC_DLL_SIZE            = 32 * 1024 * 1024;      // 32 MiB on-demand PFN-mapped DLL arena (32 modules, multi-MB retail DLLs)

inline constexpr uint64_t PROC_VA_STACK_GUARD_LIMIT = 0x00000080'001F0000ULL; // 64 KiB auto-grow reserve (0x1F0000 = overflow tripwire)
inline constexpr size_t   PROC_STACK_RESERVE_TOTAL  = 128 * 1024;             // 64 KiB reserved/guard + 64 KiB committed
inline constexpr uint64_t PROC_VA_STACK_BASE        = 0x00000080'00200000ULL;
inline constexpr size_t   PROC_STACK_SIZE           = 64 * 1024;  // 64 KB (16 x 4KB pages)
// Windows x64 ABI requires >= 32 B caller shadow/home space above entry RSP + (RSP % 16 == 8)!
inline constexpr uint64_t PROC_VA_STACK_TOP         = PROC_VA_STACK_BASE + PROC_STACK_SIZE - 0x48ULL;

// Milestone 145 / 151: 4 MiB Retail Application Stack (auto-selected when OptionalHeader.SizeOfStackReserve >= 512 KiB!)
inline constexpr uint64_t PROC_VA_LARGE_STACK_GUARD_LIMIT = 0x00000080'07B00000ULL; // 4032 KiB auto-grow reserve + 64 KiB initial commit
inline constexpr size_t   PROC_LARGE_STACK_RESERVE_TOTAL  = 4 * 1024 * 1024;        // 4 MiB total stack reservation (deep recursive compilers)
inline constexpr uint64_t PROC_VA_LARGE_STACK_BASE        = 0x00000080'07EF0000ULL; // Initial 64 KiB committed top
inline constexpr uint64_t PROC_VA_LARGE_STACK_TOP         = PROC_VA_LARGE_STACK_BASE + PROC_STACK_SIZE - 0x48ULL;

inline constexpr uint64_t PROC_VA_TEB_BASE   = 0x00000080'00300000ULL;
inline constexpr size_t   PROC_TEB_SIZE      = 72 * 1024;  // 72 KB (18 x 4KB pages: PEB/TEB + Cmd/Env + 32-mod Ldr + TLS + 48 KiB API-Set v6 + 8 KiB ExtCmd)
inline constexpr uint64_t PROC_VA_PEB        = PROC_VA_TEB_BASE + 0x0000ULL;
inline constexpr uint64_t PROC_VA_TEB        = PROC_VA_TEB_BASE + 0x0200ULL;

inline constexpr uint64_t PROC_VA_HEAP_BASE  = 0x00000080'00400000ULL;

inline constexpr uint32_t NT_STILL_ACTIVE      = 259u;       // STATUS_PENDING / STILL_ACTIVE
inline constexpr uint32_t INVALID_CORE_SLOT    = 0xFFFFFFFFu;

enum class ApSwitchOutcome : uint8_t {
    StayRunning   = 0,
    SwitchedCr3   = 1,
    ReleaseToIdle = 2
};

// ============================================================================
// 2. Unified Hardware x86_64 KTRAP_FRAME (160 bytes, 16-byte aligned)
// ============================================================================

struct TrapFrame64 {
    uint64_t r15{0};
    uint64_t r14{0};
    uint64_t r13{0};
    uint64_t r12{0};
    uint64_t r11{0};
    uint64_t r10{0};
    uint64_t r9{0};
    uint64_t r8{0};
    uint64_t rbp{0};
    uint64_t rdi{0};
    uint64_t rsi{0};
    uint64_t rdx{0};
    uint64_t rcx{0};
    uint64_t rbx{0};
    uint64_t rax{0};
    // Hardware IRETQ frame pushed by CPU on interrupt or synthesized by KiSystemCall64Entry:
    uint64_t rip{0};
    uint64_t cs{0};
    uint64_t rflags{0};
    uint64_t rsp{0};
    uint64_t ss{0};
};
static_assert(sizeof(TrapFrame64) == 160, "TrapFrame64 must be exactly 160 bytes (20 qwords)");

enum class Cr3ProcState : uint8_t {
    Free       = 0,
    Ready      = 1,
    Running    = 2,
    Waiting    = 3,
    Terminated = 4
};

enum class Cr3WaitKind : uint8_t {
    None              = 0,
    ProcessExit       = 1,
    DispatcherObjects = 2,
    IpcEvent          = 3,
    DelayExecution    = 4,
    DebugSuspended    = 5,
    UserSuspended     = 6,
    MixedMultiple     = 7
};

struct Cr3ProcessSlot {
    bool         inUse{false};
    Cr3ProcState state{Cr3ProcState::Free};
    Cr3WaitKind  waitKind{Cr3WaitKind::None};
    uint32_t     pid{0};
    uint32_t     tid{0};
    uint32_t     parentPid{0};
    uint32_t     sessionId{0};
    uint32_t     exitCode{NT_STILL_ACTIVE};
    volatile uint32_t apExitRequested{0};
    volatile uint32_t apExitCode{0};
    uint32_t     waitTargetPid{0};
    uint32_t     waitObjCount{0};
    bool         waitAll{false};
    bool         waitAlertable{false};
    bool         apcPendingReturn{false};
    uint64_t     waitDeadlineMs{~0ULL};
    uint32_t     waitObjIndices[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
    uint8_t      waitMixedKind[micant::abi::MICA_MAX_WAIT_OBJECTS]{};   // 0=Ob, 1=Process, 2=Thread
    uint64_t     waitMixedTarget[micant::abi::MICA_MAX_WAIT_OBJECTS]{}; // objIdx | pid | hThread
    uint32_t     waitMixedObCount{0};
    uint32_t     waitMixedObIndices[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
    int8_t       basePriority{micant::abi::MICA_NT_PRIORITY_NORMAL};
    int8_t       dynamicPriority{micant::abi::MICA_NT_PRIORITY_NORMAL};
    uint32_t     priorityClass{micant::abi::MICA_NORMAL_PRIORITY_CLASS};
    bool         pipBoostActive{false};
    int8_t       pipSavedPriority{0};
    uint32_t     idealProcessor{0xFFFFFFFFu};
    uint32_t     quantumReset{2u};
    uint32_t     quantumRemaining{2u};
    uint64_t     readySinceTick{0};
    bool         starvationBoostActive{false};
    uint64_t     affinityMask{0xFULL};
    uint16_t     groupId{0};                    // Milestone 51: NT Processor Group (KAFFINITY_EX)
    uint64_t     procDefaultCpuSetMask{0};      // Milestone 51: Process default Windows CPU Sets mask (0 = unrestricted)
    uint64_t     threadSelectedCpuSetMask{0};   // Milestone 51: Thread selected Windows CPU Sets mask (0 = inherit proc)
    volatile uint32_t runningOnCore{INVALID_CORE_SLOT};
    uint32_t     lastCoreIdx{0};
    bool         apEligible{false};
    bool         requiresBspOnce{false};
    char         imageName[64]{};

    uint64_t     cr3Phys{0};
    uint64_t     exeBaseVa{PROC_VA_IMAGE_BASE};
    uint64_t     entryPointVa{0};
    uint64_t     pebVa{PROC_VA_PEB};
    uint64_t     tebVa{PROC_VA_TEB};
    uint64_t     stackGuardLimitVa{PROC_VA_STACK_GUARD_LIMIT};
    uint64_t     stackTopVa{PROC_VA_STACK_BASE + PROC_STACK_SIZE};

    uint32_t     exeRelocs{0};
    uint32_t     exeImportsBound{0};
    uint32_t     exeSizeOfImage{0};
    uint32_t     exePdataRva{0};
    uint32_t     exePdataSize{0};
    uint64_t     exeTlsCallbacksVa{0};
    uint64_t     exeTlsTemplateVa{0};
    uint32_t     exeTlsTemplateSize{0};
    uint32_t     dllCount{0};
    uint32_t     dllImportsBound{0};

    uint64_t     cpuTicks{0};
    uint64_t     kernelTicks{0};
    uint64_t     userTicks{0};
    uint64_t     creationTime100ns{0};
    uint64_t     exitTime100ns{0};
    uint64_t     cycleTimeTsc{0};
    uint64_t     lastDispatchTsc{0};
    uint64_t     preemptedInCount{0};
    uint64_t     yieldCount{0};
    uint64_t     waitCount{0};
    uint64_t     syscallCount{0};

    TrapFrame64  trapFrame{};
    alignas(16) uint8_t fxState[512]{};
    bool         fxValid{false};
    uint64_t     userExceptionDispatcher{0}; // Ring-3 ntdll!KiUserExceptionDispatcher VA
    uint64_t     userApcDispatcher{0};       // Ring-3 ntdll!KiUserApcDispatcher VA
    bool         inUserException{false};     // Reentrancy guard against nested fatal faults
    uint32_t     mitigationFlags{micant::abi::MICA_MITFLAG_DEP_PERMANENT};
    // Milestone 62: Authentic NT Dbgk / Context / Suspend State
    uint32_t     suspendCount{0};
    uint32_t     debugObjectSlot{0};
    uint32_t     debuggerPid{0};
    uint64_t     dr0{0};
    uint64_t     dr1{0};
    uint64_t     dr2{0};
    uint64_t     dr3{0};
    uint64_t     dr6{0};
    uint64_t     dr7{0};
    // Milestone 65: Authentic Hardware WoW64 (32-Bit x86 Compatibility Mode) State
    struct Wow64Region {
        bool     inUse{false};
        uint32_t baseVa{0};
        uint32_t sizeBytes{0};
        uint32_t allocProtect{0};
        uint32_t curProtect{0};
        uint32_t state{0};
        uint32_t type{0};
    };
    static constexpr size_t MAX_WOW64_REGIONS = 48u;
    bool         isWow64{false};
    bool         wow64FsRedirDisabled{false};
    uint64_t     wow64Pdpt0Phys{0};
    uint32_t     wow64Peb32Va{0};
    uint32_t     wow64Teb32Va{0};
    uint32_t     wow64VadNext{micant::abi::WOW64_HEAP_BASE};
    uint32_t     wow64NextDllVa{micant::abi::WOW64_DLL_BASE};
    Wow64Region  wow64Regions[MAX_WOW64_REGIONS]{};
    mm_baremetal::BareMetalVadTable vadTable{};
    pe_baremetal::BareMetalPeLoader peLoader{};
};

// Scratch kernel buffer for raw EXE DMA reads during NtCreateUserProcess (512 KB)
alignas(4096) inline uint8_t s_mpExeRawBuf[524288];

// ============================================================================
// 3. Bare-Metal Per-Process CR3 & Preemptive Scheduler Manager
// ============================================================================

class BareMetalCr3ProcessManager {
public:
    static constexpr size_t MAX_PROCS     = 64;
    static constexpr size_t MAX_SMP_CORES = 16;

private:
    struct alignas(64) SchedMcsNode {
        SchedMcsNode* volatile next{nullptr};
        volatile uint32_t      locked{0};
    };

    Cr3ProcessSlot m_procs[MAX_PROCS]{};
    mutable SchedMcsNode* volatile m_schedMcsTail{nullptr};
    mutable SchedMcsNode           m_schedMcsNodes[MAX_SMP_CORES]{};
    mutable uint32_t               m_schedMcsOwnerCore{0};
    mutable uint64_t               m_mcsSchedAcquisitions{0};
    mutable uint64_t               m_mcsSchedContended{0};
    uint64_t                       m_pipDonationsTotal{0};
    uint64_t                       m_pipRestoresTotal{0};
    mutable uint64_t               m_numaLocalDispatches{0};
    size_t         m_currentIdx{0};
    size_t         m_apLastIdx[MAX_SMP_CORES]{};
    uint32_t       m_nextPid{2001};
    uint64_t       m_kernelCr3Phys{0};
    bool           m_active{false};

    uint64_t       m_totalClockTicksInR3{0};
    uint64_t       m_totalPreemptiveSwitches{0};
    uint64_t       m_totalVoluntaryYields{0};
    uint64_t       m_totalBlockingWaits{0};
    uint64_t       m_totalWaitWakeups{0};
    uint64_t       m_totalProcessesCreated{0};
    uint64_t       m_totalProcessesExited{0};
    uint64_t       m_totalPagesReclaimed{0};
    uint64_t       m_totalSlotsRecycled{0};
    uint64_t       m_totalPrioritySwitches{0};
    uint64_t       m_totalPriorityBoosts{0};
    uint64_t       m_totalApCr3Dispatches{0};
    uint32_t       m_totalLargeExeLoads{0};
    uint64_t       m_totalApCr3Switches{0};
    uint64_t       m_totalApPreemptions{0};
    uint64_t       m_totalSyscallMigrations{0};
    uint64_t       m_totalCrossCoreMigrations{0};
    // Milestone 47: O(1) 32-Level ReadySummary, Balance Set Starvation, RT Preemption & Work-Stealing
    volatile uint64_t m_globalSchedTick{0};
    uint64_t          m_lastBalanceScanTick{0};
    mutable volatile uint32_t m_readySummaryMask{0};
    uint64_t       m_balanceSetScans{0};
    uint64_t       m_starvationBoosts{0};
    uint64_t       m_priorityClassChanges{0};
    uint64_t       m_realtimePreemptions{0};
    uint64_t       m_idealProcessorHits{0};
    uint64_t       m_workStealMigrations{0};
    uint64_t       m_cpuSetDispatches{0};
    uint64_t       m_groupAffinitySwitches{0};

    struct ExitHistoryEntry { uint32_t pid{0}; uint32_t exitCode{0}; };
    static constexpr size_t MAX_EXIT_HISTORY = 64;
    ExitHistoryEntry m_exitHistory[MAX_EXIT_HISTORY]{};
    size_t           m_exitHistoryHead{0};
    bool (*m_isThreadSignaledFn)(uint64_t) noexcept {nullptr};

    uint64_t lockSchedIrqSave() const noexcept {
        uint64_t flags = 0;
        uint32_t coreIdx = 0u;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
        uint64_t gsBase = micant::cpu::cpuRdmsr(micant::cpu::MSR_GS_BASE);
        if (gsBase >= 0xFFFF800000000000ULL) {
            coreIdx = (*reinterpret_cast<const uint32_t*>(gsBase + 0x10ULL)) & (MAX_SMP_CORES - 1u);
        }
#endif
        SchedMcsNode* qh = &m_schedMcsNodes[coreIdx];
        qh->next   = nullptr;
        qh->locked = 1u;
        SchedMcsNode* prev = __atomic_exchange_n(&m_schedMcsTail, qh, __ATOMIC_ACQ_REL);
        if (prev != nullptr) {
            __atomic_store_n(&prev->next, qh, __ATOMIC_RELEASE);
            while (__atomic_load_n(&qh->locked, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
            m_mcsSchedContended++;
        }
        m_schedMcsOwnerCore = coreIdx;
        m_mcsSchedAcquisitions++;
        return flags;
    }

    void unlockSchedIrqRestore(uint64_t flags) const noexcept {
        SchedMcsNode* qh = &m_schedMcsNodes[m_schedMcsOwnerCore];
        SchedMcsNode* succ = __atomic_load_n(&qh->next, __ATOMIC_ACQUIRE);
        if (succ == nullptr) {
            SchedMcsNode* expected = qh;
            if (!__atomic_compare_exchange_n(&m_schedMcsTail, &expected, static_cast<SchedMcsNode*>(nullptr),
                                             false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                while ((succ = __atomic_load_n(&qh->next, __ATOMIC_ACQUIRE)) == nullptr) {
#if defined(__x86_64__)
                    __asm__ __volatile__("pause" ::: "memory");
#endif
                }
                __atomic_store_n(&succ->locked, 0u, __ATOMIC_RELEASE);
            }
        } else {
            __atomic_store_n(&succ->locked, 0u, __ATOMIC_RELEASE);
        }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline void saveFxState(Cr3ProcessSlot& slot) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("fxsave64 (%0)" : : "r"(slot.fxState) : "memory");
        slot.fxValid = true;
#else
        (void)slot;
#endif
    }

    static inline void restoreFxState(const Cr3ProcessSlot& slot) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (slot.fxValid) {
            __asm__ __volatile__("fxrstor64 (%0)" : : "r"(slot.fxState) : "memory");
        }
#else
        (void)slot;
#endif
    }

    static inline uint64_t readCr3() noexcept {
        uint64_t cr3 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
#endif
        return cr3;
    }

    static inline void writeCr3(uint64_t cr3Phys) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t prev = readCr3() & mm_baremetal::PTE_PHYS_MASK;
        uint64_t next = cr3Phys & mm_baremetal::PTE_PHYS_MASK;
        if (next != prev) {
            micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().onCrossPidContextSwitch();
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3Phys) : "memory");
#else
        (void)cr3Phys;
#endif
    }

    static inline void writeGsBase(uint64_t tebVa, uint64_t fsTeb32 = 0ULL) noexcept {
        micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, tebVa);
        micant::cpu::writeFsBase(fsTeb32);
    }

    void reclaimWow64LowMemory(uint64_t wow64Pdpt0Phys) noexcept {
        if (wow64Pdpt0Phys == 0ULL) return;
        uint64_t kusdPhys = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().getKusdPhys();
        size_t lowRecl = mm_baremetal::BareMetalPaging::destroyWow64LowPdpt0(wow64Pdpt0Phys, kusdPhys);
        m_totalPagesReclaimed += lowRecl;
        __atomic_fetch_add(&wow64_baremetal::BareMetalWow64Counters::get().lowPagesReclaimed,
                           static_cast<uint32_t>(lowRecl), __ATOMIC_RELAXED);
    }

    static void copyShortName(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0) return;
        const char* base = src ? src : "proc.exe";
        for (const char* p = base; *p; ++p) {
            if (*p == '\\' || *p == '/') base = p + 1;
        }
        size_t i = 0;
        while (base[i] && i + 1 < cap) {
            dst[i] = base[i];
            ++i;
        }
        dst[i] = '\0';
    }

    static void writePebLdrTable(
        const pe_baremetal::BareMetalPeLoader& loader,
        const char* exeName,
        uint64_t exeBaseVa,
        uint32_t exeSizeOfImage,
        uint32_t exePdataRva,
        uint32_t exePdataSize,
        uint64_t exeEntryVa,
        uint64_t exeTlsCallbacksVa = 0ULL
    ) noexcept {
        auto* tbl = reinterpret_cast<micant::abi::MicaPebLdrTable*>(
            PROC_VA_PEB + micant::abi::MICA_PEB_LDR_TABLE_OFFSET
        );
        // Preserve already-set MICA_LDR_FLAG_DLLMAIN_CALLED flags across dynamic LoadLibraryW/FreeLibrary refreshes!
        uint64_t prevCalledBases[micant::abi::MICA_PEB_LDR_MAX_MODULES]{};
        uint32_t prevCalledCnt = 0u;
        if (tbl->magic == micant::abi::MICA_PEB_LDR_MAGIC) {
            uint32_t prevN = tbl->count;
            if (prevN > micant::abi::MICA_PEB_LDR_MAX_MODULES) prevN = micant::abi::MICA_PEB_LDR_MAX_MODULES;
            for (uint32_t i = 0; i < prevN; ++i) {
                if ((tbl->entries[i].flags & micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED) != 0u &&
                    tbl->entries[i].imageBase != 0ULL) {
                    prevCalledBases[prevCalledCnt++] = tbl->entries[i].imageBase;
                }
            }
        }
        auto wasDllMainCalled = [&](uint64_t base) noexcept -> bool {
            for (uint32_t i = 0; i < prevCalledCnt; ++i) {
                if (prevCalledBases[i] == base) return true;
            }
            return false;
        };

        std::memset(tbl, 0, sizeof(*tbl));
        tbl->magic    = micant::abi::MICA_PEB_LDR_MAGIC;
        tbl->reserved = exeTlsCallbacksVa;
        uint32_t count = 0;

        // Slot 0: Primary PE32+ Executable Image
        if (exeBaseVa != 0 && exeSizeOfImage != 0 && count < micant::abi::MICA_PEB_LDR_MAX_MODULES) {
            auto& e = tbl->entries[count++];
            e.imageBase    = exeBaseVa;
            e.sizeOfImage  = exeSizeOfImage;
            e.pdataRva     = exePdataRva;
            e.pdataSize    = exePdataSize;
            e.flags        = micant::abi::MICA_LDR_FLAG_EXE |
                             (exeTlsCallbacksVa != 0ULL ? micant::abi::MICA_LDR_FLAG_HAS_TLS : 0u) |
                             (micant::abi::MICA_LDR_LOADCOUNT_PINNED << micant::abi::MICA_LDR_LOADCOUNT_SHIFT);
            e.entryPointVa = exeEntryVa;
            copyShortName(e.name, exeName, sizeof(e.name));
        }

        // Slots 1..N: All active System32 DLLs loaded into this process's private CR3 arena
        const size_t slotCap = loader.getModuleSlotCap();
        for (size_t d = 0; d < slotCap && count < micant::abi::MICA_PEB_LDR_MAX_MODULES; ++d) {
            const auto* mod = loader.getModule(d);
            if (!mod || !mod->inUse || mod->baseVa == 0) continue;
            auto& e = tbl->entries[count++];
            e.imageBase    = mod->baseVa;
            e.sizeOfImage  = mod->sizeOfImage;
            e.pdataRva     = mod->exceptionDirRva;
            e.pdataSize    = mod->exceptionDirSize;
            uint32_t fl    = micant::abi::MICA_LDR_FLAG_DLL |
                             (mod->tlsCallbacksVa != 0ULL ? micant::abi::MICA_LDR_FLAG_HAS_TLS : 0u) |
                             (wasDllMainCalled(mod->baseVa) ? micant::abi::MICA_LDR_FLAG_DLLMAIN_CALLED : 0u) |
                             (static_cast<uint32_t>(mod->loadCount) << micant::abi::MICA_LDR_LOADCOUNT_SHIFT);
            e.flags        = fl;
            e.entryPointVa = mod->entryPointVa;
            copyShortName(e.name, mod->name, sizeof(e.name));
        }
        tbl->count = count;
    }

    static void applyPeSectionWxProtection(uint64_t procCr3, const pe_baremetal::LoadedPeModule& mod) noexcept {
        if (procCr3 == 0 || !mod.inUse || !mod.mappedBase || mod.sizeOfImage == 0) return;
        const auto* dos = reinterpret_cast<const pe_baremetal::DosHeader*>(mod.mappedBase);
        if (dos->e_magic != 0x5A4D || dos->e_lfanew < 0) return;
        const auto* nt = reinterpret_cast<const pe_baremetal::NtHeaders64*>(mod.mappedBase + dos->e_lfanew);

        // Lock PE headers read-only + NX (User R--)
        uint32_t hdrSize = nt->optionalHeader.sizeOfHeaders;
        if (hdrSize == 0 || hdrSize > mod.sizeOfImage) hdrSize = 4096;
        mm_baremetal::BareMetalPaging::protectPageRange(
            procCr3, mod.baseVa, hdrSize,
            mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_USER | mm_baremetal::PTE_NO_EXECUTE
        );

        size_t secTableOff = static_cast<size_t>(dos->e_lfanew) + 4 + sizeof(pe_baremetal::FileHeader) +
                             nt->fileHeader.sizeOfOptionalHeader;
        uint16_t numSec = nt->fileHeader.numberOfSections;
        const auto* sections = reinterpret_cast<const pe_baremetal::SectionHeader*>(mod.mappedBase + secTableOff);
        for (uint16_t s = 0; s < numSec; ++s) {
            const auto& sec = sections[s];
            uint32_t vSize = sec.virtualSize ? sec.virtualSize : sec.sizeOfRawData;
            if (vSize == 0 || sec.virtualAddress >= mod.sizeOfImage) continue;
            if (sec.virtualAddress + vSize > mod.sizeOfImage) vSize = mod.sizeOfImage - sec.virtualAddress;

            bool isExec  = (sec.characteristics & 0x20000000u) != 0;
            bool isWrite = (sec.characteristics & 0x80000000u) != 0;
            uint64_t flags = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_USER;
            if (isExec && !isWrite) {
                // Pure R-X code section (NX=0, RW=0)
            } else if (isWrite && !isExec) {
                // Pure RW- data/.bss section (NX=1, RW=1)
                flags |= mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_NO_EXECUTE;
            } else if (isWrite && isExec) {
                flags |= mm_baremetal::PTE_WRITABLE;
            } else {
                // Pure R-- read-only data & RELRO-locked IAT (NX=1, RW=0)
                flags |= mm_baremetal::PTE_NO_EXECUTE;
            }
            mm_baremetal::BareMetalPaging::protectPageRange(procCr3, mod.baseVa + sec.virtualAddress, vSize, flags);
        }
    }

    static inline uint64_t readTscRaw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 0ULL;
#endif
    }

    static inline void chargeRunningCyclesLocked(Cr3ProcessSlot& sl) noexcept {
        uint64_t now = readTscRaw();
        if (sl.lastDispatchTsc != 0ULL && now > sl.lastDispatchTsc) {
            sl.cycleTimeTsc += (now - sl.lastDispatchTsc);
        }
        sl.lastDispatchTsc = now;
    }

    static inline uint8_t clampNtPriority(int8_t p) noexcept {
        if (p < 0) return 0u;
        if (p > 31) return 31u;
        return static_cast<uint8_t>(p);
    }

    // Authentic O(1) Windows NT KiReadySummary bit-scan reverse (x86 BSR / LZCNT)
    static inline int8_t highestSetBitPriority(uint32_t mask) noexcept {
        if (mask == 0u) return -1;
        return static_cast<int8_t>(31 - __builtin_clz(mask));
    }

    void recomputeReadySummaryLocked() const noexcept {
        uint32_t mask = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& sl = m_procs[i];
            if (sl.inUse && sl.state == Cr3ProcState::Ready && sl.runningOnCore == INVALID_CORE_SLOT) {
                mask |= (1u << clampNtPriority(sl.dynamicPriority));
            }
        }
        __atomic_store_n(&m_readySummaryMask, mask, __ATOMIC_RELEASE);
    }

    void markSlotReadyLocked(Cr3ProcessSlot& sl) noexcept {
        sl.state = Cr3ProcState::Ready;
        sl.runningOnCore = INVALID_CORE_SLOT;
        sl.readySinceTick = m_globalSchedTick;
        recomputeReadySummaryLocked();
    }

    /**
     * @brief Authentic Windows NT Balance Set Manager (KeBalanceSetManager):
     *        Scans Ready processes starved >= 20 ticks below priority 15 and applies
     *        a temporary Priority 15 anti-inversion boost (double quantum) so low-priority
     *        processes never starve behind higher-priority dynamic CPU hogs.
     */
    void runBalanceSetStarvationScanLocked() noexcept {
        m_lastBalanceScanTick = m_globalSchedTick;
        m_balanceSetScans++;
        bool boostedAny = false;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            auto& sl = m_procs[i];
            if (!sl.inUse || sl.state != Cr3ProcState::Ready || sl.runningOnCore != INVALID_CORE_SLOT) continue;
            if (sl.basePriority >= micant::abi::MICA_NT_REALTIME_MIN) continue; // Never boost RT (16..31)
            if (sl.dynamicPriority >= 15) continue;
            if (m_globalSchedTick >= sl.readySinceTick && (m_globalSchedTick - sl.readySinceTick) >= 20ULL) {
                sl.dynamicPriority = 15;
                sl.starvationBoostActive = true;
                sl.quantumRemaining = 4u;
                sl.readySinceTick = m_globalSchedTick;
                m_starvationBoosts++;
                m_totalPriorityBoosts++;
                boostedAny = true;
            }
        }
        if (boostedAny) {
            recomputeReadySummaryLocked();
        }
    }

    static uint64_t effectiveAffinityMaskLocked(const Cr3ProcessSlot& sl, bool* outCpuSetActive = nullptr) noexcept {
        uint64_t csMask = (sl.threadSelectedCpuSetMask != 0ULL) ? sl.threadSelectedCpuSetMask : sl.procDefaultCpuSetMask;
        if (csMask != 0ULL) {
            uint64_t inter = sl.affinityMask & csMask;
            if (inter != 0ULL) {
                if (outCpuSetActive) *outCpuSetActive = true;
                return inter;
            }
        }
        if (outCpuSetActive) *outCpuSetActive = false;
        return sl.affinityMask;
    }

    bool isSlotBspEligibleLocked(const Cr3ProcessSlot& sl) const noexcept {
        if (!sl.inUse || sl.state != Cr3ProcState::Ready || sl.runningOnCore != INVALID_CORE_SLOT) {
            return false;
        }
        if (sl.requiresBspOnce) return true;
        if (job_apc_baremetal::BareMetalJobManager::get().isPidCpuRateThrottled(sl.pid, m_globalSchedTick)) {
            return false;
        }
        uint64_t eff = effectiveAffinityMaskLocked(sl);
        return !sl.apEligible || ((eff & 1ULL) != 0ULL);
    }

    int findNextReadySlotForBspLocked(
        size_t afterIdx,
        bool* outIdealHit = nullptr,
        bool* outWorkSteal = nullptr
    ) const noexcept {
        if (outIdealHit) *outIdealHit = false;
        if (outWorkSteal) *outWorkSteal = false;

        // Priority 0: AP-bounced syscalls requiring one-shot BSP service (O(1) ReadySummary BSR!)
        uint32_t bounceMask = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& sl = m_procs[i];
            if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                sl.runningOnCore == INVALID_CORE_SLOT && sl.requiresBspOnce) {
                bounceMask |= (1u << clampNtPriority(sl.dynamicPriority));
            }
        }
        if (bounceMask != 0u) {
            int8_t topBounce = highestSetBitPriority(bounceMask);
            for (size_t step = 1; step <= MAX_PROCS; ++step) {
                size_t idx = (afterIdx + step) % MAX_PROCS;
                const auto& sl = m_procs[idx];
                if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                    sl.runningOnCore == INVALID_CORE_SLOT && sl.requiresBspOnce &&
                    sl.dynamicPriority == topBounce) {
                    return static_cast<int>(idx);
                }
            }
        }

        // Authentic O(1) 32-Level ReadySummary BSR + Ideal Processor + Cache-Warmth Selection
        uint32_t eligibleMask = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (isSlotBspEligibleLocked(m_procs[i])) {
                eligibleMask |= (1u << clampNtPriority(m_procs[i].dynamicPriority));
            }
        }
        if (eligibleMask == 0u) return -1;

        int8_t topPrio = highestSetBitPriority(eligibleMask);
        int bestIdx = -1;
        int bestTier = -1;
        for (size_t step = 1; step <= MAX_PROCS; ++step) {
            size_t idx = (afterIdx + step) % MAX_PROCS;
            const auto& sl = m_procs[idx];
            if (!isSlotBspEligibleLocked(sl) || sl.dynamicPriority != topPrio) continue;
            int tier = 1;
            if (sl.idealProcessor == 0u) tier = 3;
            else if (sl.lastCoreIdx == 0u && sl.idealProcessor == 0xFFFFFFFFu) tier = 2;
            else if (sl.idealProcessor >= 1u && sl.idealProcessor < 32u && sl.apEligible) tier = 0;
            if (tier > bestTier) {
                bestTier = tier;
                bestIdx = static_cast<int>(idx);
                if (bestTier == 3) break;
            }
        }
        if (bestIdx >= 0) {
            const auto& chosen = m_procs[bestIdx];
            if (outIdealHit && chosen.idealProcessor == 0u) *outIdealHit = true;
            if (outWorkSteal && chosen.idealProcessor != 0xFFFFFFFFu && chosen.idealProcessor != 0u) {
                *outWorkSteal = true;
            }
            if ((chosen.lastCoreIdx >> 1) == 0u) m_numaLocalDispatches++;
        }
        return bestIdx;
    }

    int findNextReadySlotForApLocked(
        uint32_t apCoreIdx,
        size_t afterIdx,
        bool* outIdealHit = nullptr,
        bool* outWorkSteal = nullptr
    ) const noexcept {
        if (outIdealHit) *outIdealHit = false;
        if (outWorkSteal) *outWorkSteal = false;
        if (apCoreIdx == 0 || apCoreIdx >= MAX_SMP_CORES) return -1;
        const uint64_t coreBit = 1ULL << apCoreIdx;

        // Authentic O(1) 32-Level ReadySummary BSR for AP core (honoring Processor Groups, CPU Sets & Job CPU Rate Hard-Caps!)
        uint32_t eligibleMask = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& sl = m_procs[i];
            if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                sl.runningOnCore == INVALID_CORE_SLOT &&
                sl.apEligible && !sl.requiresBspOnce && sl.cr3Phys != 0 &&
                (effectiveAffinityMaskLocked(sl) & coreBit) != 0ULL &&
                !job_apc_baremetal::BareMetalJobManager::get().isPidCpuRateThrottled(sl.pid, m_globalSchedTick)) {
                eligibleMask |= (1u << clampNtPriority(sl.dynamicPriority));
            }
        }
        if (eligibleMask == 0u) return -1;

        int8_t topPrio = highestSetBitPriority(eligibleMask);
        int bestIdx = -1;
        int bestTier = 0;
        for (size_t step = 1; step <= MAX_PROCS; ++step) {
            size_t idx = (afterIdx + step) % MAX_PROCS;
            const auto& sl = m_procs[idx];
            if (!(sl.inUse && sl.state == Cr3ProcState::Ready &&
                  sl.runningOnCore == INVALID_CORE_SLOT &&
                  sl.apEligible && !sl.requiresBspOnce && sl.cr3Phys != 0 &&
                  (effectiveAffinityMaskLocked(sl) & coreBit) != 0ULL &&
                  !job_apc_baremetal::BareMetalJobManager::get().isPidCpuRateThrottled(sl.pid, m_globalSchedTick) &&
                  sl.dynamicPriority == topPrio)) {
                continue;
            }
            int tier = 1;
            if (sl.idealProcessor == apCoreIdx) tier = 3;
            else if (sl.lastCoreIdx == apCoreIdx && sl.idealProcessor == 0xFFFFFFFFu) tier = 2;
            if (tier > bestTier) {
                bestTier = tier;
                bestIdx = static_cast<int>(idx);
                if (bestTier == 3) break;
            }
        }
        if (bestIdx >= 0) {
            const auto& chosen = m_procs[bestIdx];
            if (outIdealHit && chosen.idealProcessor == apCoreIdx) *outIdealHit = true;
            if (outWorkSteal &&
                ((chosen.idealProcessor != 0xFFFFFFFFu && chosen.idealProcessor != apCoreIdx) ||
                 (chosen.idealProcessor == 0xFFFFFFFFu && chosen.lastCoreIdx != apCoreIdx))) {
                *outWorkSteal = true;
            }
        }
        return bestIdx;
    }

    bool hasAnyApProcessActiveOrReadyLocked() const noexcept {
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& sl = m_procs[i];
            if (!sl.inUse) continue;
            if (sl.state == Cr3ProcState::Running &&
                sl.runningOnCore != INVALID_CORE_SLOT && sl.runningOnCore != 0) {
                return true;
            }
            if (sl.state == Cr3ProcState::Ready &&
                (sl.requiresBspOnce || (sl.apEligible && (effectiveAffinityMaskLocked(sl) & ~1ULL) != 0ULL))) {
                return true;
            }
        }
        return false;
    }

    bool hasAnyTimedWaiterLocked() const noexcept {
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& sl = m_procs[i];
            if (sl.inUse && sl.state == Cr3ProcState::Waiting && sl.waitDeadlineMs != ~0ULL) {
                return true;
            }
        }
        return false;
    }

    int findSlotByPid(uint32_t pid) const noexcept {
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].pid == pid) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

public:
    static BareMetalCr3ProcessManager& get() noexcept {
        static BareMetalCr3ProcessManager instance;
        return instance;
    }

    void reset(uint64_t kernelCr3Phys) noexcept {
        m_schedMcsTail = nullptr;
        m_schedMcsOwnerCore = 0u;
        m_kernelCr3Phys = kernelCr3Phys & mm_baremetal::PTE_PHYS_MASK;
        m_active = false;
        m_currentIdx = 0;
        for (size_t c = 0; c < MAX_SMP_CORES; ++c) m_apLastIdx[c] = 0;
        m_nextPid = 2001;
        m_totalClockTicksInR3 = 0;
        m_totalPreemptiveSwitches = 0;
        m_totalVoluntaryYields = 0;
        m_totalBlockingWaits = 0;
        m_totalWaitWakeups = 0;
        m_totalProcessesCreated = 0;
        m_totalProcessesExited = 0;
        m_totalPagesReclaimed = 0;
        m_totalSlotsRecycled = 0;
        m_totalPrioritySwitches = 0;
        m_totalPriorityBoosts = 0;
        m_totalApCr3Dispatches = 0;
        m_totalApCr3Switches = 0;
        m_totalApPreemptions = 0;
        m_totalSyscallMigrations = 0;
        m_totalCrossCoreMigrations = 0;
        m_globalSchedTick = 0;
        m_lastBalanceScanTick = 0;
        m_readySummaryMask = 0;
        m_balanceSetScans = 0;
        m_starvationBoosts = 0;
        m_priorityClassChanges = 0;
        m_realtimePreemptions = 0;
        m_idealProcessorHits = 0;
        m_workStealMigrations = 0;
        m_exitHistoryHead = 0;
        for (size_t i = 0; i < MAX_EXIT_HISTORY; ++i) m_exitHistory[i] = ExitHistoryEntry{};
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            m_procs[i].vadTable.releaseExtPages();
            m_procs[i] = Cr3ProcessSlot{};
        }
    }

    [[nodiscard]] bool isActive() const noexcept { return __atomic_load_n(&m_active, __ATOMIC_ACQUIRE); }
    [[nodiscard]] bool hasOtherReadyProcess() const noexcept {
        uint64_t f = lockSchedIrqSave();
        bool found = false;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (i != m_currentIdx && isSlotBspEligibleLocked(m_procs[i])) {
                found = true;
                break;
            }
        }
        unlockSchedIrqRestore(f);
        return found;
    }
    [[nodiscard]] bool hasAnyApProcessActiveOrReady() const noexcept {
        uint64_t f = lockSchedIrqSave();
        bool res = hasAnyApProcessActiveOrReadyLocked();
        unlockSchedIrqRestore(f);
        return res;
    }
    [[nodiscard]] uint32_t findIdleEligibleApMask(uint32_t idleApMask = 0xFFFFFFFEu) const noexcept {
        uint64_t f = lockSchedIrqSave();
        uint32_t kickMask = 0u;
        if (m_active) {
            auto& jobMgr = job_apc_baremetal::BareMetalJobManager::get();
            for (size_t i = 0; i < MAX_PROCS; ++i) {
                const auto& sl = m_procs[i];
                if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                    sl.runningOnCore == INVALID_CORE_SLOT &&
                    sl.apEligible && !sl.requiresBspOnce && sl.cr3Phys != 0) {
                    if (jobMgr.isPidCpuRateThrottled(sl.pid, m_globalSchedTick)) continue;
                    uint64_t eff = effectiveAffinityMaskLocked(sl);
                    uint32_t affAp = static_cast<uint32_t>(eff & ~1ULL) & idleApMask;
                    if (affAp == 0u) continue;
                    // Authentic NT Ideal-Processor-First Dispatch: if ideal AP core is idle, kick ONLY it!
                    if (sl.idealProcessor >= 1u && sl.idealProcessor < 32u) {
                        uint32_t idealBit = (1u << sl.idealProcessor);
                        if ((affAp & idealBit) != 0u) {
                            kickMask |= idealBit;
                            continue;
                        }
                    }
                    // Otherwise (no ideal or ideal core is busy): allow idle sibling AP to work-steal!
                    kickMask |= affAp;
                }
            }
        }
        unlockSchedIrqRestore(f);
        return kickMask;
    }
    [[nodiscard]] static uint64_t getEffectiveAffinityMask(const Cr3ProcessSlot& sl) noexcept {
        return effectiveAffinityMaskLocked(sl);
    }
    [[nodiscard]] uint64_t getKernelCr3Phys() const noexcept { return m_kernelCr3Phys; }
    [[nodiscard]] size_t getCurrentIndex() const noexcept { return m_currentIdx; }
    [[nodiscard]] Cr3ProcessSlot* getCurrentProcess() noexcept {
        return (m_currentIdx < MAX_PROCS && m_procs[m_currentIdx].inUse) ? &m_procs[m_currentIdx] : nullptr;
    }
    [[nodiscard]] const Cr3ProcessSlot* findProcessByPid(uint32_t pid) const noexcept {
        int idx = findSlotByPid(pid);
        return (idx >= 0) ? &m_procs[idx] : nullptr;
    }
    [[nodiscard]] Cr3ProcessSlot* findProcessByPidMut(uint32_t pid) noexcept {
        int idx = findSlotByPid(pid);
        return (idx >= 0) ? &m_procs[idx] : nullptr;
    }
    [[nodiscard]] Cr3ProcessSlot* findProcessByTid(uint32_t tid) noexcept {
        if (tid == 0) return nullptr;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].state != Cr3ProcState::Terminated && m_procs[i].tid == tid) {
                return &m_procs[i];
            }
        }
        return nullptr;
    }
    [[nodiscard]] const Cr3ProcessSlot* getSlot(size_t idx) const noexcept {
        return (idx < MAX_PROCS && m_procs[idx].inUse) ? &m_procs[idx] : nullptr;
    }
    [[nodiscard]] Cr3ProcessSlot* getSlotMut(size_t idx) noexcept {
        return (idx < MAX_PROCS && m_procs[idx].inUse) ? &m_procs[idx] : nullptr;
    }
    [[nodiscard]] uint64_t getTotalClockTicksInR3() const noexcept { return m_totalClockTicksInR3; }
    [[nodiscard]] uint64_t getTotalPreemptiveSwitches() const noexcept { return m_totalPreemptiveSwitches; }
    [[nodiscard]] uint64_t getTotalVoluntaryYields() const noexcept { return m_totalVoluntaryYields; }
    [[nodiscard]] uint64_t getTotalBlockingWaits() const noexcept { return m_totalBlockingWaits; }
    [[nodiscard]] uint64_t getTotalWaitWakeups() const noexcept { return m_totalWaitWakeups; }
    [[nodiscard]] uint64_t getTotalProcessesCreated() const noexcept { return m_totalProcessesCreated; }
    [[nodiscard]] uint64_t getTotalProcessesExited() const noexcept { return m_totalProcessesExited; }
    [[nodiscard]] uint64_t getTotalPagesReclaimed() const noexcept { return m_totalPagesReclaimed; }
    [[nodiscard]] uint64_t getTotalSlotsRecycled() const noexcept { return m_totalSlotsRecycled; }
    [[nodiscard]] uint64_t getTotalPrioritySwitches() const noexcept { return m_totalPrioritySwitches; }
    [[nodiscard]] uint64_t getTotalPriorityBoosts() const noexcept { return m_totalPriorityBoosts; }
    [[nodiscard]] uint64_t getTotalApCr3Dispatches() const noexcept { return m_totalApCr3Dispatches; }
    [[nodiscard]] uint64_t getTotalApCr3Switches() const noexcept { return m_totalApCr3Switches; }
    [[nodiscard]] uint64_t getTotalApPreemptions() const noexcept { return m_totalApPreemptions; }
    [[nodiscard]] uint64_t getTotalSyscallMigrations() const noexcept { return m_totalSyscallMigrations; }
    [[nodiscard]] uint64_t getTotalCrossCoreMigrations() const noexcept { return m_totalCrossCoreMigrations; }
    [[nodiscard]] uint32_t getReadySummaryMask() const noexcept { return __atomic_load_n(&m_readySummaryMask, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint64_t getBalanceSetScans() const noexcept { return m_balanceSetScans; }
    [[nodiscard]] uint64_t getStarvationBoosts() const noexcept { return m_starvationBoosts; }
    [[nodiscard]] uint64_t getLapicPreemptionsTotal() const noexcept { return m_totalPreemptiveSwitches + m_totalApPreemptions; }
    [[nodiscard]] uint64_t getNumaLocalDispatches() const noexcept { return m_numaLocalDispatches; }

    void getMcsSchedStats(uint64_t& outAcq, uint64_t& outContended) const noexcept {
        uint64_t f = lockSchedIrqSave();
        outAcq       = m_mcsSchedAcquisitions;
        outContended = m_mcsSchedContended;
        unlockSchedIrqRestore(f);
    }

    void getPipStats(uint64_t& outDonations, uint64_t& outRestores) const noexcept {
        uint64_t f = lockSchedIrqSave();
        outDonations = m_pipDonationsTotal;
        outRestores  = m_pipRestoresTotal;
        unlockSchedIrqRestore(f);
    }

    void notePipDonation() noexcept {
        uint64_t f = lockSchedIrqSave();
        m_pipDonationsTotal++;
        m_totalPriorityBoosts++;
        unlockSchedIrqRestore(f);
    }

    void notePipRestore() noexcept {
        uint64_t f = lockSchedIrqSave();
        m_pipRestoresTotal++;
        unlockSchedIrqRestore(f);
    }

    bool queryProcessPriorityAndPip(
        uint32_t pid,
        int8_t& outBase,
        int8_t& outDyn,
        bool& outPip,
        uint64_t& outCpuSetMask
    ) const noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(pid);
        if (idx < 0) {
            unlockSchedIrqRestore(f);
            return false;
        }
        const auto& sl = m_procs[idx];
        outBase       = sl.basePriority;
        outDyn        = sl.dynamicPriority;
        outPip        = sl.pipBoostActive;
        outCpuSetMask = (sl.threadSelectedCpuSetMask != 0ULL) ? sl.threadSelectedCpuSetMask : sl.procDefaultCpuSetMask;
        unlockSchedIrqRestore(f);
        return true;
    }

    bool donatePipToProcess(uint32_t ownerPid, int8_t donorPrio) noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(ownerPid);
        if (idx < 0 || !m_procs[idx].inUse || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[idx];
        if (donorPrio > sl.dynamicPriority) {
            if (!sl.pipBoostActive) {
                sl.pipSavedPriority = sl.dynamicPriority;
                sl.pipBoostActive   = true;
            }
            sl.dynamicPriority = donorPrio;
            m_pipDonationsTotal++;
            m_totalPriorityBoosts++;
            recomputeReadySummaryLocked();
            unlockSchedIrqRestore(f);
            return true;
        }
        unlockSchedIrqRestore(f);
        return false;
    }

    bool restorePipForProcess(uint32_t ownerPid) noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(ownerPid);
        if (idx < 0 || !m_procs[idx].inUse) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[idx];
        if (sl.pipBoostActive) {
            sl.dynamicPriority  = sl.pipSavedPriority;
            sl.pipBoostActive   = false;
            sl.pipSavedPriority = 0;
            m_pipRestoresTotal++;
            recomputeReadySummaryLocked();
            unlockSchedIrqRestore(f);
            return true;
        }
        unlockSchedIrqRestore(f);
        return false;
    }
    [[nodiscard]] uint64_t getPriorityClassChanges() const noexcept { return m_priorityClassChanges; }
    [[nodiscard]] uint64_t getRealtimePreemptions() const noexcept { return m_realtimePreemptions; }
    [[nodiscard]] uint64_t getIdealProcessorHits() const noexcept { return m_idealProcessorHits; }
    [[nodiscard]] uint64_t getWorkStealMigrations() const noexcept { return m_workStealMigrations; }

    void noteCurrentProcessSyscall(size_t slotIdx) noexcept {
        if (slotIdx >= MAX_PROCS) return;
        auto& sl = m_procs[slotIdx];
        if (sl.inUse) {
            __atomic_fetch_add(&sl.syscallCount, 1ULL, __ATOMIC_RELAXED);
        }
    }

    void onSystemClockTick() noexcept {
        __atomic_fetch_add(&m_globalSchedTick, 1ULL, __ATOMIC_ACQ_REL);
    }

    void syncSchedTickFromMs(uint64_t nowMs) noexcept {
        uint64_t targetTick = nowMs / 10ULL;
        uint64_t cur = __atomic_load_n(&m_globalSchedTick, __ATOMIC_ACQUIRE);
        while (targetTick > cur &&
               !__atomic_compare_exchange_n(&m_globalSchedTick, &cur, targetTick, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
    }

    bool setProcessPriorityClass(uint32_t targetPid, uint32_t win32Class) noexcept {
        int8_t ntBase = micant::abi::win32PriorityClassToNtBase(win32Class);
        if (ntBase < 0) return false;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[idx];
        sl.priorityClass = win32Class;
        sl.basePriority = ntBase;
        sl.dynamicPriority = ntBase;
        sl.starvationBoostActive = false;
        m_priorityClassChanges++;
        recomputeReadySummaryLocked();
        unlockSchedIrqRestore(f);
        return true;
    }

    bool getProcessPriorityClass(uint32_t targetPid, uint32_t& outWin32Class) const noexcept {
        outWin32Class = micant::abi::MICA_NORMAL_PRIORITY_CLASS;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        outWin32Class = m_procs[idx].priorityClass;
        unlockSchedIrqRestore(f);
        return true;
    }

    bool setProcessIdealProcessor(
        uint32_t targetPid,
        uint32_t newIdealCore,
        uint32_t onlineCores,
        uint32_t& outPrevIdeal
    ) noexcept {
        outPrevIdeal = 0u;
        if (onlineCores == 0u) onlineCores = 1u;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[idx];
        outPrevIdeal = (sl.idealProcessor < onlineCores) ? sl.idealProcessor : sl.lastCoreIdx;
        if (newIdealCore < onlineCores) {
            sl.idealProcessor = newIdealCore;
            // Setting a soft ideal processor >= 1 enables AP SMP dispatch while keeping affinityMask intact (soft affinity!)
            if (newIdealCore >= 1u && (sl.affinityMask & (1ULL << newIdealCore)) != 0ULL) {
                sl.apEligible = true;
            }
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    bool queryProcessTimes(uint32_t targetPid, micant::abi::MicaProcessTimes& out) const noexcept {
        out = micant::abi::MicaProcessTimes{};
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0) {
            unlockSchedIrqRestore(f);
            return false;
        }
        const auto& sl = m_procs[idx];
        out.creationTime100ns = sl.creationTime100ns;
        out.exitTime100ns     = sl.exitTime100ns;
        // 100 Hz tick = 10 ms = 100,000 x 100ns; add sub-tick syscall accounting (500 x 100ns = 50 us/syscall)
        out.kernelTime100ns   = sl.kernelTicks * 100000ULL + sl.syscallCount * 500ULL;
        out.userTime100ns     = sl.userTicks * 100000ULL;
        uint64_t cycles       = sl.cycleTimeTsc;
        if (sl.state == Cr3ProcState::Running && sl.lastDispatchTsc != 0ULL) {
            uint64_t now = readTscRaw();
            if (now > sl.lastDispatchTsc) cycles += (now - sl.lastDispatchTsc);
        }
        out.cycleTimeTsc = cycles;
        unlockSchedIrqRestore(f);
        return true;
    }

    void noteCrossCoreMigration() noexcept {
        __atomic_fetch_add(&m_totalCrossCoreMigrations, 1ULL, __ATOMIC_RELAXED);
    }

    bool setSlotApEligible(size_t slotIdx, bool enable) noexcept {
        if (slotIdx >= MAX_PROCS) return false;
        uint64_t f = lockSchedIrqSave();
        bool ok = false;
        if (m_procs[slotIdx].inUse && m_procs[slotIdx].state != Cr3ProcState::Terminated) {
            m_procs[slotIdx].apEligible = enable;
            ok = true;
        }
        unlockSchedIrqRestore(f);
        return ok;
    }

    bool setProcessAffinityMask(
        uint32_t targetPid,
        uint64_t newMask,
        uint64_t onlineMask,
        uint64_t& outPrevMask,
        uint32_t& outKickCore,
        bool& outNeedBspMigrateSelf
    ) noexcept {
        outPrevMask = 0;
        outKickCore = INVALID_CORE_SLOT;
        outNeedBspMigrateSelf = false;
        if (onlineMask == 0) onlineMask = 1ULL;
        uint64_t effective = newMask & onlineMask;
        if (effective == 0) return false;

        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[idx];
        outPrevMask = sl.affinityMask;
        sl.affinityMask = effective;
        if ((effective & ~1ULL) != 0ULL) {
            sl.apEligible = true;
        }
        if (sl.state == Cr3ProcState::Running && sl.runningOnCore != INVALID_CORE_SLOT) {
            if ((effective & (1ULL << sl.runningOnCore)) == 0ULL) {
                if (sl.runningOnCore == 0) {
                    outNeedBspMigrateSelf = true;
                } else {
                    outKickCore = sl.runningOnCore;
                }
            }
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    bool getProcessAffinityMask(
        uint32_t targetPid,
        uint64_t onlineMask,
        uint64_t& outProcMask,
        uint64_t& outSysMask
    ) const noexcept {
        if (onlineMask == 0) onlineMask = 1ULL;
        outSysMask = onlineMask;
        outProcMask = 0;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        outProcMask = m_procs[idx].affinityMask & onlineMask;
        if (outProcMask == 0) outProcMask = onlineMask;
        unlockSchedIrqRestore(f);
        return true;
    }

    // Milestone 51: NT Processor Group Affinity (KAFFINITY_EX / GROUP_AFFINITY)
    bool setGroupAffinity(
        uint32_t targetPid,
        uint16_t group,
        uint64_t mask,
        uint64_t onlineMask,
        uint16_t& outPrevGroup,
        uint64_t& outPrevMask,
        uint32_t& outKickCore,
        bool& outNeedBspMigrateSelf
    ) noexcept {
        outPrevGroup = 0;
        outPrevMask  = 0;
        outKickCore  = INVALID_CORE_SLOT;
        outNeedBspMigrateSelf = false;
        if (group != 0u) return false; // Single active group 0 on <=64-CPU systems
        bool ok = setProcessAffinityMask(targetPid, mask, onlineMask, outPrevMask, outKickCore, outNeedBspMigrateSelf);
        if (ok) {
            uint64_t f = lockSchedIrqSave();
            int idx = findSlotByPid(targetPid);
            if (idx >= 0) {
                outPrevGroup = m_procs[idx].groupId;
                m_procs[idx].groupId = group;
            }
            m_groupAffinitySwitches++;
            unlockSchedIrqRestore(f);
        }
        return ok;
    }

    bool getGroupAffinity(
        uint32_t targetPid,
        uint64_t onlineMask,
        uint16_t& outGroup,
        uint64_t& outMask
    ) const noexcept {
        outGroup = 0;
        outMask  = 0;
        uint64_t sysMask = 0;
        if (!getProcessAffinityMask(targetPid, onlineMask, outMask, sysMask)) return false;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx >= 0) outGroup = m_procs[idx].groupId;
        unlockSchedIrqRestore(f);
        return true;
    }

    // Milestone 51: Windows 10/11 Process Default / Thread Selected CPU Sets
    bool setCpuSetMask(
        uint32_t targetPid,
        bool isThread,
        uint64_t cpuSetMask,
        uint64_t onlineMask,
        uint32_t& outKickCore,
        bool& outNeedBspMigrateSelf
    ) noexcept {
        outKickCore = INVALID_CORE_SLOT;
        outNeedBspMigrateSelf = false;
        if (onlineMask == 0) onlineMask = 1ULL;
        uint64_t masked = cpuSetMask & onlineMask;
        if (cpuSetMask != 0ULL && masked == 0ULL) return false;

        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[idx];
        if (isThread) sl.threadSelectedCpuSetMask = masked;
        else          sl.procDefaultCpuSetMask    = masked;

        uint64_t eff = effectiveAffinityMaskLocked(sl);
        if ((eff & ~1ULL) != 0ULL) {
            sl.apEligible = true;
        }
        if (masked != 0ULL) {
            m_cpuSetDispatches++;
        }
        if (sl.state == Cr3ProcState::Running && sl.runningOnCore != INVALID_CORE_SLOT) {
            if ((eff & (1ULL << sl.runningOnCore)) == 0ULL) {
                if (sl.runningOnCore == 0) outNeedBspMigrateSelf = true;
                else                       outKickCore = sl.runningOnCore;
            }
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    [[nodiscard]] uint64_t getCpuSetMask(uint32_t targetPid, bool isThread) const noexcept {
        uint64_t f = lockSchedIrqSave();
        uint64_t res = 0;
        int idx = findSlotByPid(targetPid);
        if (idx >= 0) {
            res = isThread ? m_procs[idx].threadSelectedCpuSetMask : m_procs[idx].procDefaultCpuSetMask;
        }
        unlockSchedIrqRestore(f);
        return res;
    }

    [[nodiscard]] uint64_t getCpuSetDispatches() const noexcept { return m_cpuSetDispatches; }
    [[nodiscard]] uint64_t getGroupAffinitySwitches() const noexcept { return m_groupAffinitySwitches; }

    bool setCurrentProcessAffinityForCore(
        uint32_t coreIdx,
        size_t slotIdx,
        uint64_t newMask,
        uint64_t onlineMask,
        uint64_t& outPrevMask,
        bool& outMustMigrate
    ) noexcept {
        outPrevMask = 0;
        outMustMigrate = false;
        if (onlineMask == 0) onlineMask = 1ULL;
        uint64_t effective = newMask & onlineMask;
        if (effective == 0 || slotIdx >= MAX_PROCS) return false;

        uint64_t f = lockSchedIrqSave();
        auto& sl = m_procs[slotIdx];
        if (!sl.inUse || sl.state != Cr3ProcState::Running || sl.runningOnCore != coreIdx) {
            unlockSchedIrqRestore(f);
            return false;
        }
        outPrevMask = sl.affinityMask;
        sl.affinityMask = effective;
        if ((effective & ~1ULL) != 0ULL) {
            sl.apEligible = true;
        }
        if ((effective & (1ULL << coreIdx)) == 0ULL) {
            outMustMigrate = true;
            m_totalCrossCoreMigrations++;
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    bool claimReadyProcessForAp(
        uint32_t apCoreIdx,
        size_t& outSlotIdx,
        uint32_t& outPid,
        uint32_t& outTid,
        uint64_t& outCr3,
        uint64_t& outTeb,
        TrapFrame64& outFrame,
        uint8_t* outFx512,
        bool& outFxValid
    ) noexcept {
        outSlotIdx = MAX_PROCS;
        outPid = outTid = 0;
        outCr3 = outTeb = 0;
        outFxValid = false;
        if (apCoreIdx == 0 || apCoreIdx >= MAX_SMP_CORES || !isActive()) return false;

        uint64_t f = lockSchedIrqSave();
        if (!m_active) {
            unlockSchedIrqRestore(f);
            return false;
        }
        bool idealHit = false, workSteal = false;
        int nextIdx = findNextReadySlotForApLocked(apCoreIdx, m_apLastIdx[apCoreIdx], &idealHit, &workSteal);
        if (nextIdx < 0) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[nextIdx];
        sl.state = Cr3ProcState::Running;
        sl.runningOnCore = apCoreIdx;
        sl.lastDispatchTsc = readTscRaw();
        if (sl.lastCoreIdx != apCoreIdx) {
            m_totalCrossCoreMigrations++;
        }
        if (idealHit) m_idealProcessorHits++;
        if (workSteal) m_workStealMigrations++;
        sl.lastCoreIdx = apCoreIdx;
        m_apLastIdx[apCoreIdx] = static_cast<size_t>(nextIdx);
        m_totalApCr3Dispatches++;
        recomputeReadySummaryLocked();

        outSlotIdx = static_cast<size_t>(nextIdx);
        outPid     = sl.pid;
        outTid     = sl.tid;
        outCr3     = sl.cr3Phys;
        outTeb     = sl.tebVa;
        outFrame   = sl.trapFrame;
        if (outFx512 && sl.fxValid) {
            std::memcpy(outFx512, sl.fxState, 512);
            outFxValid = true;
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    ApSwitchOutcome onApClockOrYield(
        uint32_t apCoreIdx,
        size_t curSlotIdx,
        TrapFrame64* frame,
        uint8_t* fxBuf,
        bool isPreemptTick,
        bool forceSwitch,
        bool forceRelease,
        size_t& outNewSlotIdx,
        uint32_t& outNewPid,
        uint32_t& outNewTid,
        uint64_t& outNewCr3,
        uint64_t& outNewTeb
    ) noexcept {
        outNewSlotIdx = MAX_PROCS;
        outNewPid = outNewTid = 0;
        outNewCr3 = outNewTeb = 0;
        if (apCoreIdx == 0 || apCoreIdx >= MAX_SMP_CORES || curSlotIdx >= MAX_PROCS || !frame) {
            return ApSwitchOutcome::ReleaseToIdle;
        }

        uint64_t f = lockSchedIrqSave();
        if (!m_active) {
            unlockSchedIrqRestore(f);
            return ApSwitchOutcome::ReleaseToIdle;
        }
        auto& cur = m_procs[curSlotIdx];
        if (!cur.inUse || cur.state != Cr3ProcState::Running || cur.runningOnCore != apCoreIdx) {
            unlockSchedIrqRestore(f);
            return ApSwitchOutcome::ReleaseToIdle;
        }

        bool jobThrottled = false;
        if (isPreemptTick) {
            cur.cpuTicks++;
            cur.userTicks++;
            chargeRunningCyclesLocked(cur);
            jobThrottled = job_apc_baremetal::BareMetalJobManager::get().chargePidCpuRateTick(cur.pid, m_globalSchedTick);
            if (cur.starvationBoostActive) {
                cur.dynamicPriority = cur.basePriority;
                cur.starvationBoostActive = false;
                cur.quantumRemaining = cur.quantumReset;
            } else if (cur.basePriority < micant::abi::MICA_NT_REALTIME_MIN &&
                       cur.dynamicPriority > cur.basePriority) {
                cur.dynamicPriority = static_cast<int8_t>(cur.dynamicPriority - 1);
            }
            if (m_globalSchedTick >= m_lastBalanceScanTick + 10ULL) {
                runBalanceSetStarvationScanLocked();
            }
        } else if (forceSwitch) {
            cur.yieldCount++;
            chargeRunningCyclesLocked(cur);
        }

        const uint64_t coreBit = 1ULL << apCoreIdx;
        bool curCpuSetActive = false;
        uint64_t curEffMask = effectiveAffinityMaskLocked(cur, &curCpuSetActive);
        const bool curAllowed =
            !forceRelease && !jobThrottled && cur.apEligible && !cur.requiresBspOnce &&
            ((curEffMask & coreBit) != 0ULL);

        bool idealHit = false, workSteal = false;
        int nextIdx = findNextReadySlotForApLocked(apCoreIdx, curSlotIdx, &idealHit, &workSteal);

        if (!curAllowed) {
            chargeRunningCyclesLocked(cur);
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            }
            markSlotReadyLocked(cur);

            if (nextIdx >= 0 && static_cast<size_t>(nextIdx) != curSlotIdx) {
                auto& nxt = m_procs[nextIdx];
                nxt.state = Cr3ProcState::Running;
                nxt.runningOnCore = apCoreIdx;
                nxt.lastDispatchTsc = readTscRaw();
                if (nxt.lastCoreIdx != apCoreIdx) {
                    m_totalCrossCoreMigrations++;
                }
                if (idealHit) m_idealProcessorHits++;
                if (workSteal) m_workStealMigrations++;
                nxt.lastCoreIdx = apCoreIdx;
                m_apLastIdx[apCoreIdx] = static_cast<size_t>(nextIdx);
                if (isPreemptTick) {
                    nxt.preemptedInCount++;
                    m_totalApPreemptions++;
                }
                m_totalApCr3Switches++;
                recomputeReadySummaryLocked();

                *frame = nxt.trapFrame;
                if (fxBuf && nxt.fxValid) {
                    std::memcpy(fxBuf, nxt.fxState, 512);
                }
                outNewSlotIdx = static_cast<size_t>(nextIdx);
                outNewPid     = nxt.pid;
                outNewTid     = nxt.tid;
                outNewCr3     = nxt.cr3Phys;
                outNewTeb     = nxt.tebVa;
                unlockSchedIrqRestore(f);
                return ApSwitchOutcome::SwitchedCr3;
            }
            unlockSchedIrqRestore(f);
            return ApSwitchOutcome::ReleaseToIdle;
        }

        if (nextIdx < 0 || static_cast<size_t>(nextIdx) == curSlotIdx) {
            unlockSchedIrqRestore(f);
            return ApSwitchOutcome::StayRunning;
        }
        if (isPreemptTick && !forceSwitch && m_procs[nextIdx].dynamicPriority < cur.dynamicPriority) {
            unlockSchedIrqRestore(f);
            return ApSwitchOutcome::StayRunning;
        }
        if (m_procs[nextIdx].dynamicPriority > cur.dynamicPriority) {
            m_totalPrioritySwitches++;
            if (m_procs[nextIdx].dynamicPriority >= micant::abi::MICA_NT_REALTIME_MIN) {
                m_realtimePreemptions++;
            }
        }

        // True hardware preemptive or voluntary CR3 switch directly on this physical AP core!
        chargeRunningCyclesLocked(cur);
        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        }
        markSlotReadyLocked(cur);

        auto& nxt = m_procs[nextIdx];
        nxt.state = Cr3ProcState::Running;
        nxt.runningOnCore = apCoreIdx;
        nxt.lastDispatchTsc = readTscRaw();
        if (nxt.lastCoreIdx != apCoreIdx) {
            m_totalCrossCoreMigrations++;
        }
        if (idealHit) m_idealProcessorHits++;
        if (workSteal) m_workStealMigrations++;
        nxt.lastCoreIdx = apCoreIdx;
        m_apLastIdx[apCoreIdx] = static_cast<size_t>(nextIdx);
        if (isPreemptTick) {
            nxt.preemptedInCount++;
            m_totalApPreemptions++;
        } else {
            m_totalVoluntaryYields++;
        }
        m_totalApCr3Switches++;
        recomputeReadySummaryLocked();

        *frame = nxt.trapFrame;
        if (fxBuf && nxt.fxValid) {
            std::memcpy(fxBuf, nxt.fxState, 512);
        }
        outNewSlotIdx = static_cast<size_t>(nextIdx);
        outNewPid     = nxt.pid;
        outNewTid     = nxt.tid;
        outNewCr3     = nxt.cr3Phys;
        outNewTeb     = nxt.tebVa;
        unlockSchedIrqRestore(f);
        return ApSwitchOutcome::SwitchedCr3;
    }

    void bounceProcessFromApToBsp(
        uint32_t apCoreIdx,
        size_t curSlotIdx,
        TrapFrame64* frame,
        uint8_t* fxBuf,
        bool rewindSyscall = true
    ) noexcept {
        if (curSlotIdx >= MAX_PROCS || !frame) return;
        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[curSlotIdx];
        if (cur.inUse && cur.state == Cr3ProcState::Running && cur.runningOnCore == apCoreIdx) {
            if (rewindSyscall) {
                frame->rip -= 2ULL; // Re-execute 2-byte `syscall` (0F 05) cleanly on BSP!
            }
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            }
            cur.requiresBspOnce = true;
            chargeRunningCyclesLocked(cur);
            markSlotReadyLocked(cur);
            m_totalSyscallMigrations++;
        }
        unlockSchedIrqRestore(f);
    }

    bool setCurrentThreadPriority(int32_t win32Prio) noexcept {
        auto* cur = getCurrentProcess();
        if (!cur) return false;
        int8_t nt = micant::abi::win32PriorityToNt(win32Prio);
        cur->basePriority = nt;
        cur->dynamicPriority = nt;
        return true;
    }

    int32_t getCurrentThreadPriority() const noexcept {
        if (!m_active || m_currentIdx >= MAX_PROCS || !m_procs[m_currentIdx].inUse) {
            return micant::abi::MICA_THREAD_PRIORITY_NORMAL;
        }
        return micant::abi::ntPriorityToWin32(m_procs[m_currentIdx].basePriority);
    }

    uint64_t setCurrentThreadAffinity(uint64_t newMask) noexcept {
        auto* cur = getCurrentProcess();
        if (!cur || newMask == 0) return 0;
        uint64_t prev = cur->affinityMask;
        cur->affinityMask = newMask;
        return prev;
    }

    /**
     * @brief Create a fully isolated Ring-3 Win32 PE32+ process with its OWN hardware CR3,
     *        private PFN-backed PML4[1] address space, per-process PEB.Ldr (peLoader),
     *        dynamically loaded kernel32.dll -> ntdll.dll off live NTFS 3.1, private TEB/PEB,
     *        and IF=1 preemptive TrapFrame64.
     * @return Process slot index (>= 0) on success, or -1 on error.
     */
    static bool mapDllRangeForCr3(uint64_t procCr3, uint64_t va, size_t sizeBytes) noexcept {
        const uint64_t rwxUser = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_USER;
        return mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, va, sizeBytes, rwxUser);
    }

    int createProcessFromNtfs(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsExePath,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        if (!ntfs.isMounted() || !ntfsExePath || m_kernelCr3Phys == 0) return -1;
        ntfs_baremetal::NtfsDirEntry dirEnt{};
        if (!ntfs.findPath(ntfsExePath, dirEnt) || dirEnt.isDirectory ||
            dirEnt.fileSize < 128ULL || dirEnt.fileSize > PROC_LARGE_IMAGE_SIZE) {
            return -1;
        }
        size_t fileBytes = static_cast<size_t>(dirEnt.fileSize);
        if (fileBytes <= sizeof(s_mpExeRawBuf)) {
            size_t exeBytes = 0;
            if (!ntfs.readFileRange(dirEnt.mftRecordNumber, 0ULL, s_mpExeRawBuf, sizeof(s_mpExeRawBuf), exeBytes) || exeBytes < 128) {
                return -1;
            }
            return createProcessFromRawBuffer(ntfs, ntfsExePath, s_mpExeRawBuf, exeBytes, parentPid, cmdLineAscii);
        }
        // Multi-MB retail PE32+ executable: allocate temporary contiguous PFNs & reclaim immediately after mapping!
        size_t stagePages = (fileBytes + 4095u) / 4096u;
        uint64_t stagePhys = mm_baremetal::BareMetalPfnAllocator::get().allocateContiguousPages(stagePages);
        if (stagePhys == 0ULL) return -1;
        auto* stagePtr = reinterpret_cast<uint8_t*>(stagePhys);
        size_t totalRead = 0;
        while (totalRead < fileBytes) {
            size_t chunk = fileBytes - totalRead;
            if (chunk > 262144u) chunk = 262144u;
            size_t got = 0;
            if (!ntfs.readFileRange(dirEnt.mftRecordNumber, totalRead, stagePtr + totalRead, chunk, got) || got == 0) {
                mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
                return -1;
            }
            totalRead += got;
        }
        int res = createProcessFromRawBuffer(ntfs, ntfsExePath, stagePtr, totalRead, parentPid, cmdLineAscii);
        mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
        return res;
    }

    int createProcessFromBuffer(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* imagePath,
        const uint8_t* peData,
        size_t exeBytes,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        if (!ntfs.isMounted() || !imagePath || !peData || exeBytes < 128 ||
            exeBytes > PROC_LARGE_IMAGE_SIZE || m_kernelCr3Phys == 0) {
            return -1;
        }
        return createProcessFromRawBuffer(ntfs, imagePath, peData, exeBytes, parentPid, cmdLineAscii);
    }

    int createProcessFromPreloadedBuffer(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsExePath,
        size_t exeBytes,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        return createProcessFromRawBuffer(ntfs, ntfsExePath, s_mpExeRawBuf, exeBytes, parentPid, cmdLineAscii);
    }

    int createProcessFromRawBuffer(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsExePath,
        const uint8_t* rawExeBuf,
        size_t exeBytes,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        if (!ntfs.isMounted() || !ntfsExePath || !rawExeBuf || exeBytes < sizeof(pe_baremetal::DosHeader) || m_kernelCr3Phys == 0) {
            return -1;
        }

        // Milestone 65: Auto-detect 32-bit Windows PE32 (IMAGE_FILE_MACHINE_I386 / 0x010B)
        // and dispatch directly into Hardware WoW64 Compatibility Mode (CS=0x23)!
        if (wow64_baremetal::isPe32Image(rawExeBuf, exeBytes)) {
            return createWow64ProcessFromRawBuffer(ntfs, ntfsExePath, rawExeBuf, exeBytes, parentPid, cmdLineAscii);
        }

        // Peek PE32+ OptionalHeader.SizeOfImage BEFORE allocating private PML4 pages so we map
        // exact demand-sized pages (zero wasted PFNs) and support up to 16 MiB retail EXEs!
        const auto* dosPeek = reinterpret_cast<const pe_baremetal::DosHeader*>(rawExeBuf);
        if (dosPeek->e_magic != 0x5A4D || dosPeek->e_lfanew < 0) return -1;
        size_t ntPeekOff = static_cast<size_t>(dosPeek->e_lfanew);
        if (ntPeekOff + sizeof(pe_baremetal::NtHeaders64) > exeBytes) return -1;
        const auto* ntPeek = reinterpret_cast<const pe_baremetal::NtHeaders64*>(rawExeBuf + ntPeekOff);
        if (ntPeek->signature != 0x00004550u || ntPeek->fileHeader.machine != 0x8664u ||
            ntPeek->optionalHeader.magic != 0x020Bu) {
            return -1;
        }
        size_t rawImgSize = ntPeek->optionalHeader.sizeOfImage;
        if (rawImgSize == 0 || rawImgSize > PROC_LARGE_IMAGE_SIZE) return -1;
        size_t mappedImgBytes = (rawImgSize + 4095u) & ~size_t{4095u};
        uint64_t chosenExeBase = (mappedImgBytes <= PROC_IMAGE_SIZE) ? PROC_VA_IMAGE_BASE : PROC_VA_LARGE_IMAGE_BASE;
        const bool useLargeStack = (ntPeek->optionalHeader.sizeOfStackReserve >= 512u * 1024u);
        const uint64_t chosenStackGuardLimit = useLargeStack ? PROC_VA_LARGE_STACK_GUARD_LIMIT : PROC_VA_STACK_GUARD_LIMIT;
        const size_t   chosenStackReserve    = useLargeStack ? PROC_LARGE_STACK_RESERVE_TOTAL  : PROC_STACK_RESERVE_TOTAL;
        const uint64_t chosenStackBase       = useLargeStack ? PROC_VA_LARGE_STACK_BASE        : PROC_VA_STACK_BASE;
        const uint64_t chosenStackTop        = useLargeStack ? PROC_VA_LARGE_STACK_TOP         : PROC_VA_STACK_TOP;

        int freeSlot = -1;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (!m_procs[i].inUse) {
                freeSlot = static_cast<int>(i);
                break;
            }
        }
        if (freeSlot < 0) {
            // Recycle the oldest Terminated slot (its exitCode is preserved in m_exitHistory!)
            uint32_t oldestPid = 0xFFFFFFFFu;
            for (size_t i = 0; i < MAX_PROCS; ++i) {
                if (m_procs[i].inUse && m_procs[i].state == Cr3ProcState::Terminated && m_procs[i].pid < oldestPid) {
                    oldestPid = m_procs[i].pid;
                    freeSlot = static_cast<int>(i);
                }
            }
            if (freeSlot >= 0) {
                uint64_t fRec = lockSchedIrqSave();
                m_procs[freeSlot].inUse = false;
                uint64_t oldCr3 = m_procs[freeSlot].cr3Phys;
                uint64_t oldWowPdpt0 = m_procs[freeSlot].wow64Pdpt0Phys;
                m_procs[freeSlot].cr3Phys = 0;
                m_procs[freeSlot].wow64Pdpt0Phys = 0;
                uint32_t oldPid = m_procs[freeSlot].pid;
                micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(static_cast<size_t>(freeSlot));
                micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessCfg(oldPid);
                micant::km::pnp_po_flt::BareMetalPowerManager::get().releaseProcessExecutionState(oldPid);
                micant::km::cm_baremetal::BareMetalConfigManager::get().releaseProcessResources(oldPid);
                unlockSchedIrqRestore(fRec);
                if (oldWowPdpt0 != 0) {
                    reclaimWow64LowMemory(oldWowPdpt0);
                }
                if (oldCr3 != 0) {
                    m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(oldCr3);
                }
                m_procs[freeSlot].vadTable.releaseExtPages();
                m_totalSlotsRecycled++;
            }
        }
        if (freeSlot < 0) return -1;

        // 2. Allocate brand-new isolated hardware PML4 (CR3) cloning Ring 0 kernel + MMIO
        uint64_t procCr3 = mm_baremetal::BareMetalPaging::cloneKernelPml4(m_kernelCr3Phys);
        if (procCr3 == 0) return -1;

        // 3. Map exact demand-sized EXE pages + Stack (64 KiB committed of 128 KiB or 1 MiB reserve) + 64 KiB TEB/PEB/ApiSetMap
        //    (DLL pages inside the 16 MiB DLL arena are mapped lazily on demand per DLL!)
        const uint64_t rwxUser = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_USER;
        if (!mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, chosenExeBase,   mappedImgBytes,  rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, chosenStackBase, PROC_STACK_SIZE, rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_TEB_BASE, PROC_TEB_SIZE,  rwxUser)) {
            mm_baremetal::BareMetalPaging::destroyProcessPml4(procCr3);
            return -1;
        }

        auto& slot = m_procs[freeSlot];
        slot = Cr3ProcessSlot{};

        // 4. Switch CR3 temporarily into the new process's address space to map PE32+ + DLLs (SMAP STAC/CLAC guarded!)
        uint64_t savedCr3 = readCr3();
        writeCr3(procCr3);
        bool mapped = false;
        bool importsOk = false;
        bool allDllsOk = true;
        bool anyDllHasTls = false;
        uint32_t dllCount = 0;
        uint32_t dllImports = 0;
        uint32_t pid = 0;
        uint32_t tid = 0;
        uint64_t autoExceptionDispatcherVa = 0;
        uint64_t autoApcDispatcherVa = 0;
        uint64_t autoLdrInitThunkVa = 0;
        pe_baremetal::LoadedPeModule exeMod{};
        {
            micant::km::smap::SmapUserAccessGuard uac;

            pe_baremetal::BareMetalPeLoader::clearLastUnresolved();
            slot.peLoader.initialize(
                reinterpret_cast<uint8_t*>(PROC_VA_DLL_BASE), PROC_DLL_SIZE,
                &mapDllRangeForCr3, procCr3
            );
            slot.peLoader.setExeDirFromPath(ntfsExePath);

            mapped = slot.peLoader.mapAndRelocateImage(
                rawExeBuf, exeBytes,
                reinterpret_cast<uint8_t*>(chosenExeBase), mappedImgBytes,
                ntfsExePath, exeMod
            );
            importsOk = mapped && slot.peLoader.bindImportsFromNtfs(ntfs, exeMod);

            dllCount = static_cast<uint32_t>(slot.peLoader.getLoadedModuleCount());
            for (size_t d = 0; d < slot.peLoader.getModuleSlotCap(); ++d) {
                const auto* mod = slot.peLoader.getModule(d);
                if (mod && mod->inUse) {
                    dllImports += mod->importsBound;
                    if (mod->importsUnresolved != 0) allDllsOk = false;
                }
            }

            if (mapped && importsOk && allDllsOk && exeMod.entryPointVa != 0) {
                // 5. Populate canonical Windows x64 TEB (+0x00 ExceptionList, +0x08 StackBase, +0x10 StackLimit,
                //    +0x30 Self, +0x40 PID, +0x48 TID, +0x58 StaticTLS, +0x60 PEB)
                //    and PEB (+0x10 ImageBaseAddress, +0x68 ApiSetMap -> PEB+0x4000, +0x1000/+0x1400 CmdLine, +0x1600 Env)
                pid = m_nextPid++;
                tid = pid + 100;
                std::memset(reinterpret_cast<void*>(PROC_VA_TEB_BASE), 0, PROC_TEB_SIZE);
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x00) = ~0ULL;
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x08) = chosenStackBase + PROC_STACK_SIZE;
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x10) = chosenStackBase;
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x170) = chosenStackGuardLimit; // Full reserved DeallocationStack low limit!
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x30) = PROC_VA_TEB;
                *reinterpret_cast<uint32_t*>(PROC_VA_TEB + 0x40) = pid;
                *reinterpret_cast<uint32_t*>(PROC_VA_TEB + 0x48) = tid;
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x60) = PROC_VA_PEB;

                // Canonical Windows x64 PEB.ImageBaseAddress (+0x10), PEB.Ldr (+0x18),
                // PEB.ProcessParameters (+0x20), PEB.FastPebLock (+0x38), PEB.ApiSetMap (+0x68),
                // & OS version/processor fields (+0xB8/+0x118..+0x124)!
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_IMAGE_BASE_OFFSET) = exeMod.baseVa;
                const uint64_t pebLdrVa    = PROC_VA_PEB + 0x0E00ULL;
                const uint64_t pebParamsVa = PROC_VA_PEB + 0x0E80ULL;
                const uint64_t pebLockVa   = PROC_VA_PEB + 0x0F80ULL;
                *reinterpret_cast<uint32_t*>(pebLdrVa + 0x00) = 0x58u; // PEB_LDR_DATA.Length
                *reinterpret_cast<uint8_t*>(pebLdrVa  + 0x04) = 1u;    // PEB_LDR_DATA.Initialized
                *reinterpret_cast<uint64_t*>(pebLdrVa + 0x10) = pebLdrVa + 0x10; // InLoadOrder.Flink
                *reinterpret_cast<uint64_t*>(pebLdrVa + 0x18) = pebLdrVa + 0x10; // InLoadOrder.Blink
                *reinterpret_cast<uint64_t*>(pebLdrVa + 0x20) = pebLdrVa + 0x20; // InMemoryOrder.Flink
                *reinterpret_cast<uint64_t*>(pebLdrVa + 0x28) = pebLdrVa + 0x20; // InMemoryOrder.Blink
                *reinterpret_cast<uint64_t*>(pebLdrVa + 0x30) = pebLdrVa + 0x30; // InInitOrder.Flink
                *reinterpret_cast<uint64_t*>(pebLdrVa + 0x38) = pebLdrVa + 0x30; // InInitOrder.Blink
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + 0x18) = pebLdrVa;
                *reinterpret_cast<uint32_t*>(pebParamsVa + 0x00) = 0x100u; // MaximumLength
                *reinterpret_cast<uint32_t*>(pebParamsVa + 0x04) = 0x100u; // Length
                *reinterpret_cast<uint32_t*>(pebParamsVa + 0x08) = 1u;     // RTL_USER_PROC_PARAMS_NORMALIZED
                *reinterpret_cast<uint64_t*>(pebParamsVa + 0x20) = 0x10ULL; // StandardInput
                *reinterpret_cast<uint64_t*>(pebParamsVa + 0x28) = 0x14ULL; // StandardOutput
                *reinterpret_cast<uint64_t*>(pebParamsVa + 0x30) = 0x18ULL; // StandardError
                *reinterpret_cast<uint64_t*>(pebParamsVa + 0x80) = PROC_VA_PEB + micant::abi::MICA_PEB_ENV_OFFSET;
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + 0x20) = pebParamsVa;
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + 0x38) = pebLockVa;
                *reinterpret_cast<uint32_t*>(PROC_VA_PEB + 0xB8)  = 4u;     // NumberOfProcessors
                *reinterpret_cast<uint32_t*>(PROC_VA_PEB + 0x118) = 10u;    // OSMajorVersion
                *reinterpret_cast<uint32_t*>(PROC_VA_PEB + 0x11C) = 0u;     // OSMinorVersion
                *reinterpret_cast<uint16_t*>(PROC_VA_PEB + 0x120) = 22631u; // OSBuildNumber
                *reinterpret_cast<uint32_t*>(PROC_VA_PEB + 0x124) = 2u;     // OSPlatformId (VER_PLATFORM_WIN32_NT)
                const uint64_t apiSetVa = PROC_VA_PEB + micant::abi::MICA_PEB_APISET_TABLE_OFFSET;
                (void)micant::abi::buildApiSetNamespaceV6(
                    reinterpret_cast<uint8_t*>(apiSetVa), micant::abi::MICA_PEB_APISET_TABLE_SIZE
                );
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_APISET_PTR_OFFSET) = apiSetVa;

                // Canonical Windows x64 Multi-Module Static TLS array (TEB+0x58 ThreadLocalStoragePointer)
                // Slot 0 = EXE static TLS; Slots 1..15 = loaded DLLs with IMAGE_DIRECTORY_ENTRY_TLS (e.g. python314.dll)!
                const uint64_t tlsArrVa  = PROC_VA_PEB + micant::abi::MICA_PEB_TLS_ARRAY_OFFSET;
                const uint64_t tlsDataVa = PROC_VA_PEB + micant::abi::MICA_PEB_TLS_DATA_OFFSET;
                auto* tlsArr = reinterpret_cast<uint64_t*>(tlsArrVa);
                uint64_t tlsCursor = tlsDataVa;
                const uint64_t tlsEndMax = PROC_VA_PEB + micant::abi::MICA_PEB_APISET_TABLE_OFFSET;
                tlsArr[0] = tlsCursor;
                if (exeMod.tlsStartVa != 0ULL && exeMod.tlsEndVa > exeMod.tlsStartVa) {
                    size_t rawTlsLen = static_cast<size_t>(exeMod.tlsEndVa - exeMod.tlsStartVa);
                    size_t totalTlsLen = rawTlsLen + exeMod.tlsZeroFill;
                    if (totalTlsLen > 1024u) totalTlsLen = 1024u;
                    if (rawTlsLen > totalTlsLen) rawTlsLen = totalTlsLen;
                    std::memcpy(reinterpret_cast<void*>(tlsCursor),
                                reinterpret_cast<const void*>(exeMod.tlsStartVa), rawTlsLen);
                    slot.exeTlsTemplateVa   = exeMod.tlsStartVa;
                    slot.exeTlsTemplateSize = static_cast<uint32_t>(exeMod.tlsEndVa - exeMod.tlsStartVa);
                    tlsCursor = (tlsCursor + ((totalTlsLen + 15u) & ~15u));
                } else {
                    tlsCursor += 64u;
                }
                uint32_t nextTlsIdx = 1u;
                for (size_t d = 0; d < slot.peLoader.getModuleSlotCap() && nextTlsIdx < 16u; ++d) {
                    const auto* mod = slot.peLoader.getModule(d);
                    if (!mod || !mod->inUse) continue;
                    if (mod->tlsIndexVa != 0ULL || mod->tlsCallbacksVa != 0ULL || mod->tlsStartVa != 0ULL) {
                        anyDllHasTls = true;
                        size_t rawLen = (mod->tlsStartVa != 0ULL && mod->tlsEndVa > mod->tlsStartVa)
                                        ? static_cast<size_t>(mod->tlsEndVa - mod->tlsStartVa) : 0u;
                        size_t totLen = rawLen + mod->tlsZeroFill;
                        if (totLen < 64u) totLen = 64u;
                        totLen = (totLen + 15u) & ~15u;
                        if (tlsCursor + totLen <= tlsEndMax) {
                            tlsArr[nextTlsIdx] = tlsCursor;
                            if (rawLen > 0u && rawLen <= totLen) {
                                std::memcpy(reinterpret_cast<void*>(tlsCursor),
                                            reinterpret_cast<const void*>(mod->tlsStartVa), rawLen);
                            }
                            if (mod->tlsIndexVa != 0ULL) {
                                *reinterpret_cast<uint32_t*>(mod->tlsIndexVa) = nextTlsIdx;
                            }
                            tlsCursor += totLen;
                            nextTlsIdx++;
                        }
                    }
                }
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + micant::abi::MICA_TEB_TLS_PTR_OFFSET) = tlsArrVa;

                // Default canonical Windows environment block (double-NUL UTF-16LE at PEB+0x1600)
                static constexpr const char* kDefaultEnv[] = {
                    "OS=MicaNT",
                    "SYSTEMROOT=C:\\Windows",
                    "WINDIR=C:\\Windows",
                    "COMSPEC=C:\\Windows\\System32\\cmd.exe",
                    "PATH=C:\\Windows\\System32;C:\\MicaNT",
                    "PROCESSOR_ARCHITECTURE=AMD64"
                };
                auto* envW = reinterpret_cast<uint16_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_ENV_OFFSET);
                size_t ewPos = 0;
                for (const char* kv : kDefaultEnv) {
                    for (size_t k = 0; kv[k] && ewPos + 2 < 254; ++k) {
                        envW[ewPos++] = static_cast<uint16_t>(static_cast<unsigned char>(kv[k]));
                    }
                    if (ewPos + 1 < 254) envW[ewPos++] = 0u;
                }
                envW[ewPos] = 0u;

                // Default canonical console stdio handles in PEB (+0x90/+0x98/+0xA0)
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDIN_OFFSET)  = 0x10ULL;
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDOUT_OFFSET) = 0x14ULL;
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDERR_OFFSET) = 0x18ULL;

                // Populate zero-syscall PEB Loaded-Module Table (+0x1800, 32 modules) for x64 .pdata SEH & Ldr/TLS!
                writePebLdrTable(
                    slot.peLoader, ntfsExePath, exeMod.baseVa, exeMod.sizeOfImage,
                    exeMod.exceptionDirRva, exeMod.exceptionDirSize, exeMod.entryPointVa, exeMod.tlsCallbacksVa
                );

                // Authentic NT auto-arming: resolve ntdll.dll!KiUserExceptionDispatcher,
                // ntdll.dll!KiUserApcDispatcher, & ntdll.dll!LdrInitializeThunk!
                if (const auto* ntdllMod = slot.peLoader.findModule("ntdll.dll")) {
                    autoExceptionDispatcherVa =
                        pe_baremetal::BareMetalPeLoader::resolveExportByName(*ntdllMod, "KiUserExceptionDispatcher");
                    autoApcDispatcherVa =
                        pe_baremetal::BareMetalPeLoader::resolveExportByName(*ntdllMod, "KiUserApcDispatcher");
                    autoLdrInitThunkVa =
                        pe_baremetal::BareMetalPeLoader::resolveExportByName(*ntdllMod, "LdrInitializeThunk");
                }

                const char* effectiveCmd = (cmdLineAscii && cmdLineAscii[0]) ? cmdLineAscii : ntfsExePath;
                if (effectiveCmd) {
                    auto* cmdA    = reinterpret_cast<char*>(PROC_VA_PEB + 0x1000ULL);
                    auto* cmdW    = reinterpret_cast<uint16_t*>(PROC_VA_PEB + 0x1400ULL);
                    auto* cmdExtA = reinterpret_cast<char*>(PROC_VA_PEB + 0x10000ULL);
                    auto* cmdExtW = reinterpret_cast<uint16_t*>(PROC_VA_PEB + 0x10800ULL);
                    size_t ci = 0;
                    while (effectiveCmd[ci] && ci < 2046) {
                        uint16_t wc = static_cast<uint16_t>(static_cast<unsigned char>(effectiveCmd[ci]));
                        cmdExtA[ci] = effectiveCmd[ci];
                        cmdExtW[ci] = wc;
                        if (ci < 254) {
                            cmdA[ci] = effectiveCmd[ci];
                            cmdW[ci] = wc;
                        }
                        ++ci;
                    }
                    cmdExtA[ci] = '\0';
                    cmdExtW[ci] = 0;
                    size_t legLen = (ci < 254) ? ci : 254u;
                    cmdA[legLen] = '\0';
                    cmdW[legLen] = 0;
                }

                // 5b. Enforce Per-Section Hardware W^X PTEs on EXE, all loaded DLLs, Stack (NX), & TEB/PEB (NX)!
                applyPeSectionWxProtection(procCr3, exeMod);
                for (size_t d = 0; d < slot.peLoader.getModuleSlotCap(); ++d) {
                    const auto* mod = slot.peLoader.getModule(d);
                    if (mod && mod->inUse) {
                        applyPeSectionWxProtection(procCr3, *mod);
                    }
                }
                const uint64_t rwNxUser = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE |
                                          mm_baremetal::PTE_USER | mm_baremetal::PTE_NO_EXECUTE;
                mm_baremetal::BareMetalPaging::protectPageRange(procCr3, chosenStackBase,  PROC_STACK_SIZE, rwNxUser);
                mm_baremetal::BareMetalPaging::protectPageRange(procCr3, PROC_VA_TEB_BASE, PROC_TEB_SIZE,   rwNxUser);
                // Arm initial hardware Stack Guard Page immediately below initial 64 KiB committed stack!
                const uint64_t stackGuardPte =
                    (mm_baremetal::BareMetalPaging::win32ProtectToUserPteFlags(
                        mm_baremetal::PAGE_READWRITE | mm_baremetal::PAGE_GUARD) & ~mm_baremetal::PTE_PRESENT)
                    | mm_baremetal::PTE_DEMAND_ZERO;
                mm_baremetal::BareMetalPaging::setRawLeafPte(
                    procCr3, chosenStackBase - mm_baremetal::PAGE_SIZE_4KB, stackGuardPte
                );
            }
        }

        // Restore caller CR3 immediately (CLAC already executed by uac destructor!)
        writeCr3(savedCr3);

        if (!mapped || !importsOk || !allDllsOk || exeMod.entryPointVa == 0) {
            mm_baremetal::BareMetalPaging::destroyProcessPml4(procCr3);
            slot = Cr3ProcessSlot{};
            return -1;
        }

        // 6. Initialize Cr3ProcessSlot, private VAD Table (PFN-backed heap at 0x80'00400000), & TrapFrame64
        slot.pid = pid;
        slot.tid = tid;
        slot.parentPid = parentPid;
        slot.sessionId = getProcessSessionId(parentPid);
        slot.exitCode = NT_STILL_ACTIVE;
        slot.waitTargetPid = 0;
        copyShortName(slot.imageName, ntfsExePath, sizeof(slot.imageName));

        slot.cr3Phys = procCr3;
        slot.exeBaseVa = exeMod.baseVa;
        slot.mitigationFlags = micant::abi::MICA_MITFLAG_DEP_PERMANENT;
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().bindProcessShadow(
            static_cast<size_t>(freeSlot), procCr3);
        slot.entryPointVa = exeMod.entryPointVa;
        slot.pebVa = PROC_VA_PEB;
        slot.tebVa = PROC_VA_TEB;
        slot.stackGuardLimitVa = chosenStackGuardLimit;
        slot.stackTopVa = chosenStackBase + PROC_STACK_SIZE;
        slot.exeRelocs = exeMod.relocsApplied;
        slot.exeImportsBound = exeMod.importsBound;
        slot.exeSizeOfImage = exeMod.sizeOfImage;
        slot.exePdataRva = exeMod.exceptionDirRva;
        slot.exePdataSize = exeMod.exceptionDirSize;
        slot.exeTlsCallbacksVa = exeMod.tlsCallbacksVa;
        slot.userExceptionDispatcher = autoExceptionDispatcherVa;
        slot.userApcDispatcher = autoApcDispatcherVa;
        slot.dllCount = dllCount;
        slot.dllImportsBound = dllImports;

        slot.vadTable.initialize();
        slot.vadTable.registerRegion(exeMod.baseVa,    mappedImgBytes, mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_EXECUTE_READWRITE);
        slot.vadTable.registerRegion(PROC_VA_DLL_BASE, PROC_DLL_SIZE,  mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_EXECUTE_READWRITE);
        slot.vadTable.registerRegion(chosenStackGuardLimit, chosenStackReserve, mm_baremetal::MEM_COMMIT | mm_baremetal::MEM_RESERVE, mm_baremetal::PAGE_READWRITE, true);
        slot.vadTable.registerRegion(PROC_VA_TEB_BASE, PROC_TEB_SIZE,  mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_READWRITE);
        slot.vadTable.setNextDynamicVa(PROC_VA_HEAP_BASE);
        if (exeMod.sizeOfImage > 262144u) {
            __atomic_fetch_add(&m_totalLargeExeLoads, 1u, __ATOMIC_RELAXED);
        }

        // Hardware IRETQ frame: route PE32+ images with EXE or DLL static TLS directory through ntdll!LdrInitializeThunk
        // so PIMAGE_TLS_CALLBACK(DLL_PROCESS_ATTACH) & bottom-up static DllMain execute BEFORE WinMainEntry!
        slot.trapFrame.rip    = ((exeMod.tlsCallbacksVa != 0ULL || anyDllHasTls) && autoLdrInitThunkVa != 0ULL)
                                ? autoLdrInitThunkVa
                                : exeMod.entryPointVa;
        slot.trapFrame.cs     = micant::cpu::SELECTOR_UCODE64;
        slot.trapFrame.rflags = 0x00000202ULL; // IF=1!
        slot.trapFrame.rsp    = chosenStackTop;
        slot.trapFrame.ss     = micant::cpu::SELECTOR_UDATA64;

        // Clean deterministic x87/SSE2 state (FCW = 0x037F, MXCSR = 0x1F80) so new processes never inherit stale XMMs
        std::memset(slot.fxState, 0, sizeof(slot.fxState));
        *reinterpret_cast<uint16_t*>(slot.fxState + 0)  = 0x037Fu; // x87 FCW
        *reinterpret_cast<uint32_t*>(slot.fxState + 24) = 0x1F80u; // SSE MXCSR
        slot.fxValid = true;

        // Authentic NT Security Reference Monitor: bind independent inherited primary token!
        micant::km::srm_baremetal::BareMetalSecurityMonitor::get().inheritProcessToken(parentPid, pid);

        uint64_t fPub = lockSchedIrqSave();
        slot.runningOnCore   = INVALID_CORE_SLOT;
        slot.lastCoreIdx     = 0;
        slot.apEligible      = false;
        slot.requiresBspOnce = false;
        slot.groupId         = 0;
        slot.procDefaultCpuSetMask    = 0ULL;
        slot.threadSelectedCpuSetMask = 0ULL;
        slot.suspendCount             = 0u;
        slot.debugObjectSlot          = 0u;
        slot.debuggerPid              = 0u;
        slot.dr0 = slot.dr1 = slot.dr2 = slot.dr3 = slot.dr6 = slot.dr7 = 0ULL;
        slot.creationTime100ns = (m_globalSchedTick + 1ULL) * 100000ULL;
        slot.exitTime100ns     = 0ULL;
        slot.quantumReset      = 2u;
        slot.quantumRemaining  = 2u;
        slot.inUse             = true;
        markSlotReadyLocked(slot);
        m_totalProcessesCreated++;
        unlockSchedIrqRestore(fPub);
        return freeSlot;
    }

    /**
     * @brief Milestone 65: Spawn an authentic 32-bit x86 Windows PE32 (0x010B) process
     *        in hardware Compatibility Mode (CS=0x23, DS/ES/FS/SS=0x2B, IA32_FS_BASE=TEB32),
     *        with private <4 GiB KPTI uPml4[0], 64-bit wow64cpu.dll Heaven's Gate bridge,
     *        C:\Windows\SysWOW64\ 32-bit DLL suite, dual PEB64/PEB32 + TEB64/TEB32, & API-Set v6!
     */
    int createWow64ProcessFromRawBuffer(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsExePath,
        const uint8_t* rawExeBuf,
        size_t exeBytes,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        if (!ntfs.isMounted() || !ntfsExePath || !wow64_baremetal::isPe32Image(rawExeBuf, exeBytes) || m_kernelCr3Phys == 0) {
            return -1;
        }

        int freeSlot = -1;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (!m_procs[i].inUse) {
                freeSlot = static_cast<int>(i);
                break;
            }
        }
        if (freeSlot < 0) {
            uint32_t oldestPid = 0xFFFFFFFFu;
            for (size_t i = 0; i < MAX_PROCS; ++i) {
                if (m_procs[i].inUse && m_procs[i].state == Cr3ProcState::Terminated && m_procs[i].pid < oldestPid) {
                    oldestPid = m_procs[i].pid;
                    freeSlot = static_cast<int>(i);
                }
            }
            if (freeSlot >= 0) {
                uint64_t fRec = lockSchedIrqSave();
                m_procs[freeSlot].inUse = false;
                uint64_t oldCr3 = m_procs[freeSlot].cr3Phys;
                uint64_t oldWowPdpt0 = m_procs[freeSlot].wow64Pdpt0Phys;
                m_procs[freeSlot].cr3Phys = 0;
                m_procs[freeSlot].wow64Pdpt0Phys = 0;
                uint32_t oldPid = m_procs[freeSlot].pid;
                micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(static_cast<size_t>(freeSlot));
                micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessCfg(oldPid);
                micant::km::pnp_po_flt::BareMetalPowerManager::get().releaseProcessExecutionState(oldPid);
                micant::km::cm_baremetal::BareMetalConfigManager::get().releaseProcessResources(oldPid);
                unlockSchedIrqRestore(fRec);
                if (oldWowPdpt0 != 0) reclaimWow64LowMemory(oldWowPdpt0);
                if (oldCr3 != 0) m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(oldCr3);
                m_procs[freeSlot].vadTable.releaseExtPages();
                m_totalSlotsRecycled++;
            }
        }
        if (freeSlot < 0) return -1;

        // 1. Allocate isolated 64-bit PML4 (PML4[1] holds 64-bit stack, TEB64/PEB64, 64-bit ntdll.dll, & 64 KiB bounce)
        uint64_t procCr3 = mm_baremetal::BareMetalPaging::cloneKernelPml4(m_kernelCr3Phys);
        if (procCr3 == 0) return -1;

        const uint64_t rwxUser = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_USER;
        if (!mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_STACK_BASE, PROC_STACK_SIZE, rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_TEB_BASE,   PROC_TEB_SIZE,   rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, micant::abi::WOW64_BOUNCE64_VA, micant::abi::WOW64_BOUNCE64_SIZE, rwxUser)) {
            mm_baremetal::BareMetalPaging::destroyProcessPml4(procCr3);
            return -1;
        }

        // 2. Allocate private <4 GiB WoW64 PDPT0 (seeded with RO KUSER_SHARED_DATA @ 0x7FFE0000!)
        auto& cpuSec = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get();
        size_t lowPages = 0;
        uint64_t wowPdpt0 = mm_baremetal::BareMetalPaging::createWow64LowPdpt0(cpuSec.getKusdPte(), lowPages);
        if (wowPdpt0 == 0) {
            mm_baremetal::BareMetalPaging::destroyProcessPml4(procCr3);
            return -1;
        }

        auto& slot = m_procs[freeSlot];
        slot = Cr3ProcessSlot{};

        // 3. Map 64-bit ntdll.dll into procCr3 PML4[1] AND bind 64-bit wow64cpu.dll (<4 GiB)
        //    while procCr3 is active so resolveExportByName can read ntdll.dll's EAT at PML4[1]!
        uint64_t savedCr3 = readCr3();
        writeCr3(procCr3);
        uint32_t pid = m_nextPid++;
        uint32_t tid = 2100u + (pid - 2000u);
        bool ntdll64Ok = false;
        uint32_t gateStubVa = 0u, cpuEntry64Va = 0u;
        bool cpuBridgeOk = false;
        {
            micant::km::smap::SmapUserAccessGuard uac;
            auto mapRangeCb = [](uint64_t ctx, uint64_t va, size_t bytes) noexcept -> bool {
                constexpr uint64_t kFlags = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_USER;
                return mm_baremetal::BareMetalPaging::mapPrivateUserRange(ctx, va, bytes, kFlags);
            };
            slot.peLoader.initialize(reinterpret_cast<uint8_t*>(PROC_VA_DLL_BASE), PROC_DLL_SIZE, mapRangeCb, procCr3);
            ntdll64Ok = (slot.peLoader.loadSystemDllFromNtfs(ntfs, "ntdll.dll", false) != nullptr);

            // Populate TEB64 & PEB64 (for 64-bit wow64cpu.dll execution in CS=0x33!)
            std::memset(reinterpret_cast<void*>(PROC_VA_TEB_BASE), 0, PROC_TEB_SIZE);
            *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x08) = PROC_VA_STACK_TOP;
            *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x10) = PROC_VA_STACK_BASE;
            *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x30) = PROC_VA_TEB;
            *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x40) = pid;
            *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x48) = tid;
            *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x60) = PROC_VA_PEB;
            *reinterpret_cast<uint64_t*>(PROC_VA_PEB + 0x10) = micant::abi::WOW64_EXE_BASE;
            *reinterpret_cast<uint64_t*>(PROC_VA_PEB + 0xB0) = micant::abi::WOW64_BOUNCE64_VA;
            *reinterpret_cast<uint64_t*>(PROC_VA_PEB + 0xB8) = micant::abi::WOW64_PEB32_VA;
            *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDIN_OFFSET)  = 0x10ULL;
            *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDOUT_OFFSET) = 0x11ULL;
            *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDERR_OFFSET) = 0x12ULL;

            // 4. Load 64-bit wow64cpu.dll @ 0x78000000 (<4 GiB) + emit 7-byte Heaven's Gate stub @ 0x78FE0000!
            cpuBridgeOk = ntdll64Ok &&
                wow64_baremetal::loadWow64CpuBridge(ntfs, wowPdpt0, slot.peLoader, gateStubVa, cpuEntry64Va, lowPages);
        }
        writeCr3(savedCr3);

        // 5. Load 32-bit PE32 EXE @ 0x00400000 + recursively load 32-bit C:\Windows\SysWOW64\*.dll via API-Set v6!
        static wow64_baremetal::BareMetalPe32Loader s_pe32Ldr;
        s_pe32Ldr.initialize(wowPdpt0);
        wow64_baremetal::LoadedPe32Module exe32{};
        wow64_baremetal::LoadedPe32Module ntdll32{};
        bool exe32Ok = cpuBridgeOk &&
            s_pe32Ldr.loadPe32FromBuffer(ntfs, rawExeBuf, exeBytes, ntfsExePath, micant::abi::WOW64_EXE_BASE, exe32) &&
            s_pe32Ldr.loadSysWow64Dll(ntfs, "ntdll.dll", ntdll32);

        // 6. Map 32-bit TEB32/PEB32 (0x7EF00000, 40 KiB RW+NX) & 32-bit Stack (0x7F000000, 64 KiB RW+NX)
        const uint64_t rwNxUser = mm_baremetal::PTE_USER | mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_NO_EXECUTE;
        bool mem32Ok = exe32Ok &&
            wow64_baremetal::allocAndMapWow64Range(wowPdpt0, micant::abi::WOW64_TEB32_VA, micant::abi::WOW64_TEB_PEB_SIZE, rwNxUser, lowPages) &&
            wow64_baremetal::allocAndMapWow64Range(wowPdpt0, micant::abi::WOW64_STACK_BASE, micant::abi::WOW64_STACK_SIZE, rwNxUser, lowPages);
        lowPages += s_pe32Ldr.getPagesAllocated();

        if (!mem32Ok || exe32.entryPointVa == 0u) {
            reclaimWow64LowMemory(wowPdpt0);
            mm_baremetal::BareMetalPaging::destroyProcessPml4(procCr3);
            slot = Cr3ProcessSlot{};
            return -1;
        }

        // 7. Populate canonical 32-bit TEB32, PEB32, API-Set Schema v6, Static TLS32, CommandLine, & Environment!
        const uint32_t teb32 = micant::abi::WOW64_TEB32_VA;
        const uint32_t peb32 = micant::abi::WOW64_PEB32_VA;
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_EXCEPTION_LIST_OFF, 0xFFFFFFFFu);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_STACK_BASE_OFF,     micant::abi::WOW64_STACK_BASE + micant::abi::WOW64_STACK_SIZE);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_STACK_LIMIT_OFF,    micant::abi::WOW64_STACK_BASE);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_SELF_OFF,           teb32);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_PID_OFF,            pid);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_TID_OFF,            tid);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_TLS_PTR_OFF,        peb32 + micant::abi::PEB32_TLS_ARRAY_OFF);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_PEB_OFF,            peb32);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, teb32 + micant::abi::TEB32_WOW32RESERVED_OFF,  gateStubVa);

        // Static TLS32 data copy (if PE32 image has a TLS template)
        uint32_t tlsDataDst32 = peb32 + micant::abi::PEB32_TLS_DATA_OFF;
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, peb32 + micant::abi::PEB32_TLS_ARRAY_OFF, tlsDataDst32);
        if (exe32.tlsStartVa != 0u && exe32.tlsEndVa > exe32.tlsStartVa) {
            uint32_t rawTlsLen = exe32.tlsEndVa - exe32.tlsStartVa;
            if (rawTlsLen > 1024u) rawTlsLen = 1024u;
            uint8_t tlsTmp[1024]{};
            if (wow64_baremetal::readWow64Bytes(wowPdpt0, exe32.tlsStartVa, tlsTmp, rawTlsLen)) {
                (void)wow64_baremetal::writeWow64Bytes(wowPdpt0, tlsDataDst32, tlsTmp, rawTlsLen);
            }
        }

        // PEB32 fields
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, peb32 + micant::abi::PEB32_IMAGE_BASE_OFF, exe32.baseVa);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, peb32 + micant::abi::PEB32_APISET_MAP_OFF, peb32 + micant::abi::PEB32_APISET_TABLE_OFF);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, peb32 + micant::abi::PEB32_STD_IN_OFF,     0x10u);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, peb32 + micant::abi::PEB32_STD_OUT_OFF,    0x11u);
        (void)wow64_baremetal::writeWow64U32(wowPdpt0, peb32 + micant::abi::PEB32_STD_ERR_OFF,    0x12u);

        // Serialize Windows 10/11 binary API-Set Schema v6 directly into PEB32+0x4000 (48 KiB capacity)!
        static uint8_t s_apiSet32Tmp[49152];
        size_t apiSz = micant::abi::buildApiSetNamespaceV6(s_apiSet32Tmp, sizeof(s_apiSet32Tmp));
        if (apiSz > 0) {
            (void)wow64_baremetal::writeWow64Bytes(wowPdpt0, peb32 + micant::abi::PEB32_APISET_TABLE_OFF, s_apiSet32Tmp, apiSz);
        }

        // Command line (UTF-16LE) -> PEB32+0x1000
        const char* cmdSrc = (cmdLineAscii && cmdLineAscii[0]) ? cmdLineAscii : ntfsExePath;
        uint16_t cmdW[256]{};
        size_t ci = 0;
        for (; cmdSrc[ci] && ci < 255u; ++ci) cmdW[ci] = static_cast<uint16_t>(static_cast<uint8_t>(cmdSrc[ci]));
        cmdW[ci] = 0u;
        (void)wow64_baremetal::writeWow64Bytes(wowPdpt0, peb32 + micant::abi::PEB32_CMDLINE_OFF, cmdW, (ci + 1u) * 2u);

        // Environment block (UTF-16LE double-NUL) -> PEB32+0x1600
        static constexpr const char* kWowEnv[] = {
            "OS=MicaNT",
            "SYSTEMROOT=C:\\Windows",
            "WINDIR=C:\\Windows",
            "PROCESSOR_ARCHITECTURE=x86",
            "PROCESSOR_ARCHITEW6432=AMD64",
            "PATH=C:\\Windows\\SysWOW64;C:\\Windows\\System32;C:\\Windows",
        };
        uint16_t envW[256]{};
        size_t ep = 0;
        for (const char* kv : kWowEnv) {
            for (size_t k = 0; kv[k] && ep + 2 < 256u; ++k) envW[ep++] = static_cast<uint16_t>(static_cast<uint8_t>(kv[k]));
            if (ep + 1 < 256u) envW[ep++] = 0u;
        }
        if (ep < 256u) envW[ep++] = 0u;
        (void)wow64_baremetal::writeWow64Bytes(wowPdpt0, peb32 + micant::abi::PEB32_ENV_OFF, envW, ep * 2u);

        // PEB32 Ldr Table -> PEB32+0x1800
        s_pe32Ldr.writePeb32LdrTable(peb32);

        // Locate 32-bit SysWOW64\ntdll.dll!LdrInitializeThunk32 so DllMain + static TLS callbacks run!
        uint32_t ldrInit32Va = s_pe32Ldr.resolveExport(ntdll32, "LdrInitializeThunk32");

        // 8. Initialize Cr3ProcessSlot for Hardware Compatibility Mode (CS=0x0023!)
        slot.pid = pid;
        slot.tid = tid;
        slot.parentPid = parentPid;
        slot.sessionId = getProcessSessionId(parentPid);
        slot.exitCode = NT_STILL_ACTIVE;
        copyShortName(slot.imageName, ntfsExePath, sizeof(slot.imageName));

        slot.cr3Phys = procCr3;
        slot.isWow64 = true;
        slot.wow64FsRedirDisabled = false;
        slot.wow64Pdpt0Phys = wowPdpt0;
        slot.wow64Peb32Va   = peb32;
        slot.wow64Teb32Va   = teb32;
        slot.wow64VadNext   = micant::abi::WOW64_HEAP_BASE;
        slot.wow64NextDllVa = s_pe32Ldr.getNextDllVa();
        slot.exeBaseVa      = exe32.baseVa;
        slot.entryPointVa   = exe32.entryPointVa;
        slot.pebVa          = PROC_VA_PEB;
        slot.tebVa          = PROC_VA_TEB;
        slot.exeRelocs      = exe32.relocsApplied;
        slot.exeImportsBound= exe32.importsBound;
        slot.exeSizeOfImage = exe32.sizeOfImage;
        slot.dllCount       = static_cast<uint32_t>(s_pe32Ldr.getModuleCount());
        slot.mitigationFlags= micant::abi::MICA_MITFLAG_DEP_PERMANENT;

        // Bind custom WoW64 <4 GiB PDPT0 into this process's KPTI shadow User PML4[0]!
        cpuSec.bindProcessShadow(static_cast<size_t>(freeSlot), procCr3, wowPdpt0);

        slot.vadTable.initialize();
        slot.vadTable.registerRegion(PROC_VA_STACK_BASE, PROC_STACK_SIZE, mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_READWRITE);
        slot.vadTable.registerRegion(PROC_VA_TEB_BASE,   PROC_TEB_SIZE,   mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_READWRITE);
        slot.vadTable.registerRegion(micant::abi::WOW64_BOUNCE64_VA, micant::abi::WOW64_BOUNCE64_SIZE, mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_READWRITE);
        slot.vadTable.setNextDynamicVa(PROC_VA_HEAP_BASE + 0x100000ULL);

        // Authentic Hardware x86_64 32-Bit Compatibility Mode IRETQ Frame (CS=0x0023, SS=0x002B!)
        slot.trapFrame.rip    = (ldrInit32Va != 0u) ? static_cast<uint64_t>(ldrInit32Va) : static_cast<uint64_t>(exe32.entryPointVa);
        slot.trapFrame.cs     = micant::cpu::SELECTOR_UCODE32; // 0x0023 (32-bit Compatibility Mode!)
        slot.trapFrame.rflags = 0x00000202ULL;
        slot.trapFrame.rsp    = micant::abi::WOW64_STACK_TOP;
        slot.trapFrame.ss     = micant::cpu::SELECTOR_UDATA64; // 0x002B (Flat 4 GiB 32-bit Data/Stack!)

        std::memset(slot.fxState, 0, sizeof(slot.fxState));
        *reinterpret_cast<uint16_t*>(slot.fxState + 0)  = 0x037Fu;
        *reinterpret_cast<uint32_t*>(slot.fxState + 24) = 0x1F80u;
        slot.fxValid = true;

        micant::km::srm_baremetal::BareMetalSecurityMonitor::get().inheritProcessToken(parentPid, pid);

        auto& wc = wow64_baremetal::BareMetalWow64Counters::get();
        __atomic_fetch_add(&wc.procsCreated, 1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&wc.procsActive,  1u, __ATOMIC_RELAXED);
        __atomic_fetch_add(&wc.lowPagesMapped, static_cast<uint32_t>(lowPages), __ATOMIC_RELAXED);

        uint64_t fPub = lockSchedIrqSave();
        slot.runningOnCore   = INVALID_CORE_SLOT;
        slot.lastCoreIdx     = 0;
        slot.apEligible      = false;
        slot.requiresBspOnce = false;
        slot.groupId         = 0;
        slot.creationTime100ns = (m_globalSchedTick + 1ULL) * 100000ULL;
        slot.quantumReset      = 2u;
        slot.quantumRemaining  = 2u;
        slot.inUse             = true;
        markSlotReadyLocked(slot);
        m_totalProcessesCreated++;
        unlockSchedIrqRestore(fPub);
        return freeSlot;
    }

    [[nodiscard]] bool isProcessWow64(uint32_t pid) const noexcept {
        int idx = findSlotByPid(pid);
        return (idx >= 0 && m_procs[idx].inUse && m_procs[idx].isWow64);
    }

    [[nodiscard]] uint64_t getProcessPeb32Va(uint32_t pid) const noexcept {
        int idx = findSlotByPid(pid);
        return (idx >= 0 && m_procs[idx].inUse && m_procs[idx].isWow64)
               ? static_cast<uint64_t>(m_procs[idx].wow64Peb32Va) : 0ULL;
    }

    [[nodiscard]] bool getWow64FsRedirDisabled(uint32_t pid) const noexcept {
        int idx = findSlotByPid(pid);
        return (idx >= 0 && m_procs[idx].inUse && m_procs[idx].isWow64 && m_procs[idx].wow64FsRedirDisabled);
    }

    bool setWow64FsRedirDisabled(uint32_t pid, bool disabled, bool& outPrev) noexcept {
        int idx = findSlotByPid(pid);
        if (idx < 0 || !m_procs[idx].inUse || !m_procs[idx].isWow64) return false;
        outPrev = m_procs[idx].wow64FsRedirDisabled;
        m_procs[idx].wow64FsRedirDisabled = disabled;
        return true;
    }

    /**
     * @brief Handle SSN 0xF6 (NtWow64MemoryControl): <4 GiB VirtualAlloc/Free/Protect/Query
     *        & runtime 32-bit SysWOW64 DLL loading on caller's private wow64Pdpt0Phys.
     */
    bool handleWow64MemoryControl(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        uint32_t pid,
        micant::abi::MicaWow64MemReq& req
    ) noexcept {
        int idx = findSlotByPid(pid);
        if (idx < 0 || !m_procs[idx].inUse || !m_procs[idx].isWow64 || m_procs[idx].wow64Pdpt0Phys == 0ULL) {
            return false;
        }
        auto& slot = m_procs[idx];
        uint64_t pdpt0 = slot.wow64Pdpt0Phys;
        auto& wc = wow64_baremetal::BareMetalWow64Counters::get();

        if (req.action == micant::abi::WOW64_MEM_PING_GATE) {
            __atomic_fetch_add(&wc.heavensGateCalls, 1u, __ATOMIC_RELAXED);
            return true;
        }
        if (req.action == micant::abi::WOW64_MEM_ALLOC) {
            uint32_t alignedSz = (req.size + 4095u) & ~4095u;
            if (alignedSz == 0u || alignedSz > 16u * 1024u * 1024u) return false;
            uint32_t base = req.addr32 & ~4095u;
            if (base == 0u) {
                base = (slot.wow64VadNext + 0xFFFFu) & ~0xFFFFu;
                if (base < micant::abi::WOW64_HEAP_BASE || base + alignedSz > micant::abi::WOW64_HEAP_LIMIT) return false;
                slot.wow64VadNext = base + ((alignedSz + 0xFFFFu) & ~0xFFFFu);
            }
            if (base >= 0x7FFE0000u && base < 0x7FFF0000u) return false;
            uint64_t pteFlags = mm_baremetal::BareMetalPaging::win32ProtectToUserPteFlags(
                req.protect ? req.protect : mm_baremetal::PAGE_READWRITE);
            size_t mapped = 0;
            if (!wow64_baremetal::allocAndMapWow64Range(pdpt0, base, alignedSz, pteFlags, mapped)) return false;
            __atomic_fetch_add(&wc.lowPagesMapped, static_cast<uint32_t>(mapped), __ATOMIC_RELAXED);

            for (auto& r : slot.wow64Regions) {
                if (!r.inUse) {
                    r.inUse = true;
                    r.baseVa = base;
                    r.sizeBytes = alignedSz;
                    r.allocProtect = req.protect ? req.protect : mm_baremetal::PAGE_READWRITE;
                    r.curProtect = r.allocProtect;
                    r.state = mm_baremetal::MEM_COMMIT;
                    r.type  = 0x20000u; // MEM_PRIVATE
                    break;
                }
            }
            req.outBase32 = base;
            req.outRegionSize = alignedSz;
            return true;
        }
        if (req.action == micant::abi::WOW64_MEM_FREE) {
            uint32_t base = req.addr32 & ~4095u;
            uint32_t sz = (req.size + 4095u) & ~4095u;
            for (auto& r : slot.wow64Regions) {
                if (r.inUse && r.baseVa == base) {
                    if (sz == 0u) sz = r.sizeBytes;
                    r.inUse = false;
                    break;
                }
            }
            if (sz == 0u) return false;
            uint64_t kusdPhys = micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().getKusdPhys();
            uint32_t freed = 0u;
            for (uint32_t off = 0u; off < sz; off += 4096u) {
                if (mm_baremetal::BareMetalPaging::unmapAndFreeWow64LowPage(pdpt0, base + off, kusdPhys)) {
                    freed++;
                }
            }
            __atomic_fetch_add(&wc.lowPagesReclaimed, freed, __ATOMIC_RELAXED);
            return true;
        }
        if (req.action == micant::abi::WOW64_MEM_PROTECT) {
            uint32_t base = req.addr32 & ~4095u;
            uint32_t sz = (req.size + 4095u) & ~4095u;
            if (sz == 0u) sz = 4096u;
            uint32_t oldProt = mm_baremetal::PAGE_READWRITE;
            bool ok = true;
            for (uint32_t off = 0u; off < sz; off += 4096u) {
                uint32_t pOld = 0u;
                if (!mm_baremetal::BareMetalPaging::protectWow64LowPage(pdpt0, base + off, req.protect, pOld)) {
                    ok = false;
                    break;
                }
                if (off == 0u) oldProt = pOld;
            }
            if (ok) {
                req.outOldProtect = oldProt;
                for (auto& r : slot.wow64Regions) {
                    if (r.inUse && base >= r.baseVa && base < r.baseVa + r.sizeBytes) {
                        r.curProtect = req.protect;
                        break;
                    }
                }
            }
            return ok;
        }
        if (req.action == micant::abi::WOW64_MEM_QUERY) {
            uint32_t va = req.addr32 & ~4095u;
            for (const auto& r : slot.wow64Regions) {
                if (r.inUse && va >= r.baseVa && va < r.baseVa + r.sizeBytes) {
                    req.outBase32     = r.baseVa;
                    req.outRegionSize = r.sizeBytes;
                    req.outState      = r.state;
                    req.outProtect    = r.curProtect;
                    req.outType       = r.type;
                    return true;
                }
            }
            uint64_t pte = mm_baremetal::BareMetalPaging::getWow64LowPte(pdpt0, va);
            if ((pte & mm_baremetal::PTE_PRESENT) != 0) {
                bool w = (pte & mm_baremetal::PTE_WRITABLE) != 0;
                bool x = (pte & mm_baremetal::PTE_NO_EXECUTE) == 0;
                req.outBase32     = va;
                req.outRegionSize = 4096u;
                req.outState      = mm_baremetal::MEM_COMMIT;
                req.outProtect    = x ? (w ? mm_baremetal::PAGE_EXECUTE_READWRITE : mm_baremetal::PAGE_EXECUTE_READ)
                                      : (w ? mm_baremetal::PAGE_READWRITE : mm_baremetal::PAGE_READONLY);
                req.outType       = (va < micant::abi::WOW64_HEAP_BASE || va >= micant::abi::WOW64_DLL_BASE) ? 0x1000000u /*MEM_IMAGE*/ : 0x20000u;
                return true;
            }
            req.outBase32     = va;
            req.outRegionSize = 4096u;
            req.outState      = 0x10000u; // MEM_FREE
            req.outProtect    = 0x01u;    // PAGE_NOACCESS
            req.outType       = 0u;
            return true;
        }
        if (req.action == micant::abi::WOW64_MEM_LOAD_DLL32) {
            // Check PEB32 LdrTable first; if absent, load from C:\Windows\SysWOW64\ via API-Set v6!
            micant::abi::MicaPeb32LdrTable tbl{};
            if (!wow64_baremetal::readWow64Bytes(pdpt0, slot.wow64Peb32Va + micant::abi::PEB32_LDR_TABLE_OFF, &tbl, sizeof(tbl))) {
                return false;
            }
            char target[64]{};
            if (micant::abi::resolveApiSetHostAscii(req.dllName, target, sizeof(target))) {
                pe_baremetal::BareMetalPeLoader::recordApiSetResolve();
            } else {
                size_t k = 0;
                for (; req.dllName[k] && k + 1 < sizeof(target); ++k) target[k] = req.dllName[k];
                target[k] = '\0';
            }
            for (uint32_t i = 0; i < tbl.count && i < micant::abi::WOW64_PEB32_LDR_MAX_MODS; ++i) {
                if (wow64_baremetal::strEqCI(tbl.entries[i].name, target)) {
                    req.outBase32 = tbl.entries[i].imageBase;
                    return true;
                }
            }
            static wow64_baremetal::BareMetalPe32Loader s_dynLdr;
            s_dynLdr.initialize(pdpt0);
            s_dynLdr.setNextDllVa(slot.wow64NextDllVa);
            wow64_baremetal::LoadedPe32Module mod{};
            if (!s_dynLdr.loadSysWow64Dll(ntfs, target, mod)) return false;
            slot.wow64NextDllVa = s_dynLdr.getNextDllVa();
            __atomic_fetch_add(&wc.lowPagesMapped, static_cast<uint32_t>(s_dynLdr.getPagesAllocated()), __ATOMIC_RELAXED);
            if (tbl.count < micant::abi::WOW64_PEB32_LDR_MAX_MODS) {
                auto& e = tbl.entries[tbl.count++];
                e.imageBase    = mod.baseVa;
                e.sizeOfImage  = mod.sizeOfImage;
                e.entryPointVa = mod.entryPointVa;
                e.flags        = 0u;
                std::memcpy(e.name, mod.name, sizeof(e.name));
                (void)wow64_baremetal::writeWow64Bytes(pdpt0, slot.wow64Peb32Va + micant::abi::PEB32_LDR_TABLE_OFF, &tbl, sizeof(tbl));
            }
            req.outBase32 = mod.baseVa;
            return true;
        }
        return false;
    }

    /**
     * @brief Dynamically load or query a System32 DLL directly inside the active process's private CR3 arena.
     */
    const pe_baremetal::LoadedPeModule* loadOrFindDllForCurrentProcess(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* dllName,
        bool loadIfMissing
    ) noexcept {
        auto* cur = getCurrentProcess();
        if (!cur || !dllName) return nullptr;
        if (!loadIfMissing) {
            return cur->peLoader.findModule(dllName);
        }
        micant::km::smap::SmapUserAccessGuard uac;
        const auto* mod = cur->peLoader.loadSystemDllFromNtfs(ntfs, dllName, true);
        if (mod) {
            for (size_t d = 0; d < cur->peLoader.getModuleSlotCap(); ++d) {
                const auto* m = cur->peLoader.getModule(d);
                if (m && m->inUse) applyPeSectionWxProtection(cur->cr3Phys, *m);
            }
            cur->dllCount = static_cast<uint32_t>(cur->peLoader.getLoadedModuleCount());
            writePebLdrTable(
                cur->peLoader, cur->imageName, cur->exeBaseVa, cur->exeSizeOfImage,
                cur->exePdataRva, cur->exePdataSize, cur->entryPointVa, cur->exeTlsCallbacksVa
            );
        }
        return mod;
    }

    /**
     * @brief Decrement reference count or unload a dynamically loaded System32 DLL from active process CR3.
     */
    bool unloadDllForCurrentProcess(uint64_t moduleBase, bool forceFinalUnload) noexcept {
        auto* cur = getCurrentProcess();
        if (!cur || moduleBase == 0ULL) return false;
        micant::km::smap::SmapUserAccessGuard uac;
        if (!cur->peLoader.unloadModuleByBase(moduleBase, forceFinalUnload)) return false;
        cur->dllCount = static_cast<uint32_t>(cur->peLoader.getLoadedModuleCount());
        writePebLdrTable(
            cur->peLoader, cur->imageName, cur->exeBaseVa, cur->exeSizeOfImage,
            cur->exePdataRva, cur->exePdataSize, cur->entryPointVa, cur->exeTlsCallbacksVa
        );
        return true;
    }

    [[nodiscard]] uint32_t getTotalLargeExeLoads() const noexcept {
        return __atomic_load_n(&m_totalLargeExeLoads, __ATOMIC_RELAXED);
    }

    [[nodiscard]] uint32_t getActiveProcessCount() const noexcept {
        uint32_t cnt = 0;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].state != Cr3ProcState::Terminated) cnt++;
        }
        return cnt;
    }

    /**
     * @brief Query process exit code (returns STILL_ACTIVE = 259 while running/ready/waiting).
     */
    bool queryProcessExitCode(uint32_t targetPid, uint32_t& outExitCode, bool& outStillActive) const noexcept {
        int idx = findSlotByPid(targetPid);
        if (idx >= 0) {
            const auto& sl = m_procs[idx];
            if (sl.state == Cr3ProcState::Terminated) {
                outStillActive = false;
                outExitCode = sl.exitCode;
            } else {
                outStillActive = true;
                outExitCode = NT_STILL_ACTIVE;
            }
            return true;
        }
        for (size_t i = 0; i < MAX_EXIT_HISTORY; ++i) {
            if (m_exitHistory[i].pid == targetPid && targetPid != 0) {
                outStillActive = false;
                outExitCode = m_exitHistory[i].exitCode;
                return true;
            }
        }
        return false;
    }

    /**
     * @brief Install redirected STARTF_USESTDHANDLES handles directly into a newly spawned child's PEB.
     */
    bool setProcessStdioHandles(size_t slotIdx, uint64_t hIn, uint64_t hOut, uint64_t hErr) noexcept {
        if (slotIdx >= MAX_PROCS || !m_procs[slotIdx].inUse || m_procs[slotIdx].cr3Phys == 0) return false;
        uint64_t savedCr3 = readCr3();
        writeCr3(m_procs[slotIdx].cr3Phys);
        {
            micant::km::smap::SmapUserAccessGuard uac;
            if (hIn  != 0) *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDIN_OFFSET)  = hIn;
            if (hOut != 0) *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDOUT_OFFSET) = hOut;
            if (hErr != 0) *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDERR_OFFSET) = hErr;
        }
        writeCr3(savedCr3);
        if (m_procs[slotIdx].isWow64 && m_procs[slotIdx].wow64Pdpt0Phys != 0ULL) {
            uint64_t p0 = m_procs[slotIdx].wow64Pdpt0Phys;
            uint32_t p32 = m_procs[slotIdx].wow64Peb32Va;
            if (hIn  != 0) (void)wow64_baremetal::writeWow64U32(p0, p32 + micant::abi::PEB32_STD_IN_OFF,  static_cast<uint32_t>(hIn));
            if (hOut != 0) (void)wow64_baremetal::writeWow64U32(p0, p32 + micant::abi::PEB32_STD_OUT_OFF, static_cast<uint32_t>(hOut));
            if (hErr != 0) (void)wow64_baremetal::writeWow64U32(p0, p32 + micant::abi::PEB32_STD_ERR_OFF, static_cast<uint32_t>(hErr));
        }
        return true;
    }

    /**
     * @brief Milestone 71: Install inherited or custom double-NUL UTF-16LE environment block
     *        into PEB+0x2800 (4 KiB) + PEB+0x1600 (512 B legacy mirror) and CWD into PEB+0x0C00!
     */
    bool setProcessEnvAndCwd(
        size_t slotIdx,
        const uint16_t* envW,
        size_t envWChars,
        const char* cwdAscii
    ) noexcept {
        if (slotIdx >= MAX_PROCS || !m_procs[slotIdx].inUse || m_procs[slotIdx].cr3Phys == 0) return false;
        uint64_t savedCr3 = readCr3();
        writeCr3(m_procs[slotIdx].cr3Phys);
        {
            micant::km::smap::SmapUserAccessGuard uac;
            if (envW && envWChars >= 2u) {
                auto* dstExt = reinterpret_cast<uint16_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_ENV_EXT_OFFSET);
                constexpr size_t maxExtW = micant::abi::MICA_PEB_ENV_EXT_BYTES / sizeof(uint16_t);
                size_t cp = (envWChars < maxExtW) ? envWChars : (maxExtW - 2u);
                for (size_t i = 0u; i < cp; ++i) dstExt[i] = envW[i];
                dstExt[cp] = 0u;
                if (cp + 1u < maxExtW) dstExt[cp + 1u] = 0u;

                auto* dstLeg = reinterpret_cast<uint16_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_ENV_OFFSET);
                size_t cpLeg = (cp < 254u) ? cp : 254u;
                for (size_t i = 0u; i < cpLeg; ++i) dstLeg[i] = envW[i];
                dstLeg[cpLeg] = 0u;
                dstLeg[cpLeg + 1u] = 0u;
            }
            if (cwdAscii && cwdAscii[0] != '\0') {
                auto* dstCwd = reinterpret_cast<uint16_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_CWD_OFFSET);
                constexpr size_t maxCwdW = (micant::abi::MICA_PEB_CWD_BYTES / sizeof(uint16_t)) - 1u;
                size_t ci = 0u;
                while (cwdAscii[ci] != '\0' && ci < maxCwdW) {
                    dstCwd[ci] = static_cast<uint16_t>(static_cast<unsigned char>(cwdAscii[ci]));
                    ++ci;
                }
                dstCwd[ci] = 0u;
            }
        }
        writeCr3(savedCr3);
        return true;
    }

    /**
     * @brief Resolve a primary process thread handle (tid == pid + 100) back to its owning PID.
     */
    bool findPidByPrimaryThreadHandle(uint64_t threadHandle, uint32_t& outPid) noexcept {
        outPid = 0u;
        if (threadHandle < 100ULL || threadHandle > 0x00FFFFFFULL) return false;
        uint64_t f = lockSchedIrqSave();
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& s = m_procs[i];
            if (s.inUse && s.state != Cr3ProcState::Terminated && static_cast<uint64_t>(s.tid) == threadHandle) {
                outPid = s.pid;
                unlockSchedIrqRestore(f);
                return true;
            }
        }
        unlockSchedIrqRestore(f);
        return false;
    }

    [[nodiscard]] uint32_t getActiveSuspendedCount() noexcept {
        uint64_t f = lockSchedIrqSave();
        uint32_t cnt = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& s = m_procs[i];
            if (s.inUse && s.state == Cr3ProcState::Waiting &&
                s.waitKind == Cr3WaitKind::UserSuspended && s.suspendCount > 0u) {
                ++cnt;
            }
        }
        unlockSchedIrqRestore(f);
        return cnt;
    }

    [[nodiscard]] int32_t getProcessExitStatusByPtr(void* procPtr) noexcept {
        if (!procPtr) return static_cast<int32_t>(0xC000000Du);
        uint64_t f = lockSchedIrqSave();
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            const auto& s = m_procs[i];
            if (s.inUse && static_cast<const void*>(&s) == procPtr) {
                int32_t st = (s.state == Cr3ProcState::Terminated)
                             ? static_cast<int32_t>(s.exitCode)
                             : 0x00000103; // STATUS_PENDING
                unlockSchedIrqRestore(f);
                return st;
            }
        }
        unlockSchedIrqRestore(f);
        return 0x00000103; // STATUS_PENDING for System/kernel PEPROCESS
    }
    size_t wakeWaitersForIpc() noexcept {
        uint64_t f = lockSchedIrqSave();
        size_t woken = 0;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            auto& slot = m_procs[i];
            if (slot.inUse && slot.state == Cr3ProcState::Waiting && slot.waitKind == Cr3WaitKind::IpcEvent) {
                slot.waitKind = Cr3WaitKind::None;
                markSlotReadyLocked(slot);
                m_totalWaitWakeups++;
                woken++;
            }
        }
        unlockSchedIrqRestore(f);
        return woken;
    }

    /**
     * @brief Switch BSP to the next BSP-eligible Ready process, or enter SMP Idle-Wait on
     *        m_kernelCr3Phys while AP cores execute isolated CR3 processes until a BSP-eligible
     *        or AP-bounced (requiresBspOnce) process becomes Ready.
     */
    bool switchBspToNextReadyOrIdleWait(
        TrapFrame64* frame,
        uint8_t* fxBuf,
        uint64_t (*nowMsFn)(),
        void (*dispatchApsFn)(),
        uint32_t& outSwitchedPid,
        uint64_t& outNextCr3,
        size_t preferredIdx = MAX_PROCS
    ) noexcept {
        outSwitchedPid = 0;
        outNextCr3 = 0;
        if (!frame) return false;

        bool switchedToKernelCr3 = false;
        const uint64_t startMs = nowMsFn ? nowMsFn() : 0ULL;
        const uint64_t guardDeadlineMs = startMs + 15000ULL;

        while (true) {
            if (dispatchApsFn) {
                dispatchApsFn();
            }

            uint64_t f = lockSchedIrqSave();
            bool idealHit = false, workSteal = false;
            int nextIdx = -1;
            if (preferredIdx < MAX_PROCS && isSlotBspEligibleLocked(m_procs[preferredIdx])) {
                nextIdx = static_cast<int>(preferredIdx);
            } else {
                nextIdx = findNextReadySlotForBspLocked(m_currentIdx, &idealHit, &workSteal);
            }

            if (nextIdx >= 0) {
                auto& nxt = m_procs[nextIdx];
                m_currentIdx = static_cast<size_t>(nextIdx);
                nxt.state = Cr3ProcState::Running;
                nxt.runningOnCore = 0;
                nxt.lastDispatchTsc = readTscRaw();
                if (nxt.lastCoreIdx != 0) {
                    m_totalCrossCoreMigrations++;
                }
                if (idealHit) m_idealProcessorHits++;
                if (workSteal) m_workStealMigrations++;
                nxt.lastCoreIdx = 0;
                recomputeReadySummaryLocked();
                outSwitchedPid = nxt.pid;
                outNextCr3 = nxt.cr3Phys;

                *frame = nxt.trapFrame;
                if (fxBuf && nxt.fxValid) {
                    std::memcpy(fxBuf, nxt.fxState, 512);
                }
                uint64_t nextCr3 = nxt.cr3Phys;
                uint64_t nextTeb = nxt.tebVa;
                uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
                bool needDirectFx = (fxBuf == nullptr);
                mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                unlockSchedIrqRestore(f);

                if (needDirectFx) {
                    restoreFxState(m_procs[nextIdx]);
                }
                writeCr3(nextCr3);
                writeGsBase(nextTeb, nextFs);
                return true;
            }

            bool keepWaiting = hasAnyApProcessActiveOrReadyLocked() || hasAnyTimedWaiterLocked();
            unlockSchedIrqRestore(f);

            if (!keepWaiting) {
                return false;
            }

            if (!switchedToKernelCr3) {
                mm_baremetal::BareMetalVadTable::setActiveTable(nullptr);
                if (m_kernelCr3Phys != 0) {
                    writeCr3(m_kernelCr3Phys);
                }
                switchedToKernelCr3 = true;
            }

            if (nowMsFn) {
                uint64_t nowMs = nowMsFn();
                syncSchedTickFromMs(nowMs);
                wakeWaitersForDispatcherObjects(nowMs);
                if (nowMs >= guardDeadlineMs) {
                    return false;
                }
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }

    /**
     * @brief Release the current BSP-running process back into the Ready queue so its pinned AP
     *        core picks it up via Reschedule IPI (0x3E), and switch BSP to the next Ready process
     *        or SMP Idle-Wait.
     */
    bool bounceCurrentBspProcessBackToAp(
        TrapFrame64* frame,
        uint8_t* fxBuf,
        uint64_t (*nowMsFn)(),
        void (*dispatchApsFn)(),
        uint32_t& outSwitchedPid,
        uint64_t& outNextCr3
    ) noexcept {
        outSwitchedPid = 0;
        outNextCr3 = 0;
        if (!m_active || !frame) return false;

        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[m_currentIdx];
        if (!cur.inUse || cur.state != Cr3ProcState::Running || cur.runningOnCore != 0) {
            unlockSchedIrqRestore(f);
            return false;
        }
        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        } else {
            saveFxState(cur);
        }
        cur.requiresBspOnce = false;
        const size_t bouncedSlotIdx = m_currentIdx;
        chargeRunningCyclesLocked(cur);
        markSlotReadyLocked(cur);
        unlockSchedIrqRestore(f);

        if (dispatchApsFn) {
            dispatchApsFn();
        }
        // Brief pause if soft-ideal AP process was kicked so its AP core claims it cleanly before BSP falls back!
        if ((effectiveAffinityMaskLocked(m_procs[bouncedSlotIdx]) & 1ULL) != 0ULL) {
            for (uint32_t sp = 0; sp < 50000u; ++sp) {
                if (__atomic_load_n(&m_procs[bouncedSlotIdx].runningOnCore, __ATOMIC_ACQUIRE) != INVALID_CORE_SLOT) {
                    break;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
        return switchBspToNextReadyOrIdleWait(
            frame, fxBuf, nowMsFn, dispatchApsFn, outSwitchedPid, outNextCr3
        );
    }

    /**
     * @brief Block caller on an IPC syscall (NPFS Pipe / ALPC Port) by rewinding RIP by 2 bytes
     *        to re-execute the 0F 05 `syscall` instruction upon wakeup, switching CR3 to next Ready process.
     * @return true if caller blocked & CR3 switched (or yielded for live AP peer); false if would deadlock.
     */
    bool onBlockForIpcSyscall(
        TrapFrame64* frame,
        uint32_t& outCallerPid,
        uint32_t& outSwitchedPid,
        uint8_t* fxBuf = nullptr,
        bool (*hasActivePeersFn)(uint32_t) = nullptr,
        uint64_t deadlineMs = ~0ULL,
        uint64_t (*nowMsFn)() = nullptr,
        void (*dispatchApsFn)() = nullptr
    ) noexcept {
        outCallerPid = outSwitchedPid = 0;
        if (!m_active || !frame) return false;
        auto& cur = m_procs[m_currentIdx];
        outCallerPid = cur.pid;

        uint64_t f = lockSchedIrqSave();
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
        bool apOrTimedActive = hasAnyApProcessActiveOrReadyLocked() || hasAnyTimedWaiterLocked();
        if ((nextIdx >= 0 && static_cast<size_t>(nextIdx) != m_currentIdx) || apOrTimedActive) {
            frame->rip -= 2ULL; // Re-execute 2-byte `syscall` (0F 05) upon wakeup!
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            } else {
                saveFxState(cur);
            }
            cur.state          = Cr3ProcState::Waiting;
            cur.runningOnCore  = INVALID_CORE_SLOT;
            cur.waitKind       = Cr3WaitKind::IpcEvent;
            cur.waitDeadlineMs = deadlineMs;
            cur.waitCount++;
            m_totalBlockingWaits++;
            unlockSchedIrqRestore(f);

            uint64_t nextCr3 = 0;
            if (switchBspToNextReadyOrIdleWait(
                    frame, fxBuf, nowMsFn, dispatchApsFn, outSwitchedPid, nextCr3)) {
                return true;
            }
            // Fallback restore if timed out
            f = lockSchedIrqSave();
            cur.state = Cr3ProcState::Running;
            cur.runningOnCore = 0;
            cur.waitKind = Cr3WaitKind::None;
            *frame = cur.trapFrame;
            mm_baremetal::BareMetalVadTable::setActiveTable(&cur.vadTable);
            unlockSchedIrqRestore(f);
            writeCr3(cur.cr3Phys);
            writeGsBase(cur.tebVa, cur.isWow64 ? static_cast<uint64_t>(cur.wow64Teb32Va) : 0ULL);
            return false;
        }
        unlockSchedIrqRestore(f);

        if (hasActivePeersFn && hasActivePeersFn(cur.pid)) {
            frame->rip -= 2ULL;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
            return true;
        }
        return false;
    }

    /**
     * @brief Activate initial process slot for Ring-3 hardware dispatch.
     */
    bool activateInitialSlot(size_t idx) noexcept {
        uint64_t f = lockSchedIrqSave();
        if (idx >= MAX_PROCS || !m_procs[idx].inUse || m_procs[idx].state != Cr3ProcState::Ready) {
            unlockSchedIrqRestore(f);
            return false;
        }
        m_currentIdx = idx;
        m_procs[idx].state = Cr3ProcState::Running;
        m_procs[idx].runningOnCore = 0;
        m_procs[idx].lastCoreIdx = 0;
        m_procs[idx].lastDispatchTsc = readTscRaw();
        __atomic_store_n(&m_active, true, __ATOMIC_RELEASE);
        recomputeReadySummaryLocked();
        uint64_t cr3 = m_procs[idx].cr3Phys;
        uint64_t teb = m_procs[idx].tebVa;
        uint64_t fsB = m_procs[idx].isWow64 ? static_cast<uint64_t>(m_procs[idx].wow64Teb32Va) : 0ULL;
        mm_baremetal::BareMetalVadTable::setActiveTable(&m_procs[idx].vadTable);
        unlockSchedIrqRestore(f);
        writeCr3(cr3);
        writeGsBase(teb, fsB);
        return true;
    }

    void setThreadSignaledCallback(bool (*fn)(uint64_t) noexcept) noexcept {
        m_isThreadSignaledFn = fn;
    }

    bool isProcessKnownLocked(uint32_t pid) const noexcept {
        if (pid == 0u) return false;
        if (findSlotByPid(pid) >= 0) return true;
        for (size_t i = 0; i < MAX_EXIT_HISTORY; ++i) {
            if (m_exitHistory[i].pid == pid) return true;
        }
        return false;
    }

    bool isProcessExitedLocked(uint32_t pid) const noexcept {
        if (pid == 0u) return true;
        int idx = findSlotByPid(pid);
        if (idx >= 0) return m_procs[idx].state == Cr3ProcState::Terminated;
        for (size_t i = 0; i < MAX_EXIT_HISTORY; ++i) {
            if (m_exitHistory[i].pid == pid) return true;
        }
        return true;
    }

    bool isProcessKnown(uint32_t pid) const noexcept {
        uint64_t f = lockSchedIrqSave();
        bool r = isProcessKnownLocked(pid);
        unlockSchedIrqRestore(f);
        return r;
    }

    bool isProcessExited(uint32_t pid) const noexcept {
        uint64_t f = lockSchedIrqSave();
        bool r = isProcessExitedLocked(pid);
        unlockSchedIrqRestore(f);
        return r;
    }

    bool trySatisfyMixedWaitLocked(
        uint32_t waiterPid,
        uint32_t waiterTid,
        const uint8_t* kinds,
        const uint64_t* targets,
        uint32_t count,
        bool waitAll,
        uint32_t& outStatus,
        bool allowPipDonate
    ) noexcept {
        outStatus = micant::abi::MICA_STATUS_TIMEOUT;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (!waitAll) {
            for (uint32_t i = 0; i < count; ++i) {
                if (kinds[i] == 0u) {
                    uint32_t obIdx = static_cast<uint32_t>(targets[i]);
                    uint32_t st = micant::abi::MICA_STATUS_TIMEOUT;
                    if (disp.trySatisfyWait(waiterPid, &obIdx, 1u, false, st, waiterTid, allowPipDonate)) {
                        outStatus = (st == micant::abi::MICA_STATUS_ABANDONED_WAIT_0)
                            ? (micant::abi::MICA_STATUS_ABANDONED_WAIT_0 + i)
                            : (micant::abi::MICA_STATUS_WAIT_0 + i);
                        return true;
                    }
                } else if (kinds[i] == 1u) {
                    if (isProcessExitedLocked(static_cast<uint32_t>(targets[i]))) {
                        outStatus = micant::abi::MICA_STATUS_WAIT_0 + i;
                        return true;
                    }
                } else if (kinds[i] == 2u) {
                    if (m_isThreadSignaledFn && m_isThreadSignaledFn(targets[i])) {
                        outStatus = micant::abi::MICA_STATUS_WAIT_0 + i;
                        return true;
                    }
                }
            }
            return false;
        }
        uint32_t obArr[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint32_t obCnt = 0u;
        for (uint32_t i = 0; i < count; ++i) {
            if (kinds[i] == 0u) {
                obArr[obCnt++] = static_cast<uint32_t>(targets[i]);
            } else if (kinds[i] == 1u) {
                if (!isProcessExitedLocked(static_cast<uint32_t>(targets[i]))) return false;
            } else if (kinds[i] == 2u) {
                if (!m_isThreadSignaledFn || !m_isThreadSignaledFn(targets[i])) return false;
            }
        }
        if (obCnt == 0u) {
            outStatus = micant::abi::MICA_STATUS_WAIT_0;
            return true;
        }
        uint32_t st = micant::abi::MICA_STATUS_TIMEOUT;
        if (disp.trySatisfyWait(waiterPid, obArr, obCnt, true, st, waiterTid, allowPipDonate)) {
            outStatus = st;
            return true;
        }
        return false;
    }

    /**
     * @brief Poll hardware Waitable Timers & wake any Waiting processes whose Dispatcher Objects
     *        are now signaled/abandoned or whose millisecond wait timeout expired.
     */
    size_t wakeWaitersForDispatcherObjects(uint64_t nowMs) noexcept {
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        uint32_t fired[8]{};
        disp.pollTimers(nowMs, fired, 8);

        uint64_t f = lockSchedIrqSave();
        size_t woken = 0;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            auto& slot = m_procs[i];
            if (!slot.inUse || slot.state != Cr3ProcState::Waiting) continue;

            if (slot.waitKind == Cr3WaitKind::DispatcherObjects && slot.waitObjCount > 0) {
                uint32_t status = micant::abi::MICA_STATUS_TIMEOUT;
                // NOTE: allowPipDonate=false because we hold the per-core MCS m_schedLock here;
                // calling m_pipDonateFn would re-acquire lockSchedIrqSave() and self-deadlock on CPU 0!
                if (disp.trySatisfyWait(slot.pid, slot.waitObjIndices, slot.waitObjCount, slot.waitAll, status, slot.tid, false)) {
                    disp.unpinWaitObjects(slot.waitObjIndices, slot.waitObjCount);
                    slot.trapFrame.rax  = status;
                    slot.waitKind       = Cr3WaitKind::None;
                    slot.waitObjCount   = 0;
                    slot.waitAll        = false;
                    slot.waitAlertable  = false;
                    slot.waitDeadlineMs = ~0ULL;
                    // Authentic NT Wait-Completion Priority Boost (+1, dynamic priorities < 16 ONLY; RT never boosted!)
                    if (slot.basePriority < micant::abi::MICA_NT_REALTIME_MIN) {
                        int8_t maxBoost = static_cast<int8_t>(slot.basePriority + 2);
                        if (maxBoost > 15) maxBoost = 15;
                        if (slot.dynamicPriority < maxBoost) {
                            slot.dynamicPriority = static_cast<int8_t>(slot.dynamicPriority + 1);
                            m_totalPriorityBoosts++;
                        }
                    }
                    markSlotReadyLocked(slot);
                    disp.noteWaitWakeup();
                    m_totalWaitWakeups++;
                    woken++;
                } else if (slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                    disp.unpinWaitObjects(slot.waitObjIndices, slot.waitObjCount);
                    slot.trapFrame.rax  = micant::abi::MICA_STATUS_TIMEOUT;
                    slot.waitKind       = Cr3WaitKind::None;
                    slot.waitObjCount   = 0;
                    slot.waitAll        = false;
                    slot.waitAlertable  = false;
                    slot.waitDeadlineMs = ~0ULL;
                    markSlotReadyLocked(slot);
                    disp.noteTimeout();
                    m_totalWaitWakeups++;
                    woken++;
                }
            } else if (slot.waitKind == Cr3WaitKind::MixedMultiple && slot.waitObjCount > 0) {
                uint32_t status = micant::abi::MICA_STATUS_TIMEOUT;
                if (trySatisfyMixedWaitLocked(slot.pid, slot.tid, slot.waitMixedKind, slot.waitMixedTarget,
                                              slot.waitObjCount, slot.waitAll, status, false)) {
                    if (slot.waitMixedObCount > 0u) {
                        disp.unpinWaitObjects(slot.waitMixedObIndices, slot.waitMixedObCount);
                    }
                    slot.trapFrame.rax    = status;
                    slot.waitKind         = Cr3WaitKind::None;
                    slot.waitObjCount     = 0;
                    slot.waitMixedObCount = 0;
                    slot.waitAll          = false;
                    slot.waitAlertable    = false;
                    slot.waitDeadlineMs   = ~0ULL;
                    markSlotReadyLocked(slot);
                    disp.noteWaitWakeup();
                    m_totalWaitWakeups++;
                    woken++;
                } else if (slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                    if (slot.waitMixedObCount > 0u) {
                        disp.unpinWaitObjects(slot.waitMixedObIndices, slot.waitMixedObCount);
                    }
                    slot.trapFrame.rax    = micant::abi::MICA_STATUS_TIMEOUT;
                    slot.waitKind         = Cr3WaitKind::None;
                    slot.waitObjCount     = 0;
                    slot.waitMixedObCount = 0;
                    slot.waitAll          = false;
                    slot.waitAlertable    = false;
                    slot.waitDeadlineMs   = ~0ULL;
                    markSlotReadyLocked(slot);
                    disp.noteTimeout();
                    m_totalWaitWakeups++;
                    woken++;
                }
            } else if (slot.waitKind == Cr3WaitKind::ProcessExit &&
                       slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                slot.trapFrame.rax  = micant::abi::MICA_STATUS_TIMEOUT;
                slot.waitKind       = Cr3WaitKind::None;
                slot.waitTargetPid  = 0;
                slot.waitDeadlineMs = ~0ULL;
                markSlotReadyLocked(slot);
                disp.noteTimeout();
                m_totalWaitWakeups++;
                woken++;
            } else if (slot.waitKind == Cr3WaitKind::IpcEvent &&
                       slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                slot.waitKind       = Cr3WaitKind::None;
                slot.waitAlertable  = false;
                slot.waitDeadlineMs = ~0ULL;
                markSlotReadyLocked(slot);
                m_totalWaitWakeups++;
                woken++;
            } else if (slot.waitKind == Cr3WaitKind::DelayExecution &&
                       slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                slot.trapFrame.rax  = micant::abi::MICA_STATUS_SUCCESS;
                slot.waitKind       = Cr3WaitKind::None;
                slot.waitAlertable  = false;
                slot.waitDeadlineMs = ~0ULL;
                markSlotReadyLocked(slot);
                m_totalWaitWakeups++;
                woken++;
            }
        }
        unlockSchedIrqRestore(f);
        return woken;
    }

    /**
     * @brief Wake a Waiting process whose thread is blocked in an alertable wait/sleep
     *        when a user-mode APC is queued onto its TID (STATUS_USER_APC = 0xC0).
     */
    bool wakeWaiterForUserApc(uint32_t targetTid) noexcept {
        if (targetTid == 0) return false;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        uint64_t f = lockSchedIrqSave();
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            auto& slot = m_procs[i];
            if (!slot.inUse || slot.tid != targetTid) continue;
            if (slot.state == Cr3ProcState::Waiting && slot.waitAlertable) {
                if (slot.waitKind == Cr3WaitKind::DispatcherObjects && slot.waitObjCount > 0) {
                    disp.unpinWaitObjects(slot.waitObjIndices, slot.waitObjCount);
                } else if (slot.waitKind == Cr3WaitKind::MixedMultiple && slot.waitMixedObCount > 0) {
                    disp.unpinWaitObjects(slot.waitMixedObIndices, slot.waitMixedObCount);
                }
                slot.trapFrame.rax    = micant::abi::MICA_STATUS_USER_APC;
                slot.waitKind         = Cr3WaitKind::None;
                slot.waitObjCount     = 0;
                slot.waitMixedObCount = 0;
                slot.waitAll          = false;
                slot.waitAlertable    = false;
                slot.waitTargetPid    = 0;
                slot.waitDeadlineMs   = ~0ULL;
                slot.apcPendingReturn = true;
                markSlotReadyLocked(slot);
                m_totalWaitWakeups++;
                unlockSchedIrqRestore(f);
                return true;
            }
        }
        unlockSchedIrqRestore(f);
        return false;
    }

    /**
     * @brief Preemptive 100 Hz Local APIC Timer hook (Vector 0x30 on BSP).
     */
    bool onClockInterrupt(
        TrapFrame64* frame,
        bool quantumExpired,
        uint32_t& outOldPid,
        uint32_t& outNewPid,
        uint64_t& outOldCr3,
        uint64_t& outNewCr3,
        uint8_t* fxBuf = nullptr,
        uint64_t nowMs = 0
    ) noexcept {
        outOldPid = outNewPid = 0;
        outOldCr3 = outNewCr3 = 0;
        if (!isActive() || !frame) return false;
        if ((frame->cs & 3ULL) != 3ULL) return false; // Never preempt Ring 0!

        if (nowMs > 0) {
            wakeWaitersForDispatcherObjects(nowMs);
        }

        uint64_t f = lockSchedIrqSave();
        if (!m_active) {
            unlockSchedIrqRestore(f);
            return false;
        }
        m_totalClockTicksInR3++;
        auto& cur = m_procs[m_currentIdx];
        if (!cur.inUse || cur.state != Cr3ProcState::Running || cur.runningOnCore != 0) {
            unlockSchedIrqRestore(f);
            return false;
        }
        cur.cpuTicks++;
        cur.userTicks++;
        chargeRunningCyclesLocked(cur);
        bool bspJobThrottled = job_apc_baremetal::BareMetalJobManager::get().chargePidCpuRateTick(cur.pid, m_globalSchedTick);

        // Authentic Windows NT Balance Set Manager periodic starvation scan (every 10 ticks = 100 ms)
        if (m_globalSchedTick >= m_lastBalanceScanTick + 10ULL) {
            runBalanceSetStarvationScanLocked();
        }

        // Always inspect via O(1) ReadySummary BSR for AP bounces, Real-Time preemption, or higher priority!
        bool idealHit = false, workSteal = false;
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx, &idealHit, &workSteal);
        bool urgentBounce = (nextIdx >= 0 && m_procs[nextIdx].requiresBspOnce);
        bool higherPrioReady = (nextIdx >= 0 && static_cast<size_t>(nextIdx) != m_currentIdx &&
                                m_procs[nextIdx].dynamicPriority > cur.dynamicPriority);
        bool rtPreempt = (higherPrioReady &&
                          m_procs[nextIdx].dynamicPriority >= micant::abi::MICA_NT_REALTIME_MIN);

        if (!quantumExpired && !urgentBounce && !higherPrioReady && !bspJobThrottled) {
            unlockSchedIrqRestore(f);
            return false;
        }

        // Authentic NT Quantum-Expiry Priority Decay (Real-Time 16..31 NEVER decays!)
        if (quantumExpired) {
            if (cur.starvationBoostActive) {
                cur.dynamicPriority = cur.basePriority;
                cur.starvationBoostActive = false;
                cur.quantumRemaining = cur.quantumReset;
            } else if (cur.basePriority < micant::abi::MICA_NT_REALTIME_MIN &&
                       cur.dynamicPriority > cur.basePriority) {
                cur.dynamicPriority = static_cast<int8_t>(cur.dynamicPriority - 1);
            }
        }

        if (nextIdx < 0 || static_cast<size_t>(nextIdx) == m_currentIdx) {
            unlockSchedIrqRestore(f);
            return false;
        }
        // Only preempt if next ready process has priority >= current process (unless urgent AP syscall bounce!)
        if (!urgentBounce && m_procs[nextIdx].dynamicPriority < cur.dynamicPriority) {
            unlockSchedIrqRestore(f);
            return false;
        }
        if (m_procs[nextIdx].dynamicPriority > cur.dynamicPriority) {
            m_totalPrioritySwitches++;
            if (rtPreempt) {
                m_realtimePreemptions++;
            }
        }

        auto& nxt = m_procs[nextIdx];
        outOldPid = cur.pid;
        outNewPid = nxt.pid;
        outOldCr3 = cur.cr3Phys;
        outNewCr3 = nxt.cr3Phys;

        // Save preempted process full 160-byte hardware TrapFrame64 + 512-byte FXSAVE XMM state
        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        }
        markSlotReadyLocked(cur);

        // Restore next process TrapFrame64, FXSAVE XMM state, VAD table, CR3 page tables & TEB GS_BASE
        m_currentIdx = static_cast<size_t>(nextIdx);
        nxt.state = Cr3ProcState::Running;
        nxt.runningOnCore = 0;
        nxt.lastDispatchTsc = readTscRaw();
        if (nxt.lastCoreIdx != 0) {
            m_totalCrossCoreMigrations++;
        }
        if (idealHit) m_idealProcessorHits++;
        if (workSteal) m_workStealMigrations++;
        nxt.lastCoreIdx = 0;
        nxt.preemptedInCount++;
        m_totalPreemptiveSwitches++;
        recomputeReadySummaryLocked();

        *frame = nxt.trapFrame;
        if (fxBuf && nxt.fxValid) {
            std::memcpy(fxBuf, nxt.fxState, 512);
        }
        uint64_t nextCr3 = nxt.cr3Phys;
        uint64_t nextTeb = nxt.tebVa;
        uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
        mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
        unlockSchedIrqRestore(f);

        writeCr3(nextCr3);
        writeGsBase(nextTeb, nextFs);
        return true;
    }

    /**
     * @brief Blocking wait on NtWaitForSingleObject (SSN 0x04): transitions caller Running -> Waiting
     *        until targetPid terminates, switching CR3 straight to target (or next Ready process,
     *        or entering SMP Idle-Wait while AP cores execute the target!).
     * @return true if caller was blocked and CR3 switched; false if target was already signaled.
     */
    bool onWaitForProcessSyscall(
        TrapFrame64* frame,
        uint32_t targetPid,
        uint32_t& outCallerPid,
        uint32_t& outSwitchedPid,
        uint64_t& outNextCr3,
        uint8_t* fxBuf = nullptr,
        uint64_t (*nowMsFn)() = nullptr,
        void (*dispatchApsFn)() = nullptr,
        uint64_t timeoutMs = 0xFFFFFFFFULL
    ) noexcept {
        outCallerPid = outSwitchedPid = 0;
        outNextCr3 = 0;
        if (!isActive() || !frame) return false;

        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[m_currentIdx];
        outCallerPid = cur.pid;
        frame->rax = 0; // WAIT_OBJECT_0 upon wakeup or immediate completion

        int targetIdx = findSlotByPid(targetPid);
        if (targetIdx < 0 || m_procs[targetIdx].state == Cr3ProcState::Terminated ||
            static_cast<size_t>(targetIdx) == m_currentIdx) {
            unlockSchedIrqRestore(f);
            return false; // Already signaled!
        }

        if (timeoutMs == 0ULL) {
            frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
            unlockSchedIrqRestore(f);
            return false;
        }

        const size_t savedCurIdx = m_currentIdx;
        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        } else {
            saveFxState(cur);
        }
        cur.state = Cr3ProcState::Waiting;
        cur.runningOnCore = INVALID_CORE_SLOT;
        cur.waitKind = Cr3WaitKind::ProcessExit;
        cur.waitTargetPid = targetPid;
        cur.waitDeadlineMs = (timeoutMs != 0xFFFFFFFFULL && timeoutMs != ~0ULL && nowMsFn)
                             ? (nowMsFn() + timeoutMs)
                             : ~0ULL;
        cur.waitCount++;
        m_totalBlockingWaits++;
        unlockSchedIrqRestore(f);

        // Prefer scheduling the waited-on child directly if BSP-eligible, else any Ready or SMP Idle-Wait!
        if (switchBspToNextReadyOrIdleWait(
                frame, fxBuf, nowMsFn, dispatchApsFn, outSwitchedPid, outNextCr3,
                static_cast<size_t>(targetIdx))) {
            return true;
        }

        // Fallback if guard timeout hit with no runnable target: restore caller safely
        f = lockSchedIrqSave();
        m_currentIdx = savedCurIdx;
        auto& restored = m_procs[savedCurIdx];
        restored.state = Cr3ProcState::Running;
        restored.runningOnCore = 0;
        restored.waitKind = Cr3WaitKind::None;
        restored.waitTargetPid = 0;
        *frame = restored.trapFrame;
        mm_baremetal::BareMetalVadTable::setActiveTable(&restored.vadTable);
        uint64_t cr3 = restored.cr3Phys;
        uint64_t teb = restored.tebVa;
        uint64_t fsB = restored.isWow64 ? static_cast<uint64_t>(restored.wow64Teb32Va) : 0ULL;
        unlockSchedIrqRestore(f);
        writeCr3(cr3);
        writeGsBase(teb, fsB);
        return false;
    }

    /**
     * @brief Authentic NT KeWaitForMultipleObjects supporting ANY combination of
     *        Ob Dispatcher Objects, Child Process handles (raw PID or 0x48xxxxxx),
     *        and SMP Worker Thread handles (0x42xxxxxx) with WaitAny/WaitAll & CR3 switching!
     */
    bool onWaitForMixedMultipleSyscall(
        TrapFrame64* frame,
        const uint64_t* handles,
        uint32_t count,
        bool waitAll,
        uint64_t timeoutMs,
        uint64_t (*nowMsFn)(),
        uint32_t& outCallerPid,
        uint32_t& outSwitchedPid,
        uint64_t& outNextCr3,
        uint8_t* fxBuf = nullptr,
        bool (*hasActivePeersFn)(uint32_t) = nullptr,
        bool alertable = false,
        bool (*hasPendingApcFn)(uint32_t) = nullptr,
        void (*dispatchApsFn)() = nullptr
    ) noexcept {
        outCallerPid = outSwitchedPid = 0;
        outNextCr3 = 0;
        if (!isActive() || !frame || !handles || count == 0u || count > micant::abi::MICA_MAX_WAIT_OBJECTS) {
            if (frame) frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return false;
        }

        auto& cur = m_procs[m_currentIdx];
        outCallerPid = cur.pid;
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();

        uint8_t  kinds[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint64_t targets[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint64_t obHandles[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint32_t obMapPos[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint32_t obCount = 0u;
        uint32_t firstLiveChildPid = 0u;

        for (uint32_t i = 0u; i < count; ++i) {
            uint64_t h = handles[i];
            if (waitAll) {
                for (uint32_t j = 0u; j < i; ++j) {
                    if (handles[j] == h) {
                        frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
                        return false;
                    }
                }
            }
            if (disp.isObHandle(h)) {
                kinds[i] = 0u;
                obHandles[obCount] = h;
                obMapPos[obCount]  = i;
                obCount++;
            } else if ((h & 0xFF000000ULL) == 0x40000000ULL) {
                kinds[i]   = 2u;
                targets[i] = h;
            } else if ((h & 0xFF000000ULL) == 0x48000000ULL) {
                uint32_t pid = static_cast<uint32_t>(h & 0x00FFFFFFULL);
                if (!isProcessKnown(pid)) {
                    frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
                    return false;
                }
                kinds[i]   = 1u;
                targets[i] = pid;
                if (firstLiveChildPid == 0u && !isProcessExited(pid)) firstLiveChildPid = pid;
            } else if (h >= 1000ULL && h <= 0x00FFFFFFULL && isProcessKnown(static_cast<uint32_t>(h))) {
                uint32_t pid = static_cast<uint32_t>(h);
                kinds[i]   = 1u;
                targets[i] = pid;
                if (firstLiveChildPid == 0u && !isProcessExited(pid)) firstLiveChildPid = pid;
            } else {
                frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
                return false;
            }
        }

        uint32_t obIndices[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        if (obCount > 0u) {
            uint32_t pinSt = disp.resolveAndPinWaitObjects(cur.pid, obHandles, obCount, waitAll, obIndices);
            if (pinSt != micant::abi::MICA_STATUS_SUCCESS) {
                frame->rax = pinSt;
                return false;
            }
            for (uint32_t k = 0u; k < obCount; ++k) {
                targets[obMapPos[k]] = obIndices[k];
            }
        }

        uint64_t nowMs = nowMsFn ? nowMsFn() : 0ULL;
        wakeWaitersForDispatcherObjects(nowMs);

        if (alertable && hasPendingApcFn && hasPendingApcFn(cur.tid)) {
            if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
            frame->rax = micant::abi::MICA_STATUS_USER_APC;
            return false;
        }

        uint32_t waitStatus = micant::abi::MICA_STATUS_TIMEOUT;
        {
            uint64_t f = lockSchedIrqSave();
            bool sat = trySatisfyMixedWaitLocked(cur.pid, cur.tid, kinds, targets, count, waitAll, waitStatus, false);
            unlockSchedIrqRestore(f);
            if (sat) {
                if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
                frame->rax = waitStatus;
                return false;
            }
        }

        if (timeoutMs == 0ULL) {
            if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
            disp.noteTimeout();
            frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
            return false;
        }

        uint64_t deadlineMs = (timeoutMs == 0xFFFFFFFFULL || timeoutMs == ~0ULL) ? ~0ULL : (nowMs + timeoutMs);

        uint64_t f = lockSchedIrqSave();
        int prefIdx = (firstLiveChildPid != 0u) ? findSlotByPid(firstLiveChildPid) : -1;
        int nextIdx = (prefIdx >= 0 && isSlotBspEligibleLocked(m_procs[prefIdx]))
            ? prefIdx
            : findNextReadySlotForBspLocked(m_currentIdx);
        if (nextIdx >= 0 && static_cast<size_t>(nextIdx) != m_currentIdx) {
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            } else {
                saveFxState(cur);
            }
            cur.state            = Cr3ProcState::Waiting;
            cur.runningOnCore    = INVALID_CORE_SLOT;
            cur.waitKind         = Cr3WaitKind::MixedMultiple;
            cur.waitTargetPid    = firstLiveChildPid;
            cur.waitObjCount     = count;
            cur.waitMixedObCount = obCount;
            cur.waitAll          = waitAll;
            cur.waitAlertable    = alertable;
            cur.waitDeadlineMs   = deadlineMs;
            for (uint32_t i = 0u; i < count; ++i) {
                cur.waitMixedKind[i]   = kinds[i];
                cur.waitMixedTarget[i] = targets[i];
            }
            for (uint32_t k = 0u; k < obCount; ++k) cur.waitMixedObIndices[k] = obIndices[k];
            cur.waitCount++;
            m_totalBlockingWaits++;
            disp.noteWaitBlock();

            auto& nxt = m_procs[nextIdx];
            m_currentIdx = static_cast<size_t>(nextIdx);
            nxt.state = Cr3ProcState::Running;
            nxt.runningOnCore = 0;
            nxt.lastCoreIdx = 0;
            outSwitchedPid = nxt.pid;
            outNextCr3 = nxt.cr3Phys;

            *frame = nxt.trapFrame;
            if (fxBuf && nxt.fxValid) std::memcpy(fxBuf, nxt.fxState, 512);
            bool needDirectFx = (fxBuf == nullptr);
            uint64_t nextCr3 = nxt.cr3Phys;
            uint64_t nextTeb = nxt.tebVa;
            uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
            mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
            unlockSchedIrqRestore(f);

            if (needDirectFx) restoreFxState(m_procs[nextIdx]);
            writeCr3(nextCr3);
            writeGsBase(nextTeb, nextFs);
            return true;
        }
        bool apActive = hasAnyApProcessActiveOrReadyLocked() || hasAnyTimedWaiterLocked();
        unlockSchedIrqRestore(f);

        bool hasPeers = (hasActivePeersFn ? hasActivePeersFn(cur.pid) : false) || apActive;
        if (nowMsFn && (deadlineMs != ~0ULL || disp.hasAnyArmedTimer() || hasPeers || firstLiveChildPid != 0u)) {
            disp.noteWaitBlock();
            cur.waitCount++;
            m_totalBlockingWaits++;
            while (true) {
                if (dispatchApsFn) dispatchApsFn();
                uint64_t t = nowMsFn();
                wakeWaitersForDispatcherObjects(t);
                if (alertable && hasPendingApcFn && hasPendingApcFn(cur.tid)) {
                    if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
                    disp.noteWaitWakeup();
                    m_totalWaitWakeups++;
                    frame->rax = micant::abi::MICA_STATUS_USER_APC;
                    return false;
                }
                f = lockSchedIrqSave();
                bool sat = trySatisfyMixedWaitLocked(cur.pid, cur.tid, kinds, targets, count, waitAll, waitStatus, false);
                unlockSchedIrqRestore(f);
                if (sat) {
                    if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
                    disp.noteWaitWakeup();
                    m_totalWaitWakeups++;
                    frame->rax = waitStatus;
                    return false;
                }
                if (deadlineMs != ~0ULL && t >= deadlineMs) {
                    if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
                    disp.noteTimeout();
                    frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
                    return false;
                }
                f = lockSchedIrqSave();
                int wokenIdx = findNextReadySlotForBspLocked(m_currentIdx);
                if (wokenIdx >= 0 && static_cast<size_t>(wokenIdx) != m_currentIdx) {
                    cur.trapFrame = *frame;
                    if (fxBuf) {
                        std::memcpy(cur.fxState, fxBuf, 512);
                        cur.fxValid = true;
                    } else {
                        saveFxState(cur);
                    }
                    cur.state            = Cr3ProcState::Waiting;
                    cur.runningOnCore    = INVALID_CORE_SLOT;
                    cur.waitKind         = Cr3WaitKind::MixedMultiple;
                    cur.waitTargetPid    = firstLiveChildPid;
                    cur.waitObjCount     = count;
                    cur.waitMixedObCount = obCount;
                    cur.waitAll          = waitAll;
                    cur.waitAlertable    = alertable;
                    cur.waitDeadlineMs   = deadlineMs;
                    for (uint32_t i = 0u; i < count; ++i) {
                        cur.waitMixedKind[i]   = kinds[i];
                        cur.waitMixedTarget[i] = targets[i];
                    }
                    for (uint32_t k = 0u; k < obCount; ++k) cur.waitMixedObIndices[k] = obIndices[k];

                    auto& nxt = m_procs[wokenIdx];
                    m_currentIdx = static_cast<size_t>(wokenIdx);
                    nxt.state = Cr3ProcState::Running;
                    nxt.runningOnCore = 0;
                    nxt.lastCoreIdx = 0;
                    outSwitchedPid = nxt.pid;
                    outNextCr3 = nxt.cr3Phys;

                    *frame = nxt.trapFrame;
                    if (fxBuf && nxt.fxValid) std::memcpy(fxBuf, nxt.fxState, 512);
                    bool needDirectFx = (fxBuf == nullptr);
                    uint64_t nextCr3 = nxt.cr3Phys;
                    uint64_t nextTeb = nxt.tebVa;
                    uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
                    mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                    unlockSchedIrqRestore(f);

                    if (needDirectFx) restoreFxState(m_procs[wokenIdx]);
                    writeCr3(nextCr3);
                    writeGsBase(nextTeb, nextFs);
                    return true;
                }
                unlockSchedIrqRestore(f);
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }

        if (obCount > 0u) disp.unpinWaitObjects(obIndices, obCount);
        disp.noteTimeout();
        frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
        return false;
    }

    /**
     * @brief Authentic NT KeWaitForSingleObject / KeWaitForMultipleObjects blocking wait
     *        over per-process Object Manager handles (Events, Mutants, Semaphores, Timers).
     * @return true if caller blocked and hardware CR3 switched to another Ready process.
     */
    bool onWaitForDispatcherSyscall(
        TrapFrame64* frame,
        const uint64_t* handles,
        uint32_t count,
        bool waitAll,
        uint64_t timeoutMs,
        uint64_t (*nowMsFn)(),
        uint32_t& outCallerPid,
        uint32_t& outSwitchedPid,
        uint64_t& outNextCr3,
        uint8_t* fxBuf = nullptr,
        bool (*hasActivePeersFn)(uint32_t) = nullptr,
        bool alertable = false,
        bool (*hasPendingApcFn)(uint32_t) = nullptr,
        void (*dispatchApsFn)() = nullptr
    ) noexcept {
        outCallerPid = outSwitchedPid = 0;
        outNextCr3 = 0;
        if (!isActive() || !frame) return false;

        auto& cur = m_procs[m_currentIdx];
        outCallerPid = cur.pid;

        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        uint32_t objIndices[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint32_t pinSt = disp.resolveAndPinWaitObjects(cur.pid, handles, count, waitAll, objIndices);
        if (pinSt != micant::abi::MICA_STATUS_SUCCESS) {
            frame->rax = pinSt;
            return false;
        }

        uint64_t nowMs = nowMsFn ? nowMsFn() : 0;
        wakeWaitersForDispatcherObjects(nowMs);

        if (alertable && hasPendingApcFn && hasPendingApcFn(cur.tid)) {
            disp.unpinWaitObjects(objIndices, count);
            frame->rax = micant::abi::MICA_STATUS_USER_APC;
            return false;
        }

        uint32_t waitStatus = micant::abi::MICA_STATUS_TIMEOUT;
        if (disp.trySatisfyWait(cur.pid, objIndices, count, waitAll, waitStatus, cur.tid)) {
            disp.unpinWaitObjects(objIndices, count);
            frame->rax = waitStatus;
            return false;
        }

        if (timeoutMs == 0) {
            disp.unpinWaitObjects(objIndices, count);
            disp.noteTimeout();
            frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
            return false;
        }

        uint64_t deadlineMs = (timeoutMs == 0xFFFFFFFFULL || timeoutMs == ~0ULL)
            ? ~0ULL
            : (nowMs + timeoutMs);

        uint64_t f = lockSchedIrqSave();
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
        if (nextIdx >= 0 && static_cast<size_t>(nextIdx) != m_currentIdx) {
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            } else {
                saveFxState(cur);
            }
            cur.state          = Cr3ProcState::Waiting;
            cur.runningOnCore  = INVALID_CORE_SLOT;
            cur.waitKind       = Cr3WaitKind::DispatcherObjects;
            cur.waitTargetPid  = 0;
            cur.waitObjCount   = count;
            cur.waitAll        = waitAll;
            cur.waitAlertable  = alertable;
            cur.waitDeadlineMs = deadlineMs;
            for (uint32_t i = 0; i < count; ++i) cur.waitObjIndices[i] = objIndices[i];
            cur.waitCount++;
            m_totalBlockingWaits++;
            disp.noteWaitBlock();

            auto& nxt = m_procs[nextIdx];
            m_currentIdx = static_cast<size_t>(nextIdx);
            nxt.state = Cr3ProcState::Running;
            nxt.runningOnCore = 0;
            nxt.lastCoreIdx = 0;
            outSwitchedPid = nxt.pid;
            outNextCr3 = nxt.cr3Phys;

            *frame = nxt.trapFrame;
            if (fxBuf && nxt.fxValid) {
                std::memcpy(fxBuf, nxt.fxState, 512);
            }
            bool needDirectFx = (fxBuf == nullptr);
            uint64_t nextCr3 = nxt.cr3Phys;
            uint64_t nextTeb = nxt.tebVa;
            uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
            mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
            unlockSchedIrqRestore(f);

            if (needDirectFx) restoreFxState(m_procs[nextIdx]);
            writeCr3(nextCr3);
            writeGsBase(nextTeb, nextFs);
            return true;
        }
        bool apActive = hasAnyApProcessActiveOrReadyLocked() || hasAnyTimedWaiterLocked();
        unlockSchedIrqRestore(f);

        // Single-runnable-BSP-process wait with finite timeout, armed HPET Waitable Timer,
        // live sibling AP worker threads, OR independent CR3 processes running on AP cores!
        bool hasPeers = (hasActivePeersFn ? hasActivePeersFn(cur.pid) : false) || apActive;
        if (nowMsFn && (deadlineMs != ~0ULL || disp.hasAnyArmedTimer() || hasPeers)) {
            disp.noteWaitBlock();
            cur.waitCount++;
            m_totalBlockingWaits++;
            while (true) {
                if (dispatchApsFn) dispatchApsFn();
                uint64_t t = nowMsFn();
                wakeWaitersForDispatcherObjects(t);
                if (alertable && hasPendingApcFn && hasPendingApcFn(cur.tid)) {
                    disp.unpinWaitObjects(objIndices, count);
                    disp.noteWaitWakeup();
                    m_totalWaitWakeups++;
                    frame->rax = micant::abi::MICA_STATUS_USER_APC;
                    return false;
                }
                if (disp.trySatisfyWait(cur.pid, objIndices, count, waitAll, waitStatus, cur.tid)) {
                    disp.unpinWaitObjects(objIndices, count);
                    disp.noteWaitWakeup();
                    m_totalWaitWakeups++;
                    frame->rax = waitStatus;
                    return false;
                }
                if (deadlineMs != ~0ULL && t >= deadlineMs) {
                    disp.unpinWaitObjects(objIndices, count);
                    disp.noteTimeout();
                    frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
                    return false;
                }
                // Check if another Waiting/AP-bounced process became Ready for BSP!
                f = lockSchedIrqSave();
                int wokenIdx = findNextReadySlotForBspLocked(m_currentIdx);
                if (wokenIdx >= 0 && static_cast<size_t>(wokenIdx) != m_currentIdx) {
                    cur.trapFrame = *frame;
                    if (fxBuf) {
                        std::memcpy(cur.fxState, fxBuf, 512);
                        cur.fxValid = true;
                    } else {
                        saveFxState(cur);
                    }
                    cur.state          = Cr3ProcState::Waiting;
                    cur.runningOnCore  = INVALID_CORE_SLOT;
                    cur.waitKind       = Cr3WaitKind::DispatcherObjects;
                    cur.waitTargetPid  = 0;
                    cur.waitObjCount   = count;
                    cur.waitAll        = waitAll;
                    cur.waitAlertable  = alertable;
                    cur.waitDeadlineMs = deadlineMs;
                    for (uint32_t i = 0; i < count; ++i) cur.waitObjIndices[i] = objIndices[i];

                    auto& nxt = m_procs[wokenIdx];
                    m_currentIdx = static_cast<size_t>(wokenIdx);
                    nxt.state = Cr3ProcState::Running;
                    nxt.runningOnCore = 0;
                    nxt.lastCoreIdx = 0;
                    outSwitchedPid = nxt.pid;
                    outNextCr3 = nxt.cr3Phys;

                    *frame = nxt.trapFrame;
                    if (fxBuf && nxt.fxValid) {
                        std::memcpy(fxBuf, nxt.fxState, 512);
                    }
                    bool needDirectFx = (fxBuf == nullptr);
                    uint64_t nextCr3 = nxt.cr3Phys;
                    uint64_t nextTeb = nxt.tebVa;
                    uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
                    mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                    unlockSchedIrqRestore(f);

                    if (needDirectFx) restoreFxState(m_procs[wokenIdx]);
                    writeCr3(nextCr3);
                    writeGsBase(nextTeb, nextFs);
                    return true;
                }
                bool apStillActive = hasAnyApProcessActiveOrReadyLocked() || hasAnyTimedWaiterLocked();
                unlockSchedIrqRestore(f);

                bool peersNow = (hasActivePeersFn ? hasActivePeersFn(cur.pid) : false) || apStillActive;
                if (deadlineMs == ~0ULL && !disp.hasAnyArmedTimer() && !peersNow) {
                    break;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }

        disp.unpinWaitObjects(objIndices, count);
        disp.noteTimeout();
        frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
        return false;
    }

    /**
     * @brief Authentic NT NtDelayExecution (SSN 0xAF): HPET-timed Sleep / alertable SleepEx!
     * @return true if caller blocked & switched CR3 to another Ready process; false if returning to caller.
     */
    bool onDelayExecutionSyscall(
        TrapFrame64* frame,
        bool alertable,
        uint64_t delayMs,
        uint64_t (*nowMsFn)(),
        bool (*hasPendingApcFn)(uint32_t),
        uint32_t& outCallerPid,
        uint32_t& outSwitchedPid,
        uint8_t* fxBuf = nullptr,
        void (*dispatchApsFn)() = nullptr
    ) noexcept {
        outCallerPid = outSwitchedPid = 0;
        if (!isActive() || !frame) return false;

        auto& cur = m_procs[m_currentIdx];
        outCallerPid = cur.pid;

        if (alertable && hasPendingApcFn && hasPendingApcFn(cur.tid)) {
            frame->rax = micant::abi::MICA_STATUS_USER_APC;
            return false;
        }
        if (delayMs == 0) {
            frame->rax = micant::abi::MICA_STATUS_SUCCESS;
            uint32_t oldP = 0, newP = 0;
            if (onYieldSyscall(frame, oldP, newP, fxBuf)) {
                outSwitchedPid = newP;
                return true;
            }
            return false;
        }

        uint64_t nowMs = nowMsFn ? nowMsFn() : 0;
        uint64_t deadlineMs = (delayMs == 0xFFFFFFFFULL || delayMs == ~0ULL) ? ~0ULL : (nowMs + delayMs);
        wakeWaitersForDispatcherObjects(nowMs);

        uint64_t f = lockSchedIrqSave();
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
        if (nextIdx >= 0 && static_cast<size_t>(nextIdx) != m_currentIdx) {
            frame->rax = micant::abi::MICA_STATUS_SUCCESS;
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            } else {
                saveFxState(cur);
            }
            cur.state          = Cr3ProcState::Waiting;
            cur.runningOnCore  = INVALID_CORE_SLOT;
            cur.waitKind       = Cr3WaitKind::DelayExecution;
            cur.waitAlertable  = alertable;
            cur.waitDeadlineMs = deadlineMs;
            cur.waitCount++;
            m_totalBlockingWaits++;

            auto& nxt = m_procs[nextIdx];
            m_currentIdx = static_cast<size_t>(nextIdx);
            nxt.state = Cr3ProcState::Running;
            nxt.runningOnCore = 0;
            nxt.lastCoreIdx = 0;
            outSwitchedPid = nxt.pid;

            *frame = nxt.trapFrame;
            if (fxBuf && nxt.fxValid) {
                std::memcpy(fxBuf, nxt.fxState, 512);
            }
            bool needDirectFx = (fxBuf == nullptr);
            uint64_t nextCr3 = nxt.cr3Phys;
            uint64_t nextTeb = nxt.tebVa;
            uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
            mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
            unlockSchedIrqRestore(f);

            if (needDirectFx) restoreFxState(m_procs[nextIdx]);
            writeCr3(nextCr3);
            writeGsBase(nextTeb, nextFs);
            return true;
        }
        unlockSchedIrqRestore(f);

        // Single-runnable-BSP-process HPET sleep (still checks alertable APCs & wakes peer timers/AP bounces!)
        if (nowMsFn && deadlineMs != ~0ULL) {
            cur.waitCount++;
            m_totalBlockingWaits++;
            while (true) {
                if (dispatchApsFn) dispatchApsFn();
                uint64_t t = nowMsFn();
                wakeWaitersForDispatcherObjects(t);
                if (alertable && hasPendingApcFn && hasPendingApcFn(cur.tid)) {
                    m_totalWaitWakeups++;
                    frame->rax = micant::abi::MICA_STATUS_USER_APC;
                    return false;
                }
                if (t >= deadlineMs) {
                    m_totalWaitWakeups++;
                    frame->rax = micant::abi::MICA_STATUS_SUCCESS;
                    return false;
                }
                f = lockSchedIrqSave();
                int wokenIdx = findNextReadySlotForBspLocked(m_currentIdx);
                if (wokenIdx >= 0 && static_cast<size_t>(wokenIdx) != m_currentIdx) {
                    frame->rax = micant::abi::MICA_STATUS_SUCCESS;
                    cur.trapFrame = *frame;
                    if (fxBuf) {
                        std::memcpy(cur.fxState, fxBuf, 512);
                        cur.fxValid = true;
                    } else {
                        saveFxState(cur);
                    }
                    cur.state          = Cr3ProcState::Waiting;
                    cur.runningOnCore  = INVALID_CORE_SLOT;
                    cur.waitKind       = Cr3WaitKind::DelayExecution;
                    cur.waitAlertable  = alertable;
                    cur.waitDeadlineMs = deadlineMs;

                    auto& nxt = m_procs[wokenIdx];
                    m_currentIdx = static_cast<size_t>(wokenIdx);
                    nxt.state = Cr3ProcState::Running;
                    nxt.runningOnCore = 0;
                    nxt.lastCoreIdx = 0;
                    outSwitchedPid = nxt.pid;

                    *frame = nxt.trapFrame;
                    if (fxBuf && nxt.fxValid) {
                        std::memcpy(fxBuf, nxt.fxState, 512);
                    }
                    bool needDirectFx = (fxBuf == nullptr);
                    uint64_t nextCr3 = nxt.cr3Phys;
                    uint64_t nextTeb = nxt.tebVa;
                    uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
                    mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                    unlockSchedIrqRestore(f);

                    if (needDirectFx) restoreFxState(m_procs[wokenIdx]);
                    writeCr3(nextCr3);
                    writeGsBase(nextTeb, nextFs);
                    return true;
                }
                unlockSchedIrqRestore(f);
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
        }
        frame->rax = micant::abi::MICA_STATUS_SUCCESS;
        return false;
    }

    /**
     * @brief Voluntary context switch on NtYieldExecution (SSN 0x46 on BSP).
     *        Authentic Windows NT return status:
     *          STATUS_SUCCESS (0) if another Ready thread was scheduled,
     *          STATUS_NO_YIELD_PERFORMED (0x40000024) if no other Ready thread existed.
     */
    bool onYieldSyscall(TrapFrame64* frame, uint32_t& outOldPid, uint32_t& outNewPid, uint8_t* fxBuf = nullptr) noexcept {
        outOldPid = outNewPid = 0;
        if (!isActive() || !frame) return false;

        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[m_currentIdx];
        cur.yieldCount++;
        chargeRunningCyclesLocked(cur);
        bool idealHit = false, workSteal = false;
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx, &idealHit, &workSteal);
        if (nextIdx < 0 || static_cast<size_t>(nextIdx) == m_currentIdx) {
            frame->rax = 0x40000024ULL; // STATUS_NO_YIELD_PERFORMED
            unlockSchedIrqRestore(f);
            return false;
        }

        frame->rax = 0ULL; // STATUS_SUCCESS for yielding caller when it resumes!
        auto& nxt = m_procs[nextIdx];
        outOldPid = cur.pid;
        outNewPid = nxt.pid;

        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        } else {
            saveFxState(cur);
        }
        markSlotReadyLocked(cur);

        m_currentIdx = static_cast<size_t>(nextIdx);
        nxt.state = Cr3ProcState::Running;
        nxt.runningOnCore = 0;
        nxt.lastDispatchTsc = readTscRaw();
        if (idealHit) m_idealProcessorHits++;
        if (workSteal) m_workStealMigrations++;
        nxt.lastCoreIdx = 0;
        m_totalVoluntaryYields++;
        recomputeReadySummaryLocked();

        *frame = nxt.trapFrame;
        if (fxBuf && nxt.fxValid) {
            std::memcpy(fxBuf, nxt.fxState, 512);
        }
        bool needDirectFx = (fxBuf == nullptr);
        uint64_t nextCr3 = nxt.cr3Phys;
        uint64_t nextTeb = nxt.tebVa;
        mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
        unlockSchedIrqRestore(f);

        if (needDirectFx) restoreFxState(m_procs[nextIdx]);
        writeCr3(nextCr3);
        writeGsBase(nextTeb);
        return true;
    }

    /**
     * @brief Terminate a non-current process by PID (e.g. from Ring-3 taskkill.exe or Job close),
     *        reclaiming its CR3 & waking waiters.
     */
    bool terminateTargetPid(uint32_t targetPid, uint32_t exitCode) noexcept {
        if (!isActive() || targetPid <= 4) return false;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || static_cast<size_t>(idx) == m_currentIdx) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& target = m_procs[idx];
        if (target.state == Cr3ProcState::Terminated || target.state == Cr3ProcState::Free) {
            unlockSchedIrqRestore(f);
            return false;
        }
        // If target is currently executing on an AP core, clear its affinity so AP releases it cleanly
        if (target.runningOnCore != INVALID_CORE_SLOT && target.runningOnCore != 0) {
            target.affinityMask = 0;
            unlockSchedIrqRestore(f);
            for (uint32_t spin = 0; spin < 5000000u; ++spin) {
                if (__atomic_load_n(&target.runningOnCore, __ATOMIC_ACQUIRE) == INVALID_CORE_SLOT) break;
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
            f = lockSchedIrqSave();
            if (target.state == Cr3ProcState::Terminated || target.state == Cr3ProcState::Free) {
                unlockSchedIrqRestore(f);
                return false;
            }
        }

        target.exitCode = exitCode;
        target.exitTime100ns = (m_globalSchedTick + 1ULL) * 100000ULL;
        if (target.state == Cr3ProcState::Waiting &&
            target.waitKind == Cr3WaitKind::DispatcherObjects &&
            target.waitObjCount > 0) {
            micant::km::ob_sync::BareMetalDispatcherManager::get().unpinWaitObjects(
                target.waitObjIndices, target.waitObjCount);
            target.waitObjCount = 0;
            target.waitKind = Cr3WaitKind::None;
        }
        target.state = Cr3ProcState::Terminated;
        target.runningOnCore = INVALID_CORE_SLOT;
        target.requiresBspOnce = false;
        m_totalProcessesExited++;
        m_exitHistory[m_exitHistoryHead % MAX_EXIT_HISTORY] = ExitHistoryEntry{target.pid, exitCode};
        m_exitHistoryHead++;

        uint64_t dyingCr3 = target.cr3Phys;
        uint64_t dyingWowPdpt0 = target.wow64Pdpt0Phys;
        bool wasWow64 = target.isWow64;
        target.cr3Phys = 0;
        target.wow64Pdpt0Phys = 0;
        target.isWow64 = false;
        if (wasWow64) {
            __atomic_fetch_sub(&wow64_baremetal::BareMetalWow64Counters::get().procsActive, 1u, __ATOMIC_RELAXED);
        }
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(
            static_cast<size_t>(&target - m_procs));
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessCfg(target.pid);
        micant::km::pnp_po_flt::BareMetalPowerManager::get().releaseProcessExecutionState(target.pid);
        micant::km::cm_baremetal::BareMetalConfigManager::get().releaseProcessResources(target.pid);

        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].state == Cr3ProcState::Waiting &&
                m_procs[i].waitKind == Cr3WaitKind::ProcessExit &&
                m_procs[i].waitTargetPid == target.pid) {
                m_procs[i].waitKind = Cr3WaitKind::None;
                m_procs[i].waitTargetPid = 0;
                m_procs[i].waitDeadlineMs = ~0ULL;
                markSlotReadyLocked(m_procs[i]);
                m_totalWaitWakeups++;
            } else if (m_procs[i].inUse && m_procs[i].state == Cr3ProcState::Waiting &&
                       m_procs[i].waitKind == Cr3WaitKind::MixedMultiple && m_procs[i].waitObjCount > 0) {
                uint32_t mStatus = micant::abi::MICA_STATUS_TIMEOUT;
                if (trySatisfyMixedWaitLocked(m_procs[i].pid, m_procs[i].tid,
                                              m_procs[i].waitMixedKind, m_procs[i].waitMixedTarget,
                                              m_procs[i].waitObjCount, m_procs[i].waitAll, mStatus, false)) {
                    if (m_procs[i].waitMixedObCount > 0u) {
                        micant::km::ob_sync::BareMetalDispatcherManager::get().unpinWaitObjects(
                            m_procs[i].waitMixedObIndices, m_procs[i].waitMixedObCount);
                    }
                    m_procs[i].trapFrame.rax    = mStatus;
                    m_procs[i].waitKind         = Cr3WaitKind::None;
                    m_procs[i].waitObjCount     = 0;
                    m_procs[i].waitMixedObCount = 0;
                    m_procs[i].waitTargetPid    = 0;
                    m_procs[i].waitDeadlineMs   = ~0ULL;
                    markSlotReadyLocked(m_procs[i]);
                    m_totalWaitWakeups++;
                }
            }
        }
        recomputeReadySummaryLocked();
        unlockSchedIrqRestore(f);

        if (dyingWowPdpt0 != 0) {
            reclaimWow64LowMemory(dyingWowPdpt0);
        }
        if (dyingCr3 != 0) {
            m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(dyingCr3);
        }
        target.vadTable.releaseExtPages();
        return true;
    }

    /**
     * @brief Handle NtTerminateProcess (SSN 0x01) in multi-process CR3 mode, waking any Waiting parents,
     *        reclaiming the terminating process's private PML4[1] PFN pages, and keeping SMP alive
     *        if any AP-core processes are still executing!
     */
    bool onTerminateSyscall(
        TrapFrame64* frame,
        uint32_t exitCode,
        uint32_t& outExitedPid,
        uint32_t& outNextPid,
        uint64_t& outNextCr3,
        uint32_t& outWokenPid,
        uint8_t* fxBuf = nullptr,
        uint64_t (*nowMsFn)() = nullptr,
        void (*dispatchApsFn)() = nullptr
    ) noexcept {
        outExitedPid = outNextPid = outWokenPid = 0;
        outNextCr3 = 0;
        if (!isActive() || !frame) return true;

        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[m_currentIdx];
        chargeRunningCyclesLocked(cur);
        outExitedPid = cur.pid;
        cur.exitCode = exitCode;
        cur.exitTime100ns = (m_globalSchedTick + 1ULL) * 100000ULL;
        cur.state = Cr3ProcState::Terminated;
        cur.runningOnCore = INVALID_CORE_SLOT;
        cur.requiresBspOnce = false;
        m_totalProcessesExited++;

        // Record exit code in ring history so GetExitCodeProcess works even after slot recycling
        m_exitHistory[m_exitHistoryHead % MAX_EXIT_HISTORY] = ExitHistoryEntry{cur.pid, exitCode};
        m_exitHistoryHead++;

        uint64_t dyingCr3 = cur.cr3Phys;
        uint64_t dyingWowPdpt0 = cur.wow64Pdpt0Phys;
        bool wasWow64 = cur.isWow64;
        cur.cr3Phys = 0;
        cur.wow64Pdpt0Phys = 0;
        cur.isWow64 = false;
        if (wasWow64) {
            __atomic_fetch_sub(&wow64_baremetal::BareMetalWow64Counters::get().procsActive, 1u, __ATOMIC_RELAXED);
        }
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(m_currentIdx);
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessCfg(cur.pid);
        micant::km::pnp_po_flt::BareMetalPowerManager::get().releaseProcessExecutionState(cur.pid);
        micant::km::cm_baremetal::BareMetalConfigManager::get().releaseProcessResources(cur.pid);

        // Wake any parent process blocked in NtWaitForSingleObject(cur.pid) or MixedMultiple
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse &&
                m_procs[i].state == Cr3ProcState::Waiting &&
                m_procs[i].waitKind == Cr3WaitKind::ProcessExit &&
                m_procs[i].waitTargetPid == cur.pid) {
                m_procs[i].waitKind = Cr3WaitKind::None;
                m_procs[i].waitTargetPid = 0;
                m_procs[i].waitDeadlineMs = ~0ULL;
                markSlotReadyLocked(m_procs[i]);
                outWokenPid = m_procs[i].pid;
                m_totalWaitWakeups++;
            } else if (m_procs[i].inUse &&
                       m_procs[i].state == Cr3ProcState::Waiting &&
                       m_procs[i].waitKind == Cr3WaitKind::MixedMultiple && m_procs[i].waitObjCount > 0) {
                uint32_t mStatus = micant::abi::MICA_STATUS_TIMEOUT;
                if (trySatisfyMixedWaitLocked(m_procs[i].pid, m_procs[i].tid,
                                              m_procs[i].waitMixedKind, m_procs[i].waitMixedTarget,
                                              m_procs[i].waitObjCount, m_procs[i].waitAll, mStatus, false)) {
                    if (m_procs[i].waitMixedObCount > 0u) {
                        micant::km::ob_sync::BareMetalDispatcherManager::get().unpinWaitObjects(
                            m_procs[i].waitMixedObIndices, m_procs[i].waitMixedObCount);
                    }
                    m_procs[i].trapFrame.rax    = mStatus;
                    m_procs[i].waitKind         = Cr3WaitKind::None;
                    m_procs[i].waitObjCount     = 0;
                    m_procs[i].waitMixedObCount = 0;
                    m_procs[i].waitTargetPid    = 0;
                    m_procs[i].waitDeadlineMs   = ~0ULL;
                    markSlotReadyLocked(m_procs[i]);
                    outWokenPid = m_procs[i].pid;
                    m_totalWaitWakeups++;
                }
            }
        }

        bool idealHit = false, workSteal = false;
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx, &idealHit, &workSteal);
        if (nextIdx >= 0) {
            auto& nxt = m_procs[nextIdx];
            m_currentIdx = static_cast<size_t>(nextIdx);
            nxt.state = Cr3ProcState::Running;
            nxt.runningOnCore = 0;
            nxt.lastDispatchTsc = readTscRaw();
            if (idealHit) m_idealProcessorHits++;
            if (workSteal) m_workStealMigrations++;
            nxt.lastCoreIdx = 0;
            outNextPid = nxt.pid;
            outNextCr3 = nxt.cr3Phys;
            recomputeReadySummaryLocked();

            *frame = nxt.trapFrame;
            if (fxBuf && nxt.fxValid) {
                std::memcpy(fxBuf, nxt.fxState, 512);
            }
            bool needDirectFx = (fxBuf == nullptr);
            uint64_t nextCr3 = nxt.cr3Phys;
            uint64_t nextTeb = nxt.tebVa;
            uint64_t nextFs  = nxt.isWow64 ? static_cast<uint64_t>(nxt.wow64Teb32Va) : 0ULL;
            mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
            unlockSchedIrqRestore(f);

            if (needDirectFx) restoreFxState(m_procs[nextIdx]);
            writeCr3(nextCr3);
            writeGsBase(nextTeb, nextFs);
            // Safe to reclaim dyingCr3 AFTER hardware CR3 has switched to nxt.cr3Phys!
            if (dyingWowPdpt0 != 0) {
                reclaimWow64LowMemory(dyingWowPdpt0);
            }
            if (dyingCr3 != 0) {
                m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(dyingCr3);
            }
            cur.vadTable.releaseExtPages();
            if (dispatchApsFn) dispatchApsFn();
            return false; // Continue running surviving / woken process!
        }

        bool apStillRunning = hasAnyApProcessActiveOrReadyLocked() || hasAnyTimedWaiterLocked();
        unlockSchedIrqRestore(f);

        // Switch BSP to kernel CR3 BEFORE reclaiming dyingCr3!
        mm_baremetal::BareMetalVadTable::setActiveTable(nullptr);
        if (m_kernelCr3Phys != 0) {
            writeCr3(m_kernelCr3Phys);
        }
        micant::cpu::writeFsBase(0ULL);
        if (dyingWowPdpt0 != 0) {
            reclaimWow64LowMemory(dyingWowPdpt0);
        }
        if (dyingCr3 != 0) {
            m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(dyingCr3);
        }
        cur.vadTable.releaseExtPages();

        if (apStillRunning) {
            // Keep multi-process executive alive while AP-core CR3 processes finish or bounce!
            if (switchBspToNextReadyOrIdleWait(
                    frame, fxBuf, nowMsFn, dispatchApsFn, outNextPid, outNextCr3)) {
                return false;
            }
        }

        // All isolated Ring-3 processes exited cleanly!
        __atomic_store_n(&m_active, false, __ATOMIC_RELEASE);
        return true;
    }

    /**
     * @brief Authentic Windows NT SetProcessMitigationPolicy (Class 0x34): DEP Permanent, ACG, Strict Handles, NoRemote.
     */
    bool setProcessMitigationPolicy(uint32_t pid, uint32_t policyId, uint32_t reqFlags) noexcept {
        uint64_t f = lockSchedIrqSave();
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].pid == pid && m_procs[i].state != Cr3ProcState::Terminated) {
                switch (policyId) {
                    case micant::abi::MICA_MITIGATION_POLICY_DEP:
                        m_procs[i].mitigationFlags |= micant::abi::MICA_MITFLAG_DEP_PERMANENT;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_DYNAMIC_CODE:
                        if (reqFlags & 1u) m_procs[i].mitigationFlags |= micant::abi::MICA_MITFLAG_DYNAMIC_CODE_PROHIBIT;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_STRICT_HNDL:
                        if (reqFlags & 1u) m_procs[i].mitigationFlags |= micant::abi::MICA_MITFLAG_STRICT_HANDLE_CHECK;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_IMAGE_LOAD:
                        if (reqFlags & 1u) m_procs[i].mitigationFlags |= micant::abi::MICA_MITFLAG_IMAGE_LOAD_NO_REMOTE;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_CFG:
                        if (reqFlags & 1u) {
                            m_procs[i].mitigationFlags |= micant::abi::MICA_MITFLAG_CFG_ENABLED;
                            micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().enableProcessCfg(pid);
                        }
                        break;
                    default:
                        unlockSchedIrqRestore(f);
                        return false;
                }
                unlockSchedIrqRestore(f);
                return true;
            }
        }
        unlockSchedIrqRestore(f);
        return false;
    }

    bool getProcessMitigationPolicy(uint32_t pid, uint32_t policyId, uint32_t& outFlags) const noexcept {
        outFlags = 0u;
        uint64_t f = lockSchedIrqSave();
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].pid == pid && m_procs[i].state != Cr3ProcState::Terminated) {
                uint32_t mf = m_procs[i].mitigationFlags;
                switch (policyId) {
                    case micant::abi::MICA_MITIGATION_POLICY_DEP:
                        outFlags = (mf & micant::abi::MICA_MITFLAG_DEP_PERMANENT) ? 3u : 0u; // Enable | Permanent
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_DYNAMIC_CODE:
                        outFlags = (mf & micant::abi::MICA_MITFLAG_DYNAMIC_CODE_PROHIBIT) ? 1u : 0u;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_STRICT_HNDL:
                        outFlags = (mf & micant::abi::MICA_MITFLAG_STRICT_HANDLE_CHECK) ? 1u : 0u;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_IMAGE_LOAD:
                        outFlags = (mf & micant::abi::MICA_MITFLAG_IMAGE_LOAD_NO_REMOTE) ? 1u : 0u;
                        break;
                    case micant::abi::MICA_MITIGATION_POLICY_CFG:
                        outFlags = (mf & micant::abi::MICA_MITFLAG_CFG_ENABLED) ? 1u : 0u;
                        break;
                    default:
                        unlockSchedIrqRestore(f);
                        return false;
                }
                unlockSchedIrqRestore(f);
                return true;
            }
        }
        unlockSchedIrqRestore(f);
        return false;
    }

    uint32_t getProcessSessionId(uint32_t pid) noexcept {
        uint64_t f = lockSchedIrqSave();
        uint32_t sid = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].pid == pid) {
                sid = m_procs[i].sessionId;
                break;
            }
        }
        unlockSchedIrqRestore(f);
        return sid;
    }

    bool setProcessSessionId(uint32_t pid, uint32_t newSessionId) noexcept {
        if (newSessionId > 64u) return false;
        uint64_t f = lockSchedIrqSave();
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].pid == pid) {
                m_procs[i].sessionId = newSessionId;
                unlockSchedIrqRestore(f);
                return true;
            }
        }
        unlockSchedIrqRestore(f);
        return false;
    }

    // ========================================================================
    // Milestone 62: Cross-Process CR3 Virtual Memory, Thread Context,
    //               Suspend/Resume & Dbgk Debug Suspension Helpers
    // ========================================================================

    uint32_t findPidByTid(uint32_t tid) const noexcept {
        uint64_t f = lockSchedIrqSave();
        uint32_t outPid = 0u;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].state != Cr3ProcState::Terminated && m_procs[i].tid == tid) {
                outPid = m_procs[i].pid;
                break;
            }
        }
        unlockSchedIrqRestore(f);
        return outPid;
    }

    bool getProcessBasicDebugInfo(
        uint32_t targetPid,
        uint32_t& outTid,
        uint64_t& outImageBase,
        uint64_t& outEntryVa,
        char* outName,
        size_t nameCap
    ) const noexcept {
        outTid = 0u;
        outImageBase = 0ULL;
        outEntryVa = 0ULL;
        if (outName && nameCap > 0) outName[0] = '\0';
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        const auto& s = m_procs[idx];
        outTid       = s.tid;
        outImageBase = PROC_VA_IMAGE_BASE;
        outEntryVa   = s.entryPointVa;
        if (outName && nameCap > 0) {
            size_t i = 0;
            while (s.imageName[i] && i + 1 < nameCap) { outName[i] = s.imageName[i]; ++i; }
            outName[i] = '\0';
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    bool setProcessBeingDebugged(
        uint32_t targetPid,
        uint32_t dbgObjSlot,
        uint32_t dbgPid,
        bool attached
    ) noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated || m_procs[idx].cr3Phys == 0ULL) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& s = m_procs[idx];
        s.debugObjectSlot = attached ? dbgObjSlot : 0u;
        s.debuggerPid     = attached ? dbgPid : 0u;
        if (attached) {
            // Keep debugged process on BSP so hardware #BP/#DB suspend/resume is 100% deterministic
            s.apEligible = false;
        }
        uint64_t targetCr3 = s.cr3Phys;
        unlockSchedIrqRestore(f);

        // Write canonical Windows x64 PEB.BeingDebugged (+0x02) inside target CR3!
        uint64_t savedCr3 = readCr3();
        writeCr3(targetCr3);
        {
            micant::km::smap::SmapUserAccessGuard uac;
            *reinterpret_cast<uint8_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_BEING_DEBUGGED_OFFSET) =
                attached ? 1u : 0u;
        }
        writeCr3(savedCr3);
        return true;
    }

    bool isProcessDebugged(
        uint32_t targetPid,
        uint32_t* outDbgObjSlot = nullptr,
        uint32_t* outDbgPid = nullptr
    ) const noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        bool dbg = false;
        if (idx >= 0 && m_procs[idx].state != Cr3ProcState::Terminated && m_procs[idx].debuggerPid != 0u) {
            dbg = true;
            if (outDbgObjSlot) *outDbgObjSlot = m_procs[idx].debugObjectSlot;
            if (outDbgPid)     *outDbgPid     = m_procs[idx].debuggerPid;
        }
        unlockSchedIrqRestore(f);
        return dbg;
    }

    /**
     * @brief Authentic NT MmCopyVirtualMemory (Read): translates across targetPid's isolated CR3
     *        after validating every 4 KiB page is canonical Ring-3 PRESENT|USER!
     */
    bool readTargetVirtualMemory(
        uint32_t targetPid,
        uint64_t userVa,
        void* kernelDst,
        size_t len,
        size_t& outRead
    ) noexcept {
        outRead = 0;
        if (!kernelDst || len == 0 || len > (64u * 1024u)) return false;
        if (userVa < mm_baremetal::USER_SPACE_MIN || userVa > mm_baremetal::USER_SPACE_MAX) return false;
        if (len > (mm_baremetal::USER_SPACE_MAX - userVa + 1ULL)) return false;

        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated || m_procs[idx].cr3Phys == 0ULL) {
            unlockSchedIrqRestore(f);
            return false;
        }
        uint64_t targetCr3 = m_procs[idx].cr3Phys;
        unlockSchedIrqRestore(f);

        uint64_t firstPage = userVa & ~mm_baremetal::PAGE_MASK_4KB;
        uint64_t lastPage  = (userVa + len - 1ULL) & ~mm_baremetal::PAGE_MASK_4KB;
        constexpr uint64_t reqFlags = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_USER;
        for (uint64_t p = firstPage; p <= lastPage; p += mm_baremetal::PAGE_SIZE_4KB) {
            uint64_t pte = mm_baremetal::BareMetalPaging::getRawPte(targetCr3, p);
            if ((pte & reqFlags) != reqFlags || (pte & mm_baremetal::PTE_GUARD) != 0ULL) {
                return false;
            }
        }

        uint64_t savedCr3 = readCr3();
        writeCr3(targetCr3);
        {
            micant::km::smap::SmapUserAccessGuard uac;
            std::memcpy(kernelDst, reinterpret_cast<const void*>(userVa), len);
        }
        writeCr3(savedCr3);
        outRead = len;
        return true;
    }

    /**
     * @brief Authentic NT MmCopyVirtualMemory (Write): writes across targetPid's isolated CR3!
     *        Handles CoW splitting and preserves W^X when patching software breakpoints into R-X pages.
     */
    bool writeTargetVirtualMemory(
        uint32_t targetPid,
        uint64_t userVa,
        const void* kernelSrc,
        size_t len,
        size_t& outWritten,
        bool allowCodePatch = true
    ) noexcept {
        outWritten = 0;
        if (!kernelSrc || len == 0 || len > (64u * 1024u)) return false;
        if (userVa < mm_baremetal::USER_SPACE_MIN || userVa > mm_baremetal::USER_SPACE_MAX) return false;
        if (len > (mm_baremetal::USER_SPACE_MAX - userVa + 1ULL)) return false;

        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated || m_procs[idx].cr3Phys == 0ULL) {
            unlockSchedIrqRestore(f);
            return false;
        }
        uint64_t targetCr3 = m_procs[idx].cr3Phys;
        unlockSchedIrqRestore(f);

        uint64_t firstPage = userVa & ~mm_baremetal::PAGE_MASK_4KB;
        uint64_t lastPage  = (userVa + len - 1ULL) & ~mm_baremetal::PAGE_MASK_4KB;
        constexpr uint64_t reqFlags = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_USER;
        uint64_t savedPtes[17]{};
        size_t   pageCnt = 0;

        for (uint64_t p = firstPage; p <= lastPage; p += mm_baremetal::PAGE_SIZE_4KB) {
            uint64_t pte = mm_baremetal::BareMetalPaging::getRawPte(targetCr3, p);
            if ((pte & reqFlags) != reqFlags || (pte & mm_baremetal::PTE_GUARD) != 0ULL) {
                return false;
            }
            if ((pte & mm_baremetal::PTE_WRITABLE) == 0ULL && !allowCodePatch) {
                return false;
            }
            if (pageCnt < 17) savedPtes[pageCnt++] = pte;
        }

        // Temporarily elevate R-X pages for debugger patch if needed, preserving W^X immediately after!
        size_t pi = 0;
        for (uint64_t p = firstPage; p <= lastPage; p += mm_baremetal::PAGE_SIZE_4KB, ++pi) {
            uint64_t orig = (pi < 17) ? savedPtes[pi] : 0ULL;
            if ((orig & mm_baremetal::PTE_WRITABLE) == 0ULL) {
                uint64_t tempFlags = (orig & ~mm_baremetal::PTE_PHYS_MASK) | mm_baremetal::PTE_WRITABLE;
                mm_baremetal::BareMetalPaging::protectPageRange(targetCr3, p, mm_baremetal::PAGE_SIZE_4KB, tempFlags);
            }
        }

        uint64_t savedCr3 = readCr3();
        writeCr3(targetCr3);
        {
            micant::km::smap::SmapUserAccessGuard uac;
            std::memcpy(reinterpret_cast<void*>(userVa), kernelSrc, len);
        }
        writeCr3(savedCr3);

        // Restore exact original W^X PTE flags on any temporarily patched code pages
        pi = 0;
        for (uint64_t p = firstPage; p <= lastPage; p += mm_baremetal::PAGE_SIZE_4KB, ++pi) {
            uint64_t orig = (pi < 17) ? savedPtes[pi] : 0ULL;
            if ((orig & mm_baremetal::PTE_WRITABLE) == 0ULL) {
                uint64_t origFlags = (orig & ~mm_baremetal::PTE_PHYS_MASK);
                mm_baremetal::BareMetalPaging::protectPageRange(targetCr3, p, mm_baremetal::PAGE_SIZE_4KB, origFlags);
            }
        }

        outWritten = len;
        return true;
    }

    bool getTargetContext(uint32_t targetPid, micant::abi::MicaThreadContext64& outCtx) const noexcept {
        uint32_t reqFlags = outCtx.contextFlags ? outCtx.contextFlags : micant::abi::MICA_CTX64_ALL;
        std::memset(&outCtx, 0, sizeof(outCtx));
        outCtx.contextFlags = reqFlags;

        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        const auto& s = m_procs[idx];
        const auto& tf = s.trapFrame;
        outCtx.dr0 = s.dr0; outCtx.dr1 = s.dr1; outCtx.dr2 = s.dr2;
        outCtx.dr3 = s.dr3; outCtx.dr6 = s.dr6; outCtx.dr7 = s.dr7;
        outCtx.rax = tf.rax; outCtx.rbx = tf.rbx; outCtx.rcx = tf.rcx; outCtx.rdx = tf.rdx;
        outCtx.rsi = tf.rsi; outCtx.rdi = tf.rdi; outCtx.rbp = tf.rbp; outCtx.rsp = tf.rsp;
        outCtx.r8  = tf.r8;  outCtx.r9  = tf.r9;  outCtx.r10 = tf.r10; outCtx.r11 = tf.r11;
        outCtx.r12 = tf.r12; outCtx.r13 = tf.r13; outCtx.r14 = tf.r14; outCtx.r15 = tf.r15;
        outCtx.rip    = tf.rip;
        outCtx.rflags = tf.rflags;
        outCtx.segCs  = tf.cs;
        outCtx.segSs  = tf.ss;
        unlockSchedIrqRestore(f);
        return true;
    }

    bool setTargetContext(uint32_t targetPid, const micant::abi::MicaThreadContext64& inCtx) noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& s = m_procs[idx];
        auto& tf = s.trapFrame;
        uint32_t cf = inCtx.contextFlags ? inCtx.contextFlags : micant::abi::MICA_CTX64_ALL;
        if ((cf & micant::abi::MICA_CTX64_CONTROL) == micant::abi::MICA_CTX64_CONTROL) {
            if (inCtx.rip < mm_baremetal::USER_SPACE_MIN || inCtx.rip > mm_baremetal::USER_SPACE_MAX ||
                inCtx.rsp < mm_baremetal::USER_SPACE_MIN || inCtx.rsp > mm_baremetal::USER_SPACE_MAX) {
                unlockSchedIrqRestore(f);
                return false;
            }
            tf.rip = inCtx.rip;
            tf.rsp = inCtx.rsp;
            // Strictly sanitize RFLAGS: clear IOPL(12:13), AC(18), VM/VIF; enforce IF(9)=1; preserve TF(8) for hardware single-step!
            uint64_t safeFlags = (inCtx.rflags & 0x00000DD5ULL) | 0x00000202ULL;
            tf.rflags = safeFlags;
            tf.cs = micant::cpu::SELECTOR_UCODE64;
            tf.ss = micant::cpu::SELECTOR_UDATA64;
        }
        if ((cf & micant::abi::MICA_CTX64_INTEGER) == micant::abi::MICA_CTX64_INTEGER) {
            tf.rax = inCtx.rax; tf.rbx = inCtx.rbx; tf.rcx = inCtx.rcx; tf.rdx = inCtx.rdx;
            tf.rsi = inCtx.rsi; tf.rdi = inCtx.rdi; tf.rbp = inCtx.rbp;
            tf.r8  = inCtx.r8;  tf.r9  = inCtx.r9;  tf.r10 = inCtx.r10; tf.r11 = inCtx.r11;
            tf.r12 = inCtx.r12; tf.r13 = inCtx.r13; tf.r14 = inCtx.r14; tf.r15 = inCtx.r15;
        }
        if ((cf & micant::abi::MICA_CTX64_DEBUG_REGISTERS) == micant::abi::MICA_CTX64_DEBUG_REGISTERS) {
            // Restrict DR0..DR3 strictly to canonical Ring-3 user addresses
            s.dr0 = (inCtx.dr0 <= mm_baremetal::USER_SPACE_MAX) ? inCtx.dr0 : 0ULL;
            s.dr1 = (inCtx.dr1 <= mm_baremetal::USER_SPACE_MAX) ? inCtx.dr1 : 0ULL;
            s.dr2 = (inCtx.dr2 <= mm_baremetal::USER_SPACE_MAX) ? inCtx.dr2 : 0ULL;
            s.dr3 = (inCtx.dr3 <= mm_baremetal::USER_SPACE_MAX) ? inCtx.dr3 : 0ULL;
            s.dr6 = inCtx.dr6;
            s.dr7 = inCtx.dr7 & 0xFFFF03FFULL;
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    bool suspendProcessByPid(uint32_t targetPid, uint32_t& outPrevCount) noexcept {
        outPrevCount = 0u;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || static_cast<size_t>(idx) == m_currentIdx ||
            m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& s = m_procs[idx];
        outPrevCount = s.suspendCount;
        if (s.suspendCount < 127u) s.suspendCount++;
        if (s.state == Cr3ProcState::Ready) {
            s.state = Cr3ProcState::Waiting;
            s.waitKind = Cr3WaitKind::UserSuspended;
            recomputeReadySummaryLocked();
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    bool resumeProcessByPid(uint32_t targetPid, uint32_t& outPrevCount) noexcept {
        outPrevCount = 0u;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& s = m_procs[idx];
        outPrevCount = s.suspendCount;
        if (s.suspendCount > 0u) s.suspendCount--;
        if (s.suspendCount == 0u && s.state == Cr3ProcState::Waiting && s.waitKind == Cr3WaitKind::UserSuspended) {
            s.waitKind = Cr3WaitKind::None;
            markSlotReadyLocked(s);
            recomputeReadySummaryLocked();
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    /**
     * @brief Freeze the currently executing debuggee at hardware #BP/#DB and immediately switch BSP
     *        to the attached debugger (or next Ready process)!
     */
    bool suspendCurrentProcessForDebug(
        TrapFrame64* frame,
        uint8_t* fxBuf,
        uint32_t& outPausedPid,
        uint32_t& outNextPid,
        uint64_t (*nowMsFn)() = nullptr,
        void (*dispatchApsFn)() = nullptr
    ) noexcept {
        outPausedPid = outNextPid = 0u;
        if (!m_active || !frame) return false;

        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[m_currentIdx];
        outPausedPid = cur.pid;
        uint32_t dbgPid = cur.debuggerPid;

        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        } else {
            saveFxState(cur);
        }
        cur.state         = Cr3ProcState::Waiting;
        cur.waitKind      = Cr3WaitKind::DebugSuspended;
        cur.runningOnCore = INVALID_CORE_SLOT;
        cur.waitCount++;
        m_totalBlockingWaits++;

        size_t prefIdx = MAX_PROCS;
        if (dbgPid != 0u) {
            int dIdx = findSlotByPid(dbgPid);
            if (dIdx >= 0 && m_procs[dIdx].inUse && m_procs[dIdx].state != Cr3ProcState::Terminated) {
                if (m_procs[dIdx].state == Cr3ProcState::Waiting &&
                    (m_procs[dIdx].waitKind == Cr3WaitKind::IpcEvent ||
                     m_procs[dIdx].waitKind == Cr3WaitKind::DelayExecution)) {
                    m_procs[dIdx].waitKind = Cr3WaitKind::None;
                    markSlotReadyLocked(m_procs[dIdx]);
                    m_totalWaitWakeups++;
                }
                if (m_procs[dIdx].state == Cr3ProcState::Ready) {
                    prefIdx = static_cast<size_t>(dIdx);
                }
            }
        }
        recomputeReadySummaryLocked();
        unlockSchedIrqRestore(f);

        uint64_t nextCr3 = 0ULL;
        return switchBspToNextReadyOrIdleWait(
            frame, fxBuf, nowMsFn, dispatchApsFn, outNextPid, nextCr3, prefIdx
        );
    }

    bool resumeProcessFromDebug(uint32_t targetPid) noexcept {
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& s = m_procs[idx];
        if (s.state == Cr3ProcState::Waiting && s.waitKind == Cr3WaitKind::DebugSuspended) {
            if (s.suspendCount > 0u) {
                s.waitKind = Cr3WaitKind::UserSuspended;
            } else {
                s.waitKind = Cr3WaitKind::None;
                markSlotReadyLocked(s);
                recomputeReadySummaryLocked();
            }
        }
        unlockSchedIrqRestore(f);
        return true;
    }

    /**
     * @brief Snapshot a target process's thread metadata, context, loaded modules & live stack
     *        for authentic Windows MDMP Minidump generation.
     */
    template <typename ModOutT>
    bool snapshotProcessForMinidump(
        uint32_t targetPid,
        uint32_t& outTid,
        uint32_t& outSuspendCount,
        uint32_t& outPrioClass,
        uint32_t& outPrio,
        uint64_t& outTebVa,
        uint64_t& outStackVa,
        uint8_t* outStackBuf,
        uint32_t stackCap,
        uint32_t& outStackCopied,
        micant::abi::MicaThreadContext64& outCtx,
        ModOutT* outMods,
        uint32_t maxMods,
        uint32_t& outModCount
    ) noexcept {
        outStackCopied = 0u;
        outModCount = 0u;
        uint64_t f = lockSchedIrqSave();
        int idx = findSlotByPid(targetPid);
        if (idx < 0 || m_procs[idx].state == Cr3ProcState::Terminated) {
            unlockSchedIrqRestore(f);
            return false;
        }
        const auto& s = m_procs[idx];
        outTid          = s.tid;
        outSuspendCount = s.suspendCount;
        outPrioClass    = s.priorityClass;
        outPrio         = static_cast<uint32_t>(s.dynamicPriority);
        outTebVa        = s.tebVa;
        const uint64_t procStackLow  = s.stackGuardLimitVa ? s.stackGuardLimitVa : PROC_VA_STACK_GUARD_LIMIT;
        const uint64_t procStackHigh = s.stackTopVa        ? s.stackTopVa        : (PROC_VA_STACK_BASE + PROC_STACK_SIZE);
        outStackVa      = (s.trapFrame.rsp >= procStackLow && s.trapFrame.rsp < procStackHigh)
                          ? s.trapFrame.rsp : (procStackHigh - PROC_STACK_SIZE);
        std::memset(&outCtx, 0, sizeof(outCtx));
        outCtx.contextFlags = micant::abi::MICA_CTX64_ALL;
        outCtx.dr0 = s.dr0; outCtx.dr1 = s.dr1; outCtx.dr2 = s.dr2;
        outCtx.dr3 = s.dr3; outCtx.dr6 = s.dr6; outCtx.dr7 = s.dr7;
        outCtx.rax = s.trapFrame.rax; outCtx.rbx = s.trapFrame.rbx; outCtx.rcx = s.trapFrame.rcx; outCtx.rdx = s.trapFrame.rdx;
        outCtx.rsi = s.trapFrame.rsi; outCtx.rdi = s.trapFrame.rdi; outCtx.rbp = s.trapFrame.rbp; outCtx.rsp = s.trapFrame.rsp;
        outCtx.r8  = s.trapFrame.r8;  outCtx.r9  = s.trapFrame.r9;  outCtx.r10 = s.trapFrame.r10; outCtx.r11 = s.trapFrame.r11;
        outCtx.r12 = s.trapFrame.r12; outCtx.r13 = s.trapFrame.r13; outCtx.r14 = s.trapFrame.r14; outCtx.r15 = s.trapFrame.r15;
        outCtx.rip    = s.trapFrame.rip;
        outCtx.rflags = s.trapFrame.rflags;
        outCtx.segCs  = s.trapFrame.cs;
        outCtx.segSs  = s.trapFrame.ss;

        // Main EXE module (slot 0)
        if (outMods && outModCount < maxMods) {
            auto& m0 = outMods[outModCount++];
            m0.baseVa       = s.exeBaseVa;
            m0.sizeOfImage  = s.exeSizeOfImage ? s.exeSizeOfImage : static_cast<uint32_t>(PROC_IMAGE_SIZE);
            m0.entryPointVa = s.entryPointVa;
            m0.pdataRva     = s.exePdataRva;
            m0.pdataSize    = s.exePdataSize;
            size_t i = 0;
            while (s.imageName[i] && i + 1 < sizeof(m0.name)) { m0.name[i] = s.imageName[i]; ++i; }
            m0.name[i] = '\0';
        }
        // Loaded System32 DLLs
        for (size_t d = 0; d < s.peLoader.getModuleSlotCap() && outMods && outModCount < maxMods; ++d) {
            const auto* mod = s.peLoader.getModule(d);
            if (!mod || !mod->inUse) continue;
            auto& md = outMods[outModCount++];
            md.baseVa       = mod->baseVa;
            md.sizeOfImage  = mod->sizeOfImage;
            md.entryPointVa = mod->entryPointVa;
            md.pdataRva     = mod->exceptionDirRva;
            md.pdataSize    = mod->exceptionDirSize;
            size_t i = 0;
            while (mod->name[i] && i + 1 < sizeof(md.name)) { md.name[i] = mod->name[i]; ++i; }
            md.name[i] = '\0';
        }
        unlockSchedIrqRestore(f);

        // Safely read up to stackCap bytes from target process's live stack
        if (outStackBuf && stackCap > 0u) {
            uint64_t stackEnd = procStackHigh;
            if (outStackVa < stackEnd) {
                uint64_t avail = stackEnd - outStackVa;
                size_t want = (avail < stackCap) ? static_cast<size_t>(avail) : static_cast<size_t>(stackCap);
                size_t got = 0;
                if (readTargetVirtualMemory(targetPid, outStackVa, outStackBuf, want, got)) {
                    outStackCopied = static_cast<uint32_t>(got);
                }
            }
        }
        return true;
    }
};

} // namespace micant::km::ps_baremetal
