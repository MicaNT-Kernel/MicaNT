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
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/seh.hpp"
#include "micant/shared/abi/job_apc.hpp"
#include "micant/shared/abi/kprcb.hpp"
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/km/hal/cpu_sec_baremetal.hpp"
#include "micant/km/executive/srm_baremetal.hpp"
#include "micant/km/executive/pe_loader_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

namespace micant::km::ps_baremetal {

// ============================================================================
// 1. Canonical Per-Process Virtual Address Layout (Private PML4[1])
// ============================================================================

inline constexpr uint64_t PROC_VA_IMAGE_BASE = 0x00000080'00000000ULL;
inline constexpr size_t   PROC_IMAGE_SIZE    = 256 * 1024; // 256 KB (64 x 4KB pages)

inline constexpr uint64_t PROC_VA_DLL_BASE   = 0x00000080'00100000ULL;
inline constexpr size_t   PROC_DLL_SIZE      = 512 * 1024; // 512 KB (128 x 4KB pages)

inline constexpr uint64_t PROC_VA_STACK_GUARD_LIMIT = 0x00000080'001F0000ULL; // 64 KiB auto-grow reserve (0x1F0000 = overflow tripwire)
inline constexpr size_t   PROC_STACK_RESERVE_TOTAL  = 128 * 1024;             // 64 KiB reserved/guard + 64 KiB committed
inline constexpr uint64_t PROC_VA_STACK_BASE        = 0x00000080'00200000ULL;
inline constexpr size_t   PROC_STACK_SIZE           = 64 * 1024;  // 64 KB (16 x 4KB pages)
inline constexpr uint64_t PROC_VA_STACK_TOP         = PROC_VA_STACK_BASE + PROC_STACK_SIZE - 8; // RSP % 16 == 8

inline constexpr uint64_t PROC_VA_TEB_BASE   = 0x00000080'00300000ULL;
inline constexpr size_t   PROC_TEB_SIZE      = 16 * 1024;  // 16 KB (4 x 4KB pages)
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
    DelayExecution    = 4
};

struct Cr3ProcessSlot {
    bool         inUse{false};
    Cr3ProcState state{Cr3ProcState::Free};
    Cr3WaitKind  waitKind{Cr3WaitKind::None};
    uint32_t     pid{0};
    uint32_t     tid{0};
    uint32_t     parentPid{0};
    uint32_t     exitCode{NT_STILL_ACTIVE};
    uint32_t     waitTargetPid{0};
    uint32_t     waitObjCount{0};
    bool         waitAll{false};
    bool         waitAlertable{false};
    bool         apcPendingReturn{false};
    uint64_t     waitDeadlineMs{~0ULL};
    uint32_t     waitObjIndices[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
    int8_t       basePriority{micant::abi::MICA_NT_PRIORITY_NORMAL};
    int8_t       dynamicPriority{micant::abi::MICA_NT_PRIORITY_NORMAL};
    uint64_t     affinityMask{0xFULL};
    volatile uint32_t runningOnCore{INVALID_CORE_SLOT};
    uint32_t     lastCoreIdx{0};
    bool         apEligible{false};
    bool         requiresBspOnce{false};
    char         imageName[64]{};

    uint64_t     cr3Phys{0};
    uint64_t     entryPointVa{0};
    uint64_t     pebVa{PROC_VA_PEB};
    uint64_t     tebVa{PROC_VA_TEB};

    uint32_t     exeRelocs{0};
    uint32_t     exeImportsBound{0};
    uint32_t     exeSizeOfImage{0};
    uint32_t     exePdataRva{0};
    uint32_t     exePdataSize{0};
    uint32_t     dllCount{0};
    uint32_t     dllImportsBound{0};

    uint64_t     cpuTicks{0};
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
    mm_baremetal::BareMetalVadTable vadTable{};
    pe_baremetal::BareMetalPeLoader peLoader{};
};

// Scratch kernel buffer for raw EXE DMA reads during NtCreateUserProcess (512 KB)
alignas(4096) static uint8_t s_mpExeRawBuf[524288];

// ============================================================================
// 3. Bare-Metal Per-Process CR3 & Preemptive Scheduler Manager
// ============================================================================

class BareMetalCr3ProcessManager {
public:
    static constexpr size_t MAX_PROCS     = 16;
    static constexpr size_t MAX_SMP_CORES = 16;

private:
    Cr3ProcessSlot m_procs[MAX_PROCS]{};
    mutable volatile uint32_t m_schedLock{0};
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
    uint64_t       m_totalApCr3Switches{0};
    uint64_t       m_totalApPreemptions{0};
    uint64_t       m_totalSyscallMigrations{0};
    uint64_t       m_totalCrossCoreMigrations{0};

    struct ExitHistoryEntry { uint32_t pid{0}; uint32_t exitCode{0}; };
    static constexpr size_t MAX_EXIT_HISTORY = 32;
    ExitHistoryEntry m_exitHistory[MAX_EXIT_HISTORY]{};
    size_t           m_exitHistoryHead{0};

    uint64_t lockSchedIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_schedLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockSchedIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_schedLock, 0u, __ATOMIC_RELEASE);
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

    static inline void writeGsBase(uint64_t tebVa) noexcept {
        micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, tebVa);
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
        uint64_t exeEntryVa
    ) noexcept {
        auto* tbl = reinterpret_cast<micant::abi::MicaPebLdrTable*>(
            PROC_VA_PEB + micant::abi::MICA_PEB_LDR_TABLE_OFFSET
        );
        std::memset(tbl, 0, sizeof(*tbl));
        tbl->magic = micant::abi::MICA_PEB_LDR_MAGIC;
        uint32_t count = 0;

        // Slot 0: Primary PE32+ Executable Image
        if (exeBaseVa != 0 && exeSizeOfImage != 0 && count < micant::abi::MICA_PEB_LDR_MAX_MODULES) {
            auto& e = tbl->entries[count++];
            e.imageBase    = exeBaseVa;
            e.sizeOfImage  = exeSizeOfImage;
            e.pdataRva     = exePdataRva;
            e.pdataSize    = exePdataSize;
            e.flags        = 0x1u; // EXE
            e.entryPointVa = exeEntryVa;
            copyShortName(e.name, exeName, sizeof(e.name));
        }

        // Slots 1..N: All System32 DLLs loaded into this process's private CR3 arena
        const size_t dllCnt = loader.getLoadedModuleCount();
        for (size_t d = 0; d < dllCnt && count < micant::abi::MICA_PEB_LDR_MAX_MODULES; ++d) {
            const auto* mod = loader.getModule(d);
            if (!mod || !mod->inUse || mod->baseVa == 0) continue;
            auto& e = tbl->entries[count++];
            e.imageBase    = mod->baseVa;
            e.sizeOfImage  = mod->sizeOfImage;
            e.pdataRva     = mod->exceptionDirRva;
            e.pdataSize    = mod->exceptionDirSize;
            e.flags        = 0x2u; // DLL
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

    bool isSlotBspEligibleLocked(const Cr3ProcessSlot& sl) const noexcept {
        if (!sl.inUse || sl.state != Cr3ProcState::Ready || sl.runningOnCore != INVALID_CORE_SLOT) {
            return false;
        }
        if (sl.requiresBspOnce) return true;
        return !sl.apEligible || ((sl.affinityMask & 1ULL) != 0ULL);
    }

    int findNextReadySlotForBspLocked(size_t afterIdx) const noexcept {
        // Priority 0: AP-bounced syscalls requiring one-shot BSP service (zero starvation!)
        int bestBounce = -1;
        int8_t bestBouncePrio = -1;
        for (size_t step = 1; step <= MAX_PROCS; ++step) {
            size_t idx = (afterIdx + step) % MAX_PROCS;
            const auto& sl = m_procs[idx];
            if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                sl.runningOnCore == INVALID_CORE_SLOT && sl.requiresBspOnce) {
                if (sl.dynamicPriority > bestBouncePrio) {
                    bestBouncePrio = sl.dynamicPriority;
                    bestBounce = static_cast<int>(idx);
                }
            }
        }
        if (bestBounce >= 0) return bestBounce;

        // Authentic NT Priority-Ordered Ready Selection (Levels 1..31) with Round-Robin Tie-Breaking
        int bestIdx = -1;
        int8_t bestPrio = -1;
        for (size_t step = 1; step <= MAX_PROCS; ++step) {
            size_t idx = (afterIdx + step) % MAX_PROCS;
            const auto& sl = m_procs[idx];
            if (isSlotBspEligibleLocked(sl)) {
                int8_t p = sl.dynamicPriority;
                if (p > bestPrio) {
                    bestPrio = p;
                    bestIdx = static_cast<int>(idx);
                }
            }
        }
        return bestIdx;
    }

    int findNextReadySlotForApLocked(uint32_t apCoreIdx, size_t afterIdx) const noexcept {
        if (apCoreIdx == 0 || apCoreIdx >= MAX_SMP_CORES) return -1;
        const uint64_t coreBit = 1ULL << apCoreIdx;
        int bestIdx = -1;
        int8_t bestPrio = -1;
        for (size_t step = 1; step <= MAX_PROCS; ++step) {
            size_t idx = (afterIdx + step) % MAX_PROCS;
            const auto& sl = m_procs[idx];
            if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                sl.runningOnCore == INVALID_CORE_SLOT &&
                sl.apEligible && !sl.requiresBspOnce && sl.cr3Phys != 0 &&
                (sl.affinityMask & coreBit) != 0ULL) {
                int8_t p = sl.dynamicPriority;
                if (p > bestPrio) {
                    bestPrio = p;
                    bestIdx = static_cast<int>(idx);
                }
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
                (sl.requiresBspOnce || (sl.apEligible && (sl.affinityMask & ~1ULL) != 0ULL))) {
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
        m_schedLock = 0;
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
        m_exitHistoryHead = 0;
        for (size_t i = 0; i < MAX_EXIT_HISTORY; ++i) m_exitHistory[i] = ExitHistoryEntry{};
        for (size_t i = 0; i < MAX_PROCS; ++i) {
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
    [[nodiscard]] uint32_t findIdleEligibleApMask() const noexcept {
        uint64_t f = lockSchedIrqSave();
        uint32_t mask = 0;
        if (m_active) {
            for (size_t i = 0; i < MAX_PROCS; ++i) {
                const auto& sl = m_procs[i];
                if (sl.inUse && sl.state == Cr3ProcState::Ready &&
                    sl.runningOnCore == INVALID_CORE_SLOT &&
                    sl.apEligible && !sl.requiresBspOnce && sl.cr3Phys != 0) {
                    mask |= static_cast<uint32_t>(sl.affinityMask & ~1ULL);
                }
            }
        }
        unlockSchedIrqRestore(f);
        return mask;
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
        int nextIdx = findNextReadySlotForApLocked(apCoreIdx, m_apLastIdx[apCoreIdx]);
        if (nextIdx < 0) {
            unlockSchedIrqRestore(f);
            return false;
        }
        auto& sl = m_procs[nextIdx];
        sl.state = Cr3ProcState::Running;
        sl.runningOnCore = apCoreIdx;
        if (sl.lastCoreIdx != apCoreIdx) {
            m_totalCrossCoreMigrations++;
        }
        sl.lastCoreIdx = apCoreIdx;
        m_apLastIdx[apCoreIdx] = static_cast<size_t>(nextIdx);
        m_totalApCr3Dispatches++;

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

        if (isPreemptTick) {
            cur.cpuTicks++;
            if (cur.dynamicPriority > cur.basePriority) {
                cur.dynamicPriority = static_cast<int8_t>(cur.dynamicPriority - 1);
            }
        } else if (forceSwitch) {
            cur.yieldCount++;
        }

        const uint64_t coreBit = 1ULL << apCoreIdx;
        const bool curAllowed =
            !forceRelease && cur.apEligible && !cur.requiresBspOnce &&
            ((cur.affinityMask & coreBit) != 0ULL);

        int nextIdx = findNextReadySlotForApLocked(apCoreIdx, curSlotIdx);

        if (!curAllowed) {
            cur.trapFrame = *frame;
            if (fxBuf) {
                std::memcpy(cur.fxState, fxBuf, 512);
                cur.fxValid = true;
            }
            cur.state = Cr3ProcState::Ready;
            cur.runningOnCore = INVALID_CORE_SLOT;

            if (nextIdx >= 0 && static_cast<size_t>(nextIdx) != curSlotIdx) {
                auto& nxt = m_procs[nextIdx];
                nxt.state = Cr3ProcState::Running;
                nxt.runningOnCore = apCoreIdx;
                if (nxt.lastCoreIdx != apCoreIdx) {
                    m_totalCrossCoreMigrations++;
                }
                nxt.lastCoreIdx = apCoreIdx;
                m_apLastIdx[apCoreIdx] = static_cast<size_t>(nextIdx);
                if (isPreemptTick) {
                    nxt.preemptedInCount++;
                    m_totalApPreemptions++;
                }
                m_totalApCr3Switches++;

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

        // True hardware preemptive or voluntary CR3 switch directly on this physical AP core!
        cur.trapFrame = *frame;
        if (fxBuf) {
            std::memcpy(cur.fxState, fxBuf, 512);
            cur.fxValid = true;
        }
        cur.state = Cr3ProcState::Ready;
        cur.runningOnCore = INVALID_CORE_SLOT;

        auto& nxt = m_procs[nextIdx];
        nxt.state = Cr3ProcState::Running;
        nxt.runningOnCore = apCoreIdx;
        if (nxt.lastCoreIdx != apCoreIdx) {
            m_totalCrossCoreMigrations++;
        }
        nxt.lastCoreIdx = apCoreIdx;
        m_apLastIdx[apCoreIdx] = static_cast<size_t>(nextIdx);
        if (isPreemptTick) {
            nxt.preemptedInCount++;
            m_totalApPreemptions++;
        } else {
            m_totalVoluntaryYields++;
        }
        m_totalApCr3Switches++;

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
            cur.state = Cr3ProcState::Ready;
            cur.runningOnCore = INVALID_CORE_SLOT;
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
    int createProcessFromNtfs(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsExePath,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        if (!ntfs.isMounted() || !ntfsExePath || m_kernelCr3Phys == 0) return -1;
        size_t exeBytes = 0;
        if (!ntfs.readFile(ntfsExePath, s_mpExeRawBuf, sizeof(s_mpExeRawBuf), exeBytes) || exeBytes < 128) {
            return -1;
        }
        return createProcessFromPreloadedBuffer(ntfs, ntfsExePath, exeBytes, parentPid, cmdLineAscii);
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
            exeBytes > sizeof(s_mpExeRawBuf) || m_kernelCr3Phys == 0) {
            return -1;
        }
        if (peData != s_mpExeRawBuf) {
            std::memcpy(s_mpExeRawBuf, peData, exeBytes);
        }
        return createProcessFromPreloadedBuffer(ntfs, imagePath, exeBytes, parentPid, cmdLineAscii);
    }

    int createProcessFromPreloadedBuffer(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* ntfsExePath,
        size_t exeBytes,
        uint32_t parentPid = 4,
        const char* cmdLineAscii = nullptr
    ) noexcept {
        if (!ntfs.isMounted() || !ntfsExePath || exeBytes < 128 || m_kernelCr3Phys == 0) return -1;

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
                m_procs[freeSlot].cr3Phys = 0;
                micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(static_cast<size_t>(freeSlot));
                unlockSchedIrqRestore(fRec);
                if (oldCr3 != 0) {
                    m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(oldCr3);
                }
                m_totalSlotsRecycled++;
            }
        }
        if (freeSlot < 0) return -1;

        // 2. Allocate brand-new isolated hardware PML4 (CR3) cloning Ring 0 kernel + MMIO
        uint64_t procCr3 = mm_baremetal::BareMetalPaging::cloneKernelPml4(m_kernelCr3Phys);
        if (procCr3 == 0) return -1;

        // 3. Map private PFN-backed physical pages into canonical PML4[1] virtual layout
        const uint64_t rwxUser = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE | mm_baremetal::PTE_USER;
        if (!mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_IMAGE_BASE, PROC_IMAGE_SIZE, rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_DLL_BASE,   PROC_DLL_SIZE,   rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_STACK_BASE, PROC_STACK_SIZE, rwxUser) ||
            !mm_baremetal::BareMetalPaging::mapPrivateUserRange(procCr3, PROC_VA_TEB_BASE,   PROC_TEB_SIZE,   rwxUser)) {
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
        uint32_t dllCount = 0;
        uint32_t dllImports = 0;
        uint32_t pid = 0;
        uint32_t tid = 0;
        uint64_t autoExceptionDispatcherVa = 0;
        uint64_t autoApcDispatcherVa = 0;
        pe_baremetal::LoadedPeModule exeMod{};
        {
            micant::km::smap::SmapUserAccessGuard uac;

            slot.peLoader.initialize(reinterpret_cast<uint8_t*>(PROC_VA_DLL_BASE), PROC_DLL_SIZE);

            mapped = slot.peLoader.mapAndRelocateImage(
                s_mpExeRawBuf, exeBytes,
                reinterpret_cast<uint8_t*>(PROC_VA_IMAGE_BASE), PROC_IMAGE_SIZE,
                ntfsExePath, exeMod
            );
            importsOk = mapped && slot.peLoader.bindImportsFromNtfs(ntfs, exeMod);

            dllCount = static_cast<uint32_t>(slot.peLoader.getLoadedModuleCount());
            for (size_t d = 0; d < slot.peLoader.getLoadedModuleCount(); ++d) {
                const auto* mod = slot.peLoader.getModule(d);
                if (mod && mod->inUse) {
                    dllImports += mod->importsBound;
                    if (mod->importsUnresolved != 0) allDllsOk = false;
                }
            }

            if (mapped && importsOk && allDllsOk && exeMod.entryPointVa != 0) {
                // 5. Populate canonical Windows x64 TEB (+0x30 Self, +0x40 PID, +0x48 TID, +0x60 PEB)
                //    and ProcessParameters CommandLine at PEB+0x1000 (ASCII) & PEB+0x1400 (UTF-16LE)
                pid = m_nextPid++;
                tid = pid + 100;
                std::memset(reinterpret_cast<void*>(PROC_VA_TEB_BASE), 0, PROC_TEB_SIZE);
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x30) = PROC_VA_TEB;
                *reinterpret_cast<uint32_t*>(PROC_VA_TEB + 0x40) = pid;
                *reinterpret_cast<uint32_t*>(PROC_VA_TEB + 0x48) = tid;
                *reinterpret_cast<uint64_t*>(PROC_VA_TEB + 0x60) = PROC_VA_PEB;
                // Default canonical console stdio handles in PEB (+0x90/+0x98/+0xA0)
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDIN_OFFSET)  = 0x10ULL;
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDOUT_OFFSET) = 0x14ULL;
                *reinterpret_cast<uint64_t*>(PROC_VA_PEB + micant::abi::MICA_PEB_STDERR_OFFSET) = 0x18ULL;

                // Populate zero-syscall PEB Loaded-Module Table (+0x1800) for x64 .pdata SEH lookup!
                writePebLdrTable(
                    slot.peLoader, ntfsExePath, exeMod.baseVa, exeMod.sizeOfImage,
                    exeMod.exceptionDirRva, exeMod.exceptionDirSize, exeMod.entryPointVa
                );

                // Authentic NT auto-arming: resolve ntdll.dll!KiUserExceptionDispatcher &
                // ntdll.dll!KiUserApcDispatcher automatically so SEH and User-Mode APCs work out of the box!
                if (const auto* ntdllMod = slot.peLoader.findModule("ntdll.dll")) {
                    autoExceptionDispatcherVa =
                        pe_baremetal::BareMetalPeLoader::resolveExportByName(*ntdllMod, "KiUserExceptionDispatcher");
                    autoApcDispatcherVa =
                        pe_baremetal::BareMetalPeLoader::resolveExportByName(*ntdllMod, "KiUserApcDispatcher");
                }

                const char* effectiveCmd = (cmdLineAscii && cmdLineAscii[0]) ? cmdLineAscii : ntfsExePath;
                if (effectiveCmd) {
                    auto* cmdA = reinterpret_cast<char*>(PROC_VA_PEB + 0x1000ULL);
                    auto* cmdW = reinterpret_cast<uint16_t*>(PROC_VA_PEB + 0x1400ULL);
                    size_t ci = 0;
                    while (effectiveCmd[ci] && ci < 250) {
                        cmdA[ci] = effectiveCmd[ci];
                        cmdW[ci] = static_cast<uint16_t>(static_cast<unsigned char>(effectiveCmd[ci]));
                        ++ci;
                    }
                    cmdA[ci] = '\0';
                    cmdW[ci] = 0;
                }

                // 5b. Enforce Per-Section Hardware W^X PTEs on EXE, all loaded DLLs, Stack (NX), & TEB/PEB (NX)!
                applyPeSectionWxProtection(procCr3, exeMod);
                for (size_t d = 0; d < slot.peLoader.getLoadedModuleCount(); ++d) {
                    const auto* mod = slot.peLoader.getModule(d);
                    if (mod && mod->inUse) {
                        applyPeSectionWxProtection(procCr3, *mod);
                    }
                }
                const uint64_t rwNxUser = mm_baremetal::PTE_PRESENT | mm_baremetal::PTE_WRITABLE |
                                          mm_baremetal::PTE_USER | mm_baremetal::PTE_NO_EXECUTE;
                mm_baremetal::BareMetalPaging::protectPageRange(procCr3, PROC_VA_STACK_BASE, PROC_STACK_SIZE, rwNxUser);
                mm_baremetal::BareMetalPaging::protectPageRange(procCr3, PROC_VA_TEB_BASE,   PROC_TEB_SIZE,   rwNxUser);
                // Arm initial hardware Stack Guard Page immediately below initial 64 KiB stack (0x80'001FF000)
                const uint64_t stackGuardPte =
                    (mm_baremetal::BareMetalPaging::win32ProtectToUserPteFlags(
                        mm_baremetal::PAGE_READWRITE | mm_baremetal::PAGE_GUARD) & ~mm_baremetal::PTE_PRESENT)
                    | mm_baremetal::PTE_DEMAND_ZERO;
                mm_baremetal::BareMetalPaging::setRawLeafPte(
                    procCr3, PROC_VA_STACK_BASE - mm_baremetal::PAGE_SIZE_4KB, stackGuardPte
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
        slot.exitCode = NT_STILL_ACTIVE;
        slot.waitTargetPid = 0;
        copyShortName(slot.imageName, ntfsExePath, sizeof(slot.imageName));

        slot.cr3Phys = procCr3;
        slot.mitigationFlags = micant::abi::MICA_MITFLAG_DEP_PERMANENT;
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().bindProcessShadow(
            static_cast<size_t>(freeSlot), procCr3);
        slot.entryPointVa = exeMod.entryPointVa;
        slot.pebVa = PROC_VA_PEB;
        slot.tebVa = PROC_VA_TEB;
        slot.exeRelocs = exeMod.relocsApplied;
        slot.exeImportsBound = exeMod.importsBound;
        slot.exeSizeOfImage = exeMod.sizeOfImage;
        slot.exePdataRva = exeMod.exceptionDirRva;
        slot.exePdataSize = exeMod.exceptionDirSize;
        slot.userExceptionDispatcher = autoExceptionDispatcherVa;
        slot.userApcDispatcher = autoApcDispatcherVa;
        slot.dllCount = dllCount;
        slot.dllImportsBound = dllImports;

        slot.vadTable.initialize();
        slot.vadTable.registerRegion(PROC_VA_IMAGE_BASE, PROC_IMAGE_SIZE, mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_EXECUTE_READWRITE);
        slot.vadTable.registerRegion(PROC_VA_DLL_BASE,   PROC_DLL_SIZE,   mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_EXECUTE_READWRITE);
        slot.vadTable.registerRegion(PROC_VA_STACK_GUARD_LIMIT, PROC_STACK_RESERVE_TOTAL, mm_baremetal::MEM_COMMIT | mm_baremetal::MEM_RESERVE, mm_baremetal::PAGE_READWRITE, true);
        slot.vadTable.registerRegion(PROC_VA_TEB_BASE,   PROC_TEB_SIZE,   mm_baremetal::MEM_COMMIT, mm_baremetal::PAGE_READWRITE);
        slot.vadTable.setNextDynamicVa(PROC_VA_HEAP_BASE);

        // Hardware IRETQ frame: Ring 3 CS=0x33, SS=0x2B, RFLAGS=0x0202 (IF=1 for real LAPIC preemption!)
        slot.trapFrame.rip    = exeMod.entryPointVa;
        slot.trapFrame.cs     = micant::cpu::SELECTOR_UCODE64;
        slot.trapFrame.rflags = 0x00000202ULL; // IF=1!
        slot.trapFrame.rsp    = PROC_VA_STACK_TOP;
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
        slot.state           = Cr3ProcState::Ready;
        slot.inUse           = true;
        m_totalProcessesCreated++;
        unlockSchedIrqRestore(fPub);
        return freeSlot;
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
        const auto* mod = cur->peLoader.loadSystemDllFromNtfs(ntfs, dllName);
        if (mod) {
            applyPeSectionWxProtection(cur->cr3Phys, *mod);
            cur->dllCount = static_cast<uint32_t>(cur->peLoader.getLoadedModuleCount());
            writePebLdrTable(
                cur->peLoader, cur->imageName, PROC_VA_IMAGE_BASE, cur->exeSizeOfImage,
                cur->exePdataRva, cur->exePdataSize, cur->entryPointVa
            );
        }
        return mod;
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
        return true;
    }

    /**
     * @brief Wake all Waiting processes blocked on NPFS Pipe or ALPC Port IPC so they retry cleanly.
     */
    size_t wakeWaitersForIpc() noexcept {
        uint64_t f = lockSchedIrqSave();
        size_t woken = 0;
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            auto& slot = m_procs[i];
            if (slot.inUse && slot.state == Cr3ProcState::Waiting && slot.waitKind == Cr3WaitKind::IpcEvent) {
                slot.waitKind = Cr3WaitKind::None;
                slot.state = Cr3ProcState::Ready;
                slot.runningOnCore = INVALID_CORE_SLOT;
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
            int nextIdx = -1;
            if (preferredIdx < MAX_PROCS && isSlotBspEligibleLocked(m_procs[preferredIdx])) {
                nextIdx = static_cast<int>(preferredIdx);
            } else {
                nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
            }

            if (nextIdx >= 0) {
                auto& nxt = m_procs[nextIdx];
                m_currentIdx = static_cast<size_t>(nextIdx);
                nxt.state = Cr3ProcState::Running;
                nxt.runningOnCore = 0;
                if (nxt.lastCoreIdx != 0) {
                    m_totalCrossCoreMigrations++;
                }
                nxt.lastCoreIdx = 0;
                outSwitchedPid = nxt.pid;
                outNextCr3 = nxt.cr3Phys;

                *frame = nxt.trapFrame;
                if (fxBuf && nxt.fxValid) {
                    std::memcpy(fxBuf, nxt.fxState, 512);
                }
                uint64_t nextCr3 = nxt.cr3Phys;
                uint64_t nextTeb = nxt.tebVa;
                bool needDirectFx = (fxBuf == nullptr);
                mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                unlockSchedIrqRestore(f);

                if (needDirectFx) {
                    restoreFxState(m_procs[nextIdx]);
                }
                writeCr3(nextCr3);
                writeGsBase(nextTeb);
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
        cur.state = Cr3ProcState::Ready;
        cur.runningOnCore = INVALID_CORE_SLOT;
        unlockSchedIrqRestore(f);

        if (dispatchApsFn) {
            dispatchApsFn();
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
        bool apActive = hasAnyApProcessActiveOrReadyLocked();
        if ((nextIdx >= 0 && static_cast<size_t>(nextIdx) != m_currentIdx) || apActive) {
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
            writeGsBase(cur.tebVa);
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
        __atomic_store_n(&m_active, true, __ATOMIC_RELEASE);
        uint64_t cr3 = m_procs[idx].cr3Phys;
        uint64_t teb = m_procs[idx].tebVa;
        mm_baremetal::BareMetalVadTable::setActiveTable(&m_procs[idx].vadTable);
        unlockSchedIrqRestore(f);
        writeCr3(cr3);
        writeGsBase(teb);
        return true;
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
                if (disp.trySatisfyWait(slot.pid, slot.waitObjIndices, slot.waitObjCount, slot.waitAll, status, slot.tid)) {
                    disp.unpinWaitObjects(slot.waitObjIndices, slot.waitObjCount);
                    slot.trapFrame.rax  = status;
                    slot.waitKind       = Cr3WaitKind::None;
                    slot.waitObjCount   = 0;
                    slot.waitAll        = false;
                    slot.waitAlertable  = false;
                    slot.waitDeadlineMs = ~0ULL;
                    // Authentic NT Wait-Completion Priority Boost (+1, capped at basePriority + 2 & <= 15)
                    int8_t maxBoost = static_cast<int8_t>(slot.basePriority + 2);
                    if (maxBoost > 15) maxBoost = 15;
                    if (slot.dynamicPriority < maxBoost) {
                        slot.dynamicPriority = static_cast<int8_t>(slot.dynamicPriority + 1);
                        m_totalPriorityBoosts++;
                    }
                    slot.state          = Cr3ProcState::Ready;
                    slot.runningOnCore  = INVALID_CORE_SLOT;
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
                    slot.state          = Cr3ProcState::Ready;
                    slot.runningOnCore  = INVALID_CORE_SLOT;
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
                slot.state          = Cr3ProcState::Ready;
                slot.runningOnCore  = INVALID_CORE_SLOT;
                disp.noteTimeout();
                m_totalWaitWakeups++;
                woken++;
            } else if (slot.waitKind == Cr3WaitKind::IpcEvent &&
                       slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                slot.waitKind       = Cr3WaitKind::None;
                slot.waitAlertable  = false;
                slot.waitDeadlineMs = ~0ULL;
                slot.state          = Cr3ProcState::Ready;
                slot.runningOnCore  = INVALID_CORE_SLOT;
                m_totalWaitWakeups++;
                woken++;
            } else if (slot.waitKind == Cr3WaitKind::DelayExecution &&
                       slot.waitDeadlineMs != ~0ULL && nowMs >= slot.waitDeadlineMs) {
                slot.trapFrame.rax  = micant::abi::MICA_STATUS_SUCCESS;
                slot.waitKind       = Cr3WaitKind::None;
                slot.waitAlertable  = false;
                slot.waitDeadlineMs = ~0ULL;
                slot.state          = Cr3ProcState::Ready;
                slot.runningOnCore  = INVALID_CORE_SLOT;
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
                }
                slot.trapFrame.rax    = micant::abi::MICA_STATUS_USER_APC;
                slot.waitKind         = Cr3WaitKind::None;
                slot.waitObjCount     = 0;
                slot.waitAll          = false;
                slot.waitAlertable    = false;
                slot.waitTargetPid    = 0;
                slot.waitDeadlineMs   = ~0ULL;
                slot.apcPendingReturn = true;
                slot.state            = Cr3ProcState::Ready;
                slot.runningOnCore    = INVALID_CORE_SLOT;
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

        // Always inspect for an AP-bounced syscall needing immediate one-shot BSP service!
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
        bool urgentBounce = (nextIdx >= 0 && m_procs[nextIdx].requiresBspOnce);

        if (!quantumExpired && !urgentBounce) {
            unlockSchedIrqRestore(f);
            return false;
        }

        // Authentic NT Quantum-Expiry Priority Decay: decay boosted dynamicPriority back toward basePriority
        if (quantumExpired && cur.dynamicPriority > cur.basePriority) {
            cur.dynamicPriority = static_cast<int8_t>(cur.dynamicPriority - 1);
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
        cur.state = Cr3ProcState::Ready;
        cur.runningOnCore = INVALID_CORE_SLOT;

        // Restore next process TrapFrame64, FXSAVE XMM state, VAD table, CR3 page tables & TEB GS_BASE
        m_currentIdx = static_cast<size_t>(nextIdx);
        nxt.state = Cr3ProcState::Running;
        nxt.runningOnCore = 0;
        if (nxt.lastCoreIdx != 0) {
            m_totalCrossCoreMigrations++;
        }
        nxt.lastCoreIdx = 0;
        nxt.preemptedInCount++;
        m_totalPreemptiveSwitches++;

        *frame = nxt.trapFrame;
        if (fxBuf && nxt.fxValid) {
            std::memcpy(fxBuf, nxt.fxState, 512);
        }
        uint64_t nextCr3 = nxt.cr3Phys;
        uint64_t nextTeb = nxt.tebVa;
        mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
        unlockSchedIrqRestore(f);

        writeCr3(nextCr3);
        writeGsBase(nextTeb);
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
        void (*dispatchApsFn)() = nullptr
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
        cur.waitDeadlineMs = ~0ULL;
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
        unlockSchedIrqRestore(f);
        writeCr3(cr3);
        writeGsBase(teb);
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
            mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
            unlockSchedIrqRestore(f);

            if (needDirectFx) restoreFxState(m_procs[nextIdx]);
            writeCr3(nextCr3);
            writeGsBase(nextTeb);
            return true;
        }
        bool apActive = hasAnyApProcessActiveOrReadyLocked();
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
                    mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                    unlockSchedIrqRestore(f);

                    if (needDirectFx) restoreFxState(m_procs[wokenIdx]);
                    writeCr3(nextCr3);
                    writeGsBase(nextTeb);
                    return true;
                }
                bool apStillActive = hasAnyApProcessActiveOrReadyLocked();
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
            mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
            unlockSchedIrqRestore(f);

            if (needDirectFx) restoreFxState(m_procs[nextIdx]);
            writeCr3(nextCr3);
            writeGsBase(nextTeb);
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
                    mm_baremetal::BareMetalVadTable::setActiveTable(&nxt.vadTable);
                    unlockSchedIrqRestore(f);

                    if (needDirectFx) restoreFxState(m_procs[wokenIdx]);
                    writeCr3(nextCr3);
                    writeGsBase(nextTeb);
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
     */
    bool onYieldSyscall(TrapFrame64* frame, uint32_t& outOldPid, uint32_t& outNewPid, uint8_t* fxBuf = nullptr) noexcept {
        outOldPid = outNewPid = 0;
        if (!isActive() || !frame) return false;
        frame->rax = 0;

        uint64_t f = lockSchedIrqSave();
        auto& cur = m_procs[m_currentIdx];
        cur.yieldCount++;
        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
        if (nextIdx < 0 || static_cast<size_t>(nextIdx) == m_currentIdx) {
            unlockSchedIrqRestore(f);
            return false;
        }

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
        cur.state = Cr3ProcState::Ready;
        cur.runningOnCore = INVALID_CORE_SLOT;

        m_currentIdx = static_cast<size_t>(nextIdx);
        nxt.state = Cr3ProcState::Running;
        nxt.runningOnCore = 0;
        nxt.lastCoreIdx = 0;
        m_totalVoluntaryYields++;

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
        target.cr3Phys = 0;
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(
            static_cast<size_t>(&target - m_procs));

        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse && m_procs[i].state == Cr3ProcState::Waiting &&
                m_procs[i].waitKind == Cr3WaitKind::ProcessExit &&
                m_procs[i].waitTargetPid == target.pid) {
                m_procs[i].state = Cr3ProcState::Ready;
                m_procs[i].runningOnCore = INVALID_CORE_SLOT;
                m_procs[i].waitKind = Cr3WaitKind::None;
                m_procs[i].waitTargetPid = 0;
                m_procs[i].waitDeadlineMs = ~0ULL;
                m_totalWaitWakeups++;
            }
        }
        unlockSchedIrqRestore(f);

        if (dyingCr3 != 0) {
            m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(dyingCr3);
        }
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
        outExitedPid = cur.pid;
        cur.exitCode = exitCode;
        cur.state = Cr3ProcState::Terminated;
        cur.runningOnCore = INVALID_CORE_SLOT;
        cur.requiresBspOnce = false;
        m_totalProcessesExited++;

        // Record exit code in ring history so GetExitCodeProcess works even after slot recycling
        m_exitHistory[m_exitHistoryHead % MAX_EXIT_HISTORY] = ExitHistoryEntry{cur.pid, exitCode};
        m_exitHistoryHead++;

        uint64_t dyingCr3 = cur.cr3Phys;
        cur.cr3Phys = 0;
        micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().unbindProcessShadow(m_currentIdx);

        // Wake any parent process blocked in NtWaitForSingleObject(cur.pid)
        for (size_t i = 0; i < MAX_PROCS; ++i) {
            if (m_procs[i].inUse &&
                m_procs[i].state == Cr3ProcState::Waiting &&
                m_procs[i].waitKind == Cr3WaitKind::ProcessExit &&
                m_procs[i].waitTargetPid == cur.pid) {
                m_procs[i].state = Cr3ProcState::Ready;
                m_procs[i].runningOnCore = INVALID_CORE_SLOT;
                m_procs[i].waitKind = Cr3WaitKind::None;
                m_procs[i].waitTargetPid = 0;
                m_procs[i].waitDeadlineMs = ~0ULL;
                outWokenPid = m_procs[i].pid;
                m_totalWaitWakeups++;
            }
        }

        int nextIdx = findNextReadySlotForBspLocked(m_currentIdx);
        if (nextIdx >= 0) {
            auto& nxt = m_procs[nextIdx];
            m_currentIdx = static_cast<size_t>(nextIdx);
            nxt.state = Cr3ProcState::Running;
            nxt.runningOnCore = 0;
            nxt.lastCoreIdx = 0;
            outNextPid = nxt.pid;
            outNextCr3 = nxt.cr3Phys;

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
            // Safe to reclaim dyingCr3 AFTER hardware CR3 has switched to nxt.cr3Phys!
            if (dyingCr3 != 0) {
                m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(dyingCr3);
            }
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
        if (dyingCr3 != 0) {
            m_totalPagesReclaimed += mm_baremetal::BareMetalPaging::destroyProcessPml4(dyingCr3);
        }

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
};

} // namespace micant::km::ps_baremetal
