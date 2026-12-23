// ============================================================================
// MicaNT: Sovereign Freestanding Hardware KVA Shadow / KPTI, Speculative
//         Execution Mitigations & CPU Security Enforcement Engine
// (include/micant/km/hal/cpu_sec_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 CPU security module compiled
//   directly into ntoskrnl.exe:
//     1. True Hardware KVA Shadow / KPTI (Meltdown CVE-2017-5754 Mitigation):
//        - Dual-PML4 per process (`kernelCr3Phys` <-> `userCr3Phys`) using
//          zero dynamic PFNs (static page-table hierarchy -> invariant FreePFN)
//        - Shadow `userCr3Phys` completely unmaps (P=0):
//            * All low physical RAM in PML4[0] except KUSER_SHARED_DATA @ 0x7FFE0000
//            * Entire 256 MiB Dynamic PFN Pool (0xFFFFF800'08000000..0x18000000)
//            * Dedicated 4 KiB KPTI Secret Canary Page (s_kptiSecretPage)
//            * PML4[500] Kernel MMIO (NVMe, AHCI, HPET, I/O APIC, PCIe ECAM)
//            * PML4[501] Ring-0 .sys Kernel Drivers
//            * PML4[502] UEFI Runtime Firmware
//            * PML4[510] HAL High-Half Alias
//        - Lock-free CR3 switch across BSP & AP Cores 1..3 on SYSCALL, IRQs,
//          and all 18 Hardware Exceptions, with optional CR4.PCIDE (PCID 1/2)
//     2. Speculative Execution & Microarchitectural Side-Channel Defenses:
//        - 32-deep Return Stack Buffer (RSB) stuffing on Ring-3 -> Ring-0 entry
//        - Hardware VERW MDS/TAA/RFDS scrub on Ring-0 -> Ring-3 return (MD_CLEAR)
//        - Hardware IBPB on cross-PID context switch (when IBRS/IBPB supported)
//     3. Security Violation Counters:
//        - CVE-2012-0217 / IOPL / CS forgery blocks in NtContinue
//        - Windows NT ACG (ProcessDynamicCodePolicy) RWX allocation/protect blocks
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <atomic>
#include "micant/shared/abi/cpu_sec.hpp"
#include "micant/shared/abi/boot_hal_sec.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::cpu_sec_baremetal {

inline constexpr size_t KPTI_MAX_PROCESS_SLOTS = 64;

// Dedicated 4 KiB Ring-0 secret page: Present (P=1, RW-NX) in kernelCr3,
// UNMAPPED (P=0 NOT PRESENT) in EVERY Ring-3 KPTI userCr3!
alignas(4096) inline uint8_t s_kptiSecretPage[4096]{};

// Static zero-PFN KPTI shadow page-table hierarchy (consumes 0 dynamic PFNs!)
alignas(4096) inline uint64_t s_kptiUserPdpt0[512]{};
alignas(4096) inline uint64_t s_kptiUserPd0[512]{};
alignas(4096) inline uint64_t s_kptiUserPt0[512]{};

alignas(4096) inline uint64_t s_kptiShadowPdpt496[512]{};
alignas(4096) inline uint64_t s_kptiShadowPd496[8][512]{};
alignas(4096) inline uint64_t s_kptiSecretShadowPt[512]{};

// Per-process shadow User PML4s (one 4 KiB page per process slot, 0 dynamic PFNs!)
alignas(4096) inline uint64_t s_kptiUserPml4[KPTI_MAX_PROCESS_SLOTS][512]{};

class BareMetalCpuSecurityEngine {
public:
    struct KptiCr3Binding {
        volatile uint64_t kernelCr3Phys{0};
        volatile uint64_t userCr3Phys{0};
    };

private:
    bool     m_kptiActive{false};
    bool     m_pcideActive{false};
    bool     m_hasMdClear{false};
    bool     m_hasIbpb{false};
    uint64_t m_shadowPml4Entry0{0};
    uint64_t m_shadowPml4Entry496{0};
    uint64_t m_kusdPte{0};
    uint64_t m_secretCanary{0x4D49434153454336ULL}; // 'MICASEC6' ^ hardware entropy

    KptiCr3Binding m_bindings[KPTI_MAX_PROCESS_SLOTS]{};

    std::atomic<uint64_t> m_kptiEntriesTotal{0};
    std::atomic<uint64_t> m_kptiExitsTotal{0};
    std::atomic<uint64_t> m_rsbStuffsTotal{0};
    std::atomic<uint64_t> m_verwScrubsTotal{0};
    std::atomic<uint64_t> m_ibpbBarriersTotal{0};
    std::atomic<uint32_t> m_maliciousContextBlocked{0};
    std::atomic<uint32_t> m_acgViolationsBlocked{0};

    // Milestone 52: Control Flow Guard (CFG) Indirect-Call Guard Bitmaps (Ring-3 + Ring-0 .sys)
    static constexpr size_t MAX_CFG_PROCESS_SLOTS = 16u;
    static constexpr size_t MAX_R0_CFG_TARGETS    = 64u;
    struct ProcessCfgSlot {
        uint32_t pid{0};
        bool     enabled{false};
        uint64_t regionBase{0};
        uint64_t regionSize{0};
        uint64_t bitmap[16]{}; // 1,024 bits x 16-byte CFG granule = 16 KiB guarded code window
        uint32_t validTargetCount{0};
    };
    ProcessCfgSlot        m_cfgSlots[MAX_CFG_PROCESS_SLOTS]{};
    uint64_t              m_r0CfgTargets[MAX_R0_CFG_TARGETS]{};
    volatile uint32_t     m_cfgLock{0};
    std::atomic<uint64_t> m_cfgChecksPassed{0};
    std::atomic<uint64_t> m_cfgViolationsBlocked{0};

    uint64_t lockCfgIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        auto* lk = const_cast<volatile uint32_t*>(&m_cfgLock);
        while (__atomic_exchange_n(lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockCfgIrqRestore(uint64_t flags) const noexcept {
        auto* lk = const_cast<volatile uint32_t*>(&m_cfgLock);
        __atomic_store_n(lk, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline uint64_t vaToPhys(uint64_t cr3Phys, const void* ptr) noexcept {
        uint64_t va = reinterpret_cast<uint64_t>(ptr);
        uint64_t p = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(cr3Phys, va);
        if (p != 0) return p;
        if ((va & 0xFFFFFF8000000000ULL) == 0xFFFFF80000000000ULL) {
            return va & 0x0000007FFFFFFFFFULL;
        }
        return va;
    }

    static inline uint64_t readCr3Raw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        return cr3;
#else
        return 0;
#endif
    }

    static inline void writeCr3Raw(uint64_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(val) : "memory");
#else
        (void)val;
#endif
    }

public:
    static BareMetalCpuSecurityEngine& get() noexcept {
        static BareMetalCpuSecurityEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Build the static zero-PFN KVA Shadow / KPTI hierarchy after W^X & KUSER_SHARED_DATA are armed.
     */
    bool initializeKptiShadow(
        uint64_t bootCr3Phys,
        uint64_t kernelImageBase,
        uint32_t kernelImageSize,
        uint64_t bootStackGuardVa,
        uint32_t baseCpuCaps,
        uint32_t extCpuCaps,
        bool     pcideEnabled
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        m_kptiActive  = false;
        m_pcideActive = pcideEnabled;
        m_hasMdClear  = (extCpuCaps & micant::abi::MICA_EXTCAP_MD_CLEAR) != 0u;
        m_hasIbpb     = (baseCpuCaps & micant::abi::MICA_CPUCAP_IBRS_IBPB) != 0u;

        if (bootCr3Phys == 0 || kernelImageBase == 0 || kernelImageSize == 0) return false;
        bootCr3Phys &= PTE_PHYS_MASK;

        // Seed the dedicated 4 KiB Ring-0 KPTI secret page with a live hardware canary
        uint64_t hwMix = 0;
        (void)micant::cpu::tryHardwareRand64(hwMix);
        m_secretCanary = 0x4D49434153454336ULL ^ (hwMix & 0x0000FFFF0000FFFFULL);
        std::memset(s_kptiSecretPage, 0xA5, sizeof(s_kptiSecretPage));
        std::memcpy(s_kptiSecretPage, &m_secretCanary, sizeof(m_secretCanary));

        // 1. Build Shadow PML4[0]: maps ONLY 0x00000000'7FFE0000 (KUSER_SHARED_DATA, U=1, W=0, NX=1).
        //    Every other byte of 0..512 GiB low physical RAM is P=0 NOT PRESENT!
        constexpr uint64_t kusdVa = micant::abi::MICA_KUSER_SHARED_DATA_VA;
        uint64_t kusdPte = BareMetalPaging::getRawPte(bootCr3Phys, kusdVa);
        if ((kusdPte & PTE_PRESENT) == 0) return false;
        m_kusdPte = kusdPte;

        std::memset(s_kptiUserPdpt0, 0, sizeof(s_kptiUserPdpt0));
        std::memset(s_kptiUserPd0, 0, sizeof(s_kptiUserPd0));
        std::memset(s_kptiUserPt0, 0, sizeof(s_kptiUserPt0));

        constexpr uint64_t kPdptIdx = (kusdVa >> 30) & 0x1FFULL; // 1
        constexpr uint64_t kPdIdx   = (kusdVa >> 21) & 0x1FFULL; // 511
        constexpr uint64_t kPtIdx   = (kusdVa >> 12) & 0x1FFULL; // 480
        s_kptiUserPt0[kPtIdx]    = kusdPte;
        s_kptiUserPd0[kPdIdx]    = (vaToPhys(bootCr3Phys, s_kptiUserPt0) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        s_kptiUserPdpt0[kPdptIdx]= (vaToPhys(bootCr3Phys, s_kptiUserPd0) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        m_shadowPml4Entry0       = (vaToPhys(bootCr3Phys, s_kptiUserPdpt0) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;

        // 2. Build Shadow PML4[496]: maps ONLY ntoskrnl.exe image + boot stack (needed by CPU
        //    during Ring-3 -> Ring-0 IDT/SYSCALL entry before CR3 switches to kernelCr3),
        //    while leaving the 256 MiB PFN RAM Pool (0xFFFFF800'08000000..0x18000000),
        //    all other physical RAM, AND s_kptiSecretPage strictly P=0 NOT PRESENT!
        auto* bootPml4 = reinterpret_cast<const uint64_t*>(bootCr3Phys);
        if ((bootPml4[496] & PTE_PRESENT) == 0) return false;
        auto* bootPdpt496 = reinterpret_cast<const uint64_t*>(bootPml4[496] & PTE_PHYS_MASK);

        std::memset(s_kptiShadowPdpt496, 0, sizeof(s_kptiShadowPdpt496));
        std::memset(s_kptiShadowPd496, 0, sizeof(s_kptiShadowPd496));
        std::memset(s_kptiSecretShadowPt, 0, sizeof(s_kptiSecretShadowPt));

        auto mapRangeIntoShadow496 = [&](uint64_t vaStart, uint64_t byteSpan) noexcept {
            if (vaStart == 0 || byteSpan == 0) return;
            uint64_t vaEnd = vaStart + byteSpan;
            uint64_t cur = vaStart & ~0x1FFFFFULL; // 2 MiB aligned
            while (cur < vaEnd) {
                uint64_t pdptIdx = (cur >> 30) & 0x1FFULL;
                uint64_t pdIdx   = (cur >> 21) & 0x1FFULL;
                if (pdptIdx < 8 && (bootPdpt496[pdptIdx] & PTE_PRESENT) && !(bootPdpt496[pdptIdx] & PTE_LARGE_PAGE)) {
                    auto* bootPd = reinterpret_cast<const uint64_t*>(bootPdpt496[pdptIdx] & PTE_PHYS_MASK);
                    if (bootPd[pdIdx] & PTE_PRESENT) {
                        s_kptiShadowPd496[pdptIdx][pdIdx] = bootPd[pdIdx];
                        s_kptiShadowPdpt496[pdptIdx] =
                            (vaToPhys(bootCr3Phys, s_kptiShadowPd496[pdptIdx]) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
                    }
                }
                cur += 0x200000ULL;
            }
        };

        mapRangeIntoShadow496(kernelImageBase, static_cast<uint64_t>(kernelImageSize));
        if (bootStackGuardVa != 0) {
            mapRangeIntoShadow496(bootStackGuardVa, 262144ULL);
        }

        // Explicitly UNMAP s_kptiSecretPage (P=0) inside shadow PML4[496]!
        uint64_t secretVa   = reinterpret_cast<uint64_t>(s_kptiSecretPage);
        uint64_t secPdptIdx = (secretVa >> 30) & 0x1FFULL;
        uint64_t secPdIdx   = (secretVa >> 21) & 0x1FFULL;
        uint64_t secPtIdx   = (secretVa >> 12) & 0x1FFULL;
        if (secPdptIdx < 8) {
            uint64_t pdEntry = s_kptiShadowPd496[secPdptIdx][secPdIdx];
            if ((pdEntry & PTE_PRESENT) && !(pdEntry & PTE_LARGE_PAGE)) {
                const auto* origPt = reinterpret_cast<const uint64_t*>(pdEntry & PTE_PHYS_MASK);
                std::memcpy(s_kptiSecretShadowPt, origPt, 4096);
                s_kptiSecretShadowPt[secPtIdx] = 0ULL; // Strictly P=0 NOT PRESENT in Ring-3 userCr3!
                s_kptiShadowPd496[secPdptIdx][secPdIdx] =
                    (vaToPhys(bootCr3Phys, s_kptiSecretShadowPt) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
            }
        }

        m_shadowPml4Entry496 = (vaToPhys(bootCr3Phys, s_kptiShadowPdpt496) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;

        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            std::memset(s_kptiUserPml4[i], 0, 4096);
            __atomic_store_n(&m_bindings[i].kernelCr3Phys, 0ULL, __ATOMIC_RELEASE);
            __atomic_store_n(&m_bindings[i].userCr3Phys,   0ULL, __ATOMIC_RELEASE);
        }

        m_kptiActive = true;
        return true;
    }

    /**
     * @brief Bind a process slot's private kernelCr3Phys to its zero-PFN shadow userCr3Phys.
     *        When wow64Pdpt0Phys != 0, binds that process's private <4 GiB WoW64 PDPT0
     *        into uPml4[0] (keeping kernelCr3's identity PML4[0] 100% untouched!).
     */
    void bindProcessShadow(size_t slotIdx, uint64_t kernelCr3Phys, uint64_t wow64Pdpt0Phys = 0ULL) noexcept {
        if (!m_kptiActive || slotIdx >= KPTI_MAX_PROCESS_SLOTS || kernelCr3Phys == 0) return;
        kernelCr3Phys &= micant::km::mm_baremetal::PTE_PHYS_MASK;

        const auto* kPml4 = reinterpret_cast<const uint64_t*>(kernelCr3Phys);
        auto* uPml4 = s_kptiUserPml4[slotIdx];
        std::memset(uPml4, 0, 4096);
        uPml4[0]   = (wow64Pdpt0Phys != 0ULL)
                     ? ((wow64Pdpt0Phys & micant::km::mm_baremetal::PTE_PHYS_MASK) |
                        micant::km::mm_baremetal::PTE_PRESENT |
                        micant::km::mm_baremetal::PTE_WRITABLE |
                        micant::km::mm_baremetal::PTE_USER)
                     : m_shadowPml4Entry0; // Native x64: ONLY KUSER_SHARED_DATA @ 0x7FFE0000!
        uPml4[1]   = kPml4[1];             // Process private Ring-3 space (0x00000080'...)
        uPml4[496] = m_shadowPml4Entry496; // Minimal Ring-0 entry trampoline ONLY (PFN pool & secret page P=0!)
        // PML4[500] MMIO, PML4[501] .sys, PML4[502] UEFI RT, PML4[510] HAL all strictly 0 (P=0 NOT PRESENT)!

        uint64_t userCr3Phys = vaToPhys(kernelCr3Phys, uPml4) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        __atomic_store_n(&m_bindings[slotIdx].userCr3Phys,   userCr3Phys,   __ATOMIC_RELEASE);
        __atomic_store_n(&m_bindings[slotIdx].kernelCr3Phys, kernelCr3Phys, __ATOMIC_RELEASE);
    }

    uint64_t getKusdPte() const noexcept { return m_kusdPte; }
    uint64_t getKusdPhys() const noexcept { return m_kusdPte & micant::km::mm_baremetal::PTE_PHYS_MASK; }

    /**
     * @brief Unbind a terminated process slot's shadow User PML4 cleanly.
     */
    void unbindProcessShadow(size_t slotIdx) noexcept {
        if (slotIdx >= KPTI_MAX_PROCESS_SLOTS) return;
        __atomic_store_n(&m_bindings[slotIdx].kernelCr3Phys, 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&m_bindings[slotIdx].userCr3Phys,   0ULL, __ATOMIC_RELEASE);
        s_kptiUserPml4[slotIdx][0] = m_shadowPml4Entry0;
        s_kptiUserPml4[slotIdx][1] = 0ULL;
    }

    /**
     * @brief Look up the shadow userCr3 (with PCID=2 if PCIDE active) for a process's kernelCr3Phys,
     *        syncing PML4[1] user space before returning.
     */
    uint64_t resolveUserCr3ForKernelCr3(uint64_t kernelCr3Phys) noexcept {
        if (!m_kptiActive || kernelCr3Phys == 0) return kernelCr3Phys;
        uint64_t kPhys = kernelCr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&m_bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == kPhys) {
                uint64_t uPhys = __atomic_load_n(&m_bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
                if (uPhys != 0) {
                    const auto* kPml4 = reinterpret_cast<const uint64_t*>(kPhys);
                    s_kptiUserPml4[i][1] = kPml4[1];
                    return m_pcideActive ? (uPhys | 2ULL) : uPhys;
                }
            }
        }
        return kernelCr3Phys;
    }

    /**
     * @brief Called on Ring-3 -> Ring-0 entry (SYSCALL, IRQ, Exception) on ANY core (BSP or AP 1..3).
     *        If CPU entered on shadow userCr3Phys, immediately switches CR3 -> kernelCr3Phys + RSB stuff!
     * @return true if CR3 was switched from shadow userCr3 -> kernelCr3.
     */
    bool enterKernelFromUserCr3() noexcept {
        if (!m_kptiActive) return false;
        uint64_t curPhys = readCr3Raw() & micant::km::mm_baremetal::PTE_PHYS_MASK;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&m_bindings[i].userCr3Phys, __ATOMIC_ACQUIRE) == curPhys) {
                uint64_t kPhys = __atomic_load_n(&m_bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE);
                if (kPhys != 0) {
                    writeCr3Raw(m_pcideActive ? (kPhys | 1ULL) : kPhys);
                    micant::cpu::stuffReturnStackBuffer32();
                    m_rsbStuffsTotal.fetch_add(1ULL, std::memory_order_relaxed);
                    m_kptiEntriesTotal.fetch_add(1ULL, std::memory_order_relaxed);
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * @brief Called right before IRETQ back to Ring 3 (CPL=3) on ANY core (BSP or AP 1..3).
     *        Syncs PML4[1], performs VERW MDS scrub if supported, and switches CR3 -> userCr3Phys!
     */
    void exitKernelToUserCr3() noexcept {
        if (!m_kptiActive) return;
        uint64_t curPhys = readCr3Raw() & micant::km::mm_baremetal::PTE_PHYS_MASK;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&m_bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == curPhys) {
                uint64_t uPhys = __atomic_load_n(&m_bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
                if (uPhys != 0) {
                    const auto* kPml4 = reinterpret_cast<const uint64_t*>(curPhys);
                    s_kptiUserPml4[i][1] = kPml4[1];
                    if (m_hasMdClear) {
                        micant::cpu::scrubMdsBuffersVerw();
                        m_verwScrubsTotal.fetch_add(1ULL, std::memory_order_relaxed);
                    }
                    m_kptiExitsTotal.fetch_add(1ULL, std::memory_order_relaxed);
                    writeCr3Raw(m_pcideActive ? (uPhys | 2ULL) : uPhys);
                    return;
                }
            }
        }
    }

    /**
     * @brief Issue hardware IBPB on cross-PID CR3 context switches when supported.
     */
    void onCrossPidContextSwitch() noexcept {
        if (m_hasIbpb) {
            micant::cpu::issueIbpbIfSupported();
            m_ibpbBarriersTotal.fetch_add(1ULL, std::memory_order_relaxed);
        }
    }

    void recordMaliciousContextBlocked() noexcept {
        m_maliciousContextBlocked.fetch_add(1u, std::memory_order_relaxed);
    }

    void recordAcgViolationBlocked() noexcept {
        m_acgViolationsBlocked.fetch_add(1u, std::memory_order_relaxed);
    }

    /**
     * @brief Static resolver callback for BareMetalSmpEngine AP launch trampolines.
     */
    static uint64_t resolveApLaunchUserCr3(uint64_t kernelCr3Phys) noexcept {
        auto& self = get();
        uint64_t uCr3 = self.resolveUserCr3ForKernelCr3(kernelCr3Phys);
        if (uCr3 != kernelCr3Phys) {
            if (self.m_hasMdClear) {
                micant::cpu::scrubMdsBuffersVerw();
                self.m_verwScrubsTotal.fetch_add(1ULL, std::memory_order_relaxed);
            }
            self.m_kptiExitsTotal.fetch_add(1ULL, std::memory_order_relaxed);
        }
        return uCr3;
    }

    /**
     * @brief Populate KPTI isolation audit fields for a caller's kernelCr3Phys.
     */
    void auditCallerKptiIsolation(uint64_t callerKernelCr3Phys, micant::abi::MicaCpuSecurityTelemetry& tel) const noexcept {
        using namespace micant::km::mm_baremetal;
        uint64_t kPhys = callerKernelCr3Phys & PTE_PHYS_MASK;
        uint64_t uPhys = 0;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&m_bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == kPhys) {
                uPhys = __atomic_load_n(&m_bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
                break;
            }
        }
        tel.kptiActive      = m_kptiActive ? 1u : 0u;
        tel.kptiPcideActive = m_pcideActive ? 1u : 0u;
        tel.callerKernelCr3 = kPhys;
        tel.callerUserCr3   = uPhys;
        tel.kptiSecretVa    = reinterpret_cast<uint64_t>(s_kptiSecretPage);
        uint64_t liveCanary = 0;
        std::memcpy(&liveCanary, s_kptiSecretPage, sizeof(liveCanary));
        tel.kptiSecretCanaryKernel = liveCanary;
        tel.kptiEntriesTotal = m_kptiEntriesTotal.load(std::memory_order_relaxed);
        tel.kptiExitsTotal   = m_kptiExitsTotal.load(std::memory_order_relaxed);
        tel.rsbStuffsTotal   = m_rsbStuffsTotal.load(std::memory_order_relaxed);
        tel.verwScrubsTotal  = m_verwScrubsTotal.load(std::memory_order_relaxed);
        tel.ibpbBarriersTotal = m_ibpbBarriersTotal.load(std::memory_order_relaxed);
        tel.maliciousContextBlocked = m_maliciousContextBlocked.load(std::memory_order_relaxed);
        tel.acgViolationsBlocked    = m_acgViolationsBlocked.load(std::memory_order_relaxed);

        if (m_kptiActive && uPhys != 0 && kPhys != 0) {
            tel.kptiUserPml4LowRamUnmapped =
                (BareMetalPaging::getRawPte(uPhys, 0x0000000000100000ULL) & PTE_PRESENT) == 0 ? 1u : 0u;
            tel.kptiUserPml4PfnPoolUnmapped =
                (BareMetalPaging::getRawPte(uPhys, 0xFFFFF80008000000ULL) & PTE_PRESENT) == 0 ? 1u : 0u;
            tel.kptiUserPml4MmioUnmapped =
                (BareMetalPaging::getRawPte(uPhys, 0xFFFFFA0000000000ULL) & PTE_PRESENT) == 0 ? 1u : 0u;
            tel.kptiUserPml4SysUnmapped =
                (BareMetalPaging::getRawPte(uPhys, 0xFFFFFA8000000000ULL) & PTE_PRESENT) == 0 ? 1u : 0u;
            tel.kptiUserPml4UefiRtUnmapped =
                (BareMetalPaging::getRawPte(uPhys, 0xFFFFFB0000000000ULL) & PTE_PRESENT) == 0 ? 1u : 0u;
            bool secretInKernel = (BareMetalPaging::getRawPte(kPhys, tel.kptiSecretVa) & PTE_PRESENT) != 0;
            bool secretInUser   = (BareMetalPaging::getRawPte(uPhys, tel.kptiSecretVa) & PTE_PRESENT) != 0;
            tel.kptiSecretUnmappedInUser = (secretInKernel && !secretInUser) ? 1u : 0u;
        }
    }

    [[nodiscard]] bool isKptiActive() const noexcept { return m_kptiActive; }
    [[nodiscard]] uint64_t getSecretPageVa() const noexcept { return reinterpret_cast<uint64_t>(s_kptiSecretPage); }
    [[nodiscard]] uint64_t getSecretCanary() const noexcept { return m_secretCanary; }
    [[nodiscard]] uint64_t getKptiEntriesTotal() const noexcept { return m_kptiEntriesTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getKptiExitsTotal() const noexcept { return m_kptiExitsTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getRsbStuffsTotal() const noexcept { return m_rsbStuffsTotal.load(std::memory_order_relaxed); }

    // ========================================================================
    // Milestone 52: Control Flow Guard (CFG) Indirect-Call Guard Bitmap Engine
    // ========================================================================

    bool enableProcessCfg(uint32_t pid) noexcept {
        if (pid == 0u) return false;
        uint64_t f = lockCfgIrqSave();
        int freeIdx = -1;
        for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
            if (m_cfgSlots[i].pid == pid) {
                m_cfgSlots[i].enabled = true;
                unlockCfgIrqRestore(f);
                return true;
            }
            if (freeIdx < 0 && m_cfgSlots[i].pid == 0u) freeIdx = static_cast<int>(i);
        }
        if (freeIdx >= 0) {
            m_cfgSlots[freeIdx] = ProcessCfgSlot{};
            m_cfgSlots[freeIdx].pid = pid;
            m_cfgSlots[freeIdx].enabled = true;
            unlockCfgIrqRestore(f);
            return true;
        }
        unlockCfgIrqRestore(f);
        return false;
    }

    void unbindProcessCfg(uint32_t pid) noexcept {
        if (pid == 0u) return;
        uint64_t f = lockCfgIrqSave();
        for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
            if (m_cfgSlots[i].pid == pid) {
                m_cfgSlots[i] = ProcessCfgSlot{};
                break;
            }
        }
        unlockCfgIrqRestore(f);
    }

    uint32_t setProcessValidCallTargets(
        uint32_t pid,
        uint64_t regionBase,
        uint64_t regionSize,
        const micant::abi::MicaCfgCallTargetEntry* entries,
        uint32_t count
    ) noexcept {
        if (pid == 0u || regionBase == 0ULL || regionSize == 0ULL || !entries || count == 0u) return 0u;
        if (count > 8u) count = 8u;
        uint64_t f = lockCfgIrqSave();
        ProcessCfgSlot* slot = nullptr;
        for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
            if (m_cfgSlots[i].pid == pid) { slot = &m_cfgSlots[i]; break; }
        }
        if (!slot) {
            for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
                if (m_cfgSlots[i].pid == 0u) {
                    m_cfgSlots[i] = ProcessCfgSlot{};
                    m_cfgSlots[i].pid = pid;
                    m_cfgSlots[i].enabled = true;
                    slot = &m_cfgSlots[i];
                    break;
                }
            }
        }
        if (!slot) {
            unlockCfgIrqRestore(f);
            return 0u;
        }
        if (slot->regionBase != regionBase || slot->regionSize != regionSize) {
            slot->regionBase = regionBase;
            slot->regionSize = regionSize;
            for (size_t w = 0; w < 16u; ++w) slot->bitmap[w] = 0ULL;
            slot->validTargetCount = 0u;
        }
        uint32_t processed = 0u;
        for (uint32_t i = 0; i < count; ++i) {
            uint64_t off = entries[i].offset;
            if (off >= regionSize) continue;
            uint64_t bitIdx = (off >> 4u);
            if (bitIdx >= 1024ULL) continue;
            size_t wordIdx = static_cast<size_t>(bitIdx >> 6u);
            uint64_t mask = 1ULL << (bitIdx & 63ULL);
            bool setValid = (entries[i].flags & 1ULL) != 0ULL;
            bool wasSet   = (slot->bitmap[wordIdx] & mask) != 0ULL;
            if (setValid && !wasSet) {
                slot->bitmap[wordIdx] |= mask;
                slot->validTargetCount++;
            } else if (!setValid && wasSet) {
                slot->bitmap[wordIdx] &= ~mask;
                if (slot->validTargetCount > 0u) slot->validTargetCount--;
            }
            processed++;
        }
        unlockCfgIrqRestore(f);
        return processed;
    }

    bool checkProcessCfgTarget(uint32_t pid, uint64_t targetVa, uint32_t& outStatus) noexcept {
        outStatus = 0u; // STATUS_SUCCESS
        uint64_t f = lockCfgIrqSave();
        const ProcessCfgSlot* slot = nullptr;
        for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
            if (m_cfgSlots[i].pid == pid && m_cfgSlots[i].enabled) {
                slot = &m_cfgSlots[i];
                break;
            }
        }
        if (!slot) {
            unlockCfgIrqRestore(f);
            m_cfgChecksPassed.fetch_add(1ULL, std::memory_order_relaxed);
            return true; // CFG not enabled for this process
        }
        bool allowed = false;
        if (targetVa >= slot->regionBase &&
            targetVa < (slot->regionBase + slot->regionSize) &&
            ((targetVa - slot->regionBase) & 0xFULL) == 0ULL) {
            uint64_t bitIdx = (targetVa - slot->regionBase) >> 4u;
            if (bitIdx < 1024ULL) {
                allowed = (slot->bitmap[bitIdx >> 6u] & (1ULL << (bitIdx & 63ULL))) != 0ULL;
            }
        }
        unlockCfgIrqRestore(f);
        if (allowed) {
            m_cfgChecksPassed.fetch_add(1ULL, std::memory_order_relaxed);
            outStatus = 0u;
            return true;
        }
        m_cfgViolationsBlocked.fetch_add(1ULL, std::memory_order_relaxed);
        outStatus = micant::abi::MICA_STATUS_CONTROL_FLOW_VIOLATION;
        return false;
    }

    void registerKernelCfgTarget(uint64_t va) noexcept {
        if (va == 0ULL) return;
        uint64_t f = lockCfgIrqSave();
        for (size_t i = 0; i < MAX_R0_CFG_TARGETS; ++i) {
            if (m_r0CfgTargets[i] == va) { unlockCfgIrqRestore(f); return; }
        }
        for (size_t i = 0; i < MAX_R0_CFG_TARGETS; ++i) {
            if (m_r0CfgTargets[i] == 0ULL) { m_r0CfgTargets[i] = va; break; }
        }
        unlockCfgIrqRestore(f);
    }

    void unregisterKernelCfgRange(uint64_t baseVa, uint64_t sizeBytes) noexcept {
        if (baseVa == 0ULL || sizeBytes == 0ULL) return;
        uint64_t endVa = baseVa + sizeBytes;
        uint64_t f = lockCfgIrqSave();
        for (size_t i = 0; i < MAX_R0_CFG_TARGETS; ++i) {
            if (m_r0CfgTargets[i] >= baseVa && m_r0CfgTargets[i] < endVa) {
                m_r0CfgTargets[i] = 0ULL;
            }
        }
        unlockCfgIrqRestore(f);
    }

    bool checkKernelCfgTarget(uint64_t va) noexcept {
        if (va == 0ULL) {
            m_cfgViolationsBlocked.fetch_add(1ULL, std::memory_order_relaxed);
            return false;
        }
        uint64_t f = lockCfgIrqSave();
        bool found = false;
        for (size_t i = 0; i < MAX_R0_CFG_TARGETS; ++i) {
            if (m_r0CfgTargets[i] == va) { found = true; break; }
        }
        unlockCfgIrqRestore(f);
        if (found) {
            m_cfgChecksPassed.fetch_add(1ULL, std::memory_order_relaxed);
            return true;
        }
        m_cfgViolationsBlocked.fetch_add(1ULL, std::memory_order_relaxed);
        return false;
    }

    [[nodiscard]] bool isProcessCfgEnabled(uint32_t pid) const noexcept {
        uint64_t f = lockCfgIrqSave();
        bool en = false;
        for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
            if (m_cfgSlots[i].pid == pid && m_cfgSlots[i].enabled) { en = true; break; }
        }
        unlockCfgIrqRestore(f);
        return en;
    }

    [[nodiscard]] uint32_t getProcessCfgValidTargetCount(uint32_t pid) const noexcept {
        uint64_t f = lockCfgIrqSave();
        uint32_t cnt = 0u;
        for (size_t i = 0; i < MAX_CFG_PROCESS_SLOTS; ++i) {
            if (m_cfgSlots[i].pid == pid && m_cfgSlots[i].enabled) {
                cnt = m_cfgSlots[i].validTargetCount;
                break;
            }
        }
        unlockCfgIrqRestore(f);
        return cnt;
    }

    [[nodiscard]] uint64_t getCfgChecksPassed() const noexcept { return m_cfgChecksPassed.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getCfgViolationsBlocked() const noexcept { return m_cfgViolationsBlocked.load(std::memory_order_relaxed); }
};

} // namespace micant::km::cpu_sec_baremetal
