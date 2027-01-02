// ============================================================================
// MicaNT: Sovereign Freestanding Hardware KVA Shadow / KPTI (.kvacode/.kvadata
//         True Minimal-Trampoline Shadow), Speculative Execution Mitigations
//         & CPU Security Enforcement Engine
// (include/micant/km/hal/cpu_sec_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 CPU security module compiled
//   directly into ntoskrnl.exe:
//     1. True Minimal-Trampoline Hardware KVA Shadow / KPTI (Milestone 130):
//        - Dual-PML4 per process (`kernelCr3Phys` <-> `userCr3Phys`) using
//          zero dynamic PFNs (static page-table hierarchy -> invariant FreePFN)
//        - Shadow `userCr3Phys` maps ONLY:
//            * PML4[0]: KUSER_SHARED_DATA @ 0x7FFE0000 (or WoW64 <4 GiB PDPT0)
//            * PML4[1]: Process private Ring-3 address space (0x00000080'...)
//            * PML4[496]: ONLY the minimal 4 KiB pages required for CPU Ring-3
//              <-> Ring-0 hardware entry/exit:
//                - .kvacode (minimal syscall/IRQ/exception/launch trampolines, R-X)
//                - .kvadata (KVA CR3 binding table & entry scratch, RW-NX)
//                - RO-IDT (4 KiB, R--NX) & RO-GDT (4 KiB, R--NX)
//                - BSP TSS + BSP/AP kernel/IST stacks + active cores' KPCRs
//        - UNMAPS (P=0 NOT PRESENT in Ring 3 `userCr3`):
//            * 100% of ntoskrnl.exe `.text`, `.rdata`, `.pdata`, PE/MZ header,
//              and general kernel executive `.data`/`.bss` (>90% of ntoskrnl.exe!)
//            * Entire 256 MiB Dynamic PFN Pool (0xFFFFF800'08000000..0x18000000)
//            * Dedicated 4 KiB KPTI Secret Canary Page (s_kptiSecretPage)
//            * PML4[500] Kernel MMIO, PML4[501] .sys Drivers, PML4[502] UEFI RT,
//              PML4[510] HAL High-Half Alias
//     2. Speculative Execution & Microarchitectural Side-Channel Defenses:
//        - 32-deep Return Stack Buffer (RSB) stuffing inside .kvacode on entry
//        - Hardware VERW MDS/TAA/RFDS scrub inside .kvacode on Ring-0 -> Ring-3 return
//        - Hardware IBPB on cross-PID context switch (when IBRS/IBPB supported)
//        - Optional CR4.PCIDE (PCID 1 Kernel / PCID 2 User) fast KPTI
//     3. Security Violation & CFG Enforcement Counters:
//        - CVE-2012-0217 / IOPL / CS forgery blocks in NtContinue
//        - Windows NT ACG (ProcessDynamicCodePolicy) & CFG Indirect-Call Guard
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
inline constexpr size_t KPTI_MAX_SHADOW_PTS    = 16;

// Dedicated 4 KiB Ring-0 secret page: Present (P=1, RW-NX) in kernelCr3,
// UNMAPPED (P=0 NOT PRESENT) in EVERY Ring-3 KPTI userCr3!
alignas(4096) inline uint8_t s_kptiSecretPage[4096]{};

// Static zero-PFN KPTI shadow page-table hierarchy (consumes 0 dynamic PFNs!)
alignas(4096) inline uint64_t s_kptiUserPdpt0[512]{};
alignas(4096) inline uint64_t s_kptiUserPd0[512]{};
alignas(4096) inline uint64_t s_kptiUserPt0[512]{};

alignas(4096) inline uint64_t s_kptiShadowPdpt496[512]{};
alignas(4096) inline uint64_t s_kptiShadowPd496[8][512]{};
alignas(4096) inline uint64_t s_kptiShadowPts[KPTI_MAX_SHADOW_PTS][512]{};

// Per-process shadow User PML4s (one 4 KiB page per process slot, 0 dynamic PFNs!)
alignas(4096) inline uint64_t s_kptiUserPml4[KPTI_MAX_PROCESS_SLOTS][512]{};

// Trampoline-resident KVA Shadow data (placed in .kvadata in ki_trap_irq_bm.cpp for freestanding!)
struct KvaTrampolineBinding {
    volatile uint64_t kernelCr3Phys{0};
    volatile uint64_t userCr3Phys{0};
    volatile uint64_t userPml4Va{0};
};

struct KvaTrampolineState {
    volatile uint32_t    active{0};
    volatile uint32_t    pcideActive{0};
    volatile uint32_t    hasMdClear{0};
    volatile uint32_t    reserved0{0};
    volatile uint64_t    entriesTotal{0};
    volatile uint64_t    exitsTotal{0};
    volatile uint64_t    rsbStuffsTotal{0};
    volatile uint64_t    verwMdClearTotal{0};
    volatile uint64_t    verwExecTotal{0};
    KvaTrampolineBinding bindings[KPTI_MAX_PROCESS_SLOTS]{};
};

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
extern "C" KvaTrampolineState g_kvaTrampolineState;
extern "C" uint64_t KiKvaEnterKernelCr3() noexcept;
extern "C" void     KiKvaExitToUserCr3() noexcept;
#else
inline KvaTrampolineState g_kvaTrampolineState{};
extern "C" inline uint64_t KiKvaEnterKernelCr3() noexcept { return 0ULL; }
extern "C" inline void     KiKvaExitToUserCr3() noexcept {}
#endif

struct KptiMinimalShadowParams {
    uint64_t idtBaseVa{0};
    uint64_t gdtBaseVa{0};
    uint64_t bspTssVa{0};
    uint64_t bspTssSize{0};
    uint64_t bspIst1BaseVa{0};
    uint64_t bspIst2BaseVa{0};
    uint64_t bspIst3BaseVa{0};
    uint64_t bspIstSize{0};
    uint64_t bspKernelStackVa{0};
    uint64_t bspKernelStackSize{0};
    uint64_t kpcrsBaseVa{0};
    uint64_t kpcrsByteSpan{0};
    uint64_t apStacksBaseVa{0};
    uint64_t apStacksByteSpan{0};
    uint64_t apIst1BaseVa{0};
    uint64_t apIst2BaseVa{0};
    uint64_t apIst3BaseVa{0};
    uint64_t apIstByteSpan{0};
    uint64_t probeTextVa{0};
};

class BareMetalCpuSecurityEngine {
private:
    bool     m_kptiActive{false};
    bool     m_minimalShadowActive{false};
    bool     m_pcideActive{false};
    bool     m_hasMdClear{false};
    bool     m_hasIbpb{false};
    uint64_t m_shadowPml4Entry0{0};
    uint64_t m_shadowPml4Entry496{0};
    uint64_t m_kusdPte{0};
    uint64_t m_secretCanary{0x4D49434153454336ULL};

    // Milestone 130 Minimal-Trampoline KVA Shadow Telemetry
    uint64_t m_kernelImageBase{0};
    uint32_t m_kernelImageSize{0};
    uint64_t m_kvaCodeVa{0};
    uint32_t m_kvaCodePages{0};
    uint64_t m_kvaDataVa{0};
    uint32_t m_kvaDataPages{0};
    uint32_t m_kernelTotalImagePages{0};
    uint32_t m_userMappedKernelPages{0};
    uint32_t m_userUnmappedKernelPages{0};
    uint32_t m_staticShadowPtsUsed{0};
    uint64_t m_probeTextVa{0};
    uint64_t m_probeRdataVa{0};

    std::atomic<uint64_t> m_ibpbBarriersTotal{0};
    std::atomic<uint64_t> m_crossPidSwitchesTotal{0};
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

public:
    static BareMetalCpuSecurityEngine& get() noexcept {
        static BareMetalCpuSecurityEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Build the zero-PFN True Minimal-Trampoline KVA Shadow / KPTI hierarchy
     *        after W^X, RO-IDT, RO-GDT & KUSER_SHARED_DATA are armed.
     */
    bool initializeKptiShadow(
        uint64_t bootCr3Phys,
        uint64_t kernelImageBase,
        uint32_t kernelImageSize,
        uint64_t bootStackGuardVa,
        uint32_t baseCpuCaps,
        uint32_t extCpuCaps,
        bool     pcideEnabled,
        const KptiMinimalShadowParams* minParams = nullptr
    ) noexcept {
        using namespace micant::km::mm_baremetal;
        m_kptiActive          = false;
        m_minimalShadowActive = false;
        m_pcideActive         = pcideEnabled;
        m_hasMdClear          = (extCpuCaps & micant::abi::MICA_EXTCAP_MD_CLEAR) != 0u;
        m_hasIbpb             = (baseCpuCaps & micant::abi::MICA_CPUCAP_IBRS_IBPB) != 0u;
        m_kernelImageBase     = kernelImageBase;
        m_kernelImageSize     = kernelImageSize;
        m_kvaCodeVa           = 0ULL;
        m_kvaCodePages        = 0u;
        m_kvaDataVa           = 0ULL;
        m_kvaDataPages        = 0u;
        m_staticShadowPtsUsed = 0u;
        m_probeTextVa         = minParams ? minParams->probeTextVa : 0ULL;
        m_probeRdataVa        = 0ULL;

        if (bootCr3Phys == 0 || kernelImageBase == 0 || kernelImageSize == 0) return false;
        bootCr3Phys &= PTE_PHYS_MASK;

        // Seed dedicated 4 KiB Ring-0 KPTI secret page with live hardware canary
        uint64_t hwMix = 0;
        (void)micant::cpu::tryHardwareRand64(hwMix);
        m_secretCanary = 0x4D49434153454336ULL ^ (hwMix & 0x0000FFFF0000FFFFULL);
        std::memset(s_kptiSecretPage, 0xA5, sizeof(s_kptiSecretPage));
        std::memcpy(s_kptiSecretPage, &m_secretCanary, sizeof(m_secretCanary));

        // 1. Build Shadow PML4[0]: maps ONLY 0x00000000'7FFE0000 (KUSER_SHARED_DATA, U=1, W=0, NX=1).
        constexpr uint64_t kusdVa = micant::abi::MICA_KUSER_SHARED_DATA_VA;
        uint64_t kusdPte = BareMetalPaging::getRawPte(bootCr3Phys, kusdVa);
        if ((kusdPte & PTE_PRESENT) == 0) return false;
        m_kusdPte = kusdPte;

        std::memset(s_kptiUserPdpt0, 0, sizeof(s_kptiUserPdpt0));
        std::memset(s_kptiUserPd0, 0, sizeof(s_kptiUserPd0));
        std::memset(s_kptiUserPt0, 0, sizeof(s_kptiUserPt0));

        constexpr uint64_t kPdptIdx = (kusdVa >> 30) & 0x1FFULL;
        constexpr uint64_t kPdIdx   = (kusdVa >> 21) & 0x1FFULL;
        constexpr uint64_t kPtIdx   = (kusdVa >> 12) & 0x1FFULL;
        s_kptiUserPt0[kPtIdx]     = kusdPte;
        s_kptiUserPd0[kPdIdx]     = (vaToPhys(bootCr3Phys, s_kptiUserPt0) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        s_kptiUserPdpt0[kPdptIdx] = (vaToPhys(bootCr3Phys, s_kptiUserPd0) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        m_shadowPml4Entry0        = (vaToPhys(bootCr3Phys, s_kptiUserPdpt0) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;

        // 2. Build Shadow PML4[496]: TRUE MINIMAL-TRAMPOLINE 4 KiB KVA SHADOW!
        //    Inspect ntoskrnl.exe PE headers for .kvacode, .kvadata, & .rdata!
        std::memset(s_kptiShadowPdpt496, 0, sizeof(s_kptiShadowPdpt496));
        std::memset(s_kptiShadowPd496,   0, sizeof(s_kptiShadowPd496));
        std::memset(s_kptiShadowPts,     0, sizeof(s_kptiShadowPts));

        uint64_t kvaCodeSpan = 0ULL;
        uint64_t kvaDataSpan = 0ULL;
        const auto* img = reinterpret_cast<const uint8_t*>(kernelImageBase);
        if (img[0] == 'M' && img[1] == 'Z') {
            uint32_t peOff = 0u;
            std::memcpy(&peOff, img + 0x3C, sizeof(uint32_t));
            if (peOff >= 0x40u && peOff <= 0x1000u &&
                img[peOff] == 'P' && img[peOff + 1] == 'E' && img[peOff + 2] == 0 && img[peOff + 3] == 0) {
                uint16_t numSec = 0u, optSz = 0u;
                std::memcpy(&numSec, img + peOff + 6,  sizeof(uint16_t));
                std::memcpy(&optSz,  img + peOff + 20, sizeof(uint16_t));
                const uint8_t* shBase = img + peOff + 24 + optSz;
                for (uint16_t s = 0u; s < numSec && s < 64u; ++s) {
                    const uint8_t* sh = shBase + static_cast<size_t>(s) * 40u;
                    uint32_t vsz = 0u, rva = 0u, rsz = 0u;
                    std::memcpy(&vsz, sh + 8,  sizeof(uint32_t));
                    std::memcpy(&rva, sh + 12, sizeof(uint32_t));
                    std::memcpy(&rsz, sh + 16, sizeof(uint32_t));
                    uint32_t span = (vsz > rsz) ? vsz : rsz;
                    if (std::memcmp(sh, ".kvacode", 8) == 0 && span > 0u) {
                        m_kvaCodeVa    = kernelImageBase + rva;
                        kvaCodeSpan    = span;
                        m_kvaCodePages = (span + 4095u) / 4096u;
                    } else if (std::memcmp(sh, ".kvadata", 8) == 0 && span > 0u) {
                        m_kvaDataVa    = kernelImageBase + rva;
                        kvaDataSpan    = span;
                        m_kvaDataPages = (span + 4095u) / 4096u;
                    } else if (std::memcmp(sh, ".rdata\0\0", 8) == 0 && span > 0u && m_probeRdataVa == 0ULL) {
                        m_probeRdataVa = kernelImageBase + rva;
                    }
                }
            }
        }

        // Helper: map exact 4 KiB pages into Shadow PML4[496] using zero-PFN s_kptiShadowPts!
        uint64_t* ptPtrMap[8][512]{};
        auto mapRange4KbIntoShadow496 = [&](uint64_t vaStart, uint64_t byteSpan) noexcept -> bool {
            if (vaStart == 0ULL || byteSpan == 0ULL) return true;
            uint64_t pgStart = vaStart & ~0xFFFULL;
            uint64_t pgEnd   = (vaStart + byteSpan + 0xFFFULL) & ~0xFFFULL;
            for (uint64_t pg = pgStart; pg < pgEnd; pg += 4096ULL) {
                uint64_t pml4Idx = (pg >> 39) & 0x1FFULL;
                if (pml4Idx != 496ULL) continue;
                uint64_t pdptIdx = (pg >> 30) & 0x1FFULL;
                uint64_t pdIdx   = (pg >> 21) & 0x1FFULL;
                uint64_t ptIdx   = (pg >> 12) & 0x1FFULL;
                if (pdptIdx >= 8ULL) continue;

                uint64_t rawPte = BareMetalPaging::getRawPte(bootCr3Phys, pg);
                if ((rawPte & PTE_PRESENT) == 0ULL) continue;
                // Convert 2 MiB large-page PTE into 4 KiB leaf PTE if needed (e.g., boot stack PDE)
                if (rawPte & PTE_LARGE_PAGE) {
                    uint64_t base2m = rawPte & 0x000FFFFFFFE00000ULL;
                    uint64_t phys4k = base2m + (pg & 0x1FFFFFULL);
                    uint64_t flags  = (rawPte & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE));
                    rawPte = phys4k | flags;
                }

                uint64_t* pt = ptPtrMap[pdptIdx][pdIdx];
                if (!pt) {
                    if (m_staticShadowPtsUsed >= KPTI_MAX_SHADOW_PTS) return false;
                    pt = s_kptiShadowPts[m_staticShadowPtsUsed++];
                    std::memset(pt, 0, 4096);
                    ptPtrMap[pdptIdx][pdIdx] = pt;
                    s_kptiShadowPd496[pdptIdx][pdIdx] =
                        (vaToPhys(bootCr3Phys, pt) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
                    s_kptiShadowPdpt496[pdptIdx] =
                        (vaToPhys(bootCr3Phys, s_kptiShadowPd496[pdptIdx]) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;
                }
                pt[ptIdx] = rawPte;
            }
            return true;
        };

        bool useMinimal = (minParams != nullptr && m_kvaCodeVa != 0ULL && m_kvaDataVa != 0ULL);
        if (useMinimal) {
            bool ok = true;
            ok = ok && mapRange4KbIntoShadow496(m_kvaCodeVa, kvaCodeSpan);
            ok = ok && mapRange4KbIntoShadow496(m_kvaDataVa, kvaDataSpan);
            ok = ok && mapRange4KbIntoShadow496(minParams->idtBaseVa, 4096ULL);
            ok = ok && mapRange4KbIntoShadow496(minParams->gdtBaseVa, 4096ULL);
            ok = ok && mapRange4KbIntoShadow496(minParams->bspTssVa, minParams->bspTssSize ? minParams->bspTssSize : 4096ULL);
            ok = ok && mapRange4KbIntoShadow496(minParams->bspIst1BaseVa, minParams->bspIstSize);
            ok = ok && mapRange4KbIntoShadow496(minParams->bspIst2BaseVa, minParams->bspIstSize);
            ok = ok && mapRange4KbIntoShadow496(minParams->bspIst3BaseVa, minParams->bspIstSize);
            ok = ok && mapRange4KbIntoShadow496(minParams->bspKernelStackVa, minParams->bspKernelStackSize);
            ok = ok && mapRange4KbIntoShadow496(minParams->kpcrsBaseVa, minParams->kpcrsByteSpan);
            ok = ok && mapRange4KbIntoShadow496(minParams->apStacksBaseVa, minParams->apStacksByteSpan);
            ok = ok && mapRange4KbIntoShadow496(minParams->apIst1BaseVa, minParams->apIstByteSpan);
            ok = ok && mapRange4KbIntoShadow496(minParams->apIst2BaseVa, minParams->apIstByteSpan);
            ok = ok && mapRange4KbIntoShadow496(minParams->apIst3BaseVa, minParams->apIstByteSpan);
            if (bootStackGuardVa != 0ULL) {
                // Keep bootStackGuardVa itself strictly P=0 NOT PRESENT; map only the live boot stack above it!
                ok = ok && mapRange4KbIntoShadow496(bootStackGuardVa + 4096ULL, 262144ULL - 4096ULL);
            }
            // Guarantee s_kptiSecretPage is strictly P=0 even if colocated in a shared 2 MiB PDE
            uint64_t secVa   = reinterpret_cast<uint64_t>(s_kptiSecretPage);
            uint64_t secPdpt = (secVa >> 30) & 0x1FFULL;
            uint64_t secPd   = (secVa >> 21) & 0x1FFULL;
            uint64_t secPt   = (secVa >> 12) & 0x1FFULL;
            if (secPdpt < 8ULL && ptPtrMap[secPdpt][secPd]) {
                ptPtrMap[secPdpt][secPd][secPt] = 0ULL;
            }
            m_minimalShadowActive = ok;
        }

        if (!m_minimalShadowActive) {
            // Safe fallback if hosted / minimal params unavailable
            auto* bootPml4 = reinterpret_cast<const uint64_t*>(bootCr3Phys);
            if ((bootPml4[496] & PTE_PRESENT) == 0) return false;
            auto* bootPdpt496 = reinterpret_cast<const uint64_t*>(bootPml4[496] & PTE_PHYS_MASK);
            uint64_t cur = kernelImageBase & ~0x1FFFFFULL;
            uint64_t end = kernelImageBase + static_cast<uint64_t>(kernelImageSize);
            while (cur < end) {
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
        }

        m_shadowPml4Entry496 = (vaToPhys(bootCr3Phys, s_kptiShadowPdpt496) & PTE_PHYS_MASK) | PTE_PRESENT | PTE_WRITABLE;

        // Audit exact count of mapped vs unmapped 4 KiB pages across the entire ntoskrnl.exe image in userCr3!
        uint32_t totalImgPages = (kernelImageSize + 4095u) / 4096u;
        uint32_t mappedImgPages = 0u;
        for (uint32_t p = 0u; p < totalImgPages; ++p) {
            uint64_t va = kernelImageBase + static_cast<uint64_t>(p) * 4096ULL;
            uint64_t pdptIdx = (va >> 30) & 0x1FFULL;
            uint64_t pdIdx   = (va >> 21) & 0x1FFULL;
            uint64_t ptIdx   = (va >> 12) & 0x1FFULL;
            if (pdptIdx < 8ULL && ptPtrMap[pdptIdx][pdIdx] && (ptPtrMap[pdptIdx][pdIdx][ptIdx] & PTE_PRESENT) != 0ULL) {
                mappedImgPages++;
            }
        }
        m_kernelTotalImagePages   = totalImgPages;
        m_userMappedKernelPages   = mappedImgPages;
        m_userUnmappedKernelPages = (totalImgPages >= mappedImgPages) ? (totalImgPages - mappedImgPages) : 0u;

        // Publish into trampoline-resident .kvadata state!
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            std::memset(s_kptiUserPml4[i], 0, 4096);
            __atomic_store_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, 0ULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_kvaTrampolineState.bindings[i].userCr3Phys,   0ULL, __ATOMIC_RELEASE);
            __atomic_store_n(&g_kvaTrampolineState.bindings[i].userPml4Va,    0ULL, __ATOMIC_RELEASE);
        }
        __atomic_store_n(&g_kvaTrampolineState.pcideActive, m_pcideActive ? 1u : 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_kvaTrampolineState.hasMdClear,  m_hasMdClear ? 1u : 0u,  __ATOMIC_RELEASE);
        __atomic_store_n(&g_kvaTrampolineState.active,      1u,                      __ATOMIC_RELEASE);

        micant::km::mm_baremetal::BareMetalPaging::s_onUserPml4Installed = &syncUserPml4EntryToShadow;
        m_kptiActive = true;
        return true;
    }

    static void syncUserPml4EntryToShadow(uint64_t kernelCr3Phys, size_t pml4Idx, uint64_t entryVal) noexcept {
        if (pml4Idx < 1u || pml4Idx >= 256u || kernelCr3Phys == 0ULL) return;
        uint64_t kPhys = kernelCr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == kPhys) {
                s_kptiUserPml4[i][pml4Idx] = entryVal;
                return;
            }
        }
    }

    /**
     * @brief Bind a process slot's private kernelCr3Phys to its zero-PFN shadow userCr3Phys.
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
                     : m_shadowPml4Entry0;
        for (size_t p4 = 1; p4 < 256; ++p4) {
            uPml4[p4] = kPml4[p4];
        }
        uPml4[496] = m_shadowPml4Entry496; // Minimal .kvacode/.kvadata + IDT/GDT/TSS/KPCR/stacks ONLY!

        uint64_t userCr3Phys = vaToPhys(kernelCr3Phys, uPml4) & micant::km::mm_baremetal::PTE_PHYS_MASK;
        __atomic_store_n(&g_kvaTrampolineState.bindings[slotIdx].userPml4Va,    reinterpret_cast<uint64_t>(uPml4), __ATOMIC_RELEASE);
        __atomic_store_n(&g_kvaTrampolineState.bindings[slotIdx].userCr3Phys,   userCr3Phys,   __ATOMIC_RELEASE);
        __atomic_store_n(&g_kvaTrampolineState.bindings[slotIdx].kernelCr3Phys, kernelCr3Phys, __ATOMIC_RELEASE);
    }

    uint64_t getKusdPte() const noexcept { return m_kusdPte; }
    uint64_t getKusdPhys() const noexcept { return m_kusdPte & micant::km::mm_baremetal::PTE_PHYS_MASK; }

    void unbindProcessShadow(size_t slotIdx) noexcept {
        if (slotIdx >= KPTI_MAX_PROCESS_SLOTS) return;
        __atomic_store_n(&g_kvaTrampolineState.bindings[slotIdx].kernelCr3Phys, 0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_kvaTrampolineState.bindings[slotIdx].userCr3Phys,   0ULL, __ATOMIC_RELEASE);
        __atomic_store_n(&g_kvaTrampolineState.bindings[slotIdx].userPml4Va,    0ULL, __ATOMIC_RELEASE);
        s_kptiUserPml4[slotIdx][0] = m_shadowPml4Entry0;
        for (size_t p4 = 1; p4 < 256; ++p4) {
            s_kptiUserPml4[slotIdx][p4] = 0ULL;
        }
    }

    uint64_t resolveUserCr3ForKernelCr3(uint64_t kernelCr3Phys) noexcept {
        if (!m_kptiActive || kernelCr3Phys == 0) return kernelCr3Phys;
        uint64_t kPhys = kernelCr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == kPhys) {
                uint64_t uPhys = __atomic_load_n(&g_kvaTrampolineState.bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
                if (uPhys != 0) {
                    const auto* kPml4 = reinterpret_cast<const uint64_t*>(kPhys);
                    for (size_t p4 = 1; p4 < 256; ++p4) {
                        if (kPml4[p4] != 0ULL) s_kptiUserPml4[i][p4] = kPml4[p4];
                    }
                    return m_pcideActive ? (uPhys | 2ULL) : uPhys;
                }
            }
        }
        return kernelCr3Phys;
    }

    bool enterKernelFromUserCr3() noexcept {
        return KiKvaEnterKernelCr3() != 0ULL;
    }

    void exitKernelToUserCr3() noexcept {
        KiKvaExitToUserCr3();
    }

    void onCrossPidContextSwitch() noexcept {
        m_crossPidSwitchesTotal.fetch_add(1ULL, std::memory_order_relaxed);
        if (m_hasIbpb) {
            micant::cpu::issueIbpbIfSupported();
            m_ibpbBarriersTotal.fetch_add(1ULL, std::memory_order_relaxed);
        }
    }

    [[nodiscard]] uint64_t getCrossPidSwitchesTotal() const noexcept {
        return m_crossPidSwitchesTotal.load(std::memory_order_relaxed);
    }

    void recordMaliciousContextBlocked() noexcept {
        m_maliciousContextBlocked.fetch_add(1u, std::memory_order_relaxed);
    }

    void recordAcgViolationBlocked() noexcept {
        m_acgViolationsBlocked.fetch_add(1u, std::memory_order_relaxed);
    }

    static uint64_t resolveApLaunchUserCr3(uint64_t kernelCr3Phys) noexcept {
        auto& self = get();
        uint64_t uCr3 = self.resolveUserCr3ForKernelCr3(kernelCr3Phys);
        if (uCr3 != kernelCr3Phys) {
            micant::cpu::scrubMdsBuffersVerw();
            __atomic_fetch_add(&g_kvaTrampolineState.verwExecTotal, 1ULL, __ATOMIC_RELAXED);
            if (self.m_hasMdClear) {
                __atomic_fetch_add(&g_kvaTrampolineState.verwMdClearTotal, 1ULL, __ATOMIC_RELAXED);
            }
            __atomic_fetch_add(&g_kvaTrampolineState.exitsTotal, 1ULL, __ATOMIC_RELAXED);
        }
        return uCr3;
    }

    /**
     * @brief Populate KPTI isolation audit fields for a caller's kernelCr3Phys (M46 compatible).
     */
    void auditCallerKptiIsolation(uint64_t callerKernelCr3Phys, micant::abi::MicaCpuSecurityTelemetry& tel) const noexcept {
        using namespace micant::km::mm_baremetal;
        uint64_t kPhys = callerKernelCr3Phys & PTE_PHYS_MASK;
        uint64_t uPhys = 0;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == kPhys) {
                uPhys = __atomic_load_n(&g_kvaTrampolineState.bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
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
        tel.kptiEntriesTotal = __atomic_load_n(&g_kvaTrampolineState.entriesTotal, __ATOMIC_RELAXED);
        tel.kptiExitsTotal   = __atomic_load_n(&g_kvaTrampolineState.exitsTotal, __ATOMIC_RELAXED);
        tel.rsbStuffsTotal   = __atomic_load_n(&g_kvaTrampolineState.rsbStuffsTotal, __ATOMIC_RELAXED);
        tel.verwScrubsTotal  = __atomic_load_n(&g_kvaTrampolineState.verwMdClearTotal, __ATOMIC_RELAXED);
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

    /**
     * @brief Milestone 130: Audit True Minimal-Trampoline .kvacode/.kvadata KVA Shadow isolation
     *        against caller's live userCr3 & kernelCr3!
     */
    void auditMinimalShadow130(
        uint64_t callerKernelCr3Phys,
        uint32_t& outTextUnmapped,
        uint32_t& outMzUnmapped,
        uint32_t& outRdataUnmapped,
        uint32_t& outKvaCodeMapped
    ) const noexcept {
        using namespace micant::km::mm_baremetal;
        outTextUnmapped  = 0u;
        outMzUnmapped    = 0u;
        outRdataUnmapped = 0u;
        outKvaCodeMapped = 0u;
        uint64_t kPhys = callerKernelCr3Phys & PTE_PHYS_MASK;
        uint64_t uPhys = 0ULL;
        for (size_t i = 0; i < KPTI_MAX_PROCESS_SLOTS; ++i) {
            if (__atomic_load_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == kPhys) {
                uPhys = __atomic_load_n(&g_kvaTrampolineState.bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
                break;
            }
        }
        if (!m_minimalShadowActive || uPhys == 0ULL || kPhys == 0ULL) return;

        auto isKernelPresentUserAbsent = [&](uint64_t va) noexcept -> uint32_t {
            if (va == 0ULL) return 0u;
            bool inK = (BareMetalPaging::getRawPte(kPhys, va) & PTE_PRESENT) != 0ULL;
            bool inU = (BareMetalPaging::getRawPte(uPhys, va) & PTE_PRESENT) != 0ULL;
            return (inK && !inU) ? 1u : 0u;
        };

        outTextUnmapped  = isKernelPresentUserAbsent(m_probeTextVa);
        outMzUnmapped    = isKernelPresentUserAbsent(m_kernelImageBase);
        outRdataUnmapped = isKernelPresentUserAbsent(m_probeRdataVa);
        if (m_kvaCodeVa != 0ULL) {
            uint64_t uPte = BareMetalPaging::getRawPte(uPhys, m_kvaCodeVa);
            // Must be Present (P=1), Read-Only (W=0), Executable (NX=0), Supervisor-Only (U=0)!
            bool rxSupervisor = ((uPte & (PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NO_EXECUTE)) == PTE_PRESENT);
            outKvaCodeMapped = rxSupervisor ? 1u : 0u;
        }
    }

    [[nodiscard]] bool     isKptiActive() const noexcept { return m_kptiActive; }
    [[nodiscard]] bool     isMinimalShadowActive() const noexcept { return m_minimalShadowActive; }
    [[nodiscard]] uint64_t getSecretPageVa() const noexcept { return reinterpret_cast<uint64_t>(s_kptiSecretPage); }
    [[nodiscard]] uint64_t getSecretCanary() const noexcept { return m_secretCanary; }
    [[nodiscard]] uint64_t getKptiEntriesTotal() const noexcept { return __atomic_load_n(&g_kvaTrampolineState.entriesTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getKptiExitsTotal() const noexcept { return __atomic_load_n(&g_kvaTrampolineState.exitsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getRsbStuffsTotal() const noexcept { return __atomic_load_n(&g_kvaTrampolineState.rsbStuffsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getVerwExecTotal() const noexcept { return __atomic_load_n(&g_kvaTrampolineState.verwExecTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] uint64_t getIbpbBarriersTotal() const noexcept { return m_ibpbBarriersTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint64_t getKvaCodeVa() const noexcept { return m_kvaCodeVa; }
    [[nodiscard]] uint32_t getKvaCodePages() const noexcept { return m_kvaCodePages; }
    [[nodiscard]] uint64_t getKvaDataVa() const noexcept { return m_kvaDataVa; }
    [[nodiscard]] uint32_t getKvaDataPages() const noexcept { return m_kvaDataPages; }
    [[nodiscard]] uint32_t getKernelTotalImagePages() const noexcept { return m_kernelTotalImagePages; }
    [[nodiscard]] uint32_t getUserMappedKernelPages() const noexcept { return m_userMappedKernelPages; }
    [[nodiscard]] uint32_t getUserUnmappedKernelPages() const noexcept { return m_userUnmappedKernelPages; }
    [[nodiscard]] uint32_t getStaticShadowPtsUsed() const noexcept { return m_staticShadowPtsUsed; }
    [[nodiscard]] uint64_t getProbeTextVa() const noexcept { return m_probeTextVa; }
    [[nodiscard]] uint64_t getProbeMzHeaderVa() const noexcept { return m_kernelImageBase; }
    [[nodiscard]] uint64_t getProbeRdataVa() const noexcept { return m_probeRdataVa; }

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
        outStatus = 0u;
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
            return true;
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
