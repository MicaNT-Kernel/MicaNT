// ============================================================================
// MicaNT: Milestone 129 — Live Hardware Intel VT-d IOMMU DMA Remapping
//         (GSTS.TES=1, Root/Context/4-Level SL Tables, IOTLB, FRCD_REG Trap)
//         & 4-Core CR4.MCE / IA32_MCG_CAP WHEA HAL
// (include/micant/km/hal/vtd_iommu129_baremetal.hpp)
//
// Clean-Room ISO C++23. Zero Ring-0 FPU, zero dynamic PFN consumption.
// Reference: Intel VT-d Architecture Specification Rev. 4.0, Chapters 9 & 11.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/hal_hardening129.hpp"
#include "micant/shared/abi/hal_hotpath143.hpp"
#include "micant/km/hal/cpu.hpp"

namespace micant::km::vtd_whea129 {

// Dedicated static 4 KiB-aligned Intel VT-d DMA Remapping Hardware Tables (0 dynamic PFNs!)
alignas(4096) inline uint64_t s_vtdRootTable[512]{};       // 256 x 16B Root Entries (Buses 0..255)
alignas(4096) inline uint64_t s_vtdContextTables[4][512]{}; // 4 x 256 x 16B Context Entries (Buses 0..2 + shared 3..255)
alignas(4096) inline uint64_t s_vtdSlPml4[512]{};          // 4-Level SL PML4 (Domain 1)
alignas(4096) inline uint64_t s_vtdSlPdpt[512]{};          // 4-Level SL PDPT (0..64 GiB)
alignas(4096) inline uint64_t s_vtdSlPds[8][512]{};        // 8 x 1 GiB -> 4096 x 2 MiB SL-PDEs (0..8 GiB)
alignas(4096) inline uint64_t s_vtdSlGuardPt[512]{};       // Split 4 KiB SL-PT isolating s_vtdDmaGuardPage!
alignas(4096) inline uint8_t  s_vtdDmaGuardPage[4096]{};   // Dedicated 4 KiB DMA Guard / Fault-Proof Page
// Milestone 132: Static 4 KiB-aligned Intel VT-d Queued Invalidation (QI) & Interrupt Remapping Table (IRTA, 256 IRTEs)
alignas(4096) inline uint64_t s_vtdQiQueue[512]{};         // 256 x 16B QI Descriptors (4 KiB)
alignas(4096) inline uint64_t s_vtdIrtaTable[512]{};       // 256 x 16B IRTEs (4 KiB, Size=7 -> 2^(7+1)=256)
alignas(64)   inline volatile uint32_t s_vtdQiWaitStatus{0};
// Milestone 143: Static 4 KiB-aligned Per-BDF Non-Identity VT-d SL Page Tables (0 dynamic PFNs!)
//   NVMe  (DID=2) -> Private IOVA 0x200000000 -> PA(s_vtdNvmeIovaBuf) [e1000e IOVA 0x200100000 UNMAPPED!]
//   e1000 (DID=3) -> Private IOVA 0x200100000 -> PA(s_vtdNicIovaBuf)  [NVMe   IOVA 0x200000000 UNMAPPED!]
alignas(4096) inline uint64_t s_vtdNvmePml4[512]{};
alignas(4096) inline uint64_t s_vtdNvmePdpt[512]{};
alignas(4096) inline uint64_t s_vtdNvmeIovaPd[512]{};
alignas(4096) inline uint64_t s_vtdNvmeIovaPt[512]{};
alignas(4096) inline uint8_t  s_vtdNvmeIovaBuf[4096]{};
alignas(4096) inline uint64_t s_vtdNicPml4[512]{};
alignas(4096) inline uint64_t s_vtdNicPdpt[512]{};
alignas(4096) inline uint64_t s_vtdNicIovaPd[512]{};
alignas(4096) inline uint64_t s_vtdNicIovaPt[512]{};
alignas(4096) inline uint8_t  s_vtdNicIovaBuf[4096]{};

// Intel VT-d Register Offsets (Intel VT-d Spec Section 11.4)
inline constexpr uint32_t VTD_REG_VER    = 0x00u;
inline constexpr uint32_t VTD_REG_CAP    = 0x08u;
inline constexpr uint32_t VTD_REG_ECAP   = 0x10u;
inline constexpr uint32_t VTD_REG_GCMD   = 0x18u;
inline constexpr uint32_t VTD_REG_GSTS   = 0x1Cu;
inline constexpr uint32_t VTD_REG_RTADDR = 0x20u;
inline constexpr uint32_t VTD_REG_CCMD   = 0x28u;
inline constexpr uint32_t VTD_REG_FSTS   = 0x34u;
inline constexpr uint32_t VTD_REG_FECTL  = 0x38u;
inline constexpr uint32_t VTD_REG_IQH    = 0x80u; // Invalidation Queue Head
inline constexpr uint32_t VTD_REG_IQT    = 0x88u; // Invalidation Queue Tail
inline constexpr uint32_t VTD_REG_IQA    = 0x90u; // Invalidation Queue Address
inline constexpr uint32_t VTD_REG_IRTA   = 0xB8u; // Interrupt Remapping Table Address

inline constexpr uint32_t VTD_GCMD_TE    = 1u << 31; // Translation Enable
inline constexpr uint32_t VTD_GCMD_SRTP  = 1u << 30; // Set Root Table Pointer
inline constexpr uint32_t VTD_GCMD_QIE   = 1u << 26; // Queued Invalidation Enable
inline constexpr uint32_t VTD_GCMD_IRE   = 1u << 25; // Interrupt Remapping Enable
inline constexpr uint32_t VTD_GCMD_SIRTP = 1u << 24; // Set Interrupt Remap Table Pointer
inline constexpr uint32_t VTD_GCMD_CFI   = 1u << 23; // Compatibility Format Interrupt
inline constexpr uint32_t VTD_GSTS_TES   = 1u << 31; // Translation Enable Status
inline constexpr uint32_t VTD_GSTS_RTPS  = 1u << 30; // Root Table Pointer Status
inline constexpr uint32_t VTD_GSTS_QIES  = 1u << 26; // Queued Invalidation Enable Status
inline constexpr uint32_t VTD_GSTS_IRES  = 1u << 25; // Interrupt Remapping Enable Status
inline constexpr uint32_t VTD_GSTS_IRTPS = 1u << 24; // Interrupt Remap Table Pointer Status
inline constexpr uint32_t VTD_GSTS_CFIS  = 1u << 23; // Compatibility Format Interrupt Status
inline constexpr uint32_t VTD_GSTS_ONES_MASK = 0x96FFFFFFu; // Preserved command bits (exclude one-shot SRTP/WBF/SFL/SIRTP)

inline constexpr uint64_t VTD_SL_R       = 1ULL << 0; // Read permission
inline constexpr uint64_t VTD_SL_W       = 1ULL << 1; // Write permission
inline constexpr uint64_t VTD_SL_PS      = 1ULL << 7; // Superpage (2 MiB PDE / 1 GiB PDPTE)

class BareMetalVtdIommu129 {
private:
    volatile uint32_t m_lock{0};
    uint64_t m_mmioVa{0};
    uint64_t m_capReg{0};
    uint64_t m_ecapReg{0};
    uint32_t m_froOffset{0x220u};
    uint32_t m_iroOffset{0x100u};
    uint32_t m_nfrCount{1u};

    bool     m_active{false};
    bool     m_rtps{false};
    bool     m_tes{false};
    uint32_t m_awLevels{4u};
    uint32_t m_mappedGb{8u};
    uint32_t m_gstsBefore{0};
    uint32_t m_gstsAfter{0};
    uint64_t m_rootTablePhys{0};
    uint64_t m_slPml4Phys{0};
    uint64_t m_guardPagePhys{0};
    uint32_t m_guardPtIdx{0};
    uint32_t m_contextInvCount{0};
    uint32_t m_iotlbInvCount{0};

    // Live Hardware DMA Fault Proof Telemetry
    bool     m_faultTestPassed{false};
    bool     m_faultBlockedNvme{false};
    bool     m_faultGuardIntact{false};
    bool     m_faultFrcdValid{false};
    uint32_t m_faultReason{0};
    uint32_t m_faultSourceId{0};
    uint64_t m_faultAddr{0};
    bool     m_remapReadBackOk{false};
    uint32_t m_fstsBeforeClear{0};
    uint32_t m_fstsAfterClear{0};

    // Milestone 132: Live Intel VT-d Queued Invalidation (QIES=1) & Interrupt Remapping (IRES=1, EIM=1, IRTEs)
    bool     m_qiSupported{false};
    bool     m_qiActive{false};
    bool     m_irSupported{false};
    bool     m_eimSupported{false};
    bool     m_eimActive{false};
    bool     m_irtps{false};
    bool     m_ires{false};
    bool     m_cfiStrict{false};
    uint32_t m_gstsFinal{0};
    uint64_t m_iqaPhys{0};
    uint64_t m_irtaPhys{0};
    uint32_t m_qiTailBytes{0};
    uint32_t m_qiWaitSeq{0};
    uint32_t m_iecInvCount{0};
    uint32_t m_irteCount{0};
    bool     m_nvmeRemappable{false};
    uint32_t m_nvmeMsgAddr{0};
    uint32_t m_nvmeIrqDelta{0};
    bool     m_nicRemappable{false};
    uint32_t m_nicMsgAddr{0};
    bool     m_ioApicRemappable{false};
    bool     m_nvmeSvtVerified{false};

    // Milestone 143: Strict Non-Identity Per-BDF VT-d IOVA Domains (NVMe DID=2 vs e1000e DID=3)
    bool     m_perBdfDomainsActive{false};
    uint32_t m_nvmeDomainId{0};
    uint32_t m_nicDomainId{0};
    uint32_t m_nvmePciBdf{0};
    uint32_t m_nicPciBdf{0};
    bool     m_nvmeNonIdentityDmaOk{false};
    bool     m_crossDevFaultTrapped{false};
    uint32_t m_crossDevFaultReason{0};
    uint32_t m_crossDevFaultSid{0};
    uint64_t m_crossDevFaultAddr{0};
    bool     m_crossDevNicBufIntact{false};
    uint64_t m_nvmeBackingPhys{0};
    uint64_t m_nicBackingPhys{0};

    static inline uint64_t toPhys(const void* p) noexcept {
        uint64_t a = reinterpret_cast<uint64_t>(p);
        if (a >= 0xFFFFF80000000000ULL) return a - 0xFFFFF80000000000ULL;
        return a;
    }

    inline uint32_t rd32(uint32_t off) const noexcept {
        return *reinterpret_cast<const volatile uint32_t*>(m_mmioVa + off);
    }
    inline void wr32(uint32_t off, uint32_t val) const noexcept {
        *reinterpret_cast<volatile uint32_t*>(m_mmioVa + off) = val;
    }
    inline uint64_t rd64(uint32_t off) const noexcept {
        return *reinterpret_cast<const volatile uint64_t*>(m_mmioVa + off);
    }
    inline void wr64(uint32_t off, uint64_t val) const noexcept {
        *reinterpret_cast<volatile uint64_t*>(m_mmioVa + off) = val;
    }

    static inline void flushMemoryBarrier() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
    }

    bool submitQiDescAndWaitLocked(uint64_t descLo, uint64_t descHi) noexcept {
        if (!m_qiActive || m_mmioVa == 0ULL) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t slot0 = (m_qiTailBytes / 16u) & 0xFFu;
        uint32_t slot1 = (slot0 + 1u) & 0xFFu;
        s_vtdQiQueue[slot0 * 2u + 0u] = descLo;
        s_vtdQiQueue[slot0 * 2u + 1u] = descHi;

        uint32_t seq = ++m_qiWaitSeq;
        s_vtdQiWaitStatus = 0u;
        uint64_t waitPhys = toPhys(const_cast<uint32_t*>(&s_vtdQiWaitStatus));
        // Type 0x05 = Invalidation Wait Descriptor | SW (bit 5) = 1 | StatusData = seq in [63:32]
        s_vtdQiQueue[slot1 * 2u + 0u] = 0x05ULL | (1ULL << 5) | (static_cast<uint64_t>(seq) << 32);
        s_vtdQiQueue[slot1 * 2u + 1u] = waitPhys;
        flushMemoryBarrier();

        m_qiTailBytes = ((slot1 + 1u) & 0xFFu) * 16u;
        wr64(VTD_REG_IQT, static_cast<uint64_t>(m_qiTailBytes));

        for (uint32_t spin = 0; spin < 2000000u; ++spin) {
            if (s_vtdQiWaitStatus == seq) return true;
            __asm__ __volatile__("pause");
        }
#else
        (void)descLo; (void)descHi;
#endif
        return false;
    }

    void invalidateContextGlobalLocked() noexcept {
        if (m_mmioVa == 0ULL) return;
        if (m_qiActive) {
            // QI Type 0x01 = Context-Cache Invalidate Descriptor | G = 01b (Global, bit 4)
            (void)submitQiDescAndWaitLocked(0x01ULL | (1ULL << 4), 0ULL);
            m_contextInvCount++;
            return;
        }
        // CCMD: ICC (bit 63) | CIRG = 01b Global Invalidation (bit 61)
        wr64(VTD_REG_CCMD, (1ULL << 63) | (1ULL << 61));
        for (uint32_t i = 0; i < 1000000u; ++i) {
            if ((rd64(VTD_REG_CCMD) & (1ULL << 63)) == 0ULL) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
        m_contextInvCount++;
    }

    void invalidateIotlbGlobalLocked() noexcept {
        if (m_mmioVa == 0ULL) return;
        if (m_qiActive) {
            // QI Type 0x02 = IOTLB Invalidate Descriptor | G = 01b (Global, bit 4) | DW (bit 6) | DR (bit 7)
            (void)submitQiDescAndWaitLocked(0x02ULL | (1ULL << 4) | (1ULL << 6) | (1ULL << 7), 0ULL);
            m_iotlbInvCount++;
            return;
        }
        // IOTLB Register is at (IRO * 16) + 0x08
        // IVT (bit 63) | IIRG = 01b Global (bit 60) | DR (bit 49) | DW (bit 48)
        uint32_t iotlbReg = m_iroOffset + 0x08u;
        wr64(iotlbReg, (1ULL << 63) | (1ULL << 60) | (1ULL << 49) | (1ULL << 48));
        for (uint32_t i = 0; i < 1000000u; ++i) {
            if ((rd64(iotlbReg) & (1ULL << 63)) == 0ULL) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
        m_iotlbInvCount++;
    }

    void invalidateIecGlobalLocked() noexcept {
        if (!m_qiActive || m_mmioVa == 0ULL) return;
        // QI Type 0x04 = Interrupt Entry Cache (IEC) Invalidate Descriptor | G = 0 (Global)
        if (submitQiDescAndWaitLocked(0x04ULL, 0ULL)) {
            m_iecInvCount++;
        }
    }

public:
    static BareMetalVtdIommu129& get() noexcept {
        static BareMetalVtdIommu129 s_instance;
        return s_instance;
    }

    /**
     * @brief Build Root/Context/4-Level SL DMA Page Tables and activate live hardware
     *        Intel VT-d DMA Remapping (GSTS.RTPS=1, GSTS.TES=1) on DRHD0!
     */
    bool initializeAndEnable(uint64_t vtdMmioVa, uint64_t capReg, uint64_t ecapReg) noexcept {
        m_active = m_rtps = m_tes = false;
        if (vtdMmioVa == 0ULL || capReg == 0ULL) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        m_mmioVa  = vtdMmioVa;
        m_capReg  = capReg;
        m_ecapReg = ecapReg;

        m_froOffset = static_cast<uint32_t>(((capReg >> 24) & 0x3FFULL) * 16ULL);
        m_nfrCount  = static_cast<uint32_t>(((capReg >> 40) & 0xFFULL) + 1ULL);
        m_iroOffset = static_cast<uint32_t>(((ecapReg >> 8) & 0x3FFULL) * 16ULL);
        if (m_froOffset == 0u || m_froOffset >= 0xF00u) m_froOffset = 0x220u;
        if (m_iroOffset == 0u || m_iroOffset >= 0xF00u) m_iroOffset = 0x100u;

        uint32_t sagaw = static_cast<uint32_t>((capReg >> 8) & 0x1FULL);
        uint32_t sllps = static_cast<uint32_t>((capReg >> 34) & 0xFULL);
        bool supports4Level = (sagaw & (1u << 2)) != 0u; // 48-bit AGAW (AW=2)
        bool supports3Level = (sagaw & (1u << 1)) != 0u; // 39-bit AGAW (AW=1)
        if (!supports4Level && !supports3Level) return false;

        m_awLevels = supports4Level ? 4u : 3u;
        uint64_t ctxAwBits = supports4Level ? 2ULL : 1ULL; // AW field in Context Entry high qword

        std::memset(s_vtdRootTable,     0, sizeof(s_vtdRootTable));
        std::memset(s_vtdContextTables, 0, sizeof(s_vtdContextTables));
        std::memset(s_vtdSlPml4,        0, sizeof(s_vtdSlPml4));
        std::memset(s_vtdSlPdpt,        0, sizeof(s_vtdSlPdpt));
        std::memset(s_vtdSlPds,         0, sizeof(s_vtdSlPds));
        std::memset(s_vtdSlGuardPt,     0, sizeof(s_vtdSlGuardPt));
        std::memset(s_vtdDmaGuardPage,  0xCC, sizeof(s_vtdDmaGuardPage));

        // 1. Build Second-Level Page Tables (Domain 1: authorized 0..8 GiB via 2 MiB pages,
        //    plus 8..64 GiB via 1 GiB huge pages when SLLPS bit 1 is supported)
        uint64_t slPdptPhys = toPhys(s_vtdSlPdpt);
        uint64_t slPml4Phys = toPhys(s_vtdSlPml4);
        s_vtdSlPml4[0] = slPdptPhys | VTD_SL_R | VTD_SL_W;

        for (uint64_t gb = 0; gb < 8ULL; ++gb) {
            uint64_t pdPhys = toPhys(&s_vtdSlPds[gb][0]);
            s_vtdSlPdpt[gb] = pdPhys | VTD_SL_R | VTD_SL_W;
            for (uint64_t pd = 0; pd < 512ULL; ++pd) {
                uint64_t phys = (gb << 30) | (pd << 21);
                s_vtdSlPds[gb][pd] = phys | VTD_SL_R | VTD_SL_W | VTD_SL_PS;
            }
        }
        m_mappedGb = 8u;
        if ((sllps & 2u) != 0u) {
            // Reserve 8..9 GiB (gb=8: 0x200000000..0x23FFFFFFF) UNMAPPED in Domain 1 for Per-BDF Private IOVAs!
            s_vtdSlPdpt[8] = 0ULL;
            for (uint64_t gb = 9ULL; gb < 64ULL; ++gb) {
                s_vtdSlPdpt[gb] = (gb << 30) | VTD_SL_R | VTD_SL_W | VTD_SL_PS;
            }
            m_mappedGb = 64u;
        }

        // 2. Carve dedicated 4 KiB SL-PT around s_vtdDmaGuardPage and lock s_vtdDmaGuardPage DMA-FORBIDDEN (R=0, W=0)!
        m_guardPagePhys = toPhys(s_vtdDmaGuardPage) & ~0xFFFULL;
        if (m_guardPagePhys < (8ULL << 30)) {
            uint64_t gGb = (m_guardPagePhys >> 30) & 0x7ULL;
            uint64_t gPd = (m_guardPagePhys >> 21) & 0x1FFULL;
            uint64_t gPt = (m_guardPagePhys >> 12) & 0x1FFULL;
            uint64_t base2Mb = m_guardPagePhys & ~0x1FFFFFULL;
            for (uint64_t k = 0; k < 512ULL; ++k) {
                s_vtdSlGuardPt[k] = (base2Mb + (k << 12)) | VTD_SL_R | VTD_SL_W;
            }
            s_vtdSlGuardPt[gPt] = 0ULL; // R=0, W=0 -> Hardware VT-d DMA Fault Trap!
            m_guardPtIdx = static_cast<uint32_t>(gPt);
            s_vtdSlPds[gGb][gPd] = toPhys(s_vtdSlGuardPt) | VTD_SL_R | VTD_SL_W;
        }

        // 3. Populate Context Tables (all dev:fn translated through Domain 1 SL Page Table, T=00, FPD=0!)
        uint64_t slRootPhys = supports4Level ? slPml4Phys : slPdptPhys;
        uint64_t ctxLo = (slRootPhys & ~0xFFFULL) | 1ULL; // P=1, FPD=0 (fault recording ON!), T=00 (SL translation!)
        uint64_t ctxHi = (1ULL << 8) | ctxAwBits;        // DID=1, AW=2 (48-bit) or 1 (39-bit)
        for (size_t t = 0; t < 4u; ++t) {
            for (size_t devfn = 0; devfn < 256u; ++devfn) {
                s_vtdContextTables[t][devfn * 2u + 0u] = ctxLo;
                s_vtdContextTables[t][devfn * 2u + 1u] = ctxHi;
            }
        }

        // 4. Populate Root Table (Buses 0..2 get private Context Tables, Buses 3..255 share table 3)
        for (size_t bus = 0; bus < 256u; ++bus) {
            size_t tblIdx = (bus < 3u) ? bus : 3u;
            uint64_t ctPhys = toPhys(&s_vtdContextTables[tblIdx][0]);
            s_vtdRootTable[bus * 2u + 0u] = (ctPhys & ~0xFFFULL) | 1ULL; // Present=1
            s_vtdRootTable[bus * 2u + 1u] = 0ULL;
        }

        m_rootTablePhys = toPhys(s_vtdRootTable);
        m_slPml4Phys    = slRootPhys;
        flushMemoryBarrier();

        // 5. Program RTADDR_REG and pulse GCMD.SRTP -> wait for GSTS.RTPS == 1
        m_gstsBefore = rd32(VTD_REG_GSTS);
        wr64(VTD_REG_RTADDR, m_rootTablePhys); // Legacy Root Table Mode (RTT bits 11:10 = 00)
        uint32_t gcmdBase = m_gstsBefore & VTD_GSTS_ONES_MASK;
        wr32(VTD_REG_GCMD, gcmdBase | VTD_GCMD_SRTP);
        for (uint32_t i = 0; i < 1000000u; ++i) {
            if ((rd32(VTD_REG_GSTS) & VTD_GSTS_RTPS) != 0u) { m_rtps = true; break; }
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
        if (!m_rtps) return false;

        // 6. Global Context-Cache Invalidation + Global IOTLB Invalidation (Intel VT-d Spec §11.4.4.1)
        invalidateContextGlobalLocked();
        invalidateIotlbGlobalLocked();

        // 7. Enable Hardware DMA Remapping (GCMD.TE = 1 -> wait for GSTS.TES == 1!)
        gcmdBase = rd32(VTD_REG_GSTS) & VTD_GSTS_ONES_MASK;
        wr32(VTD_REG_GCMD, gcmdBase | VTD_GCMD_TE);
        for (uint32_t i = 0; i < 1000000u; ++i) {
            uint32_t s = rd32(VTD_REG_GSTS);
            if ((s & VTD_GSTS_TES) != 0u) {
                m_tes = true;
                m_gstsAfter = s;
                break;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause");
#endif
        }
        m_active = (m_rtps && m_tes);
        return m_active;
#else
        (void)vtdMmioVa; (void)capReg; (void)ecapReg;
        return false;
#endif
    }

    /**
     * @brief Dynamically map or unmap the dedicated 4 KiB DMA Guard Page & flush IOTLB!
     */
    void setGuardPageDmaAccess(bool allowRead, bool allowWrite) noexcept {
        if (!m_active || m_guardPagePhys == 0ULL) return;
        uint64_t perms = (allowRead ? VTD_SL_R : 0ULL) | (allowWrite ? VTD_SL_W : 0ULL);
        s_vtdSlGuardPt[m_guardPtIdx] = (perms != 0ULL) ? (m_guardPagePhys | perms) : 0ULL;
        flushMemoryBarrier();
        invalidateIotlbGlobalLocked();
    }

    /**
     * @brief LIVE HARDWARE INTEL VT-d DMA FAULT PROOF AGAINST REAL PCIe NVMe CONTROLLER!
     *        1. Unmaps s_vtdDmaGuardPage (R=0, W=0), fills with 0xCC, clears FSTS/FRCD.
     *        2. Triggers real PCIe NVMe DMA Read(LBA 0) -> phys(s_vtdDmaGuardPage).
     *        3. Proves VT-d blocked NVMe in hardware (NVMe error + buffer 100% 0xCC + FRCD_REG latched SID & Addr!).
     *        4. Clears FRCD_REG & FSTS_REG cleanly.
     *        5. Remaps s_vtdDmaGuardPage (R|W) + IOTLB flush -> proves NVMe DMA Read now SUCCEEDS with MBR 0x55 0xAA!
     *        6. Re-locks s_vtdDmaGuardPage (R=0, W=0) permanently!
     */
    bool runHardwareDmaFaultProof(
        bool (*nvmeReadToPhysFn)(uint64_t lba, uint64_t dstPhys) noexcept,
        uint16_t expectedNvmeSid
    ) noexcept {
        m_faultTestPassed = m_faultBlockedNvme = m_faultGuardIntact = m_faultFrcdValid = m_remapReadBackOk = false;
        if (!m_active || !nvmeReadToPhysFn || m_guardPagePhys == 0ULL) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Clear any stale faults first
        for (uint32_t i = 0; i < m_nfrCount && i < 16u; ++i) {
            uint64_t hi = rd64(m_froOffset + i * 16u + 8u);
            if (hi & (1ULL << 63)) {
                wr64(m_froOffset + i * 16u + 8u, (1ULL << 63)); // W1C Fault bit
            }
        }
        wr32(VTD_REG_FSTS, 0x7Fu); // Clear PFO/PPF/AFO/APF/IQE/ICE/ITE

        // Mask fault interrupt so polling reads FRCD cleanly without spurious IRQ
        wr32(VTD_REG_FECTL, 1u << 31);

        // Step 1: Lock guard page R=0, W=0 & fill with sentinel 0xCC
        std::memset(s_vtdDmaGuardPage, 0xCC, sizeof(s_vtdDmaGuardPage));
        setGuardPageDmaAccess(false, false);

        // Step 2: Issue real PCIe NVMe DMA Read of LBA 0 targeting unmapped guard page!
        // Note: Per PCIe spec, NVMe Read performs a Posted Memory Write TLP to host RAM;
        // Intel VT-d drops the unauthorized posted write in hardware (leaving RAM 100% 0xCC)
        // and latches FRCD_REG (F=1, FR=0x05 Write Fault, SID=0x0020 NVMe, FI=guardPagePhys).
        (void)nvmeReadToPhysFn(0ULL, m_guardPagePhys);

        // Step 3: Verify ZERO bytes of guard page were corrupted by rogue DMA!
        bool intact = true;
        for (size_t i = 0; i < 4096u; ++i) {
            if (s_vtdDmaGuardPage[i] != 0xCCu) { intact = false; break; }
        }
        m_faultGuardIntact = intact;

        // Step 4: Inspect live hardware VT-d FSTS & FRCD_REG (128-bit Fault Recording Register)!
        m_fstsBeforeClear = rd32(VTD_REG_FSTS);
        for (uint32_t i = 0; i < m_nfrCount && i < 16u; ++i) {
            uint64_t lo = rd64(m_froOffset + i * 16u + 0u);
            uint64_t hi = rd64(m_froOffset + i * 16u + 8u);
            if ((hi & (1ULL << 63)) != 0ULL) {
                m_faultFrcdValid = true;
                m_faultAddr      = lo & ~0xFFFULL;
                m_faultSourceId  = static_cast<uint32_t>(hi & 0xFFFFULL);
                m_faultReason    = static_cast<uint32_t>((hi >> 32) & 0xFFULL);
                // Clear FRCD Fault bit (W1C bit 63)
                wr64(m_froOffset + i * 16u + 8u, (1ULL << 63));
                break;
            }
        }
        wr32(VTD_REG_FSTS, 0x7Fu);
        m_fstsAfterClear = rd32(VTD_REG_FSTS);
        m_faultBlockedNvme = (m_faultGuardIntact && m_faultFrcdValid && (m_faultReason == 0x05u || m_faultReason == 0x06u));

        // Step 5: Authorize s_vtdDmaGuardPage (R=1, W=1) + flush IOTLB -> verify NVMe DMA Read SUCCEEDS!
        setGuardPageDmaAccess(true, true);
        bool remapOk = nvmeReadToPhysFn(0ULL, m_guardPagePhys);
        // Verify genuine GPT protective MBR signature 0x55 0xAA at byte 510..511!
        m_remapReadBackOk = (remapOk && s_vtdDmaGuardPage[510] == 0x55u && s_vtdDmaGuardPage[511] == 0xAAu);

        // Step 6: Permanently re-lock DMA Guard Page (R=0, W=0) + scrub buffer
        std::memset(s_vtdDmaGuardPage, 0xCC, sizeof(s_vtdDmaGuardPage));
        setGuardPageDmaAccess(false, false);

        bool sidMatch  = (expectedNvmeSid == 0u) || (m_faultSourceId == static_cast<uint32_t>(expectedNvmeSid));
        bool addrMatch = (m_faultAddr == m_guardPagePhys);
        m_faultTestPassed = (m_faultBlockedNvme && m_faultGuardIntact && m_faultFrcdValid &&
                             sidMatch && addrMatch && m_remapReadBackOk && (m_fstsAfterClear & 0x3u) == 0u);
        return m_faultTestPassed;
#else
        (void)expectedNvmeSid;
        return false;
#endif
    }

    [[nodiscard]] bool     isActive() const noexcept { return m_active; }
    [[nodiscard]] bool     isRtps() const noexcept { return m_rtps; }
    [[nodiscard]] bool     isTes() const noexcept { return m_tes; }
    [[nodiscard]] uint32_t getAwLevels() const noexcept { return m_awLevels; }
    [[nodiscard]] uint32_t getMappedGb() const noexcept { return m_mappedGb; }
    [[nodiscard]] uint32_t getGstsBefore() const noexcept { return m_gstsBefore; }
    [[nodiscard]] uint32_t getGstsAfter() const noexcept { return m_gstsAfter; }
    [[nodiscard]] uint64_t getCapReg() const noexcept { return m_capReg; }
    [[nodiscard]] uint64_t getEcapReg() const noexcept { return m_ecapReg; }
    [[nodiscard]] uint64_t getRootTablePhys() const noexcept { return m_rootTablePhys; }
    [[nodiscard]] uint64_t getSlPml4Phys() const noexcept { return m_slPml4Phys; }
    [[nodiscard]] uint32_t getContextInvCount() const noexcept { return m_contextInvCount; }
    [[nodiscard]] uint32_t getIotlbInvCount() const noexcept { return m_iotlbInvCount; }
    [[nodiscard]] bool     isFaultTestPassed() const noexcept { return m_faultTestPassed; }
    [[nodiscard]] bool     isFaultBlockedNvme() const noexcept { return m_faultBlockedNvme; }
    [[nodiscard]] bool     isFaultGuardIntact() const noexcept { return m_faultGuardIntact; }
    [[nodiscard]] bool     isFaultFrcdValid() const noexcept { return m_faultFrcdValid; }
    [[nodiscard]] uint32_t getFaultReason() const noexcept { return m_faultReason; }
    [[nodiscard]] uint32_t getFaultSourceId() const noexcept { return m_faultSourceId; }
    [[nodiscard]] uint64_t getFaultAddr() const noexcept { return m_faultAddr; }
    [[nodiscard]] bool     isRemapReadBackOk() const noexcept { return m_remapReadBackOk; }
    [[nodiscard]] uint32_t getFstsBeforeClear() const noexcept { return m_fstsBeforeClear; }
    [[nodiscard]] uint32_t getFstsAfterClear() const noexcept { return m_fstsAfterClear; }

    // ========================================================================
    // Milestone 132: Live Hardware Intel VT-d Queued Invalidation (QIES=1) +
    //                Interrupt Remapping (IRES=1, EIM=1, 128-Bit IRTEs w/ SVT=1)!
    // ========================================================================
    static constexpr uint32_t buildRemappableMsiAddress(uint16_t irteHandle) noexcept {
        // Intel VT-d Spec §5.1.2.2: Bit 4 = Interrupt Format (1=Remappable), SHV=0 (bit 3=0)
        return 0xFEE00000u | (1u << 4) |
               ((static_cast<uint32_t>(irteHandle) & 0x7FFFu) << 5) |
               (((static_cast<uint32_t>(irteHandle) >> 15) & 1u) << 2);
    }

    bool programIrteEntry(
        uint16_t handle,
        uint8_t vector,
        uint32_t destApicId,
        bool levelTriggered,
        uint16_t pciSourceId,
        bool verifySourceId
    ) noexcept {
        if (handle >= 256u) return false;
        uint64_t dstField = m_eimActive
                            ? (static_cast<uint64_t>(destApicId) << 32)
                            : (static_cast<uint64_t>(destApicId & 0xFFu) << 40);
        uint64_t lo = 1ULL |                                        // P = 1 (Present)
                      (levelTriggered ? (1ULL << 4) : 0ULL) |       // TM (0=Edge, 1=Level)
                      (static_cast<uint64_t>(vector) << 16) |       // V = IDT Vector
                      dstField;                                     // DST = x2APIC/xAPIC ID
        uint64_t hi = static_cast<uint64_t>(pciSourceId) |          // SID = PCIe BDF
                      ((verifySourceId && pciSourceId != 0u) ? (1ULL << 18) : 0ULL); // SVT = 01 (Verify SID/SQ=0)
        s_vtdIrtaTable[static_cast<size_t>(handle) * 2u + 0u] = lo;
        s_vtdIrtaTable[static_cast<size_t>(handle) * 2u + 1u] = hi;
        flushMemoryBarrier();
        if (static_cast<uint32_t>(handle) + 1u > m_irteCount) {
            m_irteCount = static_cast<uint32_t>(handle) + 1u;
        }
        if (m_qiActive && m_ires) {
            invalidateIecGlobalLocked();
        }
        return true;
    }

    /**
     * @brief Arm Intel VT-d Queued Invalidation (IQA/IQT -> GSTS.QIES=1) and
     *        Interrupt Remapping (IRTA/EIME -> GSTS.IRTPS=1, GSTS.IRES=1, strict CFI=0)!
     */
    bool initializeQueuedInvalidationAndInterruptRemapping(
        bool x2ApicActive,
        uint16_t nvmeSid,
        uint16_t nicSid
    ) noexcept {
        if (!m_active || m_mmioVa == 0ULL) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        m_qiSupported  = ((m_ecapReg & (1ULL << 1)) != 0ULL);
        m_irSupported  = ((m_ecapReg & (1ULL << 3)) != 0ULL);
        m_eimSupported = ((m_ecapReg & (1ULL << 4)) != 0ULL);
        if (!m_qiSupported || !m_irSupported) return false;

        std::memset(s_vtdQiQueue,   0, sizeof(s_vtdQiQueue));
        std::memset(s_vtdIrtaTable, 0, sizeof(s_vtdIrtaTable));
        m_iqaPhys  = toPhys(s_vtdQiQueue);
        m_irtaPhys = toPhys(s_vtdIrtaTable);
        m_qiTailBytes = 0u;
        m_eimActive   = (m_eimSupported && x2ApicActive);

        // 1. Enable Queued Invalidation (IQT=0, IQA=qiPhys | QS=0 (256 entries), GCMD.QIE -> GSTS.QIES=1)
        wr64(VTD_REG_IQT, 0ULL);
        wr64(VTD_REG_IQA, m_iqaPhys & ~0xFFFULL);
        flushMemoryBarrier();
        uint32_t gcmdBase = rd32(VTD_REG_GSTS) & VTD_GSTS_ONES_MASK;
        wr32(VTD_REG_GCMD, gcmdBase | VTD_GCMD_QIE);
        for (uint32_t i = 0; i < 1000000u; ++i) {
            if ((rd32(VTD_REG_GSTS) & VTD_GSTS_QIES) != 0u) { m_qiActive = true; break; }
            __asm__ __volatile__("pause");
        }
        if (!m_qiActive) return false;

        // 2. Populate canonical 128-bit IRTEs BEFORE enabling IRE:
        //    IRTE[0]: ACPI SCI (Vector 0x39, Dest APIC 0, Level)
        //    IRTE[1]: PCIe NVMe MSI-X (Vector 0x42, Dest APIC 0, Edge, SVT=1 verified against NVMe BDF!)
        //    IRTE[2]: Intel e1000e MSI (Vector 0x43, Dest APIC 0, Edge, SVT=1 verified against e1000e BDF!)
        //    IRTE[3]: Cross-Core AP2 MSI-X (Vector 0x56, Dest APIC 2, Edge)
        (void)programIrteEntry(0u, 0x39u, 0u, true,  0u,      false);
        (void)programIrteEntry(1u, 0x42u, 0u, false, nvmeSid, nvmeSid != 0u);
        (void)programIrteEntry(2u, 0x43u, 0u, false, nicSid,  nicSid != 0u);
        (void)programIrteEntry(3u, 0x56u, 2u, false, 0u,      false);
        m_nvmeSvtVerified = (nvmeSid != 0u);

        // 3. Program IRTA_REG (Base | EIME (bit 11) | Size=7 (256 entries)) & pulse GCMD.SIRTP -> GSTS.IRTPS=1
        uint64_t irtaVal = (m_irtaPhys & ~0xFFFULL) | (m_eimActive ? (1ULL << 11) : 0ULL) | 7ULL;
        wr64(VTD_REG_IRTA, irtaVal);
        flushMemoryBarrier();
        gcmdBase = rd32(VTD_REG_GSTS) & VTD_GSTS_ONES_MASK;
        wr32(VTD_REG_GCMD, gcmdBase | VTD_GCMD_SIRTP);
        for (uint32_t i = 0; i < 1000000u; ++i) {
            if ((rd32(VTD_REG_GSTS) & VTD_GSTS_IRTPS) != 0u) { m_irtps = true; break; }
            __asm__ __volatile__("pause");
        }
        if (!m_irtps) return false;

        // 4. Mandatory Global IEC Invalidation via Queued Invalidation BEFORE GCMD.IRE (Intel VT-d Spec §11.4.4.1)
        invalidateIecGlobalLocked();

        // 5. Enable Interrupt Remapping (GCMD.IRE = 1) with STRICT CFI = 0 (no legacy format bypass!)
        gcmdBase = (rd32(VTD_REG_GSTS) & VTD_GSTS_ONES_MASK) & ~VTD_GCMD_CFI;
        wr32(VTD_REG_GCMD, gcmdBase | VTD_GCMD_IRE);
        for (uint32_t i = 0; i < 1000000u; ++i) {
            uint32_t s = rd32(VTD_REG_GSTS);
            if ((s & VTD_GSTS_IRES) != 0u) {
                m_ires      = true;
                m_gstsFinal = s;
                m_gstsAfter = s;
                m_cfiStrict = ((s & VTD_GSTS_CFIS) == 0u);
                break;
            }
            __asm__ __volatile__("pause");
        }
        return m_ires;
#else
        (void)x2ApicActive; (void)nvmeSid; (void)nicSid;
        return false;
#endif
    }

    bool flushQiIotlbAndIec() noexcept {
        if (!m_qiActive) return false;
        invalidateIotlbGlobalLocked();
        invalidateIecGlobalLocked();
        return true;
    }

    void noteNvmeRemappable(uint32_t msgAddr, uint32_t irqDelta) noexcept {
        m_nvmeRemappable = true;
        m_nvmeMsgAddr    = msgAddr;
        m_nvmeIrqDelta   = irqDelta;
    }

    void noteNicRemappable(uint32_t msgAddr) noexcept {
        m_nicRemappable = true;
        m_nicMsgAddr    = msgAddr;
    }

    void noteIoApicRemappable() noexcept { m_ioApicRemappable = true; }

    [[nodiscard]] bool     isQiSupported() const noexcept { return m_qiSupported; }
    [[nodiscard]] bool     isQiActive() const noexcept { return m_qiActive; }
    [[nodiscard]] bool     isIrSupported() const noexcept { return m_irSupported; }
    [[nodiscard]] bool     isEimSupported() const noexcept { return m_eimSupported; }
    [[nodiscard]] bool     isEimActive() const noexcept { return m_eimActive; }
    [[nodiscard]] bool     isIrtps() const noexcept { return m_irtps; }
    [[nodiscard]] bool     isIres() const noexcept { return m_ires; }
    [[nodiscard]] bool     isCfiStrict() const noexcept { return m_cfiStrict; }
    [[nodiscard]] uint32_t getGstsFinal() const noexcept { return m_gstsFinal ? m_gstsFinal : m_gstsAfter; }
    [[nodiscard]] uint64_t getIqaPhys() const noexcept { return m_iqaPhys; }
    [[nodiscard]] uint64_t getIrtaPhys() const noexcept { return m_irtaPhys; }
    [[nodiscard]] uint32_t getQiWaitSeq() const noexcept { return m_qiWaitSeq; }
    [[nodiscard]] uint32_t getIecInvCount() const noexcept { return m_iecInvCount; }
    [[nodiscard]] uint32_t getIrteCount() const noexcept { return m_irteCount; }
    [[nodiscard]] bool     isNvmeRemappable() const noexcept { return m_nvmeRemappable; }
    [[nodiscard]] uint32_t getNvmeMsgAddr() const noexcept { return m_nvmeMsgAddr; }
    [[nodiscard]] uint32_t getNvmeIrqDelta() const noexcept { return m_nvmeIrqDelta; }
    [[nodiscard]] bool     isNicRemappable() const noexcept { return m_nicRemappable; }
    [[nodiscard]] uint32_t getNicMsgAddr() const noexcept { return m_nicMsgAddr; }
    [[nodiscard]] bool     isIoApicRemappable() const noexcept { return m_ioApicRemappable; }
    [[nodiscard]] bool     isNvmeSvtVerified() const noexcept { return m_nvmeSvtVerified; }

    // ========================================================================
    // Milestone 143: Strict Non-Identity Per-BDF VT-d IOVA Domains
    //                (NVMe DID=2 @ IOVA 0x200000000 vs e1000e DID=3 @ IOVA 0x200100000)
    // ========================================================================
    bool runPerBdfIsolationProof(
        bool (*nvmeReadToPhysFn)(uint64_t lba, uint64_t dstPhys) noexcept
    ) noexcept {
        m_nvmeNonIdentityDmaOk = false;
        m_crossDevFaultTrapped = false;
        m_crossDevFaultReason  = 0u;
        m_crossDevFaultSid     = 0u;
        m_crossDevFaultAddr    = 0ULL;
        m_crossDevNicBufIntact = false;
        if (!m_perBdfDomainsActive || !nvmeReadToPhysFn) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Clear any prior fault records
        for (uint32_t i = 0; i < m_nfrCount && i < 16u; ++i) {
            uint64_t hi = rd64(m_froOffset + i * 16u + 8u);
            if (hi & (1ULL << 63)) wr64(m_froOffset + i * 16u + 8u, (1ULL << 63));
        }
        wr32(VTD_REG_FSTS, 0x7Fu);
        wr32(VTD_REG_FECTL, 1u << 31);

        // Step 1: Real PCIe NVMe DMA Read(LBA 0) to NON-IDENTITY private IOVA 0x200000000 (DID=2)
        //         Hardware VT-d translates IOVA 0x200000000 -> PA(s_vtdNvmeIovaBuf) (< 4 GiB)!
        std::memset(s_vtdNvmeIovaBuf, 0x00, sizeof(s_vtdNvmeIovaBuf));
        flushMemoryBarrier();
        bool dmaOk = nvmeReadToPhysFn(0ULL, micant::abi::MICA_VTD143_NVME_IOVA);
        flushMemoryBarrier();
        m_nvmeNonIdentityDmaOk = (dmaOk &&
                                  (micant::abi::MICA_VTD143_NVME_IOVA != m_nvmeBackingPhys) &&
                                  s_vtdNvmeIovaBuf[510] == 0x55u &&
                                  s_vtdNvmeIovaBuf[511] == 0xAAu);

        // Step 2: Rogue Cross-Device DMA Attack — NVMe (DID=2) attempts Read(LBA 0) targeting
        //         e1000e's private IOVA 0x200100000 (mapped ONLY in DID=3, UNMAPPED in DID=2)!
        std::memset(s_vtdNicIovaBuf, 0xA5, sizeof(s_vtdNicIovaBuf));
        flushMemoryBarrier();
        (void)nvmeReadToPhysFn(0ULL, micant::abi::MICA_VTD143_NIC_IOVA);
        flushMemoryBarrier();

        bool nicIntact = true;
        for (size_t i = 0; i < 4096u; ++i) {
            if (s_vtdNicIovaBuf[i] != 0xA5u) { nicIntact = false; break; }
        }
        m_crossDevNicBufIntact = nicIntact;

        bool frcdLatched = false;
        for (uint32_t i = 0; i < m_nfrCount && i < 16u; ++i) {
            uint64_t lo = rd64(m_froOffset + i * 16u + 0u);
            uint64_t hi = rd64(m_froOffset + i * 16u + 8u);
            if ((hi & (1ULL << 63)) != 0ULL) {
                frcdLatched           = true;
                m_crossDevFaultAddr   = lo & ~0xFFFULL;
                m_crossDevFaultSid    = static_cast<uint32_t>(hi & 0xFFFFULL);
                m_crossDevFaultReason = static_cast<uint32_t>((hi >> 32) & 0xFFULL);
                wr64(m_froOffset + i * 16u + 8u, (1ULL << 63));
                break;
            }
        }
        wr32(VTD_REG_FSTS, 0x7Fu);

        m_crossDevFaultTrapped = (frcdLatched &&
                                  m_crossDevNicBufIntact &&
                                  m_crossDevFaultSid == m_nvmePciBdf &&
                                  m_crossDevFaultAddr == micant::abi::MICA_VTD143_NIC_IOVA &&
                                  (m_crossDevFaultReason == 0x05u || m_crossDevFaultReason == 0x06u));
        return m_nvmeNonIdentityDmaOk && m_crossDevFaultTrapped;
#else
        return false;
#endif
    }

    bool initializePerBdfIovaDomainsAndProve(
        uint8_t nvmeBus, uint8_t nvmeDev, uint8_t nvmeFunc,
        uint8_t nicBus,  uint8_t nicDev,  uint8_t nicFunc,
        bool (*nvmeReadToPhysFn)(uint64_t lba, uint64_t dstPhys) noexcept
    ) noexcept {
        m_perBdfDomainsActive = false;
        if (!m_active || m_mmioVa == 0ULL) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        std::memset(s_vtdNvmePml4,    0, sizeof(s_vtdNvmePml4));
        std::memset(s_vtdNvmePdpt,    0, sizeof(s_vtdNvmePdpt));
        std::memset(s_vtdNvmeIovaPd,  0, sizeof(s_vtdNvmeIovaPd));
        std::memset(s_vtdNvmeIovaPt,  0, sizeof(s_vtdNvmeIovaPt));
        std::memset(s_vtdNvmeIovaBuf, 0, sizeof(s_vtdNvmeIovaBuf));

        std::memset(s_vtdNicPml4,     0, sizeof(s_vtdNicPml4));
        std::memset(s_vtdNicPdpt,     0, sizeof(s_vtdNicPdpt));
        std::memset(s_vtdNicIovaPd,   0, sizeof(s_vtdNicIovaPd));
        std::memset(s_vtdNicIovaPt,   0, sizeof(s_vtdNicIovaPt));
        std::memset(s_vtdNicIovaBuf,  0xA5, sizeof(s_vtdNicIovaBuf));

        m_nvmeBackingPhys = toPhys(s_vtdNvmeIovaBuf) & ~0xFFFULL;
        m_nicBackingPhys  = toPhys(s_vtdNicIovaBuf)  & ~0xFFFULL;

        // Share 0..8 GiB (including M129 guard page) & 9..64 GiB with Domain 1; isolate 8..9 GiB (gb=8) per device!
        for (uint64_t gb = 0; gb < 8ULL; ++gb) {
            s_vtdNvmePdpt[gb] = s_vtdSlPdpt[gb];
            s_vtdNicPdpt[gb]  = s_vtdSlPdpt[gb];
        }
        for (uint64_t gb = 9ULL; gb < 64ULL; ++gb) {
            s_vtdNvmePdpt[gb] = s_vtdSlPdpt[gb];
            s_vtdNicPdpt[gb]  = s_vtdSlPdpt[gb];
        }

        // NVMe Domain (DID=2): map ONLY IOVA 0x200000000 (pt[0]) -> PA(s_vtdNvmeIovaBuf); pt[256] = 0 (UNMAPPED!)
        s_vtdNvmeIovaPt[0]   = m_nvmeBackingPhys | VTD_SL_R | VTD_SL_W;
        s_vtdNvmeIovaPt[256] = 0ULL;
        s_vtdNvmeIovaPd[0]   = toPhys(s_vtdNvmeIovaPt) | VTD_SL_R | VTD_SL_W;
        s_vtdNvmePdpt[8]     = toPhys(s_vtdNvmeIovaPd) | VTD_SL_R | VTD_SL_W;
        s_vtdNvmePml4[0]     = toPhys(s_vtdNvmePdpt)   | VTD_SL_R | VTD_SL_W;

        // e1000e Domain (DID=3): map ONLY IOVA 0x200100000 (pt[256]) -> PA(s_vtdNicIovaBuf); pt[0] = 0 (UNMAPPED!)
        s_vtdNicIovaPt[0]    = 0ULL;
        s_vtdNicIovaPt[256]  = m_nicBackingPhys | VTD_SL_R | VTD_SL_W;
        s_vtdNicIovaPd[0]    = toPhys(s_vtdNicIovaPt) | VTD_SL_R | VTD_SL_W;
        s_vtdNicPdpt[8]      = toPhys(s_vtdNicIovaPd) | VTD_SL_R | VTD_SL_W;
        s_vtdNicPml4[0]      = toPhys(s_vtdNicPdpt)   | VTD_SL_R | VTD_SL_W;

        uint64_t ctxAwBits = (m_awLevels == 4u) ? 2ULL : 1ULL;
        uint64_t nvmeRoot  = (m_awLevels == 4u) ? toPhys(s_vtdNvmePml4) : toPhys(s_vtdNvmePdpt);
        uint64_t nicRoot   = (m_awLevels == 4u) ? toPhys(s_vtdNicPml4)  : toPhys(s_vtdNicPdpt);

        uint8_t nvmeDevFn  = static_cast<uint8_t>((nvmeDev << 3) | (nvmeFunc & 7u));
        uint8_t nicDevFn   = static_cast<uint8_t>((nicDev  << 3) | (nicFunc  & 7u));
        size_t  nvmeTblIdx = (nvmeBus < 3u) ? nvmeBus : 3u;
        size_t  nicTblIdx  = (nicBus  < 3u) ? nicBus  : 3u;

        m_nvmeDomainId = 2u;
        m_nicDomainId  = 3u;
        m_nvmePciBdf   = (static_cast<uint32_t>(nvmeBus) << 8) | nvmeDevFn;
        m_nicPciBdf    = (static_cast<uint32_t>(nicBus)  << 8) | nicDevFn;

        // Reprogram NVMe's Context Entry -> DID=2 + Private SL Table
        s_vtdContextTables[nvmeTblIdx][static_cast<size_t>(nvmeDevFn) * 2u + 0u] = (nvmeRoot & ~0xFFFULL) | 1ULL;
        s_vtdContextTables[nvmeTblIdx][static_cast<size_t>(nvmeDevFn) * 2u + 1u] = (2ULL << 8) | ctxAwBits;

        // Reprogram e1000e's Context Entry -> DID=3 + Private SL Table (only if distinct BDF from NVMe)
        if (m_nicPciBdf != 0u && m_nicPciBdf != m_nvmePciBdf) {
            s_vtdContextTables[nicTblIdx][static_cast<size_t>(nicDevFn) * 2u + 0u] = (nicRoot & ~0xFFFULL) | 1ULL;
            s_vtdContextTables[nicTblIdx][static_cast<size_t>(nicDevFn) * 2u + 1u] = (3ULL << 8) | ctxAwBits;
        }
        flushMemoryBarrier();

        invalidateContextGlobalLocked();
        invalidateIotlbGlobalLocked();

        m_perBdfDomainsActive = true;
        return runPerBdfIsolationProof(nvmeReadToPhysFn);
#else
        (void)nvmeBus; (void)nvmeDev; (void)nvmeFunc;
        (void)nicBus;  (void)nicDev;  (void)nicFunc; (void)nvmeReadToPhysFn;
        return false;
#endif
    }

    [[nodiscard]] bool     isPerBdfDomainsActive() const noexcept { return m_perBdfDomainsActive; }
    [[nodiscard]] uint32_t getNvmeDomainId() const noexcept { return m_nvmeDomainId; }
    [[nodiscard]] uint32_t getNicDomainId() const noexcept { return m_nicDomainId; }
    [[nodiscard]] uint32_t getNvmePciBdf() const noexcept { return m_nvmePciBdf; }
    [[nodiscard]] uint32_t getNicPciBdf() const noexcept { return m_nicPciBdf; }
    [[nodiscard]] bool     isNvmeNonIdentityDmaOk() const noexcept { return m_nvmeNonIdentityDmaOk; }
    [[nodiscard]] bool     isCrossDevFaultTrapped() const noexcept { return m_crossDevFaultTrapped; }
    [[nodiscard]] uint32_t getCrossDevFaultReason() const noexcept { return m_crossDevFaultReason; }
    [[nodiscard]] uint32_t getCrossDevFaultSid() const noexcept { return m_crossDevFaultSid; }
    [[nodiscard]] uint64_t getCrossDevFaultAddr() const noexcept { return m_crossDevFaultAddr; }
    [[nodiscard]] bool     isCrossDevNicBufIntact() const noexcept { return m_crossDevNicBufIntact; }
    [[nodiscard]] uint64_t getNvmeBackingPhys() const noexcept { return m_nvmeBackingPhys; }
    [[nodiscard]] uint64_t getNicBackingPhys() const noexcept { return m_nicBackingPhys; }
};

// ============================================================================
// 2. 4-Core Hardware Machine Check Architecture (CR4.MCE + IA32_MCG_CAP) & WHEA
// ============================================================================
using MicaNmiCallbackFn = uint8_t (*)(void* context, uint8_t handled) noexcept;

class BareMetalWheaMca129 {
public:
    static constexpr size_t MAX_WHEA_RECORDS   = 16;
    static constexpr size_t MAX_NMI_CALLBACKS  = 8;

private:
    struct NmiCbSlot {
        bool              inUse{false};
        MicaNmiCallbackFn fn{nullptr};
        void*             ctx{nullptr};
    };

    volatile uint32_t m_lock{0};
    bool     m_mceSupported{false};
    bool     m_mcaSupported{false};
    uint32_t m_mcaBankCount{0};
    uint32_t m_mcaCtlPresent{0};
    uint32_t m_mcaBanksCleared{0};
    uint64_t m_mcgCapMsr{0};
    uint64_t m_mcgStatusMsr{0};

    micant::abi::MicaWheaErrorPacket m_records[MAX_WHEA_RECORDS]{};
    volatile uint32_t m_wheaErrorsReported{0};
    NmiCbSlot         m_nmiCbs[MAX_NMI_CALLBACKS]{};
    volatile uint32_t m_activeNmiCallbacks{0};
    volatile uint32_t m_totalNmiRegs{0};

    uint64_t lockIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

public:
    static BareMetalWheaMca129& get() noexcept {
        static BareMetalWheaMca129 s_instance;
        return s_instance;
    }

    void initializeMcaHardware() noexcept {
        m_mceSupported = micant::cpu::hasMceSupport();
        m_mcaSupported = micant::cpu::hasMcaSupport();
        m_mcaBankCount = 0u;
        m_mcaCtlPresent = 0u;
        m_mcaBanksCleared = 0u;
        m_mcgCapMsr = 0ULL;
        m_mcgStatusMsr = 0ULL;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (m_mcaSupported) {
            m_mcgCapMsr    = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_MCG_CAP);
            m_mcgStatusMsr = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_MCG_STATUS);
            m_mcaBankCount = static_cast<uint32_t>(m_mcgCapMsr & 0xFFULL);
            m_mcaCtlPresent = ((m_mcgCapMsr & (1ULL << 8)) != 0ULL) ? 1u : 0u;
            if (m_mcaCtlPresent) {
                micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_MCG_CTL, 0xFFFFFFFFFFFFFFFFULL);
            }
            uint32_t lim = (m_mcaBankCount > 16u) ? 16u : m_mcaBankCount;
            for (uint32_t b = 0; b < lim; ++b) {
                // Enable bank error reporting (skip bank 0 on legacy P6 quirks) & clear stale power-on status
                if (b > 0u) {
                    micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_MC0_CTL + b * 4u, 0xFFFFFFFFFFFFFFFFULL);
                }
                micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_MC0_STATUS + b * 4u, 0ULL);
                m_mcaBanksCleared++;
            }
            micant::cpu::cpuWrmsr(micant::cpu::MSR_IA32_MCG_STATUS, 0ULL);
        }
        (void)micant::cpu::enableMceIfSupported();
#endif
    }

    int32_t reportHwError(const micant::abi::MicaWheaErrorPacket* pkt) noexcept {
        if (!pkt || pkt->signature != 0x57484541u || pkt->length < sizeof(micant::abi::MicaWheaErrorPacket)) {
            return static_cast<int32_t>(0xC000000Du);
        }
        uint64_t fl = lockIrqSave();
        uint32_t idx = m_wheaErrorsReported % static_cast<uint32_t>(MAX_WHEA_RECORDS);
        m_records[idx] = *pkt;
        __atomic_add_fetch(&m_wheaErrorsReported, 1u, __ATOMIC_RELAXED);
        unlockIrqRestore(fl);
        return 0;
    }

    void* registerNmiCallback(MicaNmiCallbackFn fn, void* ctx) noexcept {
        if (!fn) return nullptr;
        uint64_t fl = lockIrqSave();
        void* handle = nullptr;
        for (size_t i = 0; i < MAX_NMI_CALLBACKS; ++i) {
            if (!m_nmiCbs[i].inUse) {
                m_nmiCbs[i].inUse = true;
                m_nmiCbs[i].fn    = fn;
                m_nmiCbs[i].ctx   = ctx;
                __atomic_add_fetch(&m_activeNmiCallbacks, 1u, __ATOMIC_RELAXED);
                __atomic_add_fetch(&m_totalNmiRegs, 1u, __ATOMIC_RELAXED);
                handle = &m_nmiCbs[i];
                break;
            }
        }
        unlockIrqRestore(fl);
        return handle;
    }

    int32_t deregisterNmiCallback(void* handle) noexcept {
        if (!handle) return static_cast<int32_t>(0xC0000008u);
        uint64_t fl = lockIrqSave();
        int32_t st = static_cast<int32_t>(0xC0000008u);
        for (size_t i = 0; i < MAX_NMI_CALLBACKS; ++i) {
            if (m_nmiCbs[i].inUse && &m_nmiCbs[i] == handle) {
                m_nmiCbs[i] = NmiCbSlot{};
                __atomic_sub_fetch(&m_activeNmiCallbacks, 1u, __ATOMIC_RELAXED);
                st = 0;
                break;
            }
        }
        unlockIrqRestore(fl);
        return st;
    }

    [[nodiscard]] bool     isMceSupported() const noexcept { return m_mceSupported; }
    [[nodiscard]] bool     isMcaSupported() const noexcept { return m_mcaSupported; }
    [[nodiscard]] uint32_t getMcaBankCount() const noexcept { return m_mcaBankCount; }
    [[nodiscard]] uint32_t getMcaCtlPresent() const noexcept { return m_mcaCtlPresent; }
    [[nodiscard]] uint32_t getMcaBanksCleared() const noexcept { return m_mcaBanksCleared; }
    [[nodiscard]] uint64_t getMcgCapMsr() const noexcept { return m_mcgCapMsr; }
    [[nodiscard]] uint64_t getMcgStatusMsr() const noexcept { return m_mcgStatusMsr; }
    [[nodiscard]] uint32_t getWheaErrorsReported() const noexcept { return __atomic_load_n(&m_wheaErrorsReported, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getActiveNmiCallbacks() const noexcept { return __atomic_load_n(&m_activeNmiCallbacks, __ATOMIC_ACQUIRE); }
    [[nodiscard]] uint32_t getTotalNmiRegs() const noexcept { return __atomic_load_n(&m_totalNmiRegs, __ATOMIC_ACQUIRE); }
};

} // namespace micant::km::vtd_whea129
