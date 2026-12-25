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

inline constexpr uint32_t VTD_GCMD_TE    = 1u << 31; // Translation Enable
inline constexpr uint32_t VTD_GCMD_SRTP  = 1u << 30; // Set Root Table Pointer
inline constexpr uint32_t VTD_GSTS_TES   = 1u << 31; // Translation Enable Status
inline constexpr uint32_t VTD_GSTS_RTPS  = 1u << 30; // Root Table Pointer Status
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

    void invalidateContextGlobalLocked() noexcept {
        if (m_mmioVa == 0ULL) return;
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
            for (uint64_t gb = 8ULL; gb < 64ULL; ++gb) {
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
