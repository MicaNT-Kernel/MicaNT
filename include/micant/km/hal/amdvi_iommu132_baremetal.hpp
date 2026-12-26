// ============================================================================
// MicaNT: Milestone 132 — Live Hardware AMD-Vi (IOMMUv2) DMA Remapping Driver
//         (ACPI IVRS/IVHD Parser, Static Zero-PFN Device Table + 4-Level I/O
//          Page Tables, Command Ring INVALIDATE_IOMMU_ALL + COMPLETION_WAIT,
//          Event Log & IOMMU_CTRL.IommuEn=1)
// (include/micant/km/hal/amdvi_iommu132_baremetal.hpp)
//
// Clean-Room ISO C++23. Zero Ring-0 FPU, zero dynamic PFN consumption.
// Reference: AMD I/O Virtualization Technology (IOMMU) Specification Rev. 3.07.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::amdvi_iommu132 {

// Zero-PFN static 4 KiB-aligned AMD-Vi Hardware Structures (.bss)
alignas(4096) inline uint64_t s_amdviDevTable[4096]{};  // 32 KiB = 1024 x 32-byte DTEs (Buses 0..3)
alignas(4096) inline uint64_t s_amdviCmdBuf[512]{};     // 4 KiB = 256 x 16-byte Commands
alignas(4096) inline uint64_t s_amdviEvtLog[512]{};     // 4 KiB = 256 x 16-byte Event Entries
alignas(4096) inline uint64_t s_amdviIoPml4[512]{};     // 4-Level AMD-Vi I/O PML4
alignas(4096) inline uint64_t s_amdviIoPdpt[512]{};     // 4-Level AMD-Vi I/O PDPT
alignas(4096) inline uint64_t s_amdviIoPds[8][512]{};   // 8 x 1 GiB -> 2 MiB AMD-Vi I/O PDEs (0..8 GiB)
alignas(64)   inline volatile uint64_t s_amdviWaitStore{0};

// AMD-Vi MMIO Register Offsets (AMD IOMMU Spec Section 3.1)
inline constexpr uint32_t AMDVI_REG_DEV_TAB_BASE = 0x0000u;
inline constexpr uint32_t AMDVI_REG_CMD_BUF_BASE = 0x0008u;
inline constexpr uint32_t AMDVI_REG_EVT_LOG_BASE = 0x0010u;
inline constexpr uint32_t AMDVI_REG_CTRL         = 0x0018u;
inline constexpr uint32_t AMDVI_REG_CMD_HEAD     = 0x2000u;
inline constexpr uint32_t AMDVI_REG_CMD_TAIL     = 0x2008u;
inline constexpr uint32_t AMDVI_REG_EVT_HEAD     = 0x2010u;
inline constexpr uint32_t AMDVI_REG_EVT_TAIL     = 0x2018u;
inline constexpr uint32_t AMDVI_REG_STATUS       = 0x2020u;

inline constexpr uint64_t AMDVI_CTRL_IOMMU_EN    = 1ULL << 0;
inline constexpr uint64_t AMDVI_CTRL_EVT_LOG_EN  = 1ULL << 2;
inline constexpr uint64_t AMDVI_CTRL_CMD_BUF_EN  = 1ULL << 12;

inline constexpr uint64_t AMDVI_PTE_PR           = 1ULL << 0;
inline constexpr uint64_t AMDVI_PTE_IR           = 1ULL << 61;
inline constexpr uint64_t AMDVI_PTE_IW           = 1ULL << 62;

class BareMetalAmdViIommu132 {
private:
    bool     m_ivrsFound{false};
    bool     m_active{false};
    bool     m_cmdWaitOk{false};
    uint32_t m_iommuCount{0};
    uint32_t m_deviceId{0};
    uint64_t m_mmioPhys{0};
    uint64_t m_mmioVa{0};
    uint64_t m_devTabPhys{0};
    uint32_t m_statusReg{0};
    uint32_t m_cmdTailBytes{0};
    uint32_t m_waitSeq{0};

    static inline uint64_t toPhys(const void* p) noexcept {
        uint64_t a = reinterpret_cast<uint64_t>(p);
        if (a >= 0xFFFFF80000000000ULL) return a - 0xFFFFF80000000000ULL;
        return a;
    }

    inline uint64_t rd64(uint32_t off) const noexcept {
        return *reinterpret_cast<const volatile uint64_t*>(m_mmioVa + off);
    }

    inline void wr64(uint32_t off, uint64_t val) const noexcept {
        *reinterpret_cast<volatile uint64_t*>(m_mmioVa + off) = val;
    }

    static inline void mb() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mfence" ::: "memory");
#endif
    }

    bool submitInvalidateAllAndWait() noexcept {
        if (m_mmioVa == 0ULL) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Command 1: INVALIDATE_IOMMU_ALL (Opcode 0x08 in dw1[31:28])
        uint32_t slot0 = (m_cmdTailBytes / 16u) & 0xFFu;
        s_amdviCmdBuf[slot0 * 2u + 0u] = (0x08ULL << 60);
        s_amdviCmdBuf[slot0 * 2u + 1u] = 0ULL;

        // Command 2: COMPLETION_WAIT (Opcode 0x01 in dw1[31:28], Store=1 bit 0)
        uint32_t slot1 = (slot0 + 1u) & 0xFFu;
        uint64_t storePhys = toPhys(const_cast<uint64_t*>(&s_amdviWaitStore));
        uint32_t seq = ++m_waitSeq;
        uint64_t wantVal = 0x414D445600000000ULL | seq;
        s_amdviWaitStore = 0ULL;
        uint64_t lo = (storePhys & 0xFFFFFFF8ULL) | 1ULL; // Store = 1 (bit 0)
        uint64_t hi = ((storePhys >> 32) & 0x000FFFFFULL) | (0x01ULL << 28); // Opcode 0x01
        s_amdviCmdBuf[slot1 * 2u + 0u] = lo | (hi << 32);
        s_amdviCmdBuf[slot1 * 2u + 1u] = wantVal;

        mb();
        m_cmdTailBytes = ((slot1 + 1u) & 0xFFu) * 16u;
        wr64(AMDVI_REG_CMD_TAIL, static_cast<uint64_t>(m_cmdTailBytes));

        for (uint32_t spin = 0; spin < 2000000u; ++spin) {
            if (s_amdviWaitStore == wantVal) {
                m_cmdWaitOk = true;
                m_statusReg = static_cast<uint32_t>(rd64(AMDVI_REG_STATUS) & 0xFFFFFFFFULL);
                return true;
            }
            __asm__ __volatile__("pause");
        }
        m_statusReg = static_cast<uint32_t>(rd64(AMDVI_REG_STATUS) & 0xFFFFFFFFULL);
#endif
        return false;
    }

public:
    static BareMetalAmdViIommu132& get() noexcept {
        static BareMetalAmdViIommu132 s_instance;
        return s_instance;
    }

    /**
     * @brief Initialize & Enable AMD-Vi (IOMMUv2) hardware from ACPI IVRS IVHD descriptor!
     */
    bool initializeAndEnable(uint64_t iommuMmioPhys, uint32_t iommuDevId, uint32_t iommuCount) noexcept {
        m_ivrsFound = (iommuMmioPhys != 0ULL);
        m_iommuCount = iommuCount;
        m_deviceId   = iommuDevId;
        m_mmioPhys   = iommuMmioPhys;
        m_active     = false;
        m_cmdWaitOk  = false;
        if (!m_ivrsFound) return false;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(iommuMmioPhys, 16384u);
        if (va == 0ULL) return false;
        m_mmioVa = va;

        std::memset(s_amdviDevTable, 0, sizeof(s_amdviDevTable));
        std::memset(s_amdviCmdBuf,   0, sizeof(s_amdviCmdBuf));
        std::memset(s_amdviEvtLog,   0, sizeof(s_amdviEvtLog));
        std::memset(s_amdviIoPml4,   0, sizeof(s_amdviIoPml4));
        std::memset(s_amdviIoPdpt,   0, sizeof(s_amdviIoPdpt));
        std::memset(s_amdviIoPds,    0, sizeof(s_amdviIoPds));

        // 1. Build 4-Level AMD-Vi I/O Page Tables (0..8 GiB via 2 MiB PDEs + 8..64 GiB via 1 GiB PDPTEs)
        //    Per AMD IOMMU Spec Rev. 3.07 Section 2.2.2 Table 15: Superpages use NextLevel=7 (bits 11:9)
        //    with low-address 1s encoding size (2 MiB -> 0xFF000, 1 GiB -> 0x1FFFF000)!
        uint64_t pdptPhys = toPhys(s_amdviIoPdpt);
        uint64_t pml4Phys = toPhys(s_amdviIoPml4);
        s_amdviIoPml4[0] = (pdptPhys & ~0xFFFULL) | AMDVI_PTE_PR | (3ULL << 9) | AMDVI_PTE_IR | AMDVI_PTE_IW;
        for (uint64_t gb = 0; gb < 8ULL; ++gb) {
            uint64_t pdPhys = toPhys(&s_amdviIoPds[gb][0]);
            s_amdviIoPdpt[gb] = (pdPhys & ~0xFFFULL) | AMDVI_PTE_PR | (2ULL << 9) | AMDVI_PTE_IR | AMDVI_PTE_IW;
            for (uint64_t m = 0; m < 512ULL; ++m) {
                uint64_t p2m = (gb << 30) | (m << 21);
                s_amdviIoPds[gb][m] = (p2m & ~0x1FFFFFULL) | 0xFF000ULL | (7ULL << 9) |
                                      AMDVI_PTE_PR | AMDVI_PTE_IR | AMDVI_PTE_IW;
            }
        }
        for (uint64_t gb = 8ULL; gb < 64ULL; ++gb) {
            uint64_t p1g = (gb << 30);
            s_amdviIoPdpt[gb] = (p1g & ~0x3FFFFFFFULL) | 0x1FFFF000ULL | (7ULL << 9) |
                                AMDVI_PTE_PR | AMDVI_PTE_IR | AMDVI_PTE_IW;
        }

        // 2. Populate 1024 Device Table Entries (Buses 0..3): V=1, TV=1, Mode=4 (4-level), IR=1, IW=1, Domain=1
        uint64_t dte0 = (pml4Phys & 0x000FFFFFFFFFF000ULL) |
                        (1ULL << 0)  | // V = 1
                        (1ULL << 1)  | // TV = 1 (Translation Valid)
                        (4ULL << 9)  | // Mode = 4 (4-level I/O page table!)
                        AMDVI_PTE_IR | AMDVI_PTE_IW;
        uint64_t dte1 = 1ULL; // DomainID = 1
        for (size_t d = 0; d < 1024u; ++d) {
            s_amdviDevTable[d * 4u + 0u] = dte0;
            s_amdviDevTable[d * 4u + 1u] = dte1;
            s_amdviDevTable[d * 4u + 2u] = 0ULL;
            s_amdviDevTable[d * 4u + 3u] = 0ULL;
        }

        m_devTabPhys = toPhys(s_amdviDevTable);
        uint64_t cmdPhys = toPhys(s_amdviCmdBuf);
        uint64_t evtPhys = toPhys(s_amdviEvtLog);
        mb();

        // 3. Disable IOMMU cleanly, program Base Registers + Reset Head/Tail, then Enable!
        wr64(AMDVI_REG_CTRL, 0ULL);
        wr64(AMDVI_REG_DEV_TAB_BASE, (m_devTabPhys & ~0xFFFULL) | 7ULL);       // 8 x 4 KiB = 32 KiB DTE table
        wr64(AMDVI_REG_CMD_BUF_BASE, (cmdPhys & ~0xFFFULL) | (8ULL << 56));    // 2^8 = 256 commands (4 KiB)
        wr64(AMDVI_REG_EVT_LOG_BASE, (evtPhys & ~0xFFFULL) | (8ULL << 56));    // 2^8 = 256 events (4 KiB)
        wr64(AMDVI_REG_CMD_HEAD, 0ULL);
        wr64(AMDVI_REG_CMD_TAIL, 0ULL);
        wr64(AMDVI_REG_EVT_HEAD, 0ULL);
        wr64(AMDVI_REG_EVT_TAIL, 0ULL);
        m_cmdTailBytes = 0u;
        mb();

        wr64(AMDVI_REG_CTRL, AMDVI_CTRL_IOMMU_EN | AMDVI_CTRL_EVT_LOG_EN | AMDVI_CTRL_CMD_BUF_EN);
        mb();

        uint64_t ctrlRb = rd64(AMDVI_REG_CTRL);
        m_statusReg = static_cast<uint32_t>(rd64(AMDVI_REG_STATUS) & 0xFFFFFFFFULL);
        m_active = ((ctrlRb & (AMDVI_CTRL_IOMMU_EN | AMDVI_CTRL_CMD_BUF_EN)) ==
                    (AMDVI_CTRL_IOMMU_EN | AMDVI_CTRL_CMD_BUF_EN));

        if (m_active) {
            (void)submitInvalidateAllAndWait();
        }
        return m_active;
#else
        return false;
#endif
    }

    bool flushAll() noexcept {
        return m_active ? submitInvalidateAllAndWait() : false;
    }

    [[nodiscard]] bool     isIvrsFound() const noexcept { return m_ivrsFound; }
    [[nodiscard]] bool     isActive() const noexcept { return m_active; }
    [[nodiscard]] bool     isCmdWaitOk() const noexcept { return m_cmdWaitOk; }
    [[nodiscard]] uint32_t getIommuCount() const noexcept { return m_iommuCount; }
    [[nodiscard]] uint32_t getDeviceId() const noexcept { return m_deviceId; }
    [[nodiscard]] uint64_t getMmioPhys() const noexcept { return m_mmioPhys; }
    [[nodiscard]] uint64_t getDevTabPhys() const noexcept { return m_devTabPhys; }
    [[nodiscard]] uint32_t getStatusReg() const noexcept { return m_statusReg; }
};

} // namespace micant::km::amdvi_iommu132
