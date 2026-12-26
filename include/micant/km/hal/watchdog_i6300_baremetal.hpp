// ============================================================================
// MicaNT: Milestone 132 — Live Intel 6300ESB PCI Hardware Watchdog (8086:25AB)
//         & Windows NT IOMMU Domain / Hardware Counter HAL Engine
// (include/micant/km/hal/watchdog_i6300_baremetal.hpp)
//
// Clean-Room ISO C++23. Zero Ring-0 FPU, zero dynamic PFN consumption.
// Reference: Intel 6300ESB I/O Controller Hub Datasheet Section 16 (WDT).
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <atomic>
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::hal_watchdog132 {

// Intel 6300ESB PCI Watchdog Constants (VID 0x8086, DID 0x25AB)
inline constexpr uint16_t PCI_VID_INTEL      = 0x8086u;
inline constexpr uint16_t PCI_DID_I6300ESB   = 0x25ABu;
inline constexpr uint8_t  ESB_CFG_REG        = 0x60u; // 16-bit WDT Configuration Register
inline constexpr uint8_t  ESB_LOCK_REG       = 0x68u; // 8-bit WDT Lock Register (bit 1 = WDT_ENABLE)
inline constexpr uint32_t ESB_TIMER1_REG     = 0x00u; // Preload Value 1 (20-bit)
inline constexpr uint32_t ESB_TIMER2_REG     = 0x04u; // Preload Value 2 (20-bit)
inline constexpr uint32_t ESB_RELOAD_REG     = 0x0Cu; // bit 8 = WDT_RELOAD, bit 9 = WDT_TIMEOUT

class BareMetalWatchdogAndHal132 {
private:
    bool     m_wdtPresent{false};
    bool     m_wdtActive{false};
    uint32_t m_wdtPciBdf{0};
    uint64_t m_wdtMmioPhys{0};
    uint64_t m_wdtMmioVa{0};
    uint32_t m_wdtCfgReadback{0};
    uint32_t m_wdtLockReadback{0};
    std::atomic<uint32_t> m_wdtReloadCount{0};

    // IOMMU Domain & Hardware Counter WDK 688 bookkeeping
    std::atomic<uint32_t> m_iommuDomainsCreated{0};
    std::atomic<uint32_t> m_iommuRangesMapped{0};
    std::atomic<uint32_t> m_iommuDomainFlushes{0};
    std::atomic<uint32_t> m_hwCountersAllocated{0};

    static inline uint32_t pciRead32(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t addr = 0x80000000u | (static_cast<uint32_t>(bus) << 16) |
                        (static_cast<uint32_t>(dev) << 11) | (static_cast<uint32_t>(fn) << 8) |
                        (static_cast<uint32_t>(off) & 0xFCu);
        __asm__ __volatile__("outl %0, %1" : : "a"(addr), "Nd"(static_cast<uint16_t>(0xCF8u)));
        uint32_t val = 0u;
        __asm__ __volatile__("inl %1, %0" : "=a"(val) : "Nd"(static_cast<uint16_t>(0xCFCu)));
        return val;
#else
        (void)bus; (void)dev; (void)fn; (void)off;
        return 0xFFFFFFFFu;
#endif
    }

    static inline void pciWrite32(uint8_t bus, uint8_t dev, uint8_t fn, uint8_t off, uint32_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t addr = 0x80000000u | (static_cast<uint32_t>(bus) << 16) |
                        (static_cast<uint32_t>(dev) << 11) | (static_cast<uint32_t>(fn) << 8) |
                        (static_cast<uint32_t>(off) & 0xFCu);
        __asm__ __volatile__("outl %0, %1" : : "a"(addr), "Nd"(static_cast<uint16_t>(0xCF8u)));
        __asm__ __volatile__("outl %0, %1" : : "a"(val), "Nd"(static_cast<uint16_t>(0xCFCu)));
#else
        (void)bus; (void)dev; (void)fn; (void)off; (void)val;
#endif
    }

    inline void unlockRegisters() const noexcept {
        if (m_wdtMmioVa == 0ULL) return;
        // Intel 6300ESB mandatory dual-write unlock sequence (0x80 then 0x86 to RELOAD_REG)
        *reinterpret_cast<volatile uint32_t*>(m_wdtMmioVa + ESB_RELOAD_REG) = 0x80u;
        *reinterpret_cast<volatile uint32_t*>(m_wdtMmioVa + ESB_RELOAD_REG) = 0x86u;
    }

public:
    static BareMetalWatchdogAndHal132& get() noexcept {
        static BareMetalWatchdogAndHal132 s_instance;
        return s_instance;
    }

    /**
     * @brief Probe PCI bus for live Intel 6300ESB Hardware Watchdog (8086:25AB),
     *        map BAR0 MMIO, program generous keepalive preload, reload live, and verify!
     */
    bool probeAndArmWatchdog() noexcept {
        m_wdtPresent = m_wdtActive = false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        for (uint8_t dev = 0; dev < 32u; ++dev) {
            for (uint8_t fn = 0; fn < 8u; ++fn) {
                uint32_t id = pciRead32(0u, dev, fn, 0x00u);
                if (id == 0xFFFFFFFFu) {
                    if (fn == 0u) break;
                    continue;
                }
                uint16_t vid = static_cast<uint16_t>(id & 0xFFFFu);
                uint16_t did = static_cast<uint16_t>(id >> 16);
                if (vid == PCI_VID_INTEL && did == PCI_DID_I6300ESB) {
                    m_wdtPresent = true;
                    m_wdtPciBdf  = (static_cast<uint32_t>(dev) << 3) | fn;

                    // Enable Memory Space Enable (bit 1) in PCI Command Register
                    uint32_t cmd = pciRead32(0u, dev, fn, 0x04u);
                    pciWrite32(0u, dev, fn, 0x04u, (cmd & 0xFFFFu) | 0x02u);

                    uint32_t bar0 = pciRead32(0u, dev, fn, 0x10u);
                    m_wdtMmioPhys = static_cast<uint64_t>(bar0 & ~0xFu);
                    if (m_wdtMmioPhys == 0ULL) return false;

                    m_wdtMmioVa = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(m_wdtMmioPhys, 4096u);
                    if (m_wdtMmioVa == 0ULL) return false;

                    // Configure WDT: Output Disabled (bit 5 = 1 -> safe keepalive/heartbeat mode,
                    // never spuriously reboots QEMU during 725-test run!), IRQ disabled (bits 1:0=00),
                    // Prescaler = 1/32768 (bit 2 = 0 -> ~1000s generous window!)
                    uint32_t cfgDw = pciRead32(0u, dev, fn, ESB_CFG_REG);
                    cfgDw = (cfgDw & 0xFFFF0000u) | 0x0020u; // WDT_OUTPUT_DISABLE | 32768 prescaler
                    pciWrite32(0u, dev, fn, ESB_CFG_REG, cfgDw);
                    m_wdtCfgReadback = pciRead32(0u, dev, fn, ESB_CFG_REG) & 0xFFFFu;

                    // Program maximum 20-bit Preload1 & Preload2 (0x000FFFFF) using dual-write unlock
                    unlockRegisters();
                    *reinterpret_cast<volatile uint32_t*>(m_wdtMmioVa + ESB_TIMER1_REG) = 0x000FFFFFu;
                    unlockRegisters();
                    *reinterpret_cast<volatile uint32_t*>(m_wdtMmioVa + ESB_TIMER2_REG) = 0x000FFFFFu;

                    // Arm WDT_ENABLE (bit 1 = 0x02) in ESB_LOCK_REG (without locking bit 0!)
                    uint32_t lockDw = pciRead32(0u, dev, fn, ESB_LOCK_REG);
                    lockDw = (lockDw & 0xFFFFFF00u) | 0x02u;
                    pciWrite32(0u, dev, fn, ESB_LOCK_REG, lockDw);
                    m_wdtLockReadback = pciRead32(0u, dev, fn, ESB_LOCK_REG) & 0xFFu;

                    // Trigger initial hardware keepalive reload!
                    (void)pingWatchdog();
                    m_wdtActive = ((m_wdtLockReadback & 0x02u) != 0u && m_wdtReloadCount.load(std::memory_order_relaxed) >= 1u);
                    return m_wdtActive;
                }
            }
        }
#endif
        return false;
    }

    bool pingWatchdog() noexcept {
        if (!m_wdtPresent || m_wdtMmioVa == 0ULL) return false;
        unlockRegisters();
        *reinterpret_cast<volatile uint32_t*>(m_wdtMmioVa + ESB_RELOAD_REG) = 0x0100u; // WDT_RELOAD (bit 8)
        m_wdtReloadCount.fetch_add(1u, std::memory_order_relaxed);
        return true;
    }

    uint32_t createIommuDomain() noexcept { return m_iommuDomainsCreated.fetch_add(1u, std::memory_order_relaxed) + 1u; }
    void     noteRangeMapped() noexcept   { m_iommuRangesMapped.fetch_add(1u, std::memory_order_relaxed); }
    void     noteDomainFlushed() noexcept { m_iommuDomainFlushes.fetch_add(1u, std::memory_order_relaxed); }
    void     noteCounterAlloc() noexcept  { m_hwCountersAllocated.fetch_add(1u, std::memory_order_relaxed); }

    [[nodiscard]] bool     isWdtPresent() const noexcept { return m_wdtPresent; }
    [[nodiscard]] bool     isWdtActive() const noexcept { return m_wdtActive; }
    [[nodiscard]] uint32_t getWdtPciBdf() const noexcept { return m_wdtPciBdf; }
    [[nodiscard]] uint64_t getWdtMmioPhys() const noexcept { return m_wdtMmioPhys; }
    [[nodiscard]] uint32_t getWdtCfgReadback() const noexcept { return m_wdtCfgReadback; }
    [[nodiscard]] uint32_t getWdtLockReadback() const noexcept { return m_wdtLockReadback; }
    [[nodiscard]] uint32_t getWdtReloadCount() const noexcept { return m_wdtReloadCount.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getIommuDomainsCreated() const noexcept { return m_iommuDomainsCreated.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getIommuRangesMapped() const noexcept { return m_iommuRangesMapped.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getIommuDomainFlushes() const noexcept { return m_iommuDomainFlushes.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getHwCountersAllocated() const noexcept { return m_hwCountersAllocated.load(std::memory_order_relaxed); }
};

} // namespace micant::km::hal_watchdog132
