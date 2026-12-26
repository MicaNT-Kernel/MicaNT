// ============================================================================
// MicaNT: Sovereign Freestanding I/O APIC, Masked 8259A PIC & Hardware CMOS RTC
// (include/micant/km/hal/ioapic_rtc_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal interrupt controller
//   and real-time clock HAL compiled directly into ntoskrnl.exe:
//     - Full dual-8259A legacy PIC ICW1..ICW4 remap & complete IMR masking
//       (0x21 = 0xFF, 0xA1 = 0xFF) so legacy spurious IRQs never collide
//     - Hardware I/O APIC MMIO driver (0xFEC00000 mapped in PML4[500] UC+NX),
//       IOAPICID / IOAPICVER / max redirection entries, clean mask-all init,
//       and MADT ISO-aware GSI -> LAPIC vector routing (IRQ8 RTC & IRQ1 KBD)
//     - Hardware MC146818 CMOS RTC UTC wall-clock reader with compile-time
//       verified Windows NT 100-ns FILETIME epoch conversion (1601-01-01)
//       and bounded 64 Hz periodic IRQ8 proof via physical I/O APIC
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <atomic>
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::hal_ioapic {

inline constexpr uint32_t IOAPIC_REG_ID      = 0x00u;
inline constexpr uint32_t IOAPIC_REG_VER     = 0x01u;
inline constexpr uint32_t IOAPIC_REG_REDTBL  = 0x10u;

inline constexpr uint16_t PIC1_CMD           = 0x20u;
inline constexpr uint16_t PIC1_DATA          = 0x21u;
inline constexpr uint16_t PIC2_CMD           = 0xA0u;
inline constexpr uint16_t PIC2_DATA          = 0xA1u;

inline constexpr uint16_t CMOS_ADDR_PORT     = 0x70u;
inline constexpr uint16_t CMOS_DATA_PORT     = 0x71u;

namespace detail {

static inline void outb(uint16_t port, uint8_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#else
    (void)port; (void)val;
#endif
}

static inline uint8_t inb(uint16_t port) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    uint8_t val = 0;
    __asm__ __volatile__("inb %1, %0" : "=a"(val) : "Nd"(port));
    return val;
#else
    (void)port;
    return 0;
#endif
}

static inline void ioWait() noexcept {
    outb(0x80u, 0x00u);
}

} // namespace detail

// ============================================================================
// 1. Hardware Dual-8259A Mask + I/O APIC MMIO Driver
// ============================================================================
class BareMetalIoApicEngine {
private:
    bool     m_pic8259Masked{false};
    bool     m_online{false};
    uint64_t m_physBase{0};
    uint64_t m_mmioVa{0};
    uint32_t m_ioApicId{0};
    uint32_t m_ioApicVersion{0};
    uint32_t m_maxRedir{0};

    [[nodiscard]] uint32_t readReg(uint32_t reg) const noexcept {
        if (m_mmioVa == 0) return 0;
        auto* regSel = reinterpret_cast<volatile uint32_t*>(m_mmioVa + 0x00u);
        auto* regWin = reinterpret_cast<volatile uint32_t*>(m_mmioVa + 0x10u);
        *regSel = reg;
        return *regWin;
    }

    void writeReg(uint32_t reg, uint32_t val) const noexcept {
        if (m_mmioVa == 0) return;
        auto* regSel = reinterpret_cast<volatile uint32_t*>(m_mmioVa + 0x00u);
        auto* regWin = reinterpret_cast<volatile uint32_t*>(m_mmioVa + 0x10u);
        *regSel = reg;
        *regWin = val;
    }

public:
    static BareMetalIoApicEngine& get() noexcept {
        static BareMetalIoApicEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Remap legacy dual-8259A PIC to vectors 0x20/0x28 and mask all 16 IRQ lines (0xFF/0xFF).
     */
    bool maskLegacy8259Pic() noexcept {
        // ICW1: begin initialization sequence with ICW4 required
        detail::outb(PIC1_CMD, 0x11u); detail::ioWait();
        detail::outb(PIC2_CMD, 0x11u); detail::ioWait();
        // ICW2: remap Master -> 0x20..0x27, Slave -> 0x28..0x2F (above CPU exceptions 0x00..0x1F)
        detail::outb(PIC1_DATA, 0x20u); detail::ioWait();
        detail::outb(PIC2_DATA, 0x28u); detail::ioWait();
        // ICW3: Master has Slave on IRQ2 (0x04), Slave cascade identity 2 (0x02)
        detail::outb(PIC1_DATA, 0x04u); detail::ioWait();
        detail::outb(PIC2_DATA, 0x02u); detail::ioWait();
        // ICW4: 8086/88 mode
        detail::outb(PIC1_DATA, 0x01u); detail::ioWait();
        detail::outb(PIC2_DATA, 0x01u); detail::ioWait();
        // OCW1: Mask every single legacy 8259A IRQ line cleanly
        detail::outb(PIC1_DATA, 0xFFu); detail::ioWait();
        detail::outb(PIC2_DATA, 0xFFu); detail::ioWait();
        m_pic8259Masked = true;
        return true;
    }

    /**
     * @brief Map hardware I/O APIC MMIO page into PML4[500] (UC+NX), probe ID/VER, and mask all entries.
     */
    bool initialize(uint64_t ioApicPhys) noexcept {
        m_online = false;
        m_physBase = ioApicPhys;
        m_mmioVa = 0;
        m_ioApicId = 0;
        m_ioApicVersion = 0;
        m_maxRedir = 0;
        if (ioApicPhys == 0) return false;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(ioApicPhys, 4096);
        if (va == 0) return false;
        m_mmioVa = va;

        uint32_t idReg  = readReg(IOAPIC_REG_ID);
        uint32_t verReg = readReg(IOAPIC_REG_VER);
        m_ioApicId      = (idReg >> 24) & 0x0Fu;
        m_ioApicVersion = verReg & 0xFFu;
        m_maxRedir      = ((verReg >> 16) & 0xFFu) + 1u;
        if (m_maxRedir == 0 || m_maxRedir > 240u) {
            m_maxRedir = 24u;
        }

        // Start clean: mask every redirection entry before selectively routing hardware IRQs
        for (uint32_t gsi = 0; gsi < m_maxRedir; ++gsi) {
            writeReg(IOAPIC_REG_REDTBL + gsi * 2u, 1u << 16);
            writeReg(IOAPIC_REG_REDTBL + gsi * 2u + 1u, 0u);
        }
        m_online = true;
        return true;
#else
        return false;
#endif
    }

    bool routeGsiToVector(uint32_t gsi, uint8_t vector, uint8_t destApicId,
                          bool activeLow, bool levelTriggered) noexcept {
        if (!m_online || gsi >= m_maxRedir) return false;
        uint32_t low = static_cast<uint32_t>(vector); // Delivery Mode = Fixed (000), Physical Dest (0), Unmasked (0)
        if (activeLow)      low |= (1u << 13);        // Pin Polarity: Active Low
        if (levelTriggered) low |= (1u << 15);        // Trigger Mode: Level
        uint32_t high = static_cast<uint32_t>(destApicId) << 24;
        // Write high destination first, then unmask via low write
        writeReg(IOAPIC_REG_REDTBL + gsi * 2u + 1u, high);
        writeReg(IOAPIC_REG_REDTBL + gsi * 2u, low);
        return true;
    }

    /**
     * @brief Milestone 132: Program I/O APIC Redirection Entry in Intel VT-d Remappable Format
     *        (Intel VT-d Spec §5.1.5.1: bit 48 = Interrupt Format 1, [63:49] = Handle[14:0],
     *         bit 11 = Handle[15], [7:0] = Vector for directed EOI matching).
     */
    bool routeGsiRemappable(uint32_t gsi, uint16_t irteHandle, uint8_t vector,
                            bool activeLow, bool levelTriggered) noexcept {
        if (!m_online || gsi >= m_maxRedir) return false;
        uint32_t low = static_cast<uint32_t>(vector) |
                       ((static_cast<uint32_t>(irteHandle >> 15) & 1u) << 11);
        if (activeLow)      low |= (1u << 13);
        if (levelTriggered) low |= (1u << 15);
        uint32_t high = (1u << 16) | ((static_cast<uint32_t>(irteHandle) & 0x7FFFu) << 17);
        writeReg(IOAPIC_REG_REDTBL + gsi * 2u + 1u, high);
        writeReg(IOAPIC_REG_REDTBL + gsi * 2u, low);
        return true;
    }

    void maskGsi(uint32_t gsi) noexcept {
        if (!m_online || gsi >= m_maxRedir) return;
        uint32_t low = readReg(IOAPIC_REG_REDTBL + gsi * 2u);
        writeReg(IOAPIC_REG_REDTBL + gsi * 2u, low | (1u << 16));
    }

    [[nodiscard]] bool     isPic8259Masked() const noexcept { return m_pic8259Masked; }
    [[nodiscard]] bool     isOnline() const noexcept { return m_online; }
    [[nodiscard]] uint64_t getPhysBase() const noexcept { return m_physBase; }
    [[nodiscard]] uint32_t getIoApicId() const noexcept { return m_ioApicId; }
    [[nodiscard]] uint32_t getIoApicVersion() const noexcept { return m_ioApicVersion; }
    [[nodiscard]] uint32_t getMaxRedir() const noexcept { return m_maxRedir; }
};

// ============================================================================
// 2. Hardware MC146818 CMOS RTC (UTC Wall Clock + I/O APIC IRQ8 Proof)
// ============================================================================
class BareMetalRtcEngine {
private:
    uint16_t m_year{2026};
    uint8_t  m_month{1};
    uint8_t  m_day{1};
    uint8_t  m_hour{0};
    uint8_t  m_minute{0};
    uint8_t  m_second{0};
    uint64_t m_bootFileTime100ns{0};
    uint64_t m_lastFileTime100ns{0};
    uint32_t m_targetIrqs{4};
    std::atomic<uint32_t> m_rtcIrqCount{0};
    std::atomic<uint32_t> m_kbdIrqCount{0};

    static inline uint8_t readCmos(uint8_t reg) noexcept {
        // Keep NMI enabled (bit 7 = 0)
        detail::outb(CMOS_ADDR_PORT, static_cast<uint8_t>(reg & 0x7Fu));
        detail::ioWait();
        return detail::inb(CMOS_DATA_PORT);
    }

    static inline void writeCmos(uint8_t reg, uint8_t val) noexcept {
        detail::outb(CMOS_ADDR_PORT, static_cast<uint8_t>(reg & 0x7Fu));
        detail::ioWait();
        detail::outb(CMOS_DATA_PORT, val);
    }

    static constexpr bool isLeapYear(uint32_t y) noexcept {
        return ((y % 4u) == 0u && (y % 100u) != 0u) || ((y % 400u) == 0u);
    }

    static constexpr uint8_t bcdToBin(uint8_t b) noexcept {
        return static_cast<uint8_t>(((b >> 4) * 10u) + (b & 0x0Fu));
    }

public:
    /**
     * @brief Exact Gregorian UTC calendar -> Windows NT 100-ns FILETIME since 1601-01-01 00:00:00 UTC.
     */
    static constexpr uint64_t utcToNtFileTime100ns(uint16_t year, uint8_t month, uint8_t day,
                                                   uint8_t hour, uint8_t minute, uint8_t second) noexcept {
        if (year < 1601u) year = 1601u;
        if (month < 1u || month > 12u) month = 1u;
        if (day < 1u || day > 31u) day = 1u;
        static constexpr uint8_t kDaysInMonth[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};

        uint64_t days = 0;
        for (uint32_t y = 1601u; y < year; ++y) {
            days += isLeapYear(y) ? 366ULL : 365ULL;
        }
        for (uint32_t m = 1u; m < month; ++m) {
            days += kDaysInMonth[m - 1u];
            if (m == 2u && isLeapYear(year)) days += 1ULL;
        }
        days += static_cast<uint64_t>(day - 1u);

        uint64_t totalSecs = days * 86400ULL +
                             static_cast<uint64_t>(hour) * 3600ULL +
                             static_cast<uint64_t>(minute) * 60ULL +
                             static_cast<uint64_t>(second);
        return totalSecs * 10000000ULL;
    }

    static BareMetalRtcEngine& get() noexcept {
        static BareMetalRtcEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Read stable hardware MC146818 CMOS UTC wall clock and compute NT boot FILETIME.
     */
    bool readHardwareWallClock() noexcept {
        auto waitUipClear = []() noexcept {
            for (uint32_t spin = 0; spin < 100000u; ++spin) {
                if ((readCmos(0x0Au) & 0x80u) == 0) break;
            }
        };

        uint8_t sec = 0, min = 0, hr = 0, day = 0, mon = 0, yr = 0, cent = 0, regB = 0;
        uint8_t sec2 = 0, min2 = 0, hr2 = 0, day2 = 0, mon2 = 0, yr2 = 0;
        for (int attempt = 0; attempt < 8; ++attempt) {
            waitUipClear();
            sec  = readCmos(0x00u);
            min  = readCmos(0x02u);
            hr   = readCmos(0x04u);
            day  = readCmos(0x07u);
            mon  = readCmos(0x08u);
            yr   = readCmos(0x09u);
            cent = readCmos(0x32u);
            regB = readCmos(0x0Bu);

            waitUipClear();
            sec2 = readCmos(0x00u);
            min2 = readCmos(0x02u);
            hr2  = readCmos(0x04u);
            day2 = readCmos(0x07u);
            mon2 = readCmos(0x08u);
            yr2  = readCmos(0x09u);
            if (sec == sec2 && min == min2 && hr == hr2 && day == day2 && mon == mon2 && yr == yr2) {
                break;
            }
        }

        bool isPm = ((hr & 0x80u) != 0);
        hr &= 0x7Fu;
        if ((regB & 0x04u) == 0) {
            sec  = bcdToBin(sec);
            min  = bcdToBin(min);
            hr   = bcdToBin(hr);
            day  = bcdToBin(day);
            mon  = bcdToBin(mon);
            yr   = bcdToBin(yr);
            cent = bcdToBin(cent);
        }
        if ((regB & 0x02u) == 0) {
            if (isPm && hr < 12u) hr = static_cast<uint8_t>(hr + 12u);
            else if (!isPm && hr == 12u) hr = 0u;
        }

        uint16_t fullYear = (cent >= 19u && cent <= 21u)
            ? static_cast<uint16_t>(static_cast<uint16_t>(cent) * 100u + yr)
            : static_cast<uint16_t>(2000u + yr);
        if (fullYear < 2020u || fullYear > 2100u) fullYear = 2026u;
        if (mon < 1u || mon > 12u) mon = 1u;
        if (day < 1u || day > 31u) day = 1u;
        if (hr >= 24u) hr = 0u;
        if (min >= 60u) min = 0u;
        if (sec >= 60u) sec = 0u;

        m_year   = fullYear;
        m_month  = mon;
        m_day    = day;
        m_hour   = hr;
        m_minute = min;
        m_second = sec;
        m_lastFileTime100ns = utcToNtFileTime100ns(m_year, m_month, m_day, m_hour, m_minute, m_second);
        if (m_bootFileTime100ns == 0) {
            m_bootFileTime100ns = m_lastFileTime100ns;
        }
        return true;
    }

    /**
     * @brief Arm bounded 64 Hz MC146818 periodic IRQ8 to verify physical I/O APIC -> LAPIC delivery.
     */
    void armPeriodicIrqProof(uint32_t targetIrqs = 4) noexcept {
        m_targetIrqs = targetIrqs;
        m_rtcIrqCount.store(0, std::memory_order_release);
        // Flush any latched Status Reg C interrupt flag
        (void)readCmos(0x0Cu);
        // Status Reg A: divider 0x20 (32.768 kHz) + rate 0x0A (32768 >> (10-1) = 64 Hz -> 15.625 ms)
        uint8_t prevA = readCmos(0x0Au);
        writeCmos(0x0Au, static_cast<uint8_t>((prevA & 0xF0u) | 0x0Au));
        // Status Reg B: enable PIE (bit 6 = 0x40)
        uint8_t prevB = readCmos(0x0Bu);
        writeCmos(0x0Bu, static_cast<uint8_t>(prevB | 0x40u));
        (void)readCmos(0x0Cu);
    }

    /**
     * @brief Hardware ISR callback for Vector 0x34 (CMOS RTC IRQ8 routed via I/O APIC).
     */
    void onRtcInterrupt() noexcept {
        // Mandatory read of CMOS Status Reg C to acknowledge & clear IRQ8 line
        (void)readCmos(0x0Cu);
        uint32_t c = m_rtcIrqCount.fetch_add(1, std::memory_order_acq_rel) + 1u;
        if (c >= m_targetIrqs) {
            // Auto-disarm periodic IRQ8 once hardware delivery proof succeeds (0 background overhead!)
            uint8_t prevB = readCmos(0x0Bu);
            writeCmos(0x0Bu, static_cast<uint8_t>(prevB & static_cast<uint8_t>(~0x40u)));
            (void)readCmos(0x0Cu);
        }
    }

    void recordKeyboardIrq() noexcept {
        m_kbdIrqCount.fetch_add(1, std::memory_order_relaxed);
    }

    [[nodiscard]] uint16_t getYear() const noexcept { return m_year; }
    [[nodiscard]] uint8_t  getMonth() const noexcept { return m_month; }
    [[nodiscard]] uint8_t  getDay() const noexcept { return m_day; }
    [[nodiscard]] uint8_t  getHour() const noexcept { return m_hour; }
    [[nodiscard]] uint8_t  getMinute() const noexcept { return m_minute; }
    [[nodiscard]] uint8_t  getSecond() const noexcept { return m_second; }
    [[nodiscard]] uint64_t getBootFileTime100ns() const noexcept { return m_bootFileTime100ns; }
    [[nodiscard]] uint64_t getLastFileTime100ns() const noexcept { return m_lastFileTime100ns ? m_lastFileTime100ns : m_bootFileTime100ns; }
    [[nodiscard]] uint32_t getRtcIrqCount() const noexcept { return m_rtcIrqCount.load(std::memory_order_acquire); }
    [[nodiscard]] uint32_t getKbdIrqCount() const noexcept { return m_kbdIrqCount.load(std::memory_order_acquire); }
};

// Compile-time proof of exact Windows NT FILETIME epoch conversion (1601-01-01 -> 1970-01-01 = 11644473600 s)
static_assert(BareMetalRtcEngine::utcToNtFileTime100ns(1970, 1, 1, 0, 0, 0) == 116444736000000000ULL,
              "NT FILETIME Unix epoch constant mismatch");
static_assert(BareMetalRtcEngine::utcToNtFileTime100ns(2026, 1, 1, 0, 0, 0) == 134116992000000000ULL,
              "NT FILETIME 2026-01-01 epoch constant mismatch");

} // namespace micant::km::hal_ioapic
