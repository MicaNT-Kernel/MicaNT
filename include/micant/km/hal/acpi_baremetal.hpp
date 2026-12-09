// ============================================================================
// MicaNT: Sovereign Freestanding ACPI 2.0 & Hardware HPET/PM-Timer HAL
// (include/micant/km/hal/acpi_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal ACPI 2.0 table walker
//   and high-resolution hardware clock HAL compiled directly into ntoskrnl.exe.
//
//   Authentically parses & checksum-validates firmware ACPI tables handed off
//   via UEFI LoaderParameterBlock::acpiTablePhysicalAddress:
//     - RSDP (v1 20-byte & v2 36-byte checksum verification) -> XSDT / RSDT
//     - FADT ("FACP"): SCI IRQ, PM1a Control block, PM Timer port (3.579545 MHz),
//                      ACPI Reset Register, OEM ID & ACPI revision
//     - MADT ("APIC"): LAPIC base, Processor count, I/O APICs (Type 1),
//                      Interrupt Source Overrides (Type 2)
//     - HPET ("HPET"): Physical MMIO base mapped into canonical PML4[500] via
//                      BareMetalPaging::mapKernelMmio(), live 64-bit hardware
//                      counter & femtosecond-derived frequency (QPC/QPF!)
//     - MCFG ("MCFG"): PCIe Enhanced Configuration (ECAM) MMIO base & bus range
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::acpi_baremetal {

inline constexpr uint32_t SIG_FACP = 0x50434146u; // "FACP" (FADT)
inline constexpr uint32_t SIG_DSDT = 0x54445344u; // "DSDT"
inline constexpr uint32_t SIG_APIC = 0x43495041u; // "APIC" (MADT)
inline constexpr uint32_t SIG_HPET = 0x54455048u; // "HPET"
inline constexpr uint32_t SIG_MCFG = 0x4746434Du; // "MCFG"

inline constexpr uint64_t ACPI_PM_TIMER_FREQ_HZ = 3579545ULL;

// HPET MMIO Register Offsets (IA-PC HPET Spec 1.0a)
inline constexpr uint32_t HPET_REG_GCAP_ID       = 0x000u; // General Capabilities & ID
inline constexpr uint32_t HPET_REG_GEN_CONF      = 0x010u; // General Configuration (bit 0 = ENABLE_CNF)
inline constexpr uint32_t HPET_REG_MAIN_COUNTER  = 0x0F0u; // 64-bit Main Counter Value

#pragma pack(push, 1)

struct AcpiRsdpRaw {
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

struct AcpiSdtHeaderRaw {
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

struct AcpiGasRaw {
    uint8_t  addressSpaceId;
    uint8_t  registerBitWidth;
    uint8_t  registerBitOffset;
    uint8_t  accessSize;
    uint64_t address;
};

struct AcpiHpetTableRaw {
    AcpiSdtHeaderRaw header;
    uint32_t         eventTimerBlockId;
    AcpiGasRaw       baseAddress;
    uint8_t          hpetNumber;
    uint16_t         minClockTick;
    uint8_t          pageProtection;
};

struct AcpiMcfgAllocRaw {
    uint64_t baseAddress;
    uint16_t pciSegmentGroup;
    uint8_t  startBus;
    uint8_t  endBus;
    uint32_t reserved;
};

#pragma pack(pop)

struct IoApicEntryInfo {
    uint8_t  ioApicId{0};
    uint32_t mmioPhys{0};
    uint32_t gsiBase{0};
};

struct InterruptOverrideInfo {
    uint8_t  bus{0};
    uint8_t  sourceIrq{0};
    uint32_t globalSystemInterrupt{0};
    uint16_t flags{0};
};

class BareMetalAcpiHal {
private:
    static constexpr size_t MAX_IOAPICS = 4;
    static constexpr size_t MAX_ISOS    = 16;

    bool     m_initialized{false};
    uint64_t m_rsdpPhys{0};
    uint32_t m_acpiRevision{0};
    char     m_oemId[8]{};

    // FADT & DSDT _S5 Power Management
    bool     m_hasFadt{false};
    uint32_t m_sciIrq{0};
    uint32_t m_pm1aCntPort{0};
    uint32_t m_pm1bCntPort{0};
    uint32_t m_pmTimerPort{0};
    uint64_t m_dsdtPhys{0};
    bool     m_hasS5{false};
    uint16_t m_s5SlpTypA{0};
    uint16_t m_s5SlpTypB{0};
    uint64_t m_resetRegAddr{0};
    uint8_t  m_resetRegSpace{0};
    uint8_t  m_resetValue{0};

    // MADT
    bool                  m_hasMadt{false};
    uint64_t              m_lapicPhys{0xFEE00000ULL};
    uint32_t              m_madtCpuCount{0};
    uint32_t              m_ioApicCount{0};
    IoApicEntryInfo       m_ioApics[MAX_IOAPICS]{};
    uint32_t              m_isoCount{0};
    InterruptOverrideInfo m_isos[MAX_ISOS]{};

    // HPET
    bool     m_hasHpet{false};
    bool     m_hpetRunning{false};
    bool     m_hpet64Bit{false};
    uint64_t m_hpetPhys{0};
    uint64_t m_hpetMmioVa{0};
    uint32_t m_hpetPeriodFs{0};
    uint64_t m_hpetFreqHz{0};

    // MCFG (PCIe ECAM)
    bool     m_hasMcfg{false};
    uint64_t m_mcfgEcamPhys{0};
    uint16_t m_mcfgSegment{0};
    uint8_t  m_mcfgStartBus{0};
    uint8_t  m_mcfgEndBus{0};

    static bool verifyChecksum(const uint8_t* ptr, size_t len) noexcept {
        if (!ptr || len == 0 || len > 1024 * 1024) return false;
        uint8_t sum = 0;
        for (size_t i = 0; i < len; ++i) sum = static_cast<uint8_t>(sum + ptr[i]);
        return sum == 0;
    }

    static inline uint32_t inlPort(uint16_t port) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t val = 0;
        __asm__ __volatile__("inl %1, %0" : "=a"(val) : "Nd"(port));
        return val;
#else
        (void)port;
        return 0;
#endif
    }

    static inline void outbPort(uint16_t port, uint8_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#else
        (void)port; (void)val;
#endif
    }

    static inline void outwPort(uint16_t port, uint16_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("outw %0, %1" : : "a"(val), "Nd"(port));
#else
        (void)port; (void)val;
#endif
    }

    static bool readAmlInteger(const uint8_t* aml, size_t len, size_t& pos, uint16_t& outVal) noexcept {
        if (pos >= len) return false;
        uint8_t op = aml[pos++];
        if (op == 0x00u) { outVal = 0; return true; } // ZeroOp
        if (op == 0x01u) { outVal = 1; return true; } // OneOp
        if (op == 0x0Au) { // BytePrefix
            if (pos >= len) return false;
            outVal = aml[pos++];
            return true;
        }
        if (op == 0x0Bu) { // WordPrefix
            if (pos + 2 > len) return false;
            outVal = static_cast<uint16_t>(aml[pos] | (static_cast<uint16_t>(aml[pos + 1]) << 8));
            pos += 2;
            return true;
        }
        if (op == 0x0Cu) { // DWordPrefix
            if (pos + 4 > len) return false;
            outVal = static_cast<uint16_t>(aml[pos] | (static_cast<uint16_t>(aml[pos + 1]) << 8));
            pos += 4;
            return true;
        }
        return false;
    }

    void parseDsdtS5(uint64_t dsdtPhys) noexcept {
        if (dsdtPhys == 0) return;
        const auto* hdr = reinterpret_cast<const AcpiSdtHeaderRaw*>(dsdtPhys);
        if (hdr->signature != SIG_DSDT || hdr->length < sizeof(AcpiSdtHeaderRaw) + 8 || hdr->length > 1024 * 1024) {
            return;
        }
        const auto* aml = reinterpret_cast<const uint8_t*>(hdr);
        if (!verifyChecksum(aml, hdr->length)) return;
        m_dsdtPhys = dsdtPhys;

        size_t len = hdr->length;
        for (size_t i = sizeof(AcpiSdtHeaderRaw); i + 8 < len; ++i) {
            if (aml[i] == '_' && aml[i + 1] == 'S' && aml[i + 2] == '5' && aml[i + 3] == '_') {
                // Verify AML NameOp (0x08) immediately precedes "_S5_" or "\_S5_"
                bool validNameOp = false;
                if (i >= 1 && aml[i - 1] == 0x08u) validNameOp = true;
                else if (i >= 2 && aml[i - 2] == 0x08u && (aml[i - 1] == 0x5Cu || aml[i - 1] == 0x5Eu)) validNameOp = true;
                if (!validNameOp) continue;

                size_t p = i + 4;
                if (p >= len || aml[p] != 0x12u) continue; // PackageOp
                p++;
                if (p >= len) continue;
                uint8_t pkgLead = aml[p++];
                size_t followBytes = static_cast<size_t>((pkgLead >> 6) & 0x03u);
                if (p + followBytes + 1 >= len) continue;
                p += followBytes;
                uint8_t numElements = aml[p++];
                if (numElements < 1) continue;

                uint16_t slpA = 0, slpB = 0;
                if (!readAmlInteger(aml, len, p, slpA)) continue;
                if (numElements >= 2) {
                    (void)readAmlInteger(aml, len, p, slpB);
                } else {
                    slpB = slpA;
                }
                m_s5SlpTypA = slpA;
                m_s5SlpTypB = slpB;
                m_hasS5     = true;
                return;
            }
        }
    }

    static inline uint64_t readTscRaw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 0;
#endif
    }

    void parseFadt(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < 116) return;
        const auto* b = reinterpret_cast<const uint8_t*>(hdr);
        uint32_t dsdt32 = 0;
        uint16_t sci = 0;
        uint32_t pm1a = 0, pm1b = 0, pmTmr = 0;
        std::memcpy(&dsdt32, b + 40, sizeof(uint32_t)); // DSDT
        std::memcpy(&sci,    b + 46, sizeof(uint16_t)); // SCI_INT
        std::memcpy(&pm1a,   b + 64, sizeof(uint32_t)); // PM1a_CNT_BLK
        std::memcpy(&pm1b,   b + 68, sizeof(uint32_t)); // PM1b_CNT_BLK
        std::memcpy(&pmTmr,  b + 76, sizeof(uint32_t)); // PM_TMR_BLK
        m_sciIrq      = sci;
        m_pm1aCntPort = pm1a;
        m_pm1bCntPort = pm1b;
        m_pmTimerPort = pmTmr;
        if (hdr->length >= 129) {
            AcpiGasRaw resetGas{};
            std::memcpy(&resetGas, b + 116, sizeof(AcpiGasRaw));
            m_resetRegSpace = resetGas.addressSpaceId;
            m_resetRegAddr  = resetGas.address;
            m_resetValue    = b[128];
        }
        uint64_t dsdtPhys = static_cast<uint64_t>(dsdt32);
        if (hdr->length >= 148) {
            uint64_t xDsdt = 0;
            std::memcpy(&xDsdt, b + 140, sizeof(uint64_t)); // X_DSDT
            if (xDsdt != 0) dsdtPhys = xDsdt;
        }
        m_hasFadt = true;
        if (dsdtPhys != 0) {
            parseDsdtS5(dsdtPhys);
        }
    }

    void parseMadt(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < 44) return;
        const auto* b = reinterpret_cast<const uint8_t*>(hdr);
        uint32_t lapic = 0;
        std::memcpy(&lapic, b + 36, sizeof(uint32_t));
        if (lapic != 0) m_lapicPhys = lapic;

        size_t pos = 44;
        while (pos + 2 <= hdr->length) {
            uint8_t type = b[pos];
            uint8_t rlen = b[pos + 1];
            if (rlen < 2 || pos + rlen > hdr->length) break;

            if (type == 0 && rlen >= 8) {
                uint32_t flags = 0;
                std::memcpy(&flags, b + pos + 4, sizeof(uint32_t));
                if ((flags & 0x03u) != 0) m_madtCpuCount++;
            } else if (type == 1 && rlen >= 12 && m_ioApicCount < MAX_IOAPICS) {
                auto& io = m_ioApics[m_ioApicCount++];
                io.ioApicId = b[pos + 2];
                std::memcpy(&io.mmioPhys, b + pos + 4, sizeof(uint32_t));
                std::memcpy(&io.gsiBase,  b + pos + 8, sizeof(uint32_t));
            } else if (type == 2 && rlen >= 10 && m_isoCount < MAX_ISOS) {
                auto& iso = m_isos[m_isoCount++];
                iso.bus       = b[pos + 2];
                iso.sourceIrq = b[pos + 3];
                std::memcpy(&iso.globalSystemInterrupt, b + pos + 4, sizeof(uint32_t));
                std::memcpy(&iso.flags,                 b + pos + 8, sizeof(uint16_t));
            }
            pos += rlen;
        }
        m_hasMadt = true;
    }

    void parseHpet(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < sizeof(AcpiHpetTableRaw)) return;
        AcpiHpetTableRaw hpet{};
        std::memcpy(&hpet, hdr, sizeof(AcpiHpetTableRaw));
        if (hpet.baseAddress.addressSpaceId != 0 || hpet.baseAddress.address == 0) return;

        m_hpetPhys = hpet.baseAddress.address;
        m_hasHpet  = true;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Map HPET MMIO page into high-half supervisor aperture PML4[500] (UC + NX)
        uint64_t mmioVa = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(m_hpetPhys, 4096);
        if (mmioVa == 0) return;
        m_hpetMmioVa = mmioVa;

        auto readHpet64 = [mmioVa](uint32_t off) noexcept -> uint64_t {
            return *reinterpret_cast<const volatile uint64_t*>(mmioVa + off);
        };
        auto writeHpet64 = [mmioVa](uint32_t off, uint64_t v) noexcept {
            *reinterpret_cast<volatile uint64_t*>(mmioVa + off) = v;
        };

        uint64_t gcap = readHpet64(HPET_REG_GCAP_ID);
        uint32_t periodFs = static_cast<uint32_t>((gcap >> 32) & 0xFFFFFFFFu);
        if (periodFs == 0 || periodFs > 100000000u) return; // Spec max 10^8 fs (100 ns)

        m_hpetPeriodFs = periodFs;
        m_hpet64Bit    = ((gcap & (1ULL << 13)) != 0);
        // 10^15 femtoseconds / periodFs = exact Hz (e.g. 10^15 / 10000000 = 100,000,000 Hz)
        m_hpetFreqHz   = 1000000000000000ULL / static_cast<uint64_t>(periodFs);

        // Enable HPET main counter (ENABLE_CNF = bit 0, preserve legacy routing off)
        uint64_t gconf = readHpet64(HPET_REG_GEN_CONF);
        if ((gconf & 1ULL) == 0) {
            writeHpet64(HPET_REG_GEN_CONF, gconf | 1ULL);
        }
        m_hpetRunning = ((readHpet64(HPET_REG_GEN_CONF) & 1ULL) != 0);
#endif
    }

    void parseMcfg(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < 44 + sizeof(AcpiMcfgAllocRaw)) return;
        AcpiMcfgAllocRaw alloc{};
        std::memcpy(&alloc, reinterpret_cast<const uint8_t*>(hdr) + 44, sizeof(AcpiMcfgAllocRaw));
        if (alloc.baseAddress == 0) return;
        m_mcfgEcamPhys = alloc.baseAddress;
        m_mcfgSegment  = alloc.pciSegmentGroup;
        m_mcfgStartBus = alloc.startBus;
        m_mcfgEndBus   = alloc.endBus;
        m_hasMcfg      = true;
    }

    void inspectTable(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < sizeof(AcpiSdtHeaderRaw) || hdr->length > 65536) return;
        if (!verifyChecksum(reinterpret_cast<const uint8_t*>(hdr), hdr->length)) return;
        switch (hdr->signature) {
            case SIG_FACP: parseFadt(hdr); break;
            case SIG_APIC: parseMadt(hdr); break;
            case SIG_HPET: parseHpet(hdr); break;
            case SIG_MCFG: parseMcfg(hdr); break;
            default: break;
        }
    }

public:
    static BareMetalAcpiHal& get() noexcept {
        static BareMetalAcpiHal s_instance;
        return s_instance;
    }

    bool initialize(uint64_t rsdpPhys) noexcept {
        m_initialized = false;
        m_rsdpPhys    = rsdpPhys;
        m_hasFadt = m_hasMadt = m_hasHpet = m_hpetRunning = m_hasMcfg = m_hasS5 = false;
        m_pm1bCntPort = 0;
        m_dsdtPhys = 0;
        m_s5SlpTypA = m_s5SlpTypB = 0;
        m_madtCpuCount = m_ioApicCount = m_isoCount = 0;
        std::memset(m_oemId, 0, sizeof(m_oemId));

        if (rsdpPhys == 0) return false;
        const auto* rsdp = reinterpret_cast<const AcpiRsdpRaw*>(rsdpPhys);
        if (std::memcmp(rsdp->signature, "RSD PTR ", 8) != 0) return false;
        if (!verifyChecksum(reinterpret_cast<const uint8_t*>(rsdp), 20)) return false;

        m_acpiRevision = rsdp->revision;
        std::memcpy(m_oemId, rsdp->oemId, 6);
        m_oemId[6] = '\0';

        if (rsdp->revision >= 2 && rsdp->xsdtAddress != 0 && rsdp->length >= 36) {
            if (verifyChecksum(reinterpret_cast<const uint8_t*>(rsdp), rsdp->length)) {
                const auto* xsdt = reinterpret_cast<const AcpiSdtHeaderRaw*>(rsdp->xsdtAddress);
                if (xsdt->length >= sizeof(AcpiSdtHeaderRaw) &&
                    verifyChecksum(reinterpret_cast<const uint8_t*>(xsdt), xsdt->length)) {
                    size_t entries = (xsdt->length - sizeof(AcpiSdtHeaderRaw)) / 8;
                    const auto* ptrs = reinterpret_cast<const uint8_t*>(xsdt) + sizeof(AcpiSdtHeaderRaw);
                    for (size_t i = 0; i < entries && i < 64; ++i) {
                        uint64_t tblAddr = 0;
                        std::memcpy(&tblAddr, ptrs + i * 8, sizeof(uint64_t));
                        if (tblAddr != 0) {
                            inspectTable(reinterpret_cast<const AcpiSdtHeaderRaw*>(tblAddr));
                        }
                    }
                    m_initialized = true;
                    return true;
                }
            }
        }

        if (rsdp->rsdtAddress != 0) {
            const auto* rsdt = reinterpret_cast<const AcpiSdtHeaderRaw*>(static_cast<uint64_t>(rsdp->rsdtAddress));
            if (rsdt->length >= sizeof(AcpiSdtHeaderRaw) &&
                verifyChecksum(reinterpret_cast<const uint8_t*>(rsdt), rsdt->length)) {
                size_t entries = (rsdt->length - sizeof(AcpiSdtHeaderRaw)) / 4;
                const auto* ptrs = reinterpret_cast<const uint8_t*>(rsdt) + sizeof(AcpiSdtHeaderRaw);
                for (size_t i = 0; i < entries && i < 64; ++i) {
                    uint32_t tblAddr = 0;
                    std::memcpy(&tblAddr, ptrs + i * 4, sizeof(uint32_t));
                    if (tblAddr != 0) {
                        inspectTable(reinterpret_cast<const AcpiSdtHeaderRaw*>(static_cast<uint64_t>(tblAddr)));
                    }
                }
                m_initialized = true;
                return true;
            }
        }
        return false;
    }

    /**
     * @brief Hardware monotonic performance counter (HPET primary -> ACPI PM Timer -> TSC fallback).
     */
    [[nodiscard]] uint64_t queryPerformanceCounter() const noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (m_hpetRunning && m_hpetMmioVa != 0) {
            return *reinterpret_cast<const volatile uint64_t*>(m_hpetMmioVa + HPET_REG_MAIN_COUNTER);
        }
        if (m_hasFadt && m_pmTimerPort != 0 && m_pmTimerPort < 0x10000u) {
            return static_cast<uint64_t>(inlPort(static_cast<uint16_t>(m_pmTimerPort)));
        }
        return readTscRaw();
#else
        return 0;
#endif
    }

    [[nodiscard]] uint64_t queryPerformanceFrequency() const noexcept {
        if (m_hpetRunning && m_hpetFreqHz != 0) return m_hpetFreqHz;
        if (m_hasFadt && m_pmTimerPort != 0) return ACPI_PM_TIMER_FREQ_HZ;
        return 1000000000ULL;
    }

    [[nodiscard]] bool     isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] uint64_t getRsdpPhys() const noexcept { return m_rsdpPhys; }
    [[nodiscard]] uint32_t getAcpiRevision() const noexcept { return m_acpiRevision; }
    [[nodiscard]] const char* getOemId() const noexcept { return m_oemId; }
    [[nodiscard]] bool     hasFadt() const noexcept { return m_hasFadt; }
    [[nodiscard]] uint32_t getSciIrq() const noexcept { return m_sciIrq; }
    [[nodiscard]] uint32_t getPm1aCntPort() const noexcept { return m_pm1aCntPort; }
    [[nodiscard]] uint32_t getPm1bCntPort() const noexcept { return m_pm1bCntPort; }
    [[nodiscard]] uint32_t getPmTimerPort() const noexcept { return m_pmTimerPort; }
    [[nodiscard]] bool     hasS5() const noexcept { return m_hasS5; }
    [[nodiscard]] uint16_t getS5SlpTypA() const noexcept { return m_s5SlpTypA; }
    [[nodiscard]] uint16_t getS5SlpTypB() const noexcept { return m_s5SlpTypB; }
    [[nodiscard]] bool     hasResetReg() const noexcept { return m_hasFadt && m_resetRegAddr != 0; }
    [[nodiscard]] bool     hasMadt() const noexcept { return m_hasMadt; }
    [[nodiscard]] uint64_t getLapicPhys() const noexcept { return m_lapicPhys; }
    [[nodiscard]] uint32_t getMadtCpuCount() const noexcept { return m_madtCpuCount; }
    [[nodiscard]] uint32_t getIoApicCount() const noexcept { return m_ioApicCount; }
    [[nodiscard]] uint64_t getPrimaryIoApicPhys() const noexcept { return m_ioApicCount ? m_ioApics[0].mmioPhys : 0ULL; }
    [[nodiscard]] const IoApicEntryInfo* getIoApic(size_t idx) const noexcept {
        return (idx < m_ioApicCount) ? &m_ioApics[idx] : nullptr;
    }
    [[nodiscard]] uint32_t getIsoCount() const noexcept { return m_isoCount; }

    /**
     * @brief Resolve a legacy ISA IRQ (0..15) to Global System Interrupt + trigger/polarity via MADT ISOs.
     */
    void resolveIsaIrqToGsi(uint8_t isaIrq, uint32_t& outGsi, bool& outActiveLow, bool& outLevelTriggered) const noexcept {
        outGsi            = static_cast<uint32_t>(isaIrq);
        outActiveLow      = false;
        outLevelTriggered = false;
        for (uint32_t i = 0; i < m_isoCount; ++i) {
            if (m_isos[i].bus == 0 && m_isos[i].sourceIrq == isaIrq) {
                outGsi            = m_isos[i].globalSystemInterrupt;
                uint16_t pol      = static_cast<uint16_t>(m_isos[i].flags & 0x03u);
                uint16_t trig     = static_cast<uint16_t>((m_isos[i].flags >> 2) & 0x03u);
                outActiveLow      = (pol == 0x03u);
                outLevelTriggered = (trig == 0x03u);
                return;
            }
        }
    }

    /**
     * @brief Trigger real ACPI S5 Soft-Off via FADT PM1a_CNT_BLK (+ PM1b_CNT_BLK) using DSDT _S5 SLP_TYP.
     */
    bool powerOffS5() const noexcept {
        if (!m_hasFadt || !m_hasS5 || m_pm1aCntPort == 0 || m_pm1aCntPort >= 0x10000u) return false;
        constexpr uint16_t SLP_EN = static_cast<uint16_t>(1u << 13);
        uint16_t valA = static_cast<uint16_t>(((m_s5SlpTypA & 0x7u) << 10) | SLP_EN);
        outwPort(static_cast<uint16_t>(m_pm1aCntPort), valA);
        if (m_pm1bCntPort != 0 && m_pm1bCntPort < 0x10000u) {
            uint16_t valB = static_cast<uint16_t>(((m_s5SlpTypB & 0x7u) << 10) | SLP_EN);
            outwPort(static_cast<uint16_t>(m_pm1bCntPort), valB);
        }
        return true;
    }

    /**
     * @brief Trigger real ACPI FADT System Reset Register (System I/O space).
     */
    bool acpiReset() const noexcept {
        if (!m_hasFadt || m_resetRegAddr == 0) return false;
        if (m_resetRegSpace == 1 && m_resetRegAddr < 0x10000u) {
            outbPort(static_cast<uint16_t>(m_resetRegAddr), m_resetValue);
            return true;
        }
        return false;
    }
    [[nodiscard]] bool     hasHpet() const noexcept { return m_hasHpet; }
    [[nodiscard]] bool     isHpetRunning() const noexcept { return m_hpetRunning; }
    [[nodiscard]] uint64_t getHpetPhys() const noexcept { return m_hpetPhys; }
    [[nodiscard]] uint64_t getHpetFreqHz() const noexcept { return m_hpetFreqHz; }
    [[nodiscard]] uint32_t getHpetPeriodFs() const noexcept { return m_hpetPeriodFs; }
    [[nodiscard]] bool     hasMcfg() const noexcept { return m_hasMcfg; }
    [[nodiscard]] uint64_t getMcfgEcamPhys() const noexcept { return m_mcfgEcamPhys; }
    [[nodiscard]] uint8_t  getMcfgStartBus() const noexcept { return m_mcfgStartBus; }
    [[nodiscard]] uint8_t  getMcfgEndBus() const noexcept { return m_mcfgEndBus; }
};

} // namespace micant::km::acpi_baremetal
