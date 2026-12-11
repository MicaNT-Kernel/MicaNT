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
inline constexpr uint32_t SIG_DMAR = 0x52414D44u; // "DMAR" (Intel VT-d IOMMU)
inline constexpr uint32_t SIG_SRAT = 0x54415253u; // "SRAT" (NUMA Static Resource Affinity)
inline constexpr uint32_t SIG_BGRT = 0x54524742u; // "BGRT" (UEFI Boot Graphics Resource Table)
inline constexpr uint32_t SIG_WAET = 0x54454157u; // "WAET" (Windows ACPI Emulated Devices Table)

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

    // FADT & DSDT _S3/_S4/_S5 Power Management & ACPI Mode Enable
    bool     m_hasFadt{false};
    bool     m_acpiModeEnabled{false};
    uint32_t m_tableCount{0};
    uint32_t m_sciIrq{0};
    uint32_t m_smiCmdPort{0};
    uint8_t  m_acpiEnableVal{0};
    uint8_t  m_acpiDisableVal{0};
    uint32_t m_pm1aEvtPort{0};
    uint32_t m_pm1bEvtPort{0};
    uint32_t m_pm1aCntPort{0};
    uint32_t m_pm1bCntPort{0};
    uint32_t m_pmTimerPort{0};
    uint64_t m_dsdtPhys{0};
    bool     m_hasS5{false};
    bool     m_hasS3{false};
    bool     m_hasS4{false};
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
    uint32_t              m_lapicNmiCount{0};

    // HPET
    bool     m_hasHpet{false};
    bool     m_hpetRunning{false};
    bool     m_hpet64Bit{false};
    uint64_t m_hpetPhys{0};
    uint64_t m_hpetMmioVa{0};
    uint32_t m_hpetPeriodFs{0};
    uint64_t m_hpetFreqHz{0};

    // MCFG (PCIe ECAM), DMAR (VT-d IOMMU), SRAT (NUMA), BGRT, WAET
    bool     m_hasMcfg{false};
    uint64_t m_mcfgEcamPhys{0};
    uint16_t m_mcfgSegment{0};
    uint8_t  m_mcfgStartBus{0};
    uint8_t  m_mcfgEndBus{0};
    bool     m_hasDmar{false};
    uint32_t m_dmarDrhdCount{0};
    uint64_t m_dmarDrhdPhys[4]{};
    struct SratCpuAffinity {
        uint32_t apicId{0};
        uint32_t proximityDomain{0};
        bool     enabled{false};
    };
    struct SratMemAffinity {
        uint64_t baseAddr{0};
        uint64_t length{0};
        uint32_t proximityDomain{0};
        bool     enabled{false};
    };
    static constexpr size_t MAX_SRAT_CPUS = 16;
    static constexpr size_t MAX_SRAT_MEMS = 16;

    bool     m_hasSrat{false};
    uint32_t m_sratNumaNodes{0};
    SratCpuAffinity m_sratCpus[MAX_SRAT_CPUS]{};
    size_t          m_sratCpuCount{0};
    SratMemAffinity m_sratMems[MAX_SRAT_MEMS]{};
    size_t          m_sratMemCount{0};
    bool     m_hasBgrt{false};
    bool     m_hasWaet{false};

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

    static inline uint16_t inwPort(uint16_t port) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint16_t val = 0;
        __asm__ __volatile__("inw %1, %0" : "=a"(val) : "Nd"(port));
        return val;
#else
        (void)port;
        return 0;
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

    static bool findDsdtSleepPackage(const uint8_t* aml, size_t len, const char name4[4],
                                     uint16_t& outSlpA, uint16_t& outSlpB) noexcept {
        for (size_t i = sizeof(AcpiSdtHeaderRaw); i + 8 < len; ++i) {
            if (aml[i] == static_cast<uint8_t>(name4[0]) &&
                aml[i + 1] == static_cast<uint8_t>(name4[1]) &&
                aml[i + 2] == static_cast<uint8_t>(name4[2]) &&
                aml[i + 3] == static_cast<uint8_t>(name4[3])) {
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
                outSlpA = slpA;
                outSlpB = slpB;
                return true;
            }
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
        uint16_t dummyA = 0, dummyB = 0;
        if (findDsdtSleepPackage(aml, len, "_S5_", m_s5SlpTypA, m_s5SlpTypB)) {
            m_hasS5 = true;
        }
        if (findDsdtSleepPackage(aml, len, "_S3_", dummyA, dummyB)) {
            m_hasS3 = true;
        }
        if (findDsdtSleepPackage(aml, len, "_S4_", dummyA, dummyB)) {
            m_hasS4 = true;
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
        uint32_t dsdt32 = 0, smiCmd = 0, pm1aEvt = 0, pm1bEvt = 0;
        uint16_t sci = 0;
        uint32_t pm1a = 0, pm1b = 0, pmTmr = 0;
        std::memcpy(&dsdt32,  b + 40, sizeof(uint32_t)); // DSDT
        std::memcpy(&sci,     b + 46, sizeof(uint16_t)); // SCI_INT
        std::memcpy(&smiCmd,  b + 48, sizeof(uint32_t)); // SMI_CMD
        m_acpiEnableVal  = b[52];                        // ACPI_ENABLE
        m_acpiDisableVal = b[53];                        // ACPI_DISABLE
        std::memcpy(&pm1aEvt, b + 56, sizeof(uint32_t)); // PM1a_EVT_BLK
        std::memcpy(&pm1bEvt, b + 60, sizeof(uint32_t)); // PM1b_EVT_BLK
        std::memcpy(&pm1a,    b + 64, sizeof(uint32_t)); // PM1a_CNT_BLK
        std::memcpy(&pm1b,    b + 68, sizeof(uint32_t)); // PM1b_CNT_BLK
        std::memcpy(&pmTmr,   b + 76, sizeof(uint32_t)); // PM_TMR_BLK
        m_sciIrq      = sci;
        m_smiCmdPort  = smiCmd;
        m_pm1aEvtPort = pm1aEvt;
        m_pm1bEvtPort = pm1bEvt;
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
            } else if (type == 4 && rlen >= 6) {
                // Local APIC NMI structure (LINT0/LINT1 NMI wiring)
                m_lapicNmiCount++;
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

    void parseDmar(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < 48) return;
        m_hasDmar = true;
        const auto* b = reinterpret_cast<const uint8_t*>(hdr);
        size_t pos = 48;
        while (pos + 4 <= hdr->length) {
            uint16_t rType = 0, rLen = 0;
            std::memcpy(&rType, b + pos, sizeof(uint16_t));
            std::memcpy(&rLen,  b + pos + 2, sizeof(uint16_t));
            if (rLen < 4 || pos + rLen > hdr->length) break;
            if (rType == 0 && rLen >= 16 && m_dmarDrhdCount < 4) { // DRHD (DMA Remapping Hardware Unit)
                uint64_t regBase = 0;
                std::memcpy(&regBase, b + pos + 8, sizeof(uint64_t));
                m_dmarDrhdPhys[m_dmarDrhdCount++] = regBase;
            }
            pos += rLen;
        }
    }

    void parseSrat(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < 48) return;
        m_hasSrat = true;
        m_sratCpuCount = 0;
        m_sratMemCount = 0;
        uint32_t domainMask = 0;
        const auto* b = reinterpret_cast<const uint8_t*>(hdr);
        size_t pos = 48;
        while (pos + 2 <= hdr->length) {
            uint8_t rType = b[pos];
            uint8_t rLen  = b[pos + 1];
            if (rLen < 2 || pos + rLen > hdr->length) break;
            if (rType == 0 && rLen >= 16) { // Processor Local APIC Affinity
                uint32_t flags = 0;
                std::memcpy(&flags, b + pos + 4, sizeof(uint32_t));
                if (flags & 1u) {
                    uint32_t dom = static_cast<uint32_t>(b[pos + 2]) |
                                   (static_cast<uint32_t>(b[pos + 9]) << 8) |
                                   (static_cast<uint32_t>(b[pos + 10]) << 16) |
                                   (static_cast<uint32_t>(b[pos + 11]) << 24);
                    if (dom < 32u) domainMask |= (1u << dom);
                    if (m_sratCpuCount < MAX_SRAT_CPUS) {
                        m_sratCpus[m_sratCpuCount].apicId          = b[pos + 3];
                        m_sratCpus[m_sratCpuCount].proximityDomain = dom;
                        m_sratCpus[m_sratCpuCount].enabled         = true;
                        m_sratCpuCount++;
                    }
                }
            } else if (rType == 1 && rLen >= 40) { // Memory Affinity
                uint32_t dom = 0;
                uint32_t flags = 0;
                uint64_t baseAddr = 0;
                uint64_t length = 0;
                std::memcpy(&dom, b + pos + 2, sizeof(uint32_t));
                std::memcpy(&baseAddr, b + pos + 8, sizeof(uint64_t));
                std::memcpy(&length, b + pos + 16, sizeof(uint64_t));
                std::memcpy(&flags, b + pos + 28, sizeof(uint32_t));
                if ((flags & 1u) && length > 0ULL) {
                    if (dom < 32u) domainMask |= (1u << dom);
                    if (m_sratMemCount < MAX_SRAT_MEMS) {
                        m_sratMems[m_sratMemCount].baseAddr        = baseAddr;
                        m_sratMems[m_sratMemCount].length          = length;
                        m_sratMems[m_sratMemCount].proximityDomain = dom;
                        m_sratMems[m_sratMemCount].enabled         = true;
                        m_sratMemCount++;
                    }
                }
            } else if (rType == 2 && rLen >= 24) { // Processor Local x2APIC Affinity
                uint32_t dom = 0, apic = 0, flags = 0;
                std::memcpy(&dom, b + pos + 4, sizeof(uint32_t));
                std::memcpy(&apic, b + pos + 8, sizeof(uint32_t));
                std::memcpy(&flags, b + pos + 12, sizeof(uint32_t));
                if (flags & 1u) {
                    if (dom < 32u) domainMask |= (1u << dom);
                    if (m_sratCpuCount < MAX_SRAT_CPUS) {
                        m_sratCpus[m_sratCpuCount].apicId          = apic;
                        m_sratCpus[m_sratCpuCount].proximityDomain = dom;
                        m_sratCpus[m_sratCpuCount].enabled         = true;
                        m_sratCpuCount++;
                    }
                }
            }
            pos += rLen;
        }
        uint32_t nodes = 0;
        for (uint32_t i = 0; i < 32u; ++i) {
            if (domainMask & (1u << i)) nodes++;
        }
        m_sratNumaNodes = (nodes > 0) ? nodes : 1u;
    }

    void inspectTable(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < sizeof(AcpiSdtHeaderRaw) || hdr->length > 65536) return;
        if (!verifyChecksum(reinterpret_cast<const uint8_t*>(hdr), hdr->length)) return;
        m_tableCount++;
        switch (hdr->signature) {
            case SIG_FACP: parseFadt(hdr); break;
            case SIG_APIC: parseMadt(hdr); break;
            case SIG_HPET: parseHpet(hdr); break;
            case SIG_MCFG: parseMcfg(hdr); break;
            case SIG_DMAR: parseDmar(hdr); break;
            case SIG_SRAT: parseSrat(hdr); break;
            case SIG_BGRT: m_hasBgrt = true; break;
            case SIG_WAET: m_hasWaet = true; break;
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
        m_hasFadt = m_acpiModeEnabled = m_hasMadt = m_hasHpet = m_hpetRunning = m_hasMcfg = false;
        m_hasS5 = m_hasS3 = m_hasS4 = m_hasDmar = m_hasSrat = m_hasBgrt = m_hasWaet = false;
        m_tableCount = m_smiCmdPort = m_pm1aEvtPort = m_pm1bEvtPort = m_pm1bCntPort = 0;
        m_acpiEnableVal = m_acpiDisableVal = 0;
        m_dsdtPhys = 0;
        m_s5SlpTypA = m_s5SlpTypB = 0;
        m_madtCpuCount = m_ioApicCount = m_isoCount = m_lapicNmiCount = 0;
        m_dmarDrhdCount = m_sratNumaNodes = 0;
        m_sratCpuCount = m_sratMemCount = 0;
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
    /**
     * @brief Transition platform into authentic ACPI Mode (FADT SMI_CMD -> ACPI_ENABLE)
     *        and verify hardware PM1a_CNT.SCI_EN (bit 0) transitions to 1.
     */
    bool enableAcpiMode() noexcept {
        if (!m_hasFadt || m_pm1aCntPort == 0 || m_pm1aCntPort >= 0x10000u) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint16_t cnt = inwPort(static_cast<uint16_t>(m_pm1aCntPort));
        if ((cnt & 1u) != 0u) {
            m_acpiModeEnabled = true;
            return true;
        }
        if (m_smiCmdPort != 0 && m_smiCmdPort < 0x10000u && m_acpiEnableVal != 0) {
            outbPort(static_cast<uint16_t>(m_smiCmdPort), m_acpiEnableVal);
            for (uint32_t spin = 0; spin < 200000u; ++spin) {
                if ((inwPort(static_cast<uint16_t>(m_pm1aCntPort)) & 1u) != 0u) {
                    m_acpiModeEnabled = true;
                    return true;
                }
                __asm__ __volatile__("pause");
            }
        }
        m_acpiModeEnabled = ((inwPort(static_cast<uint16_t>(m_pm1aCntPort)) & 1u) != 0u);
        return m_acpiModeEnabled;
#else
        return false;
#endif
    }

    /**
     * @brief Read raw 24/32-bit hardware ACPI PM Timer counter (3,579,545 Hz).
     */
    [[nodiscard]] uint32_t readPmTimerRaw() const noexcept {
        if (!m_hasFadt || m_pmTimerPort == 0 || m_pmTimerPort >= 0x10000u) return 0;
        return inlPort(static_cast<uint16_t>(m_pmTimerPort));
    }

    /**
     * @brief Read & acknowledge latched ACPI PM1a_EVT_BLK status bits inside SCI ISR.
     */
    uint16_t acknowledgeSciStatus() const noexcept {
        if (!m_hasFadt || m_pm1aEvtPort == 0 || m_pm1aEvtPort >= 0x10000u) return 0;
        uint16_t sts = inwPort(static_cast<uint16_t>(m_pm1aEvtPort));
        if (sts != 0) {
            outwPort(static_cast<uint16_t>(m_pm1aEvtPort), sts); // Write-1-to-clear
        }
        return sts;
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
    [[nodiscard]] bool     isAcpiModeEnabled() const noexcept { return m_acpiModeEnabled; }
    [[nodiscard]] uint32_t getTableCount() const noexcept { return m_tableCount; }
    [[nodiscard]] uint32_t getPm1aEvtPort() const noexcept { return m_pm1aEvtPort; }
    [[nodiscard]] bool     hasDsdt() const noexcept { return m_dsdtPhys != 0; }
    [[nodiscard]] bool     hasS3() const noexcept { return m_hasS3; }
    [[nodiscard]] bool     hasS4() const noexcept { return m_hasS4; }
    [[nodiscard]] bool     hasBgrt() const noexcept { return m_hasBgrt; }
    [[nodiscard]] bool     hasWaet() const noexcept { return m_hasWaet; }
    [[nodiscard]] bool     hasDmar() const noexcept { return m_hasDmar; }
    [[nodiscard]] uint32_t getDmarDrhdCount() const noexcept { return m_dmarDrhdCount; }
    [[nodiscard]] bool     hasSrat() const noexcept { return m_hasSrat; }
    [[nodiscard]] uint32_t getSratNumaNodes() const noexcept { return m_sratNumaNodes; }
    [[nodiscard]] size_t   getSratCpuCount() const noexcept { return m_sratCpuCount; }
    [[nodiscard]] const SratCpuAffinity* getSratCpu(size_t idx) const noexcept {
        return (idx < m_sratCpuCount) ? &m_sratCpus[idx] : nullptr;
    }
    [[nodiscard]] size_t   getSratMemCount() const noexcept { return m_sratMemCount; }
    [[nodiscard]] const SratMemAffinity* getSratMem(size_t idx) const noexcept {
        return (idx < m_sratMemCount) ? &m_sratMems[idx] : nullptr;
    }
    [[nodiscard]] uint32_t getNumaNodeForApic(uint32_t apicId) const noexcept {
        for (size_t i = 0; i < m_sratCpuCount; ++i) {
            if (m_sratCpus[i].enabled && m_sratCpus[i].apicId == apicId) {
                return m_sratCpus[i].proximityDomain;
            }
        }
        return 0u;
    }
    [[nodiscard]] uint32_t getNumaNodeForPhysAddr(uint64_t phys) const noexcept {
        for (size_t i = 0; i < m_sratMemCount; ++i) {
            if (m_sratMems[i].enabled &&
                phys >= m_sratMems[i].baseAddr &&
                phys < m_sratMems[i].baseAddr + m_sratMems[i].length) {
                return m_sratMems[i].proximityDomain;
            }
        }
        return 0u;
    }
    [[nodiscard]] uint32_t getLapicNmiCount() const noexcept { return m_lapicNmiCount; }
};

} // namespace micant::km::acpi_baremetal
