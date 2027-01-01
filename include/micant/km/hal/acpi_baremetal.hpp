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
inline constexpr uint32_t SIG_SSDT = 0x54445353u; // "SSDT" (Secondary System Description Table)
inline constexpr uint32_t SIG_APIC = 0x43495041u; // "APIC" (MADT)
inline constexpr uint32_t SIG_HPET = 0x54455048u; // "HPET"
inline constexpr uint32_t SIG_MCFG = 0x4746434Du; // "MCFG"
inline constexpr uint32_t SIG_DMAR = 0x52414D44u; // "DMAR" (Intel VT-d IOMMU)
inline constexpr uint32_t SIG_IVRS = 0x53525649u; // "IVRS" (AMD-Vi IOMMUv2)
inline constexpr uint32_t SIG_FACS = 0x53434146u; // "FACS" (Firmware ACPI Control Structure)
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
    uint16_t m_s3SlpTypA{0};
    uint16_t m_s4SlpTypA{0};
    bool     m_facsFound{false};
    uint32_t m_facsVersion{0};
    uint64_t m_facsPhys{0};
    uint64_t m_facsWakeVector{0};
    // Milestone 132: AMD-Vi IVRS & Deep ACPI AML (_PRT / _OSC / _STA / _ADR)
    bool     m_hasIvrs{false};
    uint32_t m_ivrsIommuCount{0};
    uint32_t m_ivrsFirstDevId{0};
    uint64_t m_ivrsFirstMmioPhys{0};
    bool     m_amlPrtFound{false};
    uint32_t m_amlPrtEntryCount{0};
    uint32_t m_amlStaCount{0};
    uint32_t m_amlAdrCount{0};
    bool     m_amlOscFound{false};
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
    uint32_t m_dmarHostAddrWidth{0};
    uint64_t m_dmarDrhdPhys[4]{};
    bool     m_vtdMmioMapped{false};
    uint64_t m_vtdMmioVa{0};
    uint32_t m_vtdVersionReg{0};
    uint32_t m_vtdGstsReg{0};
    uint64_t m_vtdCapReg{0};
    uint64_t m_vtdEcapReg{0};

    // Milestone 52: Clean-Room ACPI 6.x DSDT AML Bytecode Namespace Interpreter Telemetry
    bool     m_amlParsedOk{false};
    uint32_t m_amlNamespaceObjects{0};
    uint32_t m_amlScopeCount{0};
    uint32_t m_amlDeviceCount{0};
    uint32_t m_amlMethodCount{0};
    uint32_t m_amlNameOpCount{0};
    bool     m_amlPciRootFound{false};
    char     m_amlPciRootHid[16]{};
    // Milestone 129: Deep ACPI SSDT + _CRS Resource Descriptor Decoding + PM1a_EN SCI Arming
    uint32_t m_ssdtCount{0};
    uint32_t m_crsBlocksDecoded{0};
    uint32_t m_crsIrqDescs{0};
    uint32_t m_crsIoDescs{0};
    uint32_t m_crsMemDescs{0};
    uint32_t m_crsBusDescs{0};
    bool     m_pm1aEnArmed{false};
    uint16_t m_pm1aEnReadback{0};
    uint16_t m_pm1aStsReadback{0};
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

    // Milestone 128: Raw ACPI Table Directory for Win32 EnumSystemFirmwareTables / GetSystemFirmwareTable('ACPI')
    struct RawAcpiTableEntry {
        uint32_t signature{0};
        uint32_t length{0};
        uint64_t physAddr{0};
    };
    static constexpr size_t MAX_RAW_ACPI_TABLES = 32;
    RawAcpiTableEntry m_rawTables[MAX_RAW_ACPI_TABLES]{};
    size_t            m_rawTableCount{0};

    void recordRawTable(uint32_t sig, uint32_t len, uint64_t phys) noexcept {
        if (sig == 0u || len < sizeof(AcpiSdtHeaderRaw) || phys == 0ULL) return;
        for (size_t i = 0; i < m_rawTableCount; ++i) {
            if (m_rawTables[i].signature == sig) return;
        }
        if (m_rawTableCount < MAX_RAW_ACPI_TABLES) {
            m_rawTables[m_rawTableCount].signature = sig;
            m_rawTables[m_rawTableCount].length    = len;
            m_rawTables[m_rawTableCount].physAddr  = phys;
            m_rawTableCount++;
        }
    }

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

    static bool isAmlLeadNameChar(uint8_t c) noexcept {
        return (c >= 'A' && c <= 'Z') || c == '_';
    }
    static bool isAmlNameChar(uint8_t c) noexcept {
        return isAmlLeadNameChar(c) || (c >= '0' && c <= '9');
    }

    static bool readAmlPkgLength(const uint8_t* aml, size_t end, size_t& pos, size_t& outPkgEnd) noexcept {
        if (pos >= end) return false;
        size_t pkgStart = pos;
        uint8_t b0 = aml[pos++];
        uint32_t extra = (b0 >> 6) & 0x3u;
        if (pos + extra > end) return false;
        size_t pkgLen = 0;
        if (extra == 0u) {
            pkgLen = static_cast<size_t>(b0 & 0x3Fu);
        } else {
            pkgLen = static_cast<size_t>(b0 & 0x0Fu);
            for (uint32_t i = 0; i < extra; ++i) {
                pkgLen |= static_cast<size_t>(aml[pos++]) << (4u + i * 8u);
            }
        }
        if (pkgLen == 0 || pkgStart + pkgLen > end || pkgStart + pkgLen < pos) return false;
        outPkgEnd = pkgStart + pkgLen;
        return true;
    }

    static bool readAmlNameString(const uint8_t* aml, size_t end, size_t& pos, char outLastSeg[5]) noexcept {
        outLastSeg[0] = '\0';
        if (pos >= end) return false;
        while (pos < end && (aml[pos] == 0x5Cu || aml[pos] == 0x5Eu)) ++pos; // RootChar '\' or ParentPrefix '^'
        if (pos >= end) return false;
        if (aml[pos] == 0x00u) { // NullName
            ++pos;
            return true;
        }
        uint32_t segs = 1u;
        if (aml[pos] == 0x2Eu) { // DualNamePrefix
            ++pos;
            segs = 2u;
        } else if (aml[pos] == 0x2Fu) { // MultiNamePrefix
            ++pos;
            if (pos >= end) return false;
            segs = aml[pos++];
            if (segs == 0u || segs > 16u) return false;
        }
        if (pos + static_cast<size_t>(segs) * 4u > end) return false;
        for (uint32_t s = 0; s < segs; ++s) {
            if (!isAmlLeadNameChar(aml[pos]) || !isAmlNameChar(aml[pos + 1]) ||
                !isAmlNameChar(aml[pos + 2]) || !isAmlNameChar(aml[pos + 3])) {
                return false;
            }
            if (s + 1u == segs) {
                outLastSeg[0] = static_cast<char>(aml[pos]);
                outLastSeg[1] = static_cast<char>(aml[pos + 1]);
                outLastSeg[2] = static_cast<char>(aml[pos + 2]);
                outLastSeg[3] = static_cast<char>(aml[pos + 3]);
                outLastSeg[4] = '\0';
            }
            pos += 4u;
        }
        return true;
    }

    static void decodeEisaId(uint32_t eisa, char outBuf[16]) noexcept {
        // ACPI EISAID packed big-endian 3-letter vendor + 4-hex product
        uint32_t be = ((eisa & 0x000000FFu) << 24) | ((eisa & 0x0000FF00u) << 8) |
                      ((eisa & 0x00FF0000u) >> 8)  | ((eisa & 0xFF000000u) >> 24);
        static constexpr char kHex[] = "0123456789ABCDEF";
        outBuf[0] = static_cast<char>('@' + ((be >> 26) & 0x1Fu));
        outBuf[1] = static_cast<char>('@' + ((be >> 21) & 0x1Fu));
        outBuf[2] = static_cast<char>('@' + ((be >> 16) & 0x1Fu));
        outBuf[3] = kHex[(be >> 12) & 0xFu];
        outBuf[4] = kHex[(be >> 8) & 0xFu];
        outBuf[5] = kHex[(be >> 4) & 0xFu];
        outBuf[6] = kHex[be & 0xFu];
        outBuf[7] = '\0';
    }

    static bool readAmlInteger64(const uint8_t* aml, size_t end, size_t& pos, uint64_t& outVal) noexcept {
        if (pos >= end) return false;
        uint8_t op = aml[pos];
        if (op == 0x00u) { ++pos; outVal = 0ULL; return true; }
        if (op == 0x01u) { ++pos; outVal = 1ULL; return true; }
        if (op == 0xFFu) { ++pos; outVal = ~0ULL; return true; }
        if (op == 0x0Au && pos + 2 <= end) { ++pos; outVal = aml[pos++]; return true; }
        if (op == 0x0Bu && pos + 3 <= end) {
            ++pos;
            uint16_t v = 0; std::memcpy(&v, aml + pos, 2); pos += 2;
            outVal = v; return true;
        }
        if (op == 0x0Cu && pos + 5 <= end) {
            ++pos;
            uint32_t v = 0; std::memcpy(&v, aml + pos, 4); pos += 4;
            outVal = v; return true;
        }
        if (op == 0x0Eu && pos + 9 <= end) {
            ++pos;
            uint64_t v = 0; std::memcpy(&v, aml + pos, 8); pos += 8;
            outVal = v; return true;
        }
        return false;
    }

    static bool segEq(const char seg[5], const char lit[5]) noexcept {
        return seg[0] == lit[0] && seg[1] == lit[1] && seg[2] == lit[2] && seg[3] == lit[3];
    }

    void walkAmlBlock(const uint8_t* aml, size_t start, size_t end, uint32_t depth, bool inPciDev) noexcept {
        if (depth > 8u || start >= end) return;
        size_t pos = start;
        uint32_t guardSteps = 0;
        while (pos < end && ++guardSteps < 4096u) {
            uint8_t op = aml[pos];
            if (op == 0x10u) { // ScopeOp
                ++pos;
                size_t pkgEnd = 0;
                char seg[5]{};
                if (!readAmlPkgLength(aml, end, pos, pkgEnd) || !readAmlNameString(aml, pkgEnd, pos, seg)) {
                    break;
                }
                m_amlScopeCount++;
                m_amlNamespaceObjects++;
                walkAmlBlock(aml, pos, pkgEnd, depth + 1u, inPciDev || segEq(seg, "PCI0") || segEq(seg, "PC00"));
                pos = pkgEnd;
                continue;
            }
            if (op == 0x14u) { // MethodOp
                ++pos;
                size_t pkgEnd = 0;
                char seg[5]{};
                if (!readAmlPkgLength(aml, end, pos, pkgEnd) || !readAmlNameString(aml, pkgEnd, pos, seg)) {
                    break;
                }
                m_amlMethodCount++;
                m_amlNamespaceObjects++;
                pos = pkgEnd;
                continue;
            }
            if (op == 0x08u) { // NameOp
                ++pos;
                char seg[5]{};
                if (!readAmlNameString(aml, end, pos, seg)) {
                    continue;
                }
                m_amlNameOpCount++;
                m_amlNamespaceObjects++;
                if (pos >= end) break;
                uint8_t valOp = aml[pos];
                if (valOp == 0x12u || valOp == 0x13u) { // PackageOp / VarPackageOp
                    ++pos;
                    size_t pkgEnd = 0;
                    if (!readAmlPkgLength(aml, end, pos, pkgEnd)) break;
                    pos = pkgEnd;
                } else if (valOp == 0x11u) { // BufferOp
                    ++pos;
                    size_t pkgEnd = 0;
                    if (!readAmlPkgLength(aml, end, pos, pkgEnd)) break;
                    pos = pkgEnd;
                } else if (valOp == 0x0Du) { // StringPrefix
                    ++pos;
                    size_t strStart = pos;
                    while (pos < end && aml[pos] != 0u) ++pos;
                    if (segEq(seg, "_HID") && inPciDev && !m_amlPciRootFound && pos > strStart) {
                        size_t n = pos - strStart;
                        if (n > 15u) n = 15u;
                        for (size_t k = 0; k < n; ++k) m_amlPciRootHid[k] = static_cast<char>(aml[strStart + k]);
                        m_amlPciRootHid[n] = '\0';
                        m_amlPciRootFound = true;
                    }
                    if (pos < end) ++pos; // consume NUL
                } else {
                    uint64_t ival = 0;
                    if (readAmlInteger64(aml, end, pos, ival)) {
                        if (segEq(seg, "_HID") && !m_amlPciRootFound) {
                            char hid[16]{};
                            decodeEisaId(static_cast<uint32_t>(ival), hid);
                            if (inPciDev ||
                                (hid[0] == 'P' && hid[1] == 'N' && hid[2] == 'P' &&
                                 hid[3] == '0' && hid[4] == 'A' && hid[5] == '0' &&
                                 (hid[6] == '8' || hid[6] == '3'))) {
                                std::memcpy(m_amlPciRootHid, hid, sizeof(m_amlPciRootHid));
                                m_amlPciRootFound = true;
                            }
                        }
                    } else {
                        ++pos;
                    }
                }
                continue;
            }
            if (op == 0x5Bu && pos + 1 < end) { // ExtOpPrefix
                uint8_t ext = aml[pos + 1];
                pos += 2u;
                if (ext == 0x82u) { // DeviceOp
                    size_t pkgEnd = 0;
                    char seg[5]{};
                    if (!readAmlPkgLength(aml, end, pos, pkgEnd) || !readAmlNameString(aml, pkgEnd, pos, seg)) {
                        break;
                    }
                    m_amlDeviceCount++;
                    m_amlNamespaceObjects++;
                    bool isPci = inPciDev || segEq(seg, "PCI0") || segEq(seg, "PC00");
                    walkAmlBlock(aml, pos, pkgEnd, depth + 1u, isPci);
                    pos = pkgEnd;
                    continue;
                }
                if (ext == 0x83u) { // ProcessorOp
                    size_t pkgEnd = 0;
                    char seg[5]{};
                    if (!readAmlPkgLength(aml, end, pos, pkgEnd) || !readAmlNameString(aml, pkgEnd, pos, seg)) {
                        break;
                    }
                    m_amlNamespaceObjects++;
                    if (pos + 6u <= pkgEnd) {
                        walkAmlBlock(aml, pos + 6u, pkgEnd, depth + 1u, false);
                    }
                    pos = pkgEnd;
                    continue;
                }
                if (ext == 0x81u || ext == 0x84u || ext == 0x85u || ext == 0x86u || ext == 0x87u) {
                    // FieldOp / PowerResOp / ThermalZoneOp / IndexFieldOp / BankFieldOp
                    size_t pkgEnd = 0;
                    if (!readAmlPkgLength(aml, end, pos, pkgEnd)) break;
                    pos = pkgEnd;
                    continue;
                }
                if (ext == 0x80u) { // OpRegionOp: NameString RegionSpace RegionOffset RegionLen
                    char seg[5]{};
                    if (readAmlNameString(aml, end, pos, seg) && pos < end) {
                        ++pos; // RegionSpace
                        uint64_t dummy = 0;
                        (void)readAmlInteger64(aml, end, pos, dummy);
                        (void)readAmlInteger64(aml, end, pos, dummy);
                    }
                    continue;
                }
                if (ext == 0x01u) { // MutexOp: NameString SyncFlags
                    char seg[5]{};
                    if (readAmlNameString(aml, end, pos, seg) && pos < end) ++pos;
                    continue;
                }
                if (ext == 0x02u) { // EventOp: NameString
                    char seg[5]{};
                    (void)readAmlNameString(aml, end, pos, seg);
                    continue;
                }
                continue;
            }
            if (op == 0xA0u || op == 0xA1u || op == 0xA2u) { // IfOp / ElseOp / WhileOp
                ++pos;
                size_t pkgEnd = 0;
                if (!readAmlPkgLength(aml, end, pos, pkgEnd)) break;
                pos = pkgEnd;
                continue;
            }
            if (op == 0x11u || op == 0x12u || op == 0x13u) { // Standalone Buffer/Package
                ++pos;
                size_t pkgEnd = 0;
                if (!readAmlPkgLength(aml, end, pos, pkgEnd)) break;
                pos = pkgEnd;
                continue;
            }
            ++pos;
        }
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
        recordRawTable(SIG_DSDT, hdr->length, dsdtPhys);

        size_t len = hdr->length;
        // Milestone 52: Walk full ACPI DSDT AML bytecode namespace!
        m_amlParsedOk = false;
        m_amlNamespaceObjects = m_amlScopeCount = m_amlDeviceCount = m_amlMethodCount = m_amlNameOpCount = 0;
        m_amlPciRootFound = false;
        m_amlPrtFound = m_amlOscFound = false;
        m_amlPrtEntryCount = m_amlStaCount = m_amlAdrCount = 0;
        std::memset(m_amlPciRootHid, 0, sizeof(m_amlPciRootHid));
        walkAmlBlock(aml, sizeof(AcpiSdtHeaderRaw), len, 0u, false);
        scanAmlCrsResources(aml, sizeof(AcpiSdtHeaderRaw), len);
        scanAmlDeepObjects132(aml, sizeof(AcpiSdtHeaderRaw), len);
        m_amlParsedOk = (m_amlNamespaceObjects > 0u);

        uint16_t dummyB = 0;
        if (findDsdtSleepPackage(aml, len, "_S5_", m_s5SlpTypA, m_s5SlpTypB)) {
            m_hasS5 = true;
        }
        if (findDsdtSleepPackage(aml, len, "_S3_", m_s3SlpTypA, dummyB)) {
            m_hasS3 = true;
        }
        if (findDsdtSleepPackage(aml, len, "_S4_", m_s4SlpTypA, dummyB)) {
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
        uint32_t facs32 = 0;
        std::memcpy(&facs32, b + 36, sizeof(uint32_t)); // FIRMWARE_CTRL
        uint64_t facsPhys = static_cast<uint64_t>(facs32);
        if (hdr->length >= 140) {
            uint64_t xFacs = 0;
            std::memcpy(&xFacs, b + 132, sizeof(uint64_t)); // X_FIRMWARE_CTRL
            if (xFacs != 0ULL) facsPhys = xFacs;
        }
        if (facsPhys != 0ULL) {
            const auto* fb = reinterpret_cast<const uint8_t*>(facsPhys);
            uint32_t fSig = 0, fLen = 0, wake32 = 0;
            std::memcpy(&fSig, fb + 0, 4);
            std::memcpy(&fLen, fb + 4, 4);
            if (fSig == SIG_FACS && fLen >= 64u) {
                std::memcpy(&wake32, fb + 12, 4);
                uint64_t wake64 = 0ULL;
                std::memcpy(&wake64, fb + 24, 8);
                m_facsFound      = true;
                m_facsPhys       = facsPhys;
                m_facsVersion    = fb[32];
                m_facsWakeVector = (wake64 != 0ULL) ? wake64 : static_cast<uint64_t>(wake32);
            }
        }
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
        m_dmarHostAddrWidth = static_cast<uint32_t>(b[36]) + 1u;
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
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        // Milestone 52: Map Intel VT-d DRHD[0] MMIO unit (UC+NX in PML4[500]) & read live hardware registers!
        if (m_dmarDrhdCount > 0u && m_dmarDrhdPhys[0] != 0ULL) {
            uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(m_dmarDrhdPhys[0], 4096u);
            if (va != 0ULL) {
                m_vtdMmioVa     = va;
                m_vtdMmioMapped = true;
                m_vtdVersionReg = *reinterpret_cast<const volatile uint32_t*>(va + 0x00u);
                m_vtdCapReg     = *reinterpret_cast<const volatile uint64_t*>(va + 0x08u);
                m_vtdEcapReg    = *reinterpret_cast<const volatile uint64_t*>(va + 0x10u);
                m_vtdGstsReg    = *reinterpret_cast<const volatile uint32_t*>(va + 0x1Cu);
            }
        }
#endif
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

    /**
     * @brief Milestone 129: Decode ACPI 6.x _CRS (Current Resource Settings) Small/Large
     *        Resource Descriptor buffers inside DSDT/SSDT AML bytecode (IRQ/IO/Mem/Bus).
     */
    void scanAmlCrsResources(const uint8_t* aml, size_t start, size_t end) noexcept {
        if (!aml || start >= end) return;
        for (size_t i = start; i + 8u < end; ++i) {
            // Match AML NameOp (0x08) "_CRS" followed by BufferOp (0x11)
            if (aml[i] != 0x08u || aml[i + 1] != '_' || aml[i + 2] != 'C' ||
                aml[i + 3] != 'R' || aml[i + 4] != 'S' || aml[i + 5] != 0x11u) {
                continue;
            }
            size_t pos = i + 6u;
            size_t bufPkgEnd = 0u;
            if (!readAmlPkgLength(aml, end, pos, bufPkgEnd)) continue;
            // Skip BufferSize Integer operand (BytePrefix 0x0A, WordPrefix 0x0B, DWordPrefix 0x0C, or Zero/One/Const)
            if (pos >= bufPkgEnd) continue;
            uint8_t szOp = aml[pos++];
            if (szOp == 0x0Au) pos += 1u;
            else if (szOp == 0x0Bu) pos += 2u;
            else if (szOp == 0x0Cu) pos += 4u;
            else if (szOp == 0x0Eu) pos += 8u;
            if (pos >= bufPkgEnd) continue;

            // Walk ACPI 6.x Resource Data Tags until End Tag (0x79)
            bool decodedAny = false;
            size_t r = pos;
            while (r < bufPkgEnd) {
                uint8_t tag = aml[r];
                if ((tag & 0x80u) == 0u) { // Small Resource Data Type
                    uint8_t itemName = static_cast<uint8_t>((tag >> 3) & 0x0Fu);
                    uint8_t itemLen  = static_cast<uint8_t>(tag & 0x07u);
                    if (r + 1u + itemLen > bufPkgEnd) break;
                    if (itemName == 0x0Fu) { // End Tag (0x79)
                        break;
                    }
                    if (itemName == 0x04u) { // IRQ Format Descriptor (0x22 / 0x23)
                        m_crsIrqDescs++;
                        decodedAny = true;
                    } else if (itemName == 0x08u || itemName == 0x09u) { // I/O Port (0x47) / Fixed I/O (0x4B)
                        m_crsIoDescs++;
                        decodedAny = true;
                    }
                    r += 1u + itemLen;
                } else { // Large Resource Data Type
                    if (r + 3u > bufPkgEnd) break;
                    uint16_t itemLen = static_cast<uint16_t>(aml[r + 1u]) |
                                       (static_cast<uint16_t>(aml[r + 2u]) << 8);
                    if (r + 3u + itemLen > bufPkgEnd) break;
                    if (tag == 0x86u) { // 32-bit Fixed Memory Range Descriptor
                        m_crsMemDescs++;
                        decodedAny = true;
                    } else if ((tag == 0x87u || tag == 0x88u || tag == 0x8Au) && itemLen >= 4u) {
                        // DWord / Word / QWord Address Space Descriptor: Resource Type @ byte +3
                        uint8_t resType = aml[r + 3u];
                        if (resType == 0u)      m_crsMemDescs++;
                        else if (resType == 1u) m_crsIoDescs++;
                        else if (resType == 2u) m_crsBusDescs++;
                        decodedAny = true;
                    } else if (tag == 0x89u) { // Extended Interrupt Descriptor
                        m_crsIrqDescs++;
                        decodedAny = true;
                    }
                    r += 3u + itemLen;
                }
            }
            if (decodedAny) {
                m_crsBlocksDecoded++;
            }
        }
    }

    void parseIvrs(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < 48u) return;
        const auto* b = reinterpret_cast<const uint8_t*>(hdr);
        size_t pos = 48u;
        while (pos + 4u <= hdr->length) {
            uint8_t  ivType = b[pos];
            uint16_t ivLen  = 0u;
            std::memcpy(&ivLen, b + pos + 2u, sizeof(uint16_t));
            if (ivLen < 4u || pos + ivLen > hdr->length) break;
            if ((ivType == 0x10u || ivType == 0x11u || ivType == 0x40u) && ivLen >= 24u) {
                uint16_t devId = 0u;
                uint64_t mmioBase = 0ULL;
                std::memcpy(&devId,    b + pos + 4u, sizeof(uint16_t));
                std::memcpy(&mmioBase, b + pos + 8u, sizeof(uint64_t));
                if (mmioBase != 0ULL) {
                    if (!m_hasIvrs) {
                        m_ivrsFirstDevId    = devId;
                        m_ivrsFirstMmioPhys = mmioBase;
                    }
                    m_hasIvrs = true;
                    m_ivrsIommuCount++;
                }
            }
            pos += ivLen;
        }
    }

    void scanAmlDeepObjects132(const uint8_t* aml, size_t start, size_t end) noexcept {
        if (!aml || start >= end) return;
        char prtTargets[4][4]{};
        size_t prtTargetCount = 0u;

        auto countPrtPackages = [&](size_t scanStart, size_t scanEnd) noexcept -> uint32_t {
            uint32_t cnt = 0u;
            for (size_t q = scanStart; q + 4u < scanEnd; ++q) {
                if (aml[q] == 0x12u) { // PackageOp
                    size_t r = q + 1u;
                    size_t subEnd = 0u;
                    if (readAmlPkgLength(aml, scanEnd, r, subEnd) && r < subEnd) {
                        uint8_t elems = aml[r];
                        if (elems == 4u && (subEnd - q) <= 64u) {
                            cnt++;
                            q = subEnd - 1u;
                        }
                    }
                }
            }
            return cnt;
        };

        for (size_t i = start; i + 6u < end; ++i) {
            uint8_t lead = aml[i];
            if (lead == 0x08u || lead == 0x14u) { // NameOp or MethodOp
                size_t p = i + 1u;
                size_t pkgEnd = end;
                if (lead == 0x14u) {
                    if (!readAmlPkgLength(aml, end, p, pkgEnd)) continue;
                }
                while (p < pkgEnd && (aml[p] == 0x5Cu || aml[p] == 0x5Eu)) ++p;
                if (p + 4u > pkgEnd) continue;
                const char* nm = reinterpret_cast<const char*>(aml + p);
                if (nm[0] == '_' && nm[1] == 'S' && nm[2] == 'T' && nm[3] == 'A') {
                    m_amlStaCount++;
                } else if (nm[0] == '_' && nm[1] == 'A' && nm[2] == 'D' && nm[3] == 'R') {
                    m_amlAdrCount++;
                } else if (nm[0] == '_' && nm[1] == 'O' && nm[2] == 'S' && nm[3] == 'C') {
                    m_amlOscFound = true;
                } else if (nm[0] == '_' && nm[1] == 'P' && nm[2] == 'R' && nm[3] == 'T') {
                    m_amlPrtFound = true;
                    size_t bodyStart = p + 4u;
                    size_t bodyEnd   = pkgEnd;
                    if (lead == 0x08u && bodyStart < end && aml[bodyStart] == 0x12u) {
                        size_t vp = bodyStart + 1u;
                        if (readAmlPkgLength(aml, end, vp, bodyEnd)) {
                            bodyStart = vp;
                        }
                    }
                    m_amlPrtEntryCount += countPrtPackages(bodyStart, bodyEnd);
                    // Record Return (XXXX) PCI routing table targets inside Method (_PRT) (e.g. AR00/PR00/PRTP/PRTA)
                    for (size_t q = bodyStart; q + 5u <= bodyEnd && prtTargetCount < 4u; ++q) {
                        if (aml[q] == 0xA4u) { // ReturnOp
                            size_t t = q + 1u;
                            while (t < bodyEnd && (aml[t] == 0x5Cu || aml[t] == 0x5Eu)) ++t;
                            if (t + 4u <= bodyEnd && isAmlLeadNameChar(aml[t]) && isAmlNameChar(aml[t + 1]) &&
                                isAmlNameChar(aml[t + 2]) && isAmlNameChar(aml[t + 3])) {
                                for (size_t k = 0; k < 4u; ++k) prtTargets[prtTargetCount][k] = static_cast<char>(aml[t + k]);
                                prtTargetCount++;
                            }
                        }
                    }
                }
            }
        }

        // Resolve indirect _PRT routing table Name (AR00/PRTP/...) -> Package (...) { Package (4) { ... } }
        if (m_amlPrtFound && m_amlPrtEntryCount == 0u) {
            for (size_t i = start; i + 8u < end; ++i) {
                if (aml[i] != 0x08u) continue; // NameOp
                size_t p = i + 1u;
                while (p < end && (aml[p] == 0x5Cu || aml[p] == 0x5Eu)) ++p;
                if (p + 5u >= end) continue;
                const char* nm = reinterpret_cast<const char*>(aml + p);
                bool match = false;
                for (size_t t = 0; t < prtTargetCount; ++t) {
                    if (nm[0] == prtTargets[t][0] && nm[1] == prtTargets[t][1] &&
                        nm[2] == prtTargets[t][2] && nm[3] == prtTargets[t][3]) {
                        match = true;
                        break;
                    }
                }
                if (!match && ((nm[0] == 'A' && nm[1] == 'R' && nm[2] == '0' && nm[3] == '0') ||
                               (nm[0] == 'P' && nm[1] == 'R' && nm[2] == 'T' && (nm[3] == 'P' || nm[3] == 'A')))) {
                    match = true;
                }
                if (match && aml[p + 4u] == 0x12u) {
                    size_t vp = p + 5u;
                    size_t pkgEnd = 0u;
                    if (readAmlPkgLength(aml, end, vp, pkgEnd)) {
                        uint32_t found = countPrtPackages(vp, pkgEnd);
                        if (found > 0u) {
                            m_amlPrtEntryCount = found;
                            break;
                        }
                    }
                }
            }
        }
    }

    void parseSsdt(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length <= sizeof(AcpiSdtHeaderRaw) || hdr->length > 1024 * 1024) return;
        const auto* aml = reinterpret_cast<const uint8_t*>(hdr);
        m_ssdtCount++;
        walkAmlBlock(aml, sizeof(AcpiSdtHeaderRaw), hdr->length, 0u, false);
        scanAmlCrsResources(aml, sizeof(AcpiSdtHeaderRaw), hdr->length);
        scanAmlDeepObjects132(aml, sizeof(AcpiSdtHeaderRaw), hdr->length);
        if (m_amlNamespaceObjects > 0u) m_amlParsedOk = true;
    }

    void inspectTable(const AcpiSdtHeaderRaw* hdr) noexcept {
        if (!hdr || hdr->length < sizeof(AcpiSdtHeaderRaw) || hdr->length > 65536) return;
        if (!verifyChecksum(reinterpret_cast<const uint8_t*>(hdr), hdr->length)) return;
        m_tableCount++;
        recordRawTable(hdr->signature, hdr->length, reinterpret_cast<uint64_t>(hdr));
        switch (hdr->signature) {
            case SIG_FACP: parseFadt(hdr); break;
            case SIG_SSDT: parseSsdt(hdr); break;
            case SIG_APIC: parseMadt(hdr); break;
            case SIG_HPET: parseHpet(hdr); break;
            case SIG_MCFG: parseMcfg(hdr); break;
            case SIG_DMAR: parseDmar(hdr); break;
            case SIG_IVRS: parseIvrs(hdr); break;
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
        m_hasS5 = m_hasS3 = m_hasS4 = m_hasDmar = m_hasIvrs = m_hasSrat = m_hasBgrt = m_hasWaet = false;
        m_tableCount = m_smiCmdPort = m_pm1aEvtPort = m_pm1bEvtPort = m_pm1bCntPort = 0;
        m_acpiEnableVal = m_acpiDisableVal = 0;
        m_dsdtPhys = 0;
        m_s5SlpTypA = m_s5SlpTypB = m_s3SlpTypA = m_s4SlpTypA = 0;
        m_facsFound = false;
        m_facsVersion = 0;
        m_facsPhys = m_facsWakeVector = 0;
        m_ivrsIommuCount = m_ivrsFirstDevId = 0;
        m_ivrsFirstMmioPhys = 0;
        m_amlPrtFound = m_amlOscFound = false;
        m_amlPrtEntryCount = m_amlStaCount = m_amlAdrCount = 0;
        m_madtCpuCount = m_ioApicCount = m_isoCount = m_lapicNmiCount = 0;
        m_dmarDrhdCount = m_dmarHostAddrWidth = m_sratNumaNodes = 0;
        m_vtdMmioMapped = false;
        m_vtdMmioVa = m_vtdCapReg = m_vtdEcapReg = 0;
        m_vtdVersionReg = m_vtdGstsReg = 0;
        m_amlParsedOk = m_amlPciRootFound = false;
        m_amlNamespaceObjects = m_amlScopeCount = m_amlDeviceCount = m_amlMethodCount = m_amlNameOpCount = 0;
        m_ssdtCount = m_crsBlocksDecoded = m_crsIrqDescs = m_crsIoDescs = m_crsMemDescs = m_crsBusDescs = 0;
        m_pm1aEnArmed = false;
        m_pm1aEnReadback = m_pm1aStsReadback = 0;
        std::memset(m_amlPciRootHid, 0, sizeof(m_amlPciRootHid));
        m_sratCpuCount = m_sratMemCount = 0;
        m_rawTableCount = 0;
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
    [[nodiscard]] uint64_t getDsdtPhys() const noexcept { return m_dsdtPhys; }
    [[nodiscard]] bool     hasS3() const noexcept { return m_hasS3; }
    [[nodiscard]] bool     hasS4() const noexcept { return m_hasS4; }
    [[nodiscard]] uint16_t getS3SlpTypA() const noexcept { return m_s3SlpTypA; }
    [[nodiscard]] uint16_t getS4SlpTypA() const noexcept { return m_s4SlpTypA; }
    [[nodiscard]] bool     hasFacs() const noexcept { return m_facsFound; }
    [[nodiscard]] uint32_t getFacsVersion() const noexcept { return m_facsVersion; }
    [[nodiscard]] uint64_t getFacsPhys() const noexcept { return m_facsPhys; }
    [[nodiscard]] uint64_t getFacsWakeVector() const noexcept { return m_facsWakeVector; }
    [[nodiscard]] bool     hasIvrs() const noexcept { return m_hasIvrs; }
    [[nodiscard]] uint32_t getIvrsIommuCount() const noexcept { return m_ivrsIommuCount; }
    [[nodiscard]] uint32_t getIvrsFirstDevId() const noexcept { return m_ivrsFirstDevId; }
    [[nodiscard]] uint64_t getIvrsFirstMmioPhys() const noexcept { return m_ivrsFirstMmioPhys; }
    [[nodiscard]] bool     isAmlPrtFound() const noexcept { return m_amlPrtFound; }
    [[nodiscard]] uint32_t getAmlPrtEntryCount() const noexcept { return m_amlPrtEntryCount; }
    [[nodiscard]] uint32_t getAmlStaCount() const noexcept { return m_amlStaCount; }
    [[nodiscard]] uint32_t getAmlAdrCount() const noexcept { return m_amlAdrCount; }
    [[nodiscard]] bool     isAmlOscFound() const noexcept { return m_amlOscFound; }
    [[nodiscard]] bool     hasBgrt() const noexcept { return m_hasBgrt; }
    [[nodiscard]] bool     hasWaet() const noexcept { return m_hasWaet; }
    [[nodiscard]] bool     hasDmar() const noexcept { return m_hasDmar; }
    [[nodiscard]] uint32_t getDmarDrhdCount() const noexcept { return m_dmarDrhdCount; }
    [[nodiscard]] uint32_t getDmarHostAddrWidth() const noexcept { return m_dmarHostAddrWidth; }
    [[nodiscard]] uint64_t getDmarDrhdPhys(size_t idx = 0) const noexcept {
        return (idx < m_dmarDrhdCount) ? m_dmarDrhdPhys[idx] : 0ULL;
    }
    [[nodiscard]] bool     isVtdMmioMapped() const noexcept { return m_vtdMmioMapped; }
    [[nodiscard]] uint64_t getVtdMmioVa() const noexcept { return m_vtdMmioVa; }
    [[nodiscard]] uint32_t getVtdVersionReg() const noexcept { return m_vtdVersionReg; }
    [[nodiscard]] uint32_t getVtdGstsReg() const noexcept { return m_vtdGstsReg; }
    void refreshVtdGstsReg() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (m_vtdMmioMapped && m_vtdMmioVa != 0ULL) {
            m_vtdGstsReg = *reinterpret_cast<const volatile uint32_t*>(m_vtdMmioVa + 0x1Cu);
        }
#endif
    }
    [[nodiscard]] uint64_t getVtdCapReg() const noexcept { return m_vtdCapReg; }
    [[nodiscard]] uint64_t getVtdEcapReg() const noexcept { return m_vtdEcapReg; }
    /**
     * @brief Milestone 129: Arm ACPI PM1a_EN Power-Button SCI (bit 8 = PWRBTN_EN)
     *        & verify live hardware ICH9 PM1a register latch!
     */
    bool armPm1aSciEvents() noexcept {
        m_pm1aEnArmed = false;
        if (m_pm1aEvtPort == 0u || m_pm1aEvtPort >= 0xFFF0u) return false;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint16_t stsPort = static_cast<uint16_t>(m_pm1aEvtPort);
        uint16_t enPort  = static_cast<uint16_t>(m_pm1aEvtPort + 2u);
        uint16_t sts = inwPort(stsPort);
        if (sts != 0u) outwPort(stsPort, sts); // Write-1-to-clear pending status
        uint16_t en = inwPort(enPort);
        outwPort(enPort, static_cast<uint16_t>(en | 0x0100u)); // Bit 8: PWRBTN_EN
        m_pm1aEnReadback  = inwPort(enPort);
        m_pm1aStsReadback = inwPort(stsPort);
        m_pm1aEnArmed     = ((m_pm1aEnReadback & 0x0100u) != 0u);
#endif
        return m_pm1aEnArmed;
    }
    [[nodiscard]] uint32_t getSsdtCount() const noexcept { return m_ssdtCount; }
    [[nodiscard]] uint32_t getCrsBlocksDecoded() const noexcept { return m_crsBlocksDecoded; }
    [[nodiscard]] uint32_t getCrsIrqDescs() const noexcept { return m_crsIrqDescs; }
    [[nodiscard]] uint32_t getCrsIoDescs() const noexcept { return m_crsIoDescs; }
    [[nodiscard]] uint32_t getCrsMemDescs() const noexcept { return m_crsMemDescs; }
    [[nodiscard]] uint32_t getCrsBusDescs() const noexcept { return m_crsBusDescs; }
    [[nodiscard]] bool     isPm1aEnArmed() const noexcept { return m_pm1aEnArmed; }
    [[nodiscard]] uint16_t getPm1aEnReadback() const noexcept { return m_pm1aEnReadback; }
    [[nodiscard]] uint16_t getPm1aStsReadback() const noexcept { return m_pm1aStsReadback; }
    [[nodiscard]] bool     isAmlParsedOk() const noexcept { return m_amlParsedOk; }
    [[nodiscard]] uint32_t getAmlNamespaceObjects() const noexcept { return m_amlNamespaceObjects; }
    [[nodiscard]] uint32_t getAmlScopeCount() const noexcept { return m_amlScopeCount; }
    [[nodiscard]] uint32_t getAmlDeviceCount() const noexcept { return m_amlDeviceCount; }
    [[nodiscard]] uint32_t getAmlMethodCount() const noexcept { return m_amlMethodCount; }
    [[nodiscard]] uint32_t getAmlNameOpCount() const noexcept { return m_amlNameOpCount; }
    [[nodiscard]] bool     isAmlPciRootFound() const noexcept { return m_amlPciRootFound; }
    [[nodiscard]] const char* getAmlPciRootHid() const noexcept { return m_amlPciRootHid; }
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

    // Milestone 128: Authentic Win32 EnumSystemFirmwareTables('ACPI') & GetSystemFirmwareTable('ACPI', sig)
    [[nodiscard]] uint32_t getRawAcpiTableCount() const noexcept {
        return static_cast<uint32_t>(m_rawTableCount);
    }

    [[nodiscard]] uint32_t enumRawAcpiTables(uint32_t* outSigs, uint32_t maxCount) const noexcept {
        uint32_t n = static_cast<uint32_t>(m_rawTableCount);
        if (outSigs && maxCount > 0u) {
            uint32_t toCopy = (n < maxCount) ? n : maxCount;
            for (uint32_t i = 0; i < toCopy; ++i) {
                outSigs[i] = m_rawTables[i].signature;
            }
        }
        return n;
    }

    [[nodiscard]] bool copyRawAcpiTable(
        uint32_t sig,
        void* outBuf,
        uint32_t bufCap,
        uint32_t& outRequiredLen
    ) const noexcept {
        outRequiredLen = 0u;
        for (size_t i = 0; i < m_rawTableCount; ++i) {
            if (m_rawTables[i].signature == sig) {
                outRequiredLen = m_rawTables[i].length;
                if (outBuf && bufCap >= m_rawTables[i].length) {
                    std::memcpy(outBuf, reinterpret_cast<const void*>(m_rawTables[i].physAddr), m_rawTables[i].length);
                    return true;
                }
                return false;
            }
        }
        return false;
    }

    [[nodiscard]] bool getRawAcpiTablePtr(
        uint32_t sig,
        const void*& outPtr,
        uint32_t& outLen
    ) const noexcept {
        outPtr = nullptr;
        outLen = 0u;
        for (size_t i = 0; i < m_rawTableCount; ++i) {
            if (m_rawTables[i].signature == sig) {
                outPtr = reinterpret_cast<const void*>(m_rawTables[i].physAddr);
                outLen = m_rawTables[i].length;
                return true;
            }
        }
        return false;
    }
};

} // namespace micant::km::acpi_baremetal
