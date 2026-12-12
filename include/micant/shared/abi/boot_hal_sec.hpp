// ============================================================================
// MicaNT: Canonical Boot Security Handover, KUSER_SHARED_DATA (0x7FFE0000),
//         I/O APIC / CMOS RTC / ACPI S5 HAL & Full CPU Security ABI
// (include/micant/shared/abi/boot_hal_sec.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across BOOTX64.EFI, Ring-0 ntoskrnl.exe,
//   Ring-3 ntdll.dll, kernel32.dll, and native Win32 applications for:
//     - UEFI KASLR, SHA-256 kernel measurement, hardware boot entropy,
//       SecureBoot/SetupMode & SMBIOS 3.0 handover (MicaBootSecurityBlock)
//     - Authentic Windows NT KUSER_SHARED_DATA mapped read-only + NX at
//       canonical VA 0x00000000'7FFE0000 (zero-syscall GetTickCount64,
//       GetSystemTimeAsFileTime, IsProcessorFeaturePresent)
//     - NtQueryBootHalSecurity (SSN 0xB3) & Hardware CSPRNG NtGenRandom (0xB4)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint64_t MICA_BOOT_SEC_MAGIC        = 0x4D49434142534543ULL; // "MICABSEC"
inline constexpr uint64_t MICA_KUSER_SHARED_DATA_VA  = 0x00000000'7FFE0000ULL;

// Boot entropy source bitmask
inline constexpr uint32_t MICA_ENTROPY_RDTSC         = 1u << 0;
inline constexpr uint32_t MICA_ENTROPY_RDRAND        = 1u << 1;
inline constexpr uint32_t MICA_ENTROPY_RDSEED        = 1u << 2;
inline constexpr uint32_t MICA_ENTROPY_MEMMAP        = 1u << 3;
inline constexpr uint32_t MICA_ENTROPY_HPET          = 1u << 4;
inline constexpr uint32_t MICA_ENTROPY_RTC           = 1u << 5;

// CPU security capability bitmask (CPUID hardware probes)
inline constexpr uint32_t MICA_CPUCAP_NX             = 1u << 0;
inline constexpr uint32_t MICA_CPUCAP_SMEP           = 1u << 1;
inline constexpr uint32_t MICA_CPUCAP_SMAP           = 1u << 2;
inline constexpr uint32_t MICA_CPUCAP_UMIP           = 1u << 3;
inline constexpr uint32_t MICA_CPUCAP_FSGSBASE       = 1u << 4;
inline constexpr uint32_t MICA_CPUCAP_RDRAND         = 1u << 5;
inline constexpr uint32_t MICA_CPUCAP_RDSEED         = 1u << 6;
inline constexpr uint32_t MICA_CPUCAP_RDTSCP         = 1u << 7;
inline constexpr uint32_t MICA_CPUCAP_INVARIANT_TSC  = 1u << 8;
inline constexpr uint32_t MICA_CPUCAP_PCID           = 1u << 9;
inline constexpr uint32_t MICA_CPUCAP_IBRS_IBPB      = 1u << 10;
inline constexpr uint32_t MICA_CPUCAP_STIBP          = 1u << 11;
inline constexpr uint32_t MICA_CPUCAP_SSBD           = 1u << 12;
inline constexpr uint32_t MICA_CPUCAP_AESNI          = 1u << 13;
inline constexpr uint32_t MICA_CPUCAP_SHA            = 1u << 14;
inline constexpr uint32_t MICA_CPUCAP_SSE2           = 1u << 15;

// Standard Windows NT PF_* Processor Feature Indices (KUSER_SHARED_DATA.ProcessorFeatures[])
inline constexpr uint32_t MICA_PF_COMPARE_EXCHANGE_DOUBLE   = 2u;
inline constexpr uint32_t MICA_PF_MMX_AVAILABLE             = 3u;
inline constexpr uint32_t MICA_PF_XMMI_AVAILABLE            = 6u;  // SSE
inline constexpr uint32_t MICA_PF_RDTSC_AVAILABLE           = 8u;
inline constexpr uint32_t MICA_PF_XMMI64_AVAILABLE          = 10u; // SSE2
inline constexpr uint32_t MICA_PF_NX_ENABLED                = 12u;
inline constexpr uint32_t MICA_PF_SSE3_AVAILABLE            = 13u;
inline constexpr uint32_t MICA_PF_COMPARE_EXCHANGE128       = 14u;
inline constexpr uint32_t MICA_PF_FASTFAIL_AVAILABLE        = 23u;
inline constexpr uint32_t MICA_PF_RDTSCP_AVAILABLE          = 32u;
inline constexpr uint32_t MICA_PF_RDRAND_AVAILABLE          = 28u;

struct MicaBootSecurityBlock {
    uint64_t magic{0};
    uint64_t kernelImageBase{0};        // High-Half Canonical VA (0xFFFFF800'xxxxxxxx)
    uint64_t kernelImageSize{0};
    uint64_t kaslrSlide{0};
    uint64_t smbiosPhys{0};
    uint32_t uefiSecureBoot{0};
    uint32_t uefiSetupMode{0};
    uint32_t uefiVarQueried{0};
    uint32_t peHeadersVerified{0};
    uint32_t entropySourceMask{0};
    uint32_t relocsApplied{0};
    uint8_t  ntoskrnlSha256[32]{};
    uint8_t  bootEntropySeed[32]{};
    // Milestone 44: 100% Clean-Room winload.efi High-Half, Ed25519, BCD, Boot-Start & UEFI Runtime Fields
    uint64_t kernelPhysBase{0};         // Underlying physical base of ntoskrnl.exe
    uint64_t bootCr3Phys{0};            // Sovereign 4-level boot PML4 physical address built by BOOTX64.EFI
    uint64_t bootStackTopVa{0};         // High-Half canonical boot kernel stack top
    uint64_t bootStackGuardVa{0};       // Unmapped 4 KiB guard page at base of High-Half boot stack
    uint64_t uefiRuntimeServicesVa{0};  // High-Half VA (PML4[502] 0xFFFFFB00'...) of EFI_RUNTIME_SERVICES
    uint32_t kernelHighHalfActive{0};   // 1 if ntoskrnl.exe relocated & entered at 0xFFFFF800'...
    uint32_t ed25519SigVerified{0};     // 1 if RFC 8032 Ed25519 signature over ntoskrnl.sig verified
    uint32_t manifestSha256Matched{0};  // 1 if ntoskrnl.exe SHA-256 matched signed manifest
    uint32_t tpm2Present{0};            // 1 if EFI_TCG2_PROTOCOL hardware/vTPM 2.0 discovered
    uint32_t tpm2PcrExtended{0};        // 1 if PCR 8/9 extended via EFI_TCG2_PROTOCOL
    uint32_t bcdLoaded{0};              // 1 if \EFI\MicaNT\BCD.ini parsed cleanly
    uint32_t bcdTimeoutSec{0};
    uint32_t bootHivePreloaded{0};      // 1 if SYSTEM binary regf hive preloaded pre-ExitBootServices
    uint32_t bootHiveSize{0};
    uint32_t bootDriversPreloaded{0};   // Count of boot-start .sys PE32+ images preloaded pre-ExitBootServices
    uint32_t uefiSetVirtualMapOk{0};    // 1 if EFI_RUNTIME_SERVICES->SetVirtualAddressMap() succeeded
    uint32_t uefiRuntimeRegionsMapped{0};
    char     bootLoadOptions[72]{};     // Null-terminated NT LoadOptions from BCD.ini
};
static_assert(sizeof(MicaBootSecurityBlock) == 288, "MicaBootSecurityBlock must be exactly 288 bytes");

struct MicaKSystemTime {
    volatile uint32_t lowPart{0};
    volatile int32_t  high1Time{0};
    volatile int32_t  high2Time{0};
};
static_assert(sizeof(MicaKSystemTime) == 12, "MicaKSystemTime must match NT KSYSTEM_TIME (12 bytes)");

// Canonical x64 Windows NT KUSER_SHARED_DATA layout (mapped Read-Only + NX at 0x00000000'7FFE0000)
struct alignas(4096) MicaKUserSharedData64 {
    volatile uint32_t tickCountLowDeprecated{0};       // +0x000
    uint32_t          tickCountMultiplier{0x0A000000u};// +0x004 (10 ms << 24)
    MicaKSystemTime   interruptTime{};                 // +0x008
    MicaKSystemTime   systemTime{};                    // +0x014 (UTC 100ns since 1601-01-01)
    MicaKSystemTime   timeZoneBias{};                  // +0x020
    uint8_t           reserved0[0x234]{};              // +0x02C..+0x25F
    uint32_t          ntBuildNumber{26100u};           // +0x260
    uint32_t          ntProductType{1u};               // +0x264 (NtProductWinNt)
    uint8_t           productTypeIsValid{1u};          // +0x268
    uint8_t           pad0[3]{};                       // +0x269
    uint32_t          ntMajorVersion{10u};             // +0x26C
    uint32_t          ntMinorVersion{0u};              // +0x270
    uint8_t           processorFeatures[64]{};         // +0x274..+0x2B3
    uint8_t           reserved1[0x24]{};               // +0x2B4..+0x2D7
    uint32_t          activeProcessorCount{1u};        // +0x2D8
    uint8_t           reserved2[0x24]{};               // +0x2DC..+0x2FF
    uint64_t          qpcFrequency{0};                 // +0x300
    uint8_t           reserved3[0x18]{};               // +0x308..+0x31F
    MicaKSystemTime   tickCount{};                     // +0x320 (ms since boot)
    uint32_t          tickCountPad{0};                 // +0x32C
    volatile uint64_t tickCountQuad{0};                // +0x330
    uint8_t           reservedPageTail[4096 - 0x338]{};
};
static_assert(offsetof(MicaKUserSharedData64, interruptTime)        == 0x008, "InterruptTime offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, systemTime)           == 0x014, "SystemTime offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, ntBuildNumber)        == 0x260, "NtBuildNumber offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, ntMajorVersion)       == 0x26C, "NtMajorVersion offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, ntMinorVersion)       == 0x270, "NtMinorVersion offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, processorFeatures)    == 0x274, "ProcessorFeatures offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, activeProcessorCount) == 0x2D8, "ActiveProcessorCount offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, qpcFrequency)         == 0x300, "QpcFrequency offset mismatch");
static_assert(offsetof(MicaKUserSharedData64, tickCount)            == 0x320, "TickCount offset mismatch");
static_assert(sizeof(MicaKUserSharedData64) == 4096, "MicaKUserSharedData64 must be exactly 1 hardware 4 KiB page");

struct MicaFileTime {
    uint32_t dwLowDateTime{0};
    uint32_t dwHighDateTime{0};
};
static_assert(sizeof(MicaFileTime) == 8, "MicaFileTime must be 8 bytes");

struct MicaBootHalSecTelemetry {
    // Boot & Integrity
    uint64_t kernelImageBase{0};
    uint64_t kernelImageSize{0};
    uint64_t kaslrSlide{0};
    uint64_t smbiosPhys{0};
    uint32_t bootSecValid{0};
    uint32_t uefiSecureBoot{0};
    uint32_t uefiSetupMode{0};
    uint32_t entropySourceMask{0};
    uint8_t  ntoskrnlSha256[32]{};

    // Kernel W^X, Read-Only IDT & KUSER_SHARED_DATA
    uint32_t kernelWxActive{0};
    uint32_t kernelCodePagesRx{0};
    uint32_t kernelRoPagesRNx{0};
    uint32_t kernelDataPagesRwNx{0};
    uint32_t idtReadOnlyLocked{0};
    uint32_t kuserSharedMapped{0};
    uint64_t idtBaseVa{0};
    uint64_t idtPteRaw{0};
    uint64_t kuserSharedPteRaw{0};

    // HAL: 8259A PIC Mask, Hardware I/O APIC, CMOS RTC & ACPI DSDT _S5
    uint32_t pic8259Masked{0};
    uint32_t ioApicOnline{0};
    uint32_t ioApicId{0};
    uint32_t ioApicVersion{0};
    uint32_t ioApicMaxRedir{0};
    uint32_t rtcIrqVector{0};
    uint32_t rtcIrqCount{0};
    uint32_t kbdIrqCount{0};
    uint16_t rtcYear{0};
    uint8_t  rtcMonth{0};
    uint8_t  rtcDay{0};
    uint8_t  rtcHour{0};
    uint8_t  rtcMinute{0};
    uint8_t  rtcSecond{0};
    uint8_t  acpiHasS5{0};
    uint16_t acpiS5SlpTypA{0};
    uint16_t acpiS5SlpTypB{0};
    uint32_t acpiHasResetReg{0};
    uint64_t rtcBootFileTime100ns{0};

    // Per-Core Hardware CPU Security Controls & AP Exception Counters
    uint32_t onlineCores{0};
    uint32_t wpCoresMask{0};
    uint32_t nxeCoresMask{0};
    uint32_t smepCoresMask{0};
    uint32_t smapCoresMask{0};
    uint32_t umipCoresMask{0};
    uint32_t pceLockedCoresMask{0};   // CR4.PCE == 0 (Ring-3 RDPMC blocked!)
    uint32_t dr7CleanCoresMask{0};    // DR7 == 0 sanitized per core
    uint32_t ist123ArmedCoresMask{0}; // Disjoint IST1(#DF), IST2(NMI), IST3(#MC) per core
    uint32_t specCtrlCoresMask{0};    // IA32_SPEC_CTRL (IBRS/STIBP/SSBD) armed where supported
    uint32_t cpuSecurityCaps{0};      // MICA_CPUCAP_* hardware CPUID mask
    uint32_t csprngBytesGenerated{0};
    uint32_t apExceptionsDispatched{0};
    uint32_t apExceptionsRecovered{0};

    // Milestone 44: 100% Clean-Room winload.efi High-Half, Ed25519, BCD, Boot-Start & UEFI Runtime Telemetry
    uint64_t kernelPhysBase{0};
    uint64_t kernelActualRip{0};        // Live RIP captured inside Ring-0 KiSystemStartup (0xFFFFF800'...)
    uint64_t kernelActualRsp{0};        // Live RSP captured inside Ring-0 KiSystemStartup (0xFFFFF800'...)
    uint64_t bootCr3Phys{0};
    uint64_t bootStackGuardVa{0};
    uint64_t uefiRuntimeServicesVa{0};
    uint32_t kernelHighHalfActive{0};
    uint32_t bootStackGuardActive{0};
    uint32_t ed25519SigVerified{0};
    uint32_t manifestSha256Matched{0};
    uint32_t tpm2Present{0};
    uint32_t tpm2PcrExtended{0};
    uint32_t bcdLoaded{0};
    uint32_t bcdTimeoutSec{0};
    uint32_t bootHivePreloaded{0};
    uint32_t bootHiveSize{0};
    uint32_t bootDriversPreloaded{0};
    uint32_t uefiSetVirtualMapOk{0};
    uint32_t uefiRuntimeRegionsMapped{0};
    uint32_t uefiPostBootGetTimeOk{0};
    uint16_t uefiRuntimeYear{0};
    uint8_t  uefiRuntimeMonth{0};
    uint8_t  uefiRuntimeDay{0};
    char     bootLoadOptions[72]{};
};

// ============================================================================
// Milestone 52: Boot + HAL + CPU Security Production-Scale Max-Out ABI
// ============================================================================

inline constexpr uint64_t MICA_BOOT_SCALE_EXT_MAGIC  = 0x4D533532424F4F54ULL; // "MS52BOOT"
inline constexpr uint32_t MICA_BOOT_HAL_SEC_52_MAGIC = 0x42483532u;           // "BH52"

inline constexpr uint32_t MICA_BCD_FLAG_DEFAULT      = (1u << 0);
inline constexpr uint32_t MICA_BCD_FLAG_SAFEBOOT     = (1u << 1);
inline constexpr uint32_t MICA_BCD_FLAG_DEBUG        = (1u << 2);

struct MicaBcdEntry {
    uint32_t entryIndex{0};
    uint32_t flags{0};
    char     description[32]{};
    char     kernelPath[32]{};
    char     loadOptions[56]{};
};
static_assert(sizeof(MicaBcdEntry) == 128, "MicaBcdEntry must be 128 bytes");

struct MicaBootScaleExtension {
    uint64_t     magic{0};            // MICA_BOOT_SCALE_EXT_MAGIC ("MS52BOOT")
    uint32_t     version{1};
    uint32_t     bcdEntryCount{0};
    uint32_t     bcdSelectedEntry{0};
    uint32_t     pcrValidMask{0};     // Bitmask of extended SHA-256 PCRs (0..8)
    uint32_t     pcrExtendCount{0};
    uint32_t     reserved0{0};
    MicaBcdEntry bcdEntries[3]{};
    uint8_t      pcrBank[9][32]{};    // Cryptographically chained SHA-256 PCR[0..8]
};
static_assert(sizeof(MicaBootScaleExtension) == 704, "MicaBootScaleExtension must be 704 bytes");

#pragma pack(push, 1)
struct MicaBootHalCpuScaleTelemetry {
    uint32_t magic;                   // 0x42483532 ('BH52')
    // 1. Boot: Multi-Entry BCD + Measured Boot PCR0-8 Chain
    uint32_t bootScaleValid;
    uint32_t bcdEntryCount;
    uint32_t bcdSelectedEntry;
    uint32_t pcrValidMask;
    uint32_t pcrExtendCount;
    uint32_t pcr8ChainVerified;
    uint32_t bootPad0;
    char     bcdSelectedDesc[32];
    uint8_t  pcr0Prefix[8];
    uint8_t  pcr8Digest[32];

    // 2. HAL: Clean-Room ACPI DSDT AML Bytecode Interpreter
    uint32_t amlParsedOk;
    uint32_t amlNamespaceObjects;
    uint32_t amlScopeCount;
    uint32_t amlDeviceCount;
    uint32_t amlMethodCount;
    uint32_t amlNameOpCount;
    uint32_t amlPciRootFound;
    uint16_t amlS5SlpTypA;
    uint16_t amlS5SlpTypB;
    char     amlPciRootHid[16];

    // 3. HAL: Hardware x2APIC (4/4 Cores), PCIe MSI-X Table/PBA & Intel VT-d DMAR MMIO
    uint32_t x2ApicSupported;
    uint32_t x2ApicActive;
    uint32_t x2ApicCoresMask;
    uint32_t msixDeviceCount;
    uint32_t msixActiveTableSize;
    uint32_t msixTableBar;
    uint32_t msixPbaBar;
    uint32_t msixMaskRoundtripOk;
    uint32_t msixPbaReadOk;
    uint32_t msixFirstVendorDev;
    uint64_t msixPbaQword0;
    uint32_t vtdDmarFound;
    uint32_t vtdDrhdCount;
    uint32_t vtdMmioMapped;
    uint32_t vtdHostAddrWidth;
    uint64_t vtdDrhdPhys;
    uint32_t vtdVersionReg;
    uint32_t vtdGstsReg;
    uint64_t vtdCapReg;
    uint64_t vtdEcapReg;

    // 4. CPU Security: Per-Driver KASLR, CFG Indirect-Call Bitmaps, CET & KPP Watchdog
    uint32_t driverKaslrActive;
    uint32_t driverKaslrSlotsAllocated;
    uint64_t driverKaslrBase0;
    uint64_t driverKaslrBase1;
    uint32_t cfgProcessEnabled;
    uint32_t cfgValidTargetsCount;
    uint64_t cfgChecksPassed;
    uint64_t cfgViolationsBlocked;
    uint32_t cetSsSupported;
    uint32_t cetIbtSupported;
    uint32_t cetCr4Enabled;
    uint32_t cetShadowStackReady;
    uint32_t kppInitialized;
    uint32_t kppBaselineCount;
    uint32_t kppSweepCount;
    uint32_t kppAllBaselinesIntact;
    uint32_t kppTamperDetections;
    uint32_t kppLastSweepOk;
    uint64_t kppTextHashPrefix;
    uint64_t kppIdtHashPrefix;
    uint64_t kppGdtHashPrefix;
    uint64_t kppMsrHashPrefix;
};
#pragma pack(pop)
static_assert(sizeof(MicaBootHalCpuScaleTelemetry) == 368, "MicaBootHalCpuScaleTelemetry ABI mismatch");

} // namespace micant::abi
