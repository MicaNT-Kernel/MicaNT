// ============================================================================
// MicaNT: Milestone 128 — Ring-0 Post-Boot UEFI Runtime Services,
//         PML4[502] EFI_MEMORY_ATTRIBUTES_TABLE W^X, GOP PAT4 WC,
//         SMBIOS 3.0 / ACPI Firmware Tables & BCD Policy Enforcement
// (include/micant/km/hal/uefi_runtime128_baremetal.hpp)
//
// Clean-Room ISO C++23. Zero Ring-0 FPU, zero dynamic PFN consumption.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/uefi_hardening128.hpp"
#include "micant/shared/abi/uefi_hotpath144.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/hal/acpi_baremetal.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::uefi128_baremetal {

// Dedicated static 4 KiB page-table pool for PML4[502] MAT W^X & GOP PAT4 WC splits
// (48 x 4 KiB = 192 KiB in .bss -> ZERO dynamic PFN consumption, invariant FreePFN!)
alignas(4096) inline uint64_t s_uefi128StaticPts[48][512]{};

struct UefiGuid128 {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};
static_assert(sizeof(UefiGuid128) == 16, "EFI_GUID must be 16 bytes");

struct UefiTime128 {
    uint16_t year;
    uint8_t  month;
    uint8_t  day;
    uint8_t  hour;
    uint8_t  minute;
    uint8_t  second;
    uint8_t  pad1;
    uint32_t nanosecond;
    int16_t  timeZone;
    uint8_t  daylight;
    uint8_t  pad2;
};
static_assert(sizeof(UefiTime128) == 16, "EFI_TIME must be 16 bytes");

struct UefiTableHeader128 {
    uint64_t signature;
    uint32_t revision;
    uint32_t headerSize;
    uint32_t crc32;
    uint32_t reserved;
};
static_assert(sizeof(UefiTableHeader128) == 24, "EFI_TABLE_HEADER must be 24 bytes");

// Exact UEFI 2.10 Section 4.5 EFI_RUNTIME_SERVICES binary layout (x86-64)
struct UefiRuntimeServicesPostBoot128 {
    UefiTableHeader128 hdr;                                                          // +0
    uint64_t (*getTime)(UefiTime128*, void*);                                        // +24
    uint64_t (*setTime)(UefiTime128*);                                               // +32
    void* getWakeupTime;                                                             // +40
    void* setWakeupTime;                                                             // +48
    void* setVirtualAddressMap;                                                      // +56
    void* convertPointer;                                                            // +64
    uint64_t (*getVariable)(const uint16_t*, const UefiGuid128*, uint32_t*, uint64_t*, void*); // +72
    uint64_t (*getNextVariableName)(uint64_t*, uint16_t*, UefiGuid128*);             // +80
    uint64_t (*setVariable)(const uint16_t*, const UefiGuid128*, uint32_t, uint64_t, const void*); // +88
    uint64_t (*getNextHighMonotonicCount)(uint32_t*);                                // +96
    void     (*resetSystem)(uint32_t, uint64_t, uint64_t, const void*);              // +104
    void* updateCapsule;                                                             // +112
    void* queryCapsuleCapabilities;                                                  // +120
    uint64_t (*queryVariableInfo)(uint32_t, uint64_t*, uint64_t*, uint64_t*);        // +128
};
static_assert(offsetof(UefiRuntimeServicesPostBoot128, getTime)             == 24);
static_assert(offsetof(UefiRuntimeServicesPostBoot128, getVariable)         == 72);
static_assert(offsetof(UefiRuntimeServicesPostBoot128, getNextVariableName) == 80);
static_assert(offsetof(UefiRuntimeServicesPostBoot128, setVariable)         == 88);
static_assert(offsetof(UefiRuntimeServicesPostBoot128, resetSystem)         == 104);
static_assert(offsetof(UefiRuntimeServicesPostBoot128, queryVariableInfo)   == 128);
static_assert(sizeof(UefiRuntimeServicesPostBoot128)                        == 136);

#pragma pack(push, 1)
struct RawSmbiosDataHeader {
    uint8_t  used20CallingMethod;
    uint8_t  smbiosMajorVersion;
    uint8_t  smbiosMinorVersion;
    uint8_t  dmiRevision;
    uint32_t length;
};
static_assert(sizeof(RawSmbiosDataHeader) == 8, "RawSMBIOSData header must be 8 bytes");
#pragma pack(pop)

class BareMetalUefiHardening128 {
private:
    static constexpr uint64_t kUefiRtApertureBase = 0xFFFFFB0000000000ULL; // PML4[502]
    static constexpr uint64_t kEfiSuccess         = 0ULL;
    static constexpr uint64_t kEfiBufferTooSmall  = 0x8000000000000005ULL;
    static constexpr uint64_t kEfiNotFound        = 0x800000000000000EULL;

    static constexpr UefiGuid128 kGlobalVarGuid = {
        0x8BE4DF61u, 0x93CAu, 0x11D2u, { 0xAA, 0x0D, 0x00, 0xE0, 0x98, 0x03, 0x2B, 0x8C }
    };
    static constexpr UefiGuid128 kMicaVendorGuid = {
        0x4D494341u, 0x3132u, 0x3830u, { 0x55, 0x45, 0x46, 0x49, 0x52, 0x54, 0x31, 0x32 }
    };

    volatile uint32_t m_rtLock{0};
    uint64_t          m_kernelCr3Phys{0};
    uint64_t          m_rtServicesVa{0};
    size_t            m_staticPtUsed{0};

    micant::abi::MicaUefiHandover128 m_handover{};
    bool     m_handoverValid{false};
    micant::abi::MicaUefiHandover144 m_handover144{};
    bool     m_handover144Valid{false};

    // Live Post-Boot UEFI Runtime Services Verification State
    bool     m_rtGetTimeOk{false};
    bool     m_rtGetVarOk{false};
    bool     m_rtEnumVarsOk{false};
    bool     m_rtSetVarRoundtripOk{false};
    bool     m_rtQueryVarInfoOk{false};
    bool     m_rtResetWired{false};
    uint32_t m_rtEnumeratedVarCount{0};
    uint32_t m_rtSetVarStatusLo{0};
    uint32_t m_rtQueryVarStatusLo{0};
    uint16_t m_rtYear{0};
    uint8_t  m_rtMonth{0};
    uint8_t  m_rtDay{0};
    uint8_t  m_rtHour{0};
    uint8_t  m_rtMinute{0};
    uint8_t  m_rtSecond{0};
    uint64_t m_rtMaxVarStorage{0};
    uint64_t m_rtRemVarStorage{0};
    uint64_t m_rtMaxVarSize{0};

    // PML4[502] EFI_MEMORY_ATTRIBUTES_TABLE W^X Enforcement Counters
    bool     m_matWxEnforced{false};
    uint32_t m_matRoPages{0};
    uint32_t m_matXpPages{0};
    uint32_t m_matRxCodePages{0};
    uint32_t m_matRwDataPages{0};

    // GOP Framebuffer PAT4 WC & MmMapIoSpaceEx WC Counters
    bool     m_gopWcActive{false};
    uint32_t m_gopWcPages{0};
    uint64_t m_gopPteSample{0};
    bool     m_mmioExWcTested{false};
    uint64_t m_mmioExWcPteSample{0};

    // Parsed SMBIOS 3.0 / 2.x Strings & Counts
    bool     m_smbiosValid{false};
    uint32_t m_smbiosStructCount{0};
    uint32_t m_smbiosDimmCount{0};
    uint32_t m_smbiosTotalRamMb{0};
    char     m_smbiosBiosVendor[32]{};
    char     m_smbiosBiosVersion[32]{};
    char     m_smbiosSysManufacturer[32]{};
    char     m_smbiosSysProduct[32]{};
    char     m_smbiosCpuVersion[48]{};

    // BCD Kernel Policy Enforcement State
    uint32_t m_bcdPolicyFlags{0};

    // Live Win32 Firmware API & AP Concurrency Telemetry
    volatile uint32_t m_acpiFirmwareTableOps{0};
    volatile uint32_t m_fwApiCalls{0};
    volatile uint32_t m_apFwCalls{0};

    uint64_t lockIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_rtLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&m_rtLock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static uint64_t toPhysAddr(const void* p) noexcept {
        uint64_t a = reinterpret_cast<uint64_t>(p);
        if (a >= 0xFFFFF80000000000ULL) return a - 0xFFFFF80000000000ULL;
        return a;
    }

    uint64_t* allocStaticPt() noexcept {
        if (m_staticPtUsed >= 48u) return nullptr;
        uint64_t* pt = s_uefi128StaticPts[m_staticPtUsed++];
        std::memset(pt, 0, 4096u);
        return pt;
    }

    static void copyCstr(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] != '\0' && i + 1u < cap) {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static bool containsAsciiCI(const char* hay, const char* needle) noexcept {
        if (!hay || !needle || !*needle) return false;
        auto toLower = [](char c) noexcept -> char {
            return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
        };
        for (size_t i = 0; hay[i] != '\0'; ++i) {
            size_t j = 0;
            while (needle[j] != '\0' && hay[i + j] != '\0' &&
                   toLower(hay[i + j]) == toLower(needle[j])) {
                ++j;
            }
            if (needle[j] == '\0') return true;
        }
        return false;
    }

    static const char* getSmbiosString(const uint8_t* strStart, const uint8_t* tableEnd, uint8_t strIndex) noexcept {
        if (strIndex == 0u || !strStart || strStart >= tableEnd) return nullptr;
        uint8_t cur = 1u;
        const uint8_t* p = strStart;
        while (p < tableEnd) {
            if (*p == 0u) break; // End of string-set (\0\0)
            const char* s = reinterpret_cast<const char*>(p);
            while (p < tableEnd && *p != 0u) ++p;
            if (p >= tableEnd) break;
            if (cur == strIndex) return s;
            ++p; // Skip NUL terminator
            ++cur;
        }
        return nullptr;
    }

    void parseSmbiosRawTable() noexcept {
        m_smbiosValid = false;
        m_smbiosStructCount = 0u;
        m_smbiosDimmCount = 0u;
        m_smbiosTotalRamMb = 0u;
        m_smbiosBiosVendor[0] = m_smbiosBiosVersion[0] = '\0';
        m_smbiosSysManufacturer[0] = m_smbiosSysProduct[0] = '\0';
        m_smbiosCpuVersion[0] = '\0';

        if (m_handover.smbiosRawLen < 8u || m_handover.smbiosRawLen > micant::abi::MICA_UEFI128_MAX_SMBIOS_RAW) {
            return;
        }
        const uint8_t* base = m_handover.smbiosRaw;
        const uint8_t* end  = base + m_handover.smbiosRawLen;
        const uint8_t* p    = base;

        while (p + 4u <= end) {
            uint8_t type = p[0];
            uint8_t len  = p[1];
            if (len < 4u || p + len > end) break;

            const uint8_t* strArea = p + len;
            m_smbiosStructCount++;

            if (type == 0u && len >= 0x12u) { // Type 0: BIOS Information
                const char* vend = getSmbiosString(strArea, end, p[4]);
                const char* ver  = getSmbiosString(strArea, end, p[5]);
                if (vend && !m_smbiosBiosVendor[0])  copyCstr(m_smbiosBiosVendor,  sizeof(m_smbiosBiosVendor),  vend);
                if (ver  && !m_smbiosBiosVersion[0]) copyCstr(m_smbiosBiosVersion, sizeof(m_smbiosBiosVersion), ver);
            } else if (type == 1u && len >= 0x08u) { // Type 1: System Information
                const char* mfg  = getSmbiosString(strArea, end, p[4]);
                const char* prod = getSmbiosString(strArea, end, p[5]);
                if (mfg  && !m_smbiosSysManufacturer[0]) copyCstr(m_smbiosSysManufacturer, sizeof(m_smbiosSysManufacturer), mfg);
                if (prod && !m_smbiosSysProduct[0])      copyCstr(m_smbiosSysProduct,      sizeof(m_smbiosSysProduct),      prod);
            } else if (type == 4u && len >= 0x1Au) { // Type 4: Processor Information
                const char* ver = getSmbiosString(strArea, end, p[0x10]);
                if (ver && !m_smbiosCpuVersion[0]) copyCstr(m_smbiosCpuVersion, sizeof(m_smbiosCpuVersion), ver);
            } else if (type == 17u && len >= 0x15u) { // Type 17: Memory Device
                uint16_t szWord = 0u;
                std::memcpy(&szWord, p + 0x0Cu, sizeof(szWord));
                if (szWord != 0u && szWord != 0xFFFFu) {
                    m_smbiosDimmCount++;
                    if (szWord == 0x7FFFu && len >= 0x20u) {
                        uint32_t extMb = 0u;
                        std::memcpy(&extMb, p + 0x1Cu, sizeof(extMb));
                        m_smbiosTotalRamMb += (extMb & 0x7FFFFFFFu);
                    } else if ((szWord & 0x8000u) == 0u) {
                        m_smbiosTotalRamMb += static_cast<uint32_t>(szWord);
                    } else {
                        m_smbiosTotalRamMb += static_cast<uint32_t>((szWord & 0x7FFFu) / 1024u);
                    }
                }
            }

            // Advance past double-NUL terminated string-set
            const uint8_t* q = strArea;
            while (q + 1u < end) {
                if (q[0] == 0u && q[1] == 0u) {
                    q += 2u;
                    break;
                }
                ++q;
            }
            if (q <= p) break;
            p = q;
            if (type == 127u) break; // End-of-Table structure
        }

        m_smbiosValid = (m_smbiosStructCount > 0u);
    }

    // Internal CR3 switch guard when executing UEFI Runtime Services from any process CR3
    struct KernelCr3Scope {
        uint64_t savedCr3{0};
        bool     switched{false};
        explicit KernelCr3Scope(uint64_t targetCr3) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (targetCr3 != 0ULL) {
                __asm__ __volatile__("mov %%cr3, %0" : "=r"(savedCr3));
                if ((savedCr3 & ~0xFFFULL) != (targetCr3 & ~0xFFFULL)) {
                    __asm__ __volatile__("mov %0, %%cr3" : : "r"(targetCr3) : "memory");
                    switched = true;
                }
            }
#else
            (void)targetCr3;
#endif
        }
        ~KernelCr3Scope() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (switched) {
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(savedCr3) : "memory");
            }
#endif
        }
    };

    [[nodiscard]] const UefiRuntimeServicesPostBoot128* getRtTable() const noexcept {
        if (m_rtServicesVa < kUefiRtApertureBase) return nullptr;
        return reinterpret_cast<const UefiRuntimeServicesPostBoot128*>(m_rtServicesVa);
    }

public:
    static BareMetalUefiHardening128& get() noexcept {
        static BareMetalUefiHardening128 s_instance;
        return s_instance;
    }

    bool ingestHandover(const void* data, size_t sizeBytes, uint64_t rtServicesVa, const char* bcdLoadOptions) noexcept {
        if (!data || sizeBytes < sizeof(micant::abi::MicaUefiHandover128)) return false;
        micant::abi::MicaUefiHandover128 tmp{};
        std::memcpy(&tmp, data, sizeof(tmp));
        if (tmp.magic != micant::abi::MICA_UEFI_HANDOVER128_MAGIC) return false;
        m_handover = tmp;
        m_handoverValid = true;
        m_rtServicesVa = rtServicesVa;

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t cr3 = 0ULL;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        m_kernelCr3Phys = cr3 & micant::km::mm_baremetal::PTE_PHYS_MASK;
#endif

        // Parse BCD kernel policy flags
        m_bcdPolicyFlags = 0u;
        if (bcdLoadOptions && bcdLoadOptions[0] != '\0') {
            if (containsAsciiCI(bcdLoadOptions, "/KASLR"))              m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_KASLR;
            if (containsAsciiCI(bcdLoadOptions, "/HIGHHALF"))           m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_HIGHHALF;
            if (containsAsciiCI(bcdLoadOptions, "/SIGNEDBOOT"))         m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_SIGNEDBOOT;
            if (containsAsciiCI(bcdLoadOptions, "/KPP"))                m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_KPP;
            if (containsAsciiCI(bcdLoadOptions, "/NOEXECUTE=ALWAYSON")) m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_NX_ALWAYSON;
            if (containsAsciiCI(bcdLoadOptions, "/SAFEBOOT"))           m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_SAFEBOOT;
            if (containsAsciiCI(bcdLoadOptions, "/DEBUG"))              m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_DEBUG;
            if (containsAsciiCI(bcdLoadOptions, "COM1"))                m_bcdPolicyFlags |= micant::abi::MICA_BCD_POL_COM1;
        }

        // Parse captured raw SMBIOS 3.0 / 2.x table
        parseSmbiosRawTable();
        return true;
    }

    bool ingestHandover144(const void* data, size_t sizeBytes) noexcept {
        if (!data || sizeBytes < sizeof(micant::abi::MicaUefiHandover144)) return false;
        micant::abi::MicaUefiHandover144 tmp{};
        std::memcpy(&tmp, data, sizeof(tmp));
        if (tmp.magic != micant::abi::MICA_UEFI_HANDOVER144_MAGIC) return false;
        m_handover144      = tmp;
        m_handover144Valid = true;
        return true;
    }

    [[nodiscard]] bool isHandover144Valid() const noexcept { return m_handover144Valid; }
    [[nodiscard]] const micant::abi::MicaUefiHandover144& getHandover144() const noexcept { return m_handover144; }

    /**
     * @brief Milestone 144: Persist Ring-3 cookie + one-shot BCD entry override into live
     *        UEFI SPI-Flash NVRAM (OVMF_VARS.fd) via PML4[502] EFI_RUNTIME_SERVICES->SetVariable!
     */
    bool armColdRebootNvram144(
        uint64_t cookieVal,
        uint32_t bcdNextEntry,
        uint32_t& outCookieOk,
        uint32_t& outBcdOk,
        uint32_t& outSetStatusLo
    ) noexcept {
        outCookieOk = outBcdOk = outSetStatusLo = 0u;
        constexpr uint32_t kRuntimeNvAttrs =
            micant::abi::MICA_EFI_VAR_NON_VOLATILE |
            micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS |
            micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS;
        static constexpr uint16_t kCookieName[] = {
            'M','i','c','a','N','v','r','a','m','C','o','o','k','i','e','1','4','4', 0
        };
        static constexpr uint16_t kBcdNextName[] = {
            'M','i','c','a','B','c','d','N','e','x','t','E','n','t','r','y','1','4','4', 0
        };

        uint64_t st1 = setRuntimeVariable(kCookieName, kMicaVendorGuid, kRuntimeNvAttrs, &cookieVal, sizeof(cookieVal));
        outSetStatusLo = static_cast<uint32_t>(st1 & 0xFFFFFFFFULL);
        if (st1 == kEfiSuccess) {
            uint64_t rb = 0ULL;
            uint32_t attrs = 0u;
            uint64_t rbLen = sizeof(rb);
            if (getRuntimeVariable(kCookieName, kMicaVendorGuid, &attrs, &rb, rbLen) == kEfiSuccess &&
                rbLen == sizeof(rb) && rb == cookieVal) {
                outCookieOk = 1u;
            }
        }

        uint64_t st2 = setRuntimeVariable(kBcdNextName, kMicaVendorGuid, kRuntimeNvAttrs, &bcdNextEntry, sizeof(bcdNextEntry));
        if (st2 == kEfiSuccess) {
            uint32_t rbBcd = 0xFFFFFFFFu;
            uint32_t attrs = 0u;
            uint64_t rbLen = sizeof(rbBcd);
            if (getRuntimeVariable(kBcdNextName, kMicaVendorGuid, &attrs, &rbBcd, rbLen) == kEfiSuccess &&
                rbLen == sizeof(rbBcd) && rbBcd == bcdNextEntry) {
                outBcdOk = 1u;
            }
        }
        return (outCookieOk == 1u && outBcdOk == 1u);
    }

    /**
     * @brief Enforce UEFI 2.10 EFI_MEMORY_ATTRIBUTES_TABLE W^X permissions
     *        (EFI_MEMORY_RO -> RW=0, EFI_MEMORY_XP -> NX=1) on PML4[502] (0xFFFFFB00'...)
     *        strictly AFTER SetVirtualAddressMap() using zero dynamic PFNs.
     */
    bool enforceRuntimeMemoryAttributesWx() noexcept {
        if (!m_handoverValid || m_handover.memAttrCount == 0u || m_rtServicesVa < kUefiRtApertureBase) {
            return false;
        }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        using namespace micant::km::mm_baremetal;
        uint64_t cr3 = 0ULL;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0ULL) return false;
        m_kernelCr3Phys = cr3Phys;

        uint64_t savedCr0 = 0ULL;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        constexpr uint64_t pml4Idx = (kUefiRtApertureBase >> 39) & 0x1FFULL; // 502
        if (!(pml4[pml4Idx] & PTE_PRESENT)) return false;
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[pml4Idx] & PTE_PHYS_MASK);

        uint32_t roPages = 0u, xpPages = 0u, rxPages = 0u, rwPages = 0u;
        uint32_t count = m_handover.memAttrCount;
        if (count > micant::abi::MICA_UEFI128_MAX_MAT_DESCS) count = micant::abi::MICA_UEFI128_MAX_MAT_DESCS;

        for (uint32_t i = 0; i < count; ++i) {
            const auto& d = m_handover.memAttrDescs[i];
            if (d.numPages == 0u || d.physStart >= (8ULL << 30)) continue;
            uint64_t pages = d.numPages;
            if (pages > 4096ULL) pages = 4096ULL; // Safety cap per descriptor

            bool wantRo = (d.attribute & micant::abi::MICA_EFI_MEMORY_RO) != 0ULL;
            bool wantXp = (d.attribute & micant::abi::MICA_EFI_MEMORY_XP) != 0ULL;
            // Fallback when MAT absent: EfiRuntimeServicesCode(5) -> RO+X, EfiRuntimeServicesData(6) -> RW+NX
            if (!wantRo && !wantXp) {
                if (d.memType == 5u)      wantRo = true;
                else if (d.memType == 6u) wantXp = true;
                else                      continue;
            }

            for (uint64_t pg = 0; pg < pages; ++pg) {
                uint64_t pa = (d.physStart & ~0xFFFULL) + (pg << 12);
                if (pa >= (8ULL << 30)) break;
                uint64_t va = kUefiRtApertureBase + pa;
                uint64_t pdptIdx = (va >> 30) & 0x1FFULL;
                uint64_t pdIdx   = (va >> 21) & 0x1FFULL;
                uint64_t ptIdx   = (va >> 12) & 0x1FFULL;

                if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) continue;
                auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
                uint64_t pde = pd[pdIdx];
                if (!(pde & PTE_PRESENT)) continue;

                uint64_t* pt = nullptr;
                if (pde & PTE_LARGE_PAGE) {
                    pt = allocStaticPt();
                    if (!pt) break; // Static pool exhausted safely; keep remaining regions intact
                    uint64_t base2Mb   = pde & 0x000FFFFFFFE00000ULL;
                    uint64_t baseFlags = pde & (PTE_PRESENT | PTE_WRITABLE | PTE_PWT | PTE_PCD | PTE_NO_EXECUTE);
                    for (uint64_t k = 0; k < 512ULL; ++k) {
                        pt[k] = (base2Mb + (k << 12)) | baseFlags;
                    }
                    pd[pdIdx] = toPhysAddr(pt) | PTE_PRESENT | PTE_WRITABLE;
                } else {
                    pt = reinterpret_cast<uint64_t*>(pde & PTE_PHYS_MASK);
                }

                uint64_t pte = pt[ptIdx];
                if (wantRo) {
                    pte &= ~PTE_WRITABLE;
                    roPages++;
                }
                if (wantXp) {
                    pte |= PTE_NO_EXECUTE;
                    xpPages++;
                } else if (wantRo) {
                    pte &= ~PTE_NO_EXECUTE;
                }
                if (wantRo && !wantXp)      rxPages++;
                else if (!wantRo && wantXp) rwPages++;
                pt[ptIdx] = pte;
                __asm__ __volatile__("invlpg (%0)" : : "r"(va) : "memory");
            }
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");
        m_matRoPages     = roPages;
        m_matXpPages     = xpPages;
        m_matRxCodePages = rxPages;
        m_matRwDataPages = rwPages;
        m_matWxEnforced  = (roPages > 0u || xpPages > 0u);
        return m_matWxEnforced;
#else
        return false;
#endif
    }

    /**
     * @brief Remap the live UEFI GOP Linear Framebuffer in PML4[0] with hardware PAT4 Write-Combining!
     *        Uses PDE_PAT_2MB on aligned 2 MiB interior PDEs and static 4 KiB PTs on unaligned edges
     *        (ZERO dynamic PFN consumption!).
     */
    bool remapGopFramebufferWriteCombining(uint64_t fbPhys, uint64_t fbSize) noexcept {
        if (fbPhys == 0ULL || fbSize == 0ULL || fbPhys >= (8ULL << 30)) return false;
        if (!micant::cpu::hasPatSupport()) return false;
        if (micant::cpu::readPatMsr() != micant::cpu::MICA_IA32_PAT_WC_VALUE) {
            if (!micant::cpu::programPatWriteCombining()) return false;
        }
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        using namespace micant::km::mm_baremetal;
        uint64_t cr3 = 0ULL;
        __asm__ __volatile__("mov %%cr3, %0" : "=r"(cr3));
        uint64_t cr3Phys = cr3 & PTE_PHYS_MASK;
        if (cr3Phys == 0ULL) return false;

        uint64_t savedCr0 = 0ULL;
        __asm__ __volatile__("mov %%cr0, %0" : "=r"(savedCr0));
        if (savedCr0 & (1ULL << 16)) {
            uint64_t wpOff = savedCr0 & ~(1ULL << 16);
            __asm__ __volatile__("mov %0, %%cr0" : : "r"(wpOff) : "memory");
        }
        struct Cr0WpRestore {
            uint64_t orig;
            ~Cr0WpRestore() noexcept {
                if (orig & (1ULL << 16)) {
                    __asm__ __volatile__("mov %0, %%cr0" : : "r"(orig) : "memory");
                }
            }
        } wpRestore{savedCr0};

        auto* pml4 = reinterpret_cast<uint64_t*>(cr3Phys);
        if (!(pml4[0] & PTE_PRESENT)) return false;
        auto* pdpt = reinterpret_cast<uint64_t*>(pml4[0] & PTE_PHYS_MASK);

        uint64_t startPa = fbPhys & ~0xFFFULL;
        uint64_t endPa   = (fbPhys + fbSize + 0xFFFULL) & ~0xFFFULL;
        if (endPa > (8ULL << 30)) endPa = (8ULL << 30);

        uint32_t wcPages = 0u;
        uint64_t sampleEntry = 0ULL;
        uint64_t pa = startPa;
        while (pa < endPa) {
            uint64_t pdptIdx = (pa >> 30) & 0x1FFULL;
            uint64_t pdIdx   = (pa >> 21) & 0x1FFULL;
            if (!(pdpt[pdptIdx] & PTE_PRESENT) || (pdpt[pdptIdx] & PTE_LARGE_PAGE)) break;
            auto* pd = reinterpret_cast<uint64_t*>(pdpt[pdptIdx] & PTE_PHYS_MASK);
            uint64_t pde = pd[pdIdx];
            if (!(pde & PTE_PRESENT)) break;

            // Fast path: full 2 MiB aligned framebuffer PDE -> set PDE_PAT_2MB (PAT4 = WC), clear PCD|PWT!
            if ((pde & PTE_LARGE_PAGE) && ((pa & 0x1FFFFFULL) == 0ULL) && (pa + 0x200000ULL <= endPa)) {
                uint64_t newPde = (pde & ~(PTE_PCD | PTE_PWT)) | PDE_PAT_2MB | PTE_NO_EXECUTE;
                pd[pdIdx] = newPde;
                if (sampleEntry == 0ULL) sampleEntry = newPde;
                wcPages += 512u;
                __asm__ __volatile__("invlpg (%0)" : : "r"(pa) : "memory");
                pa += 0x200000ULL;
                continue;
            }

            // Boundary or already-4KB-split PDE: split into static PT if needed and mark exact 4 KiB pages WC!
            uint64_t* pt = nullptr;
            if (pde & PTE_LARGE_PAGE) {
                pt = allocStaticPt();
                if (!pt) break;
                uint64_t base2Mb   = pde & 0x000FFFFFFFE00000ULL;
                uint64_t baseFlags = pde & (PTE_PRESENT | PTE_WRITABLE | PTE_PWT | PTE_PCD | PTE_NO_EXECUTE);
                for (uint64_t k = 0; k < 512ULL; ++k) {
                    pt[k] = (base2Mb + (k << 12)) | baseFlags;
                }
                pd[pdIdx] = toPhysAddr(pt) | PTE_PRESENT | PTE_WRITABLE;
            } else {
                pt = reinterpret_cast<uint64_t*>(pde & PTE_PHYS_MASK);
            }

            uint64_t blockEnd = (pa & ~0x1FFFFFULL) + 0x200000ULL;
            if (blockEnd > endPa) blockEnd = endPa;
            while (pa < blockEnd) {
                uint64_t ptIdx = (pa >> 12) & 0x1FFULL;
                uint64_t newPte = (pt[ptIdx] & ~(PTE_PCD | PTE_PWT)) | PTE_PAT_4KB | PTE_NO_EXECUTE;
                pt[ptIdx] = newPte;
                if (sampleEntry == 0ULL) sampleEntry = newPte;
                wcPages++;
                __asm__ __volatile__("invlpg (%0)" : : "r"(pa) : "memory");
                pa += 0x1000ULL;
            }
        }
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(cr3) : "memory");
        m_gopWcPages   = wcPages;
        m_gopPteSample = sampleEntry;
        m_gopWcActive  = (wcPages > 0u && sampleEntry != 0ULL);
        return m_gopWcActive;
#else
        return false;
#endif
    }

    /**
     * @brief Probe live post-boot UEFI Runtime Services via PML4[502] AFTER MAT W^X enforcement:
     *        GetTime, GetVariable("SecureBoot"), GetNextVariableName enumeration,
     *        volatile SetVariable -> GetVariable -> delete round-trip, QueryVariableInfo, ResetSystem check.
     */
    void probePostBootRuntimeServices() noexcept {
        uint64_t irqFlags = lockIrqSave();
        KernelCr3Scope cr3Guard(m_kernelCr3Phys);

        const auto* rt = getRtTable();
        if (!rt) {
            unlockIrqRestore(irqFlags);
            return;
        }

        // 1. Live Post-Boot GetTime()
        if (rt->getTime) {
            UefiTime128 t{};
            uint64_t st = rt->getTime(&t, nullptr);
            if (st == kEfiSuccess && t.year >= 2020u && t.month >= 1u && t.month <= 12u && t.day >= 1u && t.day <= 31u) {
                m_rtGetTimeOk = true;
                m_rtYear      = t.year;
                m_rtMonth     = t.month;
                m_rtDay       = t.day;
                m_rtHour      = t.hour;
                m_rtMinute    = t.minute;
                m_rtSecond    = t.second;
            }
        }

        // 2. Live Post-Boot GetVariable() — probe standard UEFI Global Variables (BootCurrent / Lang / SecureBoot)
        if (rt->getVariable) {
            uint8_t buf[64]{};
            uint32_t attrs = 0u;
            uint64_t sz = sizeof(buf);
            static constexpr uint16_t kVarNames[3][16] = {
                { 'B','o','o','t','O','r','d','e','r', 0 },
                { 'B','o','o','t','C','u','r','r','e','n','t', 0 },
                { 'S','e','c','u','r','e','B','o','o','t', 0 }
            };
            for (int vi = 0; vi < 3; ++vi) {
                sz = sizeof(buf);
                attrs = 0u;
                uint64_t st = rt->getVariable(kVarNames[vi], &kGlobalVarGuid, &attrs, &sz, buf);
                if (st == kEfiSuccess || st == kEfiBufferTooSmall) {
                    m_rtGetVarOk = true;
                    break;
                }
            }
        }

        // 3. Live Post-Boot GetNextVariableName() enumeration across live OVMF runtime variable store
        if (rt->getNextVariableName) {
            uint16_t nameBuf[128]{};
            UefiGuid128 guid{};
            uint32_t varCount = 0u;
            bool ok = false;
            for (uint32_t iter = 0; iter < 256u; ++iter) {
                uint64_t nameBytes = sizeof(nameBuf);
                uint64_t st = rt->getNextVariableName(&nameBytes, nameBuf, &guid);
                if (st == kEfiSuccess) {
                    varCount++;
                    ok = true;
                } else if (st == kEfiNotFound) {
                    ok = (varCount > 0u);
                    break;
                } else {
                    break;
                }
            }
            m_rtEnumeratedVarCount = varCount;
            m_rtEnumVarsOk = ok;
        }

        // 4. Live Post-Boot Runtime SetVariable -> GetVariable -> Delete Round-Trip!
        //    Per UEFI 2.10 Section 8.2, post-ExitBootServices SetVariable requires NV|BS|RT (0x7).
        if (rt->setVariable && rt->getVariable) {
            static constexpr uint16_t kTestVarName[] = {
                'M','i','c','a','M','1','2','8','R','t','T','e','s','t', 0
            };
            constexpr uint32_t kRuntimeNvAttrs =
                micant::abi::MICA_EFI_VAR_NON_VOLATILE |
                micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS |
                micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS;
            const uint64_t payload = 0x4D49434131323830ULL;
            uint64_t stSet = rt->setVariable(kTestVarName, &kMicaVendorGuid, kRuntimeNvAttrs, sizeof(payload), &payload);
            m_rtSetVarStatusLo = static_cast<uint32_t>(stSet & 0xFFFFFFFFULL);
            if (stSet == kEfiSuccess) {
                uint64_t readBack = 0ULL;
                uint32_t rbAttrs  = 0u;
                uint64_t rbLen    = sizeof(readBack);
                uint64_t stGet    = rt->getVariable(kTestVarName, &kMicaVendorGuid, &rbAttrs, &rbLen, &readBack);
                // Delete variable immediately so firmware store remains spotless
                (void)rt->setVariable(kTestVarName, &kMicaVendorGuid, 0u, 0ULL, nullptr);
                if (stGet == kEfiSuccess && rbLen == sizeof(payload) && readBack == payload) {
                    m_rtSetVarRoundtripOk = true;
                }
            }
        }

        // 5. Live Post-Boot QueryVariableInfo()
        if (rt->queryVariableInfo) {
            uint64_t maxSt = 0ULL, remSt = 0ULL, maxVar = 0ULL;
            uint64_t stQ = rt->queryVariableInfo(
                micant::abi::MICA_EFI_VAR_NON_VOLATILE |
                micant::abi::MICA_EFI_VAR_BOOTSERVICE_ACCESS |
                micant::abi::MICA_EFI_VAR_RUNTIME_ACCESS,
                &maxSt, &remSt, &maxVar
            );
            m_rtQueryVarStatusLo = static_cast<uint32_t>(stQ & 0xFFFFFFFFULL);
            if (stQ == kEfiSuccess && maxSt > 0ULL) {
                m_rtQueryVarInfoOk = true;
                m_rtMaxVarStorage  = maxSt;
                m_rtRemVarStorage  = remSt;
                m_rtMaxVarSize     = maxVar;
            }
        }

        // 6. Verify ResetSystem pointer is wired inside PML4[502]
        m_rtResetWired = (rt->resetSystem != nullptr);

        unlockIrqRestore(irqFlags);
    }

    /**
     * @brief Verify cache-aware MmMapIoSpaceEx PAT4 Write-Combining PTE at boot (0 dynamic PFNs!).
     */
    void verifyMmioExWriteCombining() noexcept {
        uint64_t testPhys = m_handover.gopPhysBase ? m_handover.gopPhysBase : 0x80000000ULL;
        uint64_t samplePte = 0ULL;
        uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmioExStatic(
            testPhys, 4096u, micant::km::mm_baremetal::MMIO_CACHE_WC, &samplePte
        );
        if (va != 0ULL) {
            bool patOk = ((samplePte & micant::km::mm_baremetal::PTE_PAT_4KB) != 0ULL) &&
                         ((samplePte & (micant::km::mm_baremetal::PTE_PCD | micant::km::mm_baremetal::PTE_PWT)) == 0ULL) &&
                         ((samplePte & micant::km::mm_baremetal::PTE_NO_EXECUTE) != 0ULL);
            micant::km::mm_baremetal::BareMetalPaging::unmapKernelMmio(va, 4096u);
            if (patOk) {
                m_mmioExWcTested    = true;
                m_mmioExWcPteSample = samplePte;
            }
        }
    }

    // Live Post-Boot Runtime Service Wrappers (callable from Ring-0 WDK exports & Win32 SSN 0x171!)
    uint64_t getRuntimeTime(UefiTime128& outTime) noexcept {
        uint64_t irqFlags = lockIrqSave();
        KernelCr3Scope cr3Guard(m_kernelCr3Phys);
        const auto* rt = getRtTable();
        uint64_t st = 0x8000000000000003ULL; // EFI_UNSUPPORTED
        if (rt && rt->getTime) {
            st = rt->getTime(&outTime, nullptr);
        }
        unlockIrqRestore(irqFlags);
        return st;
    }

    uint64_t getRuntimeVariable(
        const uint16_t* nameW,
        const UefiGuid128& guid,
        uint32_t* outAttrs,
        void* outBuf,
        uint64_t& inOutBytes
    ) noexcept {
        if (!nameW || nameW[0] == 0u) return 0x8000000000000002ULL;
        uint64_t irqFlags = lockIrqSave();
        KernelCr3Scope cr3Guard(m_kernelCr3Phys);
        const auto* rt = getRtTable();
        uint64_t st = 0x8000000000000003ULL;
        if (rt && rt->getVariable) {
            uint32_t localAttrs = 0u;
            uint64_t localSz = inOutBytes;
            st = rt->getVariable(nameW, &guid, &localAttrs, &localSz, outBuf);
            inOutBytes = localSz;
            if (outAttrs) *outAttrs = localAttrs;
        }
        unlockIrqRestore(irqFlags);
        return st;
    }

    uint64_t setRuntimeVariable(
        const uint16_t* nameW,
        const UefiGuid128& guid,
        uint32_t attrs,
        const void* data,
        uint64_t dataBytes
    ) noexcept {
        if (!nameW || nameW[0] == 0u) return 0x8000000000000002ULL;
        uint64_t irqFlags = lockIrqSave();
        KernelCr3Scope cr3Guard(m_kernelCr3Phys);
        const auto* rt = getRtTable();
        uint64_t st = 0x8000000000000003ULL;
        if (rt && rt->setVariable) {
            st = rt->setVariable(nameW, &guid, attrs, dataBytes, data);
        }
        unlockIrqRestore(irqFlags);
        return st;
    }

    bool isResetSystemWired() const noexcept { return m_rtResetWired; }

    void invokeResetSystem(uint32_t resetType, uint64_t resetStatus) noexcept {
        uint64_t irqFlags = lockIrqSave();
        KernelCr3Scope cr3Guard(m_kernelCr3Phys);
        const auto* rt = getRtTable();
        if (rt && rt->resetSystem) {
            rt->resetSystem(resetType, resetStatus, 0ULL, nullptr);
        }
        unlockIrqRestore(irqFlags);
    }

    // Authentic Win32 EnumSystemFirmwareTables / GetSystemFirmwareTable ('RSMB' & 'ACPI')
    uint32_t enumFirmwareTables(uint32_t providerSig, uint32_t* outIds, uint32_t maxIds, bool isAp) noexcept {
        __atomic_add_fetch(&m_fwApiCalls, 1u, __ATOMIC_RELAXED);
        if (isAp) __atomic_add_fetch(&m_apFwCalls, 1u, __ATOMIC_RELAXED);

        if (providerSig == micant::abi::MICA_FW_TABLE_SIG_RSMB) {
            if (!m_handoverValid || m_handover.smbiosRawLen == 0u) return 0u;
            if (outIds && maxIds >= 1u) outIds[0] = 0u;
            return 1u;
        }
        if (providerSig == micant::abi::MICA_FW_TABLE_SIG_ACPI) {
            __atomic_add_fetch(&m_acpiFirmwareTableOps, 1u, __ATOMIC_RELAXED);
            return micant::km::acpi_baremetal::BareMetalAcpiHal::get().enumRawAcpiTables(outIds, maxIds);
        }
        return 0u;
    }

    bool getFirmwareTable(
        uint32_t providerSig,
        uint32_t tableId,
        uint8_t* outBuf,
        uint32_t bufCap,
        uint32_t& outRequiredBytes,
        bool isAp
    ) noexcept {
        __atomic_add_fetch(&m_fwApiCalls, 1u, __ATOMIC_RELAXED);
        if (isAp) __atomic_add_fetch(&m_apFwCalls, 1u, __ATOMIC_RELAXED);
        outRequiredBytes = 0u;

        if (providerSig == micant::abi::MICA_FW_TABLE_SIG_RSMB) {
            if (!m_handoverValid || m_handover.smbiosRawLen == 0u) return false;
            uint32_t total = static_cast<uint32_t>(sizeof(RawSmbiosDataHeader)) + m_handover.smbiosRawLen;
            outRequiredBytes = total;
            if (!outBuf || bufCap < total) return false;
            RawSmbiosDataHeader hdr{};
            hdr.used20CallingMethod = 0u;
            hdr.smbiosMajorVersion  = m_handover.smbiosMajor;
            hdr.smbiosMinorVersion  = m_handover.smbiosMinor;
            hdr.dmiRevision         = m_handover.smbiosIs30 ? 3u : 2u;
            hdr.length              = m_handover.smbiosRawLen;
            std::memcpy(outBuf, &hdr, sizeof(hdr));
            std::memcpy(outBuf + sizeof(hdr), m_handover.smbiosRaw, m_handover.smbiosRawLen);
            return true;
        }
        if (providerSig == micant::abi::MICA_FW_TABLE_SIG_ACPI) {
            __atomic_add_fetch(&m_acpiFirmwareTableOps, 1u, __ATOMIC_RELAXED);
            return micant::km::acpi_baremetal::BareMetalAcpiHal::get().copyRawAcpiTable(
                tableId, outBuf, bufCap, outRequiredBytes
            );
        }
        return false;
    }

    void recordFwApiCall(bool isAp) noexcept {
        __atomic_add_fetch(&m_fwApiCalls, 1u, __ATOMIC_RELAXED);
        if (isAp) __atomic_add_fetch(&m_apFwCalls, 1u, __ATOMIC_RELAXED);
    }

    void recordAcpiTableOp() noexcept {
        __atomic_add_fetch(&m_acpiFirmwareTableOps, 1u, __ATOMIC_RELAXED);
    }

    [[nodiscard]] bool getSmbiosRawSlice(
        const uint8_t*& outPtr,
        uint32_t& outLen,
        RawSmbiosDataHeader& outHdr
    ) const noexcept {
        outPtr = nullptr;
        outLen = 0u;
        outHdr = RawSmbiosDataHeader{};
        if (!m_handoverValid || m_handover.smbiosRawLen == 0u) return false;
        outHdr.used20CallingMethod = 0u;
        outHdr.smbiosMajorVersion  = m_handover.smbiosMajor;
        outHdr.smbiosMinorVersion  = m_handover.smbiosMinor;
        outHdr.dmiRevision         = m_handover.smbiosIs30 ? 3u : 2u;
        outHdr.length              = m_handover.smbiosRawLen;
        outPtr                     = m_handover.smbiosRaw;
        outLen                     = m_handover.smbiosRawLen;
        return true;
    }

    uint64_t queryVariableInfoRuntime(
        uint32_t attrs,
        uint64_t& outMaxStorage,
        uint64_t& outRemStorage,
        uint64_t& outMaxVarSize
    ) noexcept {
        outMaxStorage = outRemStorage = outMaxVarSize = 0ULL;
        uint64_t irqFlags = lockIrqSave();
        KernelCr3Scope cr3Guard(m_kernelCr3Phys);
        const auto* rt = getRtTable();
        uint64_t st = 0x8000000000000003ULL;
        if (rt && rt->queryVariableInfo) {
            st = rt->queryVariableInfo(attrs, &outMaxStorage, &outRemStorage, &outMaxVarSize);
        }
        unlockIrqRestore(irqFlags);
        return st;
    }

    void queryTelemetry(
        micant::abi::MicaUefi128Telemetry& out,
        uint32_t patCoresMask,
        uint32_t wdk656Calls
    ) const noexcept {
        std::memset(&out, 0, sizeof(out));
        out.magic            = micant::abi::MICA_M128_UEFI_MAGIC;
        out.handoverValid    = m_handoverValid ? 1u : 0u;
        out.uefiSpecRevision = m_handover.uefiSpecRevision;
        out.firmwareRevision = m_handover.firmwareRevision;
        std::memcpy(out.firmwareVendor, m_handover.firmwareVendor, sizeof(out.firmwareVendor));

        out.rtServicesVa         = m_rtServicesVa;
        out.rtGetTimeOk          = m_rtGetTimeOk ? 1u : 0u;
        out.rtGetVarOk           = m_rtGetVarOk ? 1u : 0u;
        out.rtEnumVarsOk         = m_rtEnumVarsOk ? 1u : 0u;
        out.rtSetVarRoundtripOk  = m_rtSetVarRoundtripOk ? 1u : 0u;
        out.rtQueryVarInfoOk     = m_rtQueryVarInfoOk ? 1u : 0u;
        out.rtResetWired         = m_rtResetWired ? 1u : 0u;
        out.rtEnumeratedVarCount = m_rtEnumeratedVarCount;
        out.rtSetVarStatusLo     = m_rtSetVarStatusLo;
        out.rtQueryVarStatusLo   = m_rtQueryVarStatusLo;
        out.rtYear               = m_rtYear;
        out.rtMonth              = m_rtMonth;
        out.rtDay                = m_rtDay;
        out.rtHour               = m_rtHour;
        out.rtMinute             = m_rtMinute;
        out.rtSecond             = m_rtSecond;
        out.rtMaxVarStorage      = m_rtMaxVarStorage;
        out.rtRemVarStorage      = m_rtRemVarStorage;
        out.rtMaxVarSize         = m_rtMaxVarSize;

        out.matTableFound        = m_handover.memAttrTableFound;
        out.matDescriptorCount   = m_handover.memAttrCount;
        out.matWxEnforced        = m_matWxEnforced ? 1u : 0u;
        out.matRoPages           = m_matRoPages;
        out.matXpPages           = m_matXpPages;
        out.matRxCodePages       = m_matRxCodePages;
        out.matRwDataPages       = m_matRwDataPages;
        out.matStaticPtsUsed     = static_cast<uint32_t>(m_staticPtUsed);

        out.patSupported         = micant::cpu::hasPatSupport() ? 1u : 0u;
        out.patCoresMask         = patCoresMask;
        out.patExpectedMsr       = micant::abi::MICA_EXPECTED_IA32_PAT_MSR;
        out.patActualMsr         = micant::cpu::readPatMsr();
        out.gopWcActive          = m_gopWcActive ? 1u : 0u;
        out.gopWcPages           = m_gopWcPages;
        out.gopPhysBase          = m_handover.gopPhysBase;
        out.gopPteSample         = m_gopPteSample;
        out.mmioExWcTested       = m_mmioExWcTested ? 1u : 0u;
        out.mmioExWcPteSample    = m_mmioExWcPteSample;

        out.smbiosValid          = m_smbiosValid ? 1u : 0u;
        out.smbiosIs30           = m_handover.smbiosIs30;
        out.smbiosMajor          = m_handover.smbiosMajor;
        out.smbiosMinor          = m_handover.smbiosMinor;
        out.smbiosRawLen         = m_handover.smbiosRawLen;
        out.smbiosStructCount    = m_smbiosStructCount;
        out.smbiosDimmCount      = m_smbiosDimmCount;
        out.smbiosTotalRamMb     = m_smbiosTotalRamMb;
        std::memcpy(out.smbiosBiosVendor,      m_smbiosBiosVendor,      sizeof(out.smbiosBiosVendor));
        std::memcpy(out.smbiosBiosVersion,     m_smbiosBiosVersion,     sizeof(out.smbiosBiosVersion));
        std::memcpy(out.smbiosSysManufacturer, m_smbiosSysManufacturer, sizeof(out.smbiosSysManufacturer));
        std::memcpy(out.smbiosSysProduct,      m_smbiosSysProduct,      sizeof(out.smbiosSysProduct));
        std::memcpy(out.smbiosCpuVersion,      m_smbiosCpuVersion,      sizeof(out.smbiosCpuVersion));
        out.acpiTableCount       = micant::km::acpi_baremetal::BareMetalAcpiHal::get().getRawAcpiTableCount();
        out.acpiFirmwareTableOps = __atomic_load_n(&m_acpiFirmwareTableOps, __ATOMIC_ACQUIRE);

        out.secureBoot           = m_handover.secureBoot;
        out.setupMode            = m_handover.setupMode;
        out.vendorKeys           = m_handover.vendorKeys;
        out.bootCurrent          = m_handover.bootCurrent;
        out.bootOrderCount       = m_handover.bootOrderCount;
        out.pkSize               = m_handover.pkSize;
        out.kekSize              = m_handover.kekSize;
        out.dbSize               = m_handover.dbSize;
        out.dbxSize              = m_handover.dbxSize;
        out.bcdPolicyFlags       = m_bcdPolicyFlags;
        out.bcdSafeMode          = (m_bcdPolicyFlags & micant::abi::MICA_BCD_POL_SAFEBOOT) ? 1u : 0u;
        out.bcdKernelDebug       = (m_bcdPolicyFlags & micant::abi::MICA_BCD_POL_DEBUG) ? 1u : 0u;
        out.bcdSignedBoot        = (m_bcdPolicyFlags & micant::abi::MICA_BCD_POL_SIGNEDBOOT) ? 1u : 0u;
        out.bcdKaslr             = (m_bcdPolicyFlags & micant::abi::MICA_BCD_POL_KASLR) ? 1u : 0u;

        out.wdk656Calls          = wdk656Calls;
        out.fwApiCalls           = __atomic_load_n(&m_fwApiCalls, __ATOMIC_ACQUIRE);
        out.apFwCalls            = __atomic_load_n(&m_apFwCalls, __ATOMIC_ACQUIRE);
    }

    [[nodiscard]] uint64_t getGopPhysBase() const noexcept { return m_handover.gopPhysBase; }
    [[nodiscard]] uint32_t getBcdPolicyFlags() const noexcept { return m_bcdPolicyFlags; }
};

} // namespace micant::km::uefi128_baremetal
