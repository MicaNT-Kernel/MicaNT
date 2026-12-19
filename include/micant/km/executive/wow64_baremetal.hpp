#pragma once
/**
 * @file wow64_baremetal.hpp
 * @brief Clean-Room Windows NT x64 Ring-0 Hardware WoW64 Engine & 32-Bit PE32 (0x010B)
 *        Loader (Milestone 65).
 *
 * Provides:
 *   - BareMetalWow64Telemetry: atomic Ring-0 WoW64 + 158-WDK telemetry counters
 *   - Low-4GiB private uPml4[0] physical read/write & allocation helpers
 *   - 64-bit wow64cpu.dll <4 GiB loader + 7-byte Heaven's Gate (ljmp 0x33:entry) emitter
 *   - BareMetalPe32Loader: full 32-bit PE32 (IMAGE_FILE_MACHINE_I386 / 0x010B) mapper,
 *     HIGHLOW relocations, API-Set v6 + C:\Windows\SysWOW64\ recursive DLL binder,
 *     ordinal/forwarded exports, and PE32 static TLS directory extraction
 *   - Authentic Windows NT WoW64 File System Redirector (System32 <-> SysWOW64 & Sysnative)
 *
 * Pure -ffreestanding ISO C++23. Zero host STL dependencies.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/wow64.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/executive/pe_loader_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

namespace micant::km::wow64_baremetal {

// ============================================================================
// 1. Global Atomic Ring-0 WoW64 Telemetry Store
// ============================================================================
struct BareMetalWow64Counters {
    volatile uint32_t procsCreated{0};
    volatile uint32_t procsActive{0};
    volatile uint32_t pe32Loads{0};
    volatile uint32_t heavensGateCalls{0};
    volatile uint32_t fsRedirects{0};
    volatile uint32_t sysnativeBypasses{0};
    volatile uint32_t lowPagesMapped{0};
    volatile uint32_t lowPagesReclaimed{0};
    volatile uint32_t ioWorkItemsQueued{0};
    volatile uint32_t ioWorkItemsCompleted{0};
    volatile uint32_t ioWorkItemsActive{0};
    volatile uint32_t kTimersArmed{0};
    volatile uint32_t kTimersExpired{0};
    volatile uint32_t kTimersCancelled{0};
    volatile uint32_t ioIs32bitTrue{0};
    volatile uint32_t ioIs32bitFalse{0};

    static BareMetalWow64Counters& get() noexcept {
        static BareMetalWow64Counters s_inst;
        return s_inst;
    }

    void snapshot(micant::abi::MicaWow64Telemetry& out) const noexcept {
        std::memset(&out, 0, sizeof(out));
        out.magic                  = 0x574F5736u; // 'WOW6'
        out.wow64Enabled           = 1u;
        out.wow64ProcsCreated      = __atomic_load_n(&procsCreated, __ATOMIC_RELAXED);
        out.wow64ProcsActive       = __atomic_load_n(&procsActive, __ATOMIC_RELAXED);
        out.wow64Pe32Loads         = __atomic_load_n(&pe32Loads, __ATOMIC_RELAXED);
        out.wow64HeavensGateCalls  = __atomic_load_n(&heavensGateCalls, __ATOMIC_RELAXED);
        out.wow64FsRedirects       = __atomic_load_n(&fsRedirects, __ATOMIC_RELAXED);
        out.wow64SysnativeBypasses = __atomic_load_n(&sysnativeBypasses, __ATOMIC_RELAXED);
        out.wow64LowPagesMapped    = __atomic_load_n(&lowPagesMapped, __ATOMIC_RELAXED);
        out.wow64LowPagesReclaimed = __atomic_load_n(&lowPagesReclaimed, __ATOMIC_RELAXED);
        out.ioWorkItemsQueued      = __atomic_load_n(&ioWorkItemsQueued, __ATOMIC_RELAXED);
        out.ioWorkItemsCompleted   = __atomic_load_n(&ioWorkItemsCompleted, __ATOMIC_RELAXED);
        out.ioWorkItemsActive      = __atomic_load_n(&ioWorkItemsActive, __ATOMIC_RELAXED);
        out.kTimersArmed           = __atomic_load_n(&kTimersArmed, __ATOMIC_RELAXED);
        out.kTimersExpired         = __atomic_load_n(&kTimersExpired, __ATOMIC_RELAXED);
        out.kTimersCancelled       = __atomic_load_n(&kTimersCancelled, __ATOMIC_RELAXED);
        out.ioIs32bitTrueCount     = __atomic_load_n(&ioIs32bitTrue, __ATOMIC_RELAXED);
        out.ioIs32bitFalseCount    = __atomic_load_n(&ioIs32bitFalse, __ATOMIC_RELAXED);
        out.wdkExportCount         = 158u;
    }
};

// ============================================================================
// 2. PE32 (0x010B / i386) Detection & Little-Endian Helpers
// ============================================================================
static inline uint16_t rdU16(const uint8_t* p, size_t off) noexcept {
    uint16_t v = 0;
    std::memcpy(&v, p + off, sizeof(v));
    return v;
}

static inline uint32_t rdU32(const uint8_t* p, size_t off) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p + off, sizeof(v));
    return v;
}

static inline uint64_t rdU64(const uint8_t* p, size_t off) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p + off, sizeof(v));
    return v;
}

static inline bool isPe32Image(const uint8_t* raw, size_t len) noexcept {
    if (!raw || len < 0x100u) return false;
    if (rdU16(raw, 0) != 0x5A4Du) return false; // 'MZ'
    uint32_t peOff = rdU32(raw, 0x3Cu);
    if (peOff > len - 0xA0u) return false;
    if (rdU32(raw, peOff) != 0x00004550u) return false; // "PE\0\0"
    uint16_t machine = rdU16(raw, peOff + 4u);
    uint16_t optMagic = rdU16(raw, peOff + 24u);
    return (machine == micant::abi::MICA_IMAGE_FILE_MACHINE_I386) && (optMagic == 0x010Bu);
}

static inline char toLowerAscii(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static inline bool strEqCI(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        if (toLowerAscii(*a) != toLowerAscii(*b)) return false;
        ++a; ++b;
    }
    return *a == '\0' && *b == '\0';
}

static inline bool strStartsWithCI(const char* s, const char* pfx) noexcept {
    if (!s || !pfx) return false;
    while (*pfx) {
        if (toLowerAscii(*s) != toLowerAscii(*pfx)) return false;
        ++s; ++pfx;
    }
    return true;
}

// ============================================================================
// 3. Private <4 GiB WoW64 PDPT0 Physical-Window Memory Accessors
// ============================================================================
static inline bool allocAndMapWow64Range(
    uint64_t pdpt0Phys,
    uint32_t baseVa32,
    uint32_t byteLen,
    uint64_t pteFlags,
    size_t& outPagesAllocated
) noexcept {
    if (pdpt0Phys == 0 || byteLen == 0u) return false;
    uint32_t startVa = baseVa32 & ~4095u;
    uint32_t endVa   = (baseVa32 + byteLen + 4095u) & ~4095u;
    if (endVa < startVa) return false;

    auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
    for (uint32_t va = startVa; va < endVa; va += 4096u) {
        uint64_t existing = mm_baremetal::BareMetalPaging::getWow64LowPte(pdpt0Phys, va);
        if ((existing & mm_baremetal::PTE_PRESENT) != 0) continue;
        uint64_t leafPhys = pfn.allocatePage();
        if (leafPhys == 0) return false;
        std::memset(reinterpret_cast<void*>(leafPhys), 0, 4096u);
        size_t tblPages = 0;
        if (!mm_baremetal::BareMetalPaging::mapWow64LowPage(pdpt0Phys, va, leafPhys, pteFlags, tblPages)) {
            pfn.freePage(leafPhys);
            return false;
        }
        outPagesAllocated += 1u + tblPages;
    }
    return true;
}

static inline bool writeWow64Bytes(uint64_t pdpt0Phys, uint32_t dstVa32, const void* src, size_t len) noexcept {
    if (pdpt0Phys == 0 || (!src && len > 0)) return false;
    const auto* s = static_cast<const uint8_t*>(src);
    size_t done = 0;
    while (done < len) {
        uint32_t curVa = dstVa32 + static_cast<uint32_t>(done);
        uint64_t pte = mm_baremetal::BareMetalPaging::getWow64LowPte(pdpt0Phys, curVa);
        if (!(pte & mm_baremetal::PTE_PRESENT)) return false;
        uint64_t leafPhys = pte & mm_baremetal::PTE_PHYS_MASK;
        size_t pageOff = curVa & 4095u;
        size_t chunk = 4096u - pageOff;
        if (chunk > (len - done)) chunk = len - done;
        std::memcpy(reinterpret_cast<uint8_t*>(leafPhys) + pageOff, s + done, chunk);
        done += chunk;
    }
    return true;
}

static inline bool readWow64Bytes(uint64_t pdpt0Phys, uint32_t srcVa32, void* dst, size_t len) noexcept {
    if (pdpt0Phys == 0 || (!dst && len > 0)) return false;
    auto* d = static_cast<uint8_t*>(dst);
    size_t done = 0;
    while (done < len) {
        uint32_t curVa = srcVa32 + static_cast<uint32_t>(done);
        uint64_t pte = mm_baremetal::BareMetalPaging::getWow64LowPte(pdpt0Phys, curVa);
        if (!(pte & mm_baremetal::PTE_PRESENT)) return false;
        uint64_t leafPhys = pte & mm_baremetal::PTE_PHYS_MASK;
        size_t pageOff = curVa & 4095u;
        size_t chunk = 4096u - pageOff;
        if (chunk > (len - done)) chunk = len - done;
        std::memcpy(d + done, reinterpret_cast<const uint8_t*>(leafPhys) + pageOff, chunk);
        done += chunk;
    }
    return true;
}

static inline bool writeWow64U32(uint64_t pdpt0Phys, uint32_t va32, uint32_t val) noexcept {
    return writeWow64Bytes(pdpt0Phys, va32, &val, sizeof(val));
}

static inline bool readWow64U32(uint64_t pdpt0Phys, uint32_t va32, uint32_t& outVal) noexcept {
    return readWow64Bytes(pdpt0Phys, va32, &outVal, sizeof(outVal));
}

static inline bool writeWow64U64(uint64_t pdpt0Phys, uint32_t va32, uint64_t val) noexcept {
    return writeWow64Bytes(pdpt0Phys, va32, &val, sizeof(val));
}

static inline bool readWow64U64(uint64_t pdpt0Phys, uint32_t va32, uint64_t& outVal) noexcept {
    return readWow64Bytes(pdpt0Phys, va32, &outVal, sizeof(outVal));
}

static inline bool readWow64CString(uint64_t pdpt0Phys, uint32_t va32, char* outBuf, size_t cap) noexcept {
    if (!outBuf || cap == 0) return false;
    size_t i = 0;
    for (; i + 1 < cap; ++i) {
        char ch = '\0';
        if (!readWow64Bytes(pdpt0Phys, va32 + static_cast<uint32_t>(i), &ch, 1u)) {
            outBuf[i] = '\0';
            return false;
        }
        outBuf[i] = ch;
        if (ch == '\0') return true;
    }
    outBuf[cap - 1] = '\0';
    return true;
}

static inline bool wow64StrEqExact(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b && *a == *b) { ++a; ++b; }
    return *a == '\0' && *b == '\0';
}

// ============================================================================
// 4. Map 64-Bit PE32+ wow64cpu.dll @ 0x78000000 (<4 GiB) + Emit Heaven's Gate
// ============================================================================
static inline bool loadWow64CpuBridge(
    ntfs_baremetal::BareMetalNtfsVolume& ntfs,
    uint64_t pdpt0Phys,
    const pe_baremetal::BareMetalPeLoader& pe64Ldr,
    uint32_t& outGateStubVa,
    uint32_t& outCpuEntry64Va,
    size_t& outPagesAllocated
) noexcept {
    outGateStubVa   = 0u;
    outCpuEntry64Va = 0u;

    static uint8_t s_cpuRawBuf[131072];
    size_t rawSize = 0;
    if (!ntfs.readFile("\\Windows\\System32\\wow64cpu.dll", s_cpuRawBuf, sizeof(s_cpuRawBuf), rawSize) || rawSize < 0x100u) {
        return false;
    }
    if (rdU16(s_cpuRawBuf, 0) != 0x5A4Du) return false;
    uint32_t peOff = rdU32(s_cpuRawBuf, 0x3Cu);
    if (peOff > rawSize - 0xF8u || rdU32(s_cpuRawBuf, peOff) != 0x00004550u) return false;
    if (rdU16(s_cpuRawBuf, peOff + 24u) != 0x020Bu) return false; // Must be 64-bit PE32+!

    uint16_t numSec = rdU16(s_cpuRawBuf, peOff + 6u);
    uint16_t optSz  = rdU16(s_cpuRawBuf, peOff + 20u);
    uint32_t optOff = peOff + 24u;
    uint64_t prefBase = rdU64(s_cpuRawBuf, optOff + 24u);
    uint32_t sizeOfImage   = rdU32(s_cpuRawBuf, optOff + 56u);
    uint32_t sizeOfHeaders = rdU32(s_cpuRawBuf, optOff + 60u);
    if (sizeOfImage == 0u || sizeOfImage > micant::abi::WOW64_CPU_MAX_SIZE) return false;

    uint32_t targetBase = micant::abi::WOW64_CPU_BASE;
    if (!allocAndMapWow64Range(pdpt0Phys, targetBase, sizeOfImage,
                               mm_baremetal::PTE_USER | mm_baremetal::PTE_WRITABLE, outPagesAllocated)) {
        return false;
    }

    size_t hdrCopy = (sizeOfHeaders < rawSize) ? sizeOfHeaders : rawSize;
    if (!writeWow64Bytes(pdpt0Phys, targetBase, s_cpuRawBuf, hdrCopy)) return false;

    uint32_t secOff = optOff + optSz;
    for (uint16_t i = 0; i < numSec; ++i) {
        uint32_t s = secOff + static_cast<uint32_t>(i) * 40u;
        if (s + 40u > rawSize) break;
        uint32_t vRva = rdU32(s_cpuRawBuf, s + 12u);
        uint32_t rSz  = rdU32(s_cpuRawBuf, s + 16u);
        uint32_t rPtr = rdU32(s_cpuRawBuf, s + 20u);
        if (rSz > 0 && rPtr + rSz <= rawSize && vRva + rSz <= sizeOfImage) {
            if (!writeWow64Bytes(pdpt0Phys, targetBase + vRva, s_cpuRawBuf + rPtr, rSz)) return false;
        }
    }

    // Apply PE32+ DIR64 Base Relocations for targetBase (0x78000000)
    int64_t delta = static_cast<int64_t>(static_cast<uint64_t>(targetBase) - prefBase);
    uint32_t relocRva = rdU32(s_cpuRawBuf, optOff + 112u + 5u * 8u);
    uint32_t relocSz  = rdU32(s_cpuRawBuf, optOff + 112u + 5u * 8u + 4u);
    if (delta != 0 && relocRva != 0u && relocSz >= 8u && relocRva + relocSz <= sizeOfImage) {
        uint32_t off = 0u;
        while (off + 8u <= relocSz) {
            uint32_t blkRva = 0u, blkSz = 0u;
            if (!readWow64U32(pdpt0Phys, targetBase + relocRva + off, blkRva) ||
                !readWow64U32(pdpt0Phys, targetBase + relocRva + off + 4u, blkSz)) break;
            if (blkSz < 8u || off + blkSz > relocSz) break;
            uint32_t count = (blkSz - 8u) / 2u;
            for (uint32_t k = 0; k < count; ++k) {
                uint16_t ent = 0u;
                if (!readWow64Bytes(pdpt0Phys, targetBase + relocRva + off + 8u + k * 2u, &ent, 2u)) break;
                uint16_t type = ent >> 12;
                uint16_t roff = ent & 0x0FFFu;
                if (type == 10u /* IMAGE_REL_BASED_DIR64 */) {
                    uint32_t patchVa = targetBase + blkRva + roff;
                    uint64_t val = 0ULL;
                    if (readWow64U64(pdpt0Phys, patchVa, val)) {
                        writeWow64U64(pdpt0Phys, patchVa, static_cast<uint64_t>(static_cast<int64_t>(val) + delta));
                    }
                }
            }
            off += blkSz;
        }
    }

    // Bind 64-bit PE32+ IAT imports of wow64cpu.dll -> process's 64-bit ntdll.dll (in PML4[1])
    uint32_t impRva = rdU32(s_cpuRawBuf, optOff + 112u + 1u * 8u);
    if (impRva != 0u && impRva + 20u <= sizeOfImage) {
        uint32_t descVa = targetBase + impRva;
        for (uint32_t d = 0; d < 16u; ++d) {
            uint32_t desc[5]{};
            if (!readWow64Bytes(pdpt0Phys, descVa + d * 20u, desc, sizeof(desc))) break;
            uint32_t iltRva  = desc[0];
            uint32_t nameRva = desc[3];
            uint32_t iatRva  = desc[4];
            if (nameRva == 0u) break;
            char dllName[64]{};
            if (!readWow64CString(pdpt0Phys, targetBase + nameRva, dllName, sizeof(dllName))) continue;
            const auto* targetMod = pe64Ldr.findModule(dllName);
            if (!targetMod) continue;
            uint32_t iltPos = (iltRva != 0u) ? iltRva : iatRva;
            uint32_t iatPos = iatRva;
            for (uint32_t t = 0; t < 512u; ++t) {
                uint64_t thunk = 0ULL;
                if (!readWow64U64(pdpt0Phys, targetBase + iltPos + t * 8u, thunk) || thunk == 0ULL) break;
                uint64_t resolved = 0ULL;
                if ((thunk & (1ULL << 63)) == 0ULL) {
                    char fnName[128]{};
                    if (readWow64CString(pdpt0Phys, targetBase + static_cast<uint32_t>(thunk) + 2u, fnName, sizeof(fnName))) {
                        resolved = pe_baremetal::BareMetalPeLoader::resolveExportByName(*targetMod, fnName);
                    }
                }
                if (resolved != 0ULL) {
                    writeWow64U64(pdpt0Phys, targetBase + iatPos + t * 8u, resolved);
                }
            }
        }
    }

    // Locate exported "Wow64CpuEntry64" in wow64cpu.dll's Export Directory
    uint32_t expRva = rdU32(s_cpuRawBuf, optOff + 112u);
    if (expRva != 0u && expRva + 40u <= sizeOfImage) {
        uint32_t numNames = 0u, funcsRva = 0u, namesRva = 0u, ordsRva = 0u;
        readWow64U32(pdpt0Phys, targetBase + expRva + 24u, numNames);
        readWow64U32(pdpt0Phys, targetBase + expRva + 28u, funcsRva);
        readWow64U32(pdpt0Phys, targetBase + expRva + 32u, namesRva);
        readWow64U32(pdpt0Phys, targetBase + expRva + 36u, ordsRva);
        for (uint32_t i = 0; i < numNames && i < 256u; ++i) {
            uint32_t nRva = 0u;
            if (!readWow64U32(pdpt0Phys, targetBase + namesRva + i * 4u, nRva)) break;
            char expName[64]{};
            if (readWow64CString(pdpt0Phys, targetBase + nRva, expName, sizeof(expName)) &&
                wow64StrEqExact(expName, "Wow64CpuEntry64")) {
                uint16_t ordIdx = 0u;
                uint32_t fnRva  = 0u;
                readWow64Bytes(pdpt0Phys, targetBase + ordsRva + i * 2u, &ordIdx, 2u);
                readWow64U32(pdpt0Phys, targetBase + funcsRva + static_cast<uint32_t>(ordIdx) * 4u, fnRva);
                outCpuEntry64Va = targetBase + fnRva;
                break;
            }
        }
    }
    if (outCpuEntry64Va == 0u) return false;

    // Map 4 KiB RX Heaven's Gate stub page @ 0x78FE0000 containing:
    //   EA <uint32_t Wow64CpuEntry64> 33 00   (ljmp $0x0033, $Wow64CpuEntry64)
    if (!allocAndMapWow64Range(pdpt0Phys, micant::abi::WOW64_GATE_STUB_VA, 4096u,
                               mm_baremetal::PTE_USER /* R-X */, outPagesAllocated)) {
        return false;
    }
    uint8_t gateCode[16]{};
    gateCode[0] = 0xEAu; // Far jump ptr16:32 (32-bit compatibility mode -> 64-bit CS=0x0033!)
    std::memcpy(gateCode + 1, &outCpuEntry64Va, 4u);
    gateCode[5] = 0x33u; // SELECTOR_UCODE64 low byte
    gateCode[6] = 0x00u; // SELECTOR_UCODE64 high byte
    gateCode[7] = 0xC3u;
    if (!writeWow64Bytes(pdpt0Phys, micant::abi::WOW64_GATE_STUB_VA, gateCode, sizeof(gateCode))) {
        return false;
    }
    outGateStubVa = micant::abi::WOW64_GATE_STUB_VA;
    return true;
}

// ============================================================================
// 5. BareMetalPe32Loader — Authentic 32-Bit PE32 (0x010B) Mapper & IAT Binder
// ============================================================================
struct LoadedPe32Module {
    bool     active{false};
    char     name[32]{};
    uint32_t baseVa{0};
    uint32_t sizeOfImage{0};
    uint32_t entryPointVa{0};
    uint32_t exportDirRva{0};
    uint32_t exportDirSize{0};
    uint32_t tlsStartVa{0};
    uint32_t tlsEndVa{0};
    uint32_t tlsIndexVa{0};
    uint32_t tlsCallbacksVa{0};
    uint32_t tlsZeroFill{0};
    uint32_t relocsApplied{0};
    uint32_t importsBound{0};
};

class BareMetalPe32Loader {
public:
    static constexpr size_t MAX_MODS = micant::abi::WOW64_PEB32_LDR_MAX_MODS;

private:
    uint64_t         m_pdpt0Phys{0};
    uint32_t         m_nextDllVa{micant::abi::WOW64_DLL_BASE};
    LoadedPe32Module m_mods[MAX_MODS]{};
    size_t           m_modCount{0};
    size_t           m_pagesAllocated{0};

    static void copyModName(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0) return;
        const char* base = src ? src : "";
        for (const char* p = base; *p; ++p) {
            if (*p == '\\' || *p == '/') base = p + 1;
        }
        size_t i = 0;
        for (; base[i] && i + 1 < cap; ++i) dst[i] = toLowerAscii(base[i]);
        dst[i] = '\0';
    }

public:
    void initialize(uint64_t pdpt0Phys) noexcept {
        m_pdpt0Phys = pdpt0Phys;
        m_nextDllVa = micant::abi::WOW64_DLL_BASE;
        m_modCount  = 0;
        m_pagesAllocated = 0;
        std::memset(m_mods, 0, sizeof(m_mods));
    }

    [[nodiscard]] size_t getModuleCount() const noexcept { return m_modCount; }
    [[nodiscard]] const LoadedPe32Module& getModule(size_t i) const noexcept { return m_mods[i]; }
    [[nodiscard]] size_t getPagesAllocated() const noexcept { return m_pagesAllocated; }
    [[nodiscard]] uint32_t getNextDllVa() const noexcept { return m_nextDllVa; }
    void setNextDllVa(uint32_t va) noexcept { m_nextDllVa = va; }

    [[nodiscard]] const LoadedPe32Module* findModule(const char* name) const noexcept {
        if (!name || !name[0]) return nullptr;
        char target[64]{};
        char hostBuf[64]{};
        if (micant::abi::resolveApiSetHostAscii(name, hostBuf, sizeof(hostBuf))) {
            copyModName(target, hostBuf, sizeof(target));
        } else {
            copyModName(target, name, sizeof(target));
        }
        for (size_t i = 0; i < m_modCount; ++i) {
            if (m_mods[i].active && strEqCI(m_mods[i].name, target)) {
                return &m_mods[i];
            }
        }
        return nullptr;
    }

    uint32_t resolveExport(const LoadedPe32Module& mod, const char* fnName, uint32_t depth = 0u) const noexcept {
        if (!mod.active || !fnName || mod.exportDirRva == 0u || depth >= 8u) return 0u;
        uint32_t expVa = mod.baseVa + mod.exportDirRva;
        uint32_t numFuncs = 0u, numNames = 0u, funcsRva = 0u, namesRva = 0u, ordsRva = 0u;
        readWow64U32(m_pdpt0Phys, expVa + 20u, numFuncs);
        readWow64U32(m_pdpt0Phys, expVa + 24u, numNames);
        readWow64U32(m_pdpt0Phys, expVa + 28u, funcsRva);
        readWow64U32(m_pdpt0Phys, expVa + 32u, namesRva);
        readWow64U32(m_pdpt0Phys, expVa + 36u, ordsRva);

        for (uint32_t i = 0; i < numNames && i < 2048u; ++i) {
            uint32_t nRva = 0u;
            if (!readWow64U32(m_pdpt0Phys, mod.baseVa + namesRva + i * 4u, nRva)) break;
            char expName[128]{};
            if (readWow64CString(m_pdpt0Phys, mod.baseVa + nRva, expName, sizeof(expName)) &&
                wow64StrEqExact(expName, fnName)) {
                uint16_t ordIdx = 0u;
                readWow64Bytes(m_pdpt0Phys, mod.baseVa + ordsRva + i * 2u, &ordIdx, 2u);
                if (ordIdx >= numFuncs) return 0u;
                uint32_t fnRva = 0u;
                readWow64U32(m_pdpt0Phys, mod.baseVa + funcsRva + static_cast<uint32_t>(ordIdx) * 4u, fnRva);
                if (fnRva == 0u) return 0u;
                // Forwarded export check
                if (fnRva >= mod.exportDirRva && fnRva < mod.exportDirRva + mod.exportDirSize) {
                    char fwd[128]{};
                    if (!readWow64CString(m_pdpt0Phys, mod.baseVa + fnRva, fwd, sizeof(fwd))) return 0u;
                    char dllBuf[64]{};
                    size_t dot = 0;
                    while (fwd[dot] && fwd[dot] != '.' && dot + 5 < sizeof(dllBuf)) {
                        dllBuf[dot] = fwd[dot];
                        ++dot;
                    }
                    if (fwd[dot] != '.') return 0u;
                    dllBuf[dot] = '.'; dllBuf[dot + 1] = 'd'; dllBuf[dot + 2] = 'l'; dllBuf[dot + 3] = 'l'; dllBuf[dot + 4] = '\0';
                    const auto* fMod = findModule(dllBuf);
                    return fMod ? resolveExport(*fMod, fwd + dot + 1, depth + 1u) : 0u;
                }
                return mod.baseVa + fnRva;
            }
        }
        return 0u;
    }

    uint32_t resolveExportByOrdinal(const LoadedPe32Module& mod, uint16_t ordinal) const noexcept {
        if (!mod.active || mod.exportDirRva == 0u) return 0u;
        uint32_t expVa = mod.baseVa + mod.exportDirRva;
        uint32_t ordBase = 0u, numFuncs = 0u, funcsRva = 0u;
        readWow64U32(m_pdpt0Phys, expVa + 16u, ordBase);
        readWow64U32(m_pdpt0Phys, expVa + 20u, numFuncs);
        readWow64U32(m_pdpt0Phys, expVa + 28u, funcsRva);
        if (ordinal < ordBase || static_cast<uint32_t>(ordinal - ordBase) >= numFuncs) return 0u;
        uint32_t fnRva = 0u;
        readWow64U32(m_pdpt0Phys, mod.baseVa + funcsRva + static_cast<uint32_t>(ordinal - ordBase) * 4u, fnRva);
        return fnRva ? (mod.baseVa + fnRva) : 0u;
    }

    bool loadSysWow64Dll(ntfs_baremetal::BareMetalNtfsVolume& ntfs, const char* rawDllName, LoadedPe32Module& outMod) noexcept {
        if (!rawDllName || !rawDllName[0]) return false;
        char resolvedName[64]{};
        if (micant::abi::resolveApiSetHostAscii(rawDllName, resolvedName, sizeof(resolvedName))) {
            pe_baremetal::BareMetalPeLoader::recordApiSetResolve();
        } else {
            copyModName(resolvedName, rawDllName, sizeof(resolvedName));
        }
        if (const auto* existing = findModule(resolvedName)) {
            outMod = *existing;
            return true;
        }
        if (m_modCount >= MAX_MODS) return false;

        char ntfsPath[128] = "\\Windows\\SysWOW64\\";
        size_t p = 18u;
        for (size_t i = 0; resolvedName[i] && p + 1 < sizeof(ntfsPath); ++i) ntfsPath[p++] = resolvedName[i];
        ntfsPath[p] = '\0';

        // Stack-independent PFN staging buffer (256 KiB = 64 pages) so recursive DLL loads never alias!
        constexpr size_t kStagePages = 64u;
        uint64_t stagePhys = mm_baremetal::BareMetalPfnAllocator::get().allocateContiguousPages(kStagePages);
        if (stagePhys == 0) return false;

        size_t got = 0;
        bool rdOk = ntfs.readFile(ntfsPath, reinterpret_cast<uint8_t*>(stagePhys), kStagePages * 4096u, got);
        bool loaded = false;
        if (rdOk && got >= 0x100u) {
            uint32_t dllBase = m_nextDllVa;
            uint32_t imgSz = 0u;
            if (isPe32Image(reinterpret_cast<const uint8_t*>(stagePhys), got)) {
                uint32_t peOff = rdU32(reinterpret_cast<const uint8_t*>(stagePhys), 0x3Cu);
                imgSz = rdU32(reinterpret_cast<const uint8_t*>(stagePhys), peOff + 24u + 56u);
            }
            uint32_t alignedSpan = (imgSz + 0xFFFFu) & ~0xFFFFu;
            if (alignedSpan < 0x10000u) alignedSpan = 0x10000u;
            if (dllBase + alignedSpan <= micant::abi::WOW64_DLL_BASE + micant::abi::WOW64_DLL_SIZE) {
                m_nextDllVa = dllBase + alignedSpan;
                loaded = loadPe32FromBuffer(ntfs, reinterpret_cast<const uint8_t*>(stagePhys), got,
                                            resolvedName, dllBase, outMod);
            }
        }
        mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, kStagePages);
        return loaded;
    }

    bool loadPe32FromBuffer(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const uint8_t* raw,
        size_t rawSize,
        const char* modName,
        uint32_t targetBaseVa,
        LoadedPe32Module& outMod
    ) noexcept {
        if (!isPe32Image(raw, rawSize) || m_modCount >= MAX_MODS) return false;

        uint32_t peOff  = rdU32(raw, 0x3Cu);
        uint16_t numSec = rdU16(raw, peOff + 6u);
        uint16_t optSz  = rdU16(raw, peOff + 20u);
        uint32_t optOff = peOff + 24u;
        uint32_t entryRva      = rdU32(raw, optOff + 16u);
        uint32_t prefBase      = rdU32(raw, optOff + 28u);
        uint32_t sizeOfImage   = rdU32(raw, optOff + 56u);
        uint32_t sizeOfHeaders = rdU32(raw, optOff + 60u);
        uint32_t numDataDirs   = rdU32(raw, optOff + 92u);
        if (sizeOfImage == 0u || sizeOfImage > micant::abi::WOW64_EXE_MAX_SIZE) return false;

        if (!allocAndMapWow64Range(m_pdpt0Phys, targetBaseVa, sizeOfImage,
                                   mm_baremetal::PTE_USER | mm_baremetal::PTE_WRITABLE, m_pagesAllocated)) {
            return false;
        }

        size_t hdrCopy = (sizeOfHeaders < rawSize) ? sizeOfHeaders : rawSize;
        if (!writeWow64Bytes(m_pdpt0Phys, targetBaseVa, raw, hdrCopy)) return false;

        uint32_t secOff = optOff + optSz;
        for (uint16_t i = 0; i < numSec; ++i) {
            uint32_t s = secOff + static_cast<uint32_t>(i) * 40u;
            if (s + 40u > rawSize) break;
            uint32_t vRva = rdU32(raw, s + 12u);
            uint32_t rSz  = rdU32(raw, s + 16u);
            uint32_t rPtr = rdU32(raw, s + 20u);
            if (rSz > 0u && rPtr + rSz <= rawSize && vRva + rSz <= sizeOfImage) {
                if (!writeWow64Bytes(m_pdpt0Phys, targetBaseVa + vRva, raw + rPtr, rSz)) return false;
            }
        }

        // Apply PE32 IMAGE_REL_BASED_HIGHLOW (type 3) relocations if targetBaseVa != prefBase
        uint32_t relocsApplied = 0u;
        uint32_t delta32 = targetBaseVa - prefBase;
        if (delta32 != 0u && numDataDirs > 5u) {
            uint32_t relRva = rdU32(raw, optOff + 96u + 5u * 8u);
            uint32_t relSz  = rdU32(raw, optOff + 96u + 5u * 8u + 4u);
            if (relRva != 0u && relSz >= 8u && relRva + relSz <= sizeOfImage) {
                uint32_t off = 0u;
                while (off + 8u <= relSz) {
                    uint32_t blkRva = 0u, blkSz = 0u;
                    if (!readWow64U32(m_pdpt0Phys, targetBaseVa + relRva + off, blkRva) ||
                        !readWow64U32(m_pdpt0Phys, targetBaseVa + relRva + off + 4u, blkSz)) break;
                    if (blkSz < 8u || off + blkSz > relSz) break;
                    uint32_t count = (blkSz - 8u) / 2u;
                    for (uint32_t k = 0; k < count; ++k) {
                        uint16_t ent = 0u;
                        if (!readWow64Bytes(m_pdpt0Phys, targetBaseVa + relRva + off + 8u + k * 2u, &ent, 2u)) break;
                        uint16_t type = ent >> 12;
                        uint16_t roff = ent & 0x0FFFu;
                        if (type == 3u /* IMAGE_REL_BASED_HIGHLOW */) {
                            uint32_t patchVa = targetBaseVa + blkRva + roff;
                            uint32_t val = 0u;
                            if (readWow64U32(m_pdpt0Phys, patchVa, val)) {
                                writeWow64U32(m_pdpt0Phys, patchVa, val + delta32);
                                relocsApplied++;
                            }
                        }
                    }
                    off += blkSz;
                }
            }
        }

        // Register module slot BEFORE resolving recursive imports (prevents cycles!)
        size_t myIdx = m_modCount++;
        auto& mod = m_mods[myIdx];
        std::memset(&mod, 0, sizeof(mod));
        mod.active        = true;
        copyModName(mod.name, modName, sizeof(mod.name));
        mod.baseVa        = targetBaseVa;
        mod.sizeOfImage   = sizeOfImage;
        mod.entryPointVa  = entryRva ? (targetBaseVa + entryRva) : 0u;
        mod.relocsApplied = relocsApplied;
        if (numDataDirs > 0u) {
            mod.exportDirRva  = rdU32(raw, optOff + 96u);
            mod.exportDirSize = rdU32(raw, optOff + 96u + 4u);
        }
        if (numDataDirs > 9u) {
            uint32_t tlsRva = rdU32(raw, optOff + 96u + 9u * 8u);
            uint32_t tlsSz  = rdU32(raw, optOff + 96u + 9u * 8u + 4u);
            if (tlsRva != 0u && tlsSz >= 24u && tlsRva + 24u <= sizeOfImage) {
                readWow64U32(m_pdpt0Phys, targetBaseVa + tlsRva + 0u,  mod.tlsStartVa);
                readWow64U32(m_pdpt0Phys, targetBaseVa + tlsRva + 4u,  mod.tlsEndVa);
                readWow64U32(m_pdpt0Phys, targetBaseVa + tlsRva + 8u,  mod.tlsIndexVa);
                readWow64U32(m_pdpt0Phys, targetBaseVa + tlsRva + 12u, mod.tlsCallbacksVa);
                readWow64U32(m_pdpt0Phys, targetBaseVa + tlsRva + 16u, mod.tlsZeroFill);
                if (mod.tlsIndexVa != 0u) {
                    (void)writeWow64U32(m_pdpt0Phys, mod.tlsIndexVa, 0u);
                }
            }
        }

        // Resolve PE32 Import Directory (32-bit thunks, API-Set v6 + C:\Windows\SysWOW64\ recursive load)
        uint32_t importsBound = 0u;
        if (numDataDirs > 1u) {
            uint32_t impRva = rdU32(raw, optOff + 96u + 1u * 8u);
            if (impRva != 0u && impRva + 20u <= sizeOfImage) {
                for (uint32_t d = 0; d < 64u; ++d) {
                    uint32_t desc[5]{};
                    if (!readWow64Bytes(m_pdpt0Phys, targetBaseVa + impRva + d * 20u, desc, sizeof(desc))) break;
                    uint32_t iltRva  = desc[0];
                    uint32_t nameRva = desc[3];
                    uint32_t iatRva  = desc[4];
                    if (nameRva == 0u) break;

                    char dllName[64]{};
                    if (!readWow64CString(m_pdpt0Phys, targetBaseVa + nameRva, dllName, sizeof(dllName))) continue;
                    LoadedPe32Module depMod{};
                    if (!loadSysWow64Dll(ntfs, dllName, depMod)) continue;

                    uint32_t iltPos = (iltRva != 0u) ? iltRva : iatRva;
                    uint32_t iatPos = iatRva;
                    for (uint32_t t = 0; t < 1024u; ++t) {
                        uint32_t thunk = 0u;
                        if (!readWow64U32(m_pdpt0Phys, targetBaseVa + iltPos + t * 4u, thunk) || thunk == 0u) break;
                        uint32_t resolved = 0u;
                        if ((thunk & 0x80000000u) != 0u) {
                            resolved = resolveExportByOrdinal(depMod, static_cast<uint16_t>(thunk & 0xFFFFu));
                        } else {
                            char fnName[128]{};
                            if (readWow64CString(m_pdpt0Phys, targetBaseVa + thunk + 2u, fnName, sizeof(fnName))) {
                                resolved = resolveExport(depMod, fnName);
                            }
                        }
                        if (resolved != 0u) {
                            writeWow64U32(m_pdpt0Phys, targetBaseVa + iatPos + t * 4u, resolved);
                            importsBound++;
                        }
                    }
                }
            }
        }
        m_mods[myIdx].importsBound = importsBound;
        __atomic_fetch_add(&BareMetalWow64Counters::get().pe32Loads, 1u, __ATOMIC_RELAXED);
        outMod = m_mods[myIdx];
        return true;
    }

    void writePeb32LdrTable(uint32_t peb32Va) const noexcept {
        micant::abi::MicaPeb32LdrTable tbl{};
        tbl.magic = micant::abi::WOW64_PEB32_LDR_MAGIC;
        tbl.count = static_cast<uint32_t>(m_modCount);
        if (m_modCount > 0) {
            tbl.tlsCallbacksVa = m_mods[0].tlsCallbacksVa;
        }
        for (size_t i = 0; i < m_modCount && i < MAX_MODS; ++i) {
            tbl.entries[i].imageBase    = m_mods[i].baseVa;
            tbl.entries[i].sizeOfImage  = m_mods[i].sizeOfImage;
            tbl.entries[i].entryPointVa = m_mods[i].entryPointVa;
            tbl.entries[i].flags        = (i == 0) ? 1u : 0u;
            std::memcpy(tbl.entries[i].name, m_mods[i].name, sizeof(tbl.entries[i].name));
        }
        (void)writeWow64Bytes(m_pdpt0Phys, peb32Va + micant::abi::PEB32_LDR_TABLE_OFF, &tbl, sizeof(tbl));
    }
};

// ============================================================================
// 6. Authentic Windows NT WoW64 File System Redirector
//    - C:\Windows\Sysnative\... -> C:\Windows\System32\... (always bypasses!)
//    - C:\Windows\System32\...  -> C:\Windows\SysWOW64\... (when enabled, skipping exempt dirs)
// ============================================================================
static inline bool applyWow64FsRedirectionAscii(
    const char* inPath,
    bool isWow64Caller,
    bool fsRedirDisabled,
    char* outPath,
    size_t outCap
) noexcept {
    if (!inPath || !outPath || outCap < 16u) return false;
    if (!isWow64Caller) return false;

    // Normalize leading prefix: optional "C:" + optional "\"
    const char* p = inPath;
    char prefix[8]{};
    size_t pLen = 0;
    if (((p[0] == 'C' || p[0] == 'c') && p[1] == ':')) {
        prefix[0] = p[0]; prefix[1] = ':'; pLen = 2; p += 2;
    }
    if (*p == '\\' || *p == '/') {
        prefix[pLen++] = '\\';
        ++p;
    }

    // 1. Check Sysnative bypass (ALWAYS active for WoW64 processes!)
    if (strStartsWithCI(p, "Windows\\Sysnative\\") || strStartsWithCI(p, "Windows/Sysnative/")) {
        const char* rest = p + 18u;
        const char* repl = "Windows\\System32\\";
        size_t o = 0;
        for (size_t i = 0; i < pLen && o + 1 < outCap; ++i) outPath[o++] = prefix[i];
        for (size_t i = 0; repl[i] && o + 1 < outCap; ++i) outPath[o++] = repl[i];
        for (size_t i = 0; rest[i] && o + 1 < outCap; ++i) outPath[o++] = rest[i];
        outPath[o] = '\0';
        __atomic_fetch_add(&BareMetalWow64Counters::get().sysnativeBypasses, 1u, __ATOMIC_RELAXED);
        return true;
    }

    // 2. Check System32 -> SysWOW64 redirection (when NOT disabled!)
    if (!fsRedirDisabled && (strStartsWithCI(p, "Windows\\System32\\") || strStartsWithCI(p, "Windows/System32/"))) {
        const char* rest = p + 17u;
        // Authentic Windows NT exempt subdirectories inside System32 (drivers\etc, config, catroot, spool)
        if (strStartsWithCI(rest, "drivers\\") || strStartsWithCI(rest, "drivers/") ||
            strStartsWithCI(rest, "config\\")  || strStartsWithCI(rest, "config/") ||
            strStartsWithCI(rest, "catroot")   || strStartsWithCI(rest, "spool")) {
            return false;
        }
        const char* repl = "Windows\\SysWOW64\\";
        size_t o = 0;
        for (size_t i = 0; i < pLen && o + 1 < outCap; ++i) outPath[o++] = prefix[i];
        for (size_t i = 0; repl[i] && o + 1 < outCap; ++i) outPath[o++] = repl[i];
        for (size_t i = 0; rest[i] && o + 1 < outCap; ++i) outPath[o++] = rest[i];
        outPath[o] = '\0';
        __atomic_fetch_add(&BareMetalWow64Counters::get().fsRedirects, 1u, __ATOMIC_RELAXED);
        return true;
    }
    return false;
}

} // namespace micant::km::wow64_baremetal
