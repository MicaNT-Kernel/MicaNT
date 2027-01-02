// ============================================================================
// MicaNT: Sovereign Freestanding Bare-Metal PE32+ Dynamic Loader (LdrBareMetal)
// (pe_loader_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Windows NT PE32+ Dynamic Loader
//   compiled directly into bare-metal ntoskrnl.exe.
//   Loads real PE32+ executables (.exe) AND real System32 DLLs (ntdll.dll,
//   kernel32.dll, kernelbase.dll, ...) directly off a live mounted NTFS 3.1
//   volume via AHCI Bus-Master DMA:
//     - Maps DOS/NT headers & PE sections (VirtualAddress, raw data, .bss zeroing)
//     - Applies authentic Base Relocations (.reloc DIR64 & HIGHLOW)
//     - Parses authentic PE32+ Export Directory Tables (IMAGE_EXPORT_DIRECTORY)
//     - Walks authentic PE32+ Import Descriptors (IMAGE_IMPORT_DESCRIPTOR)
//     - Dynamically loads imported DLLs from C:\Windows\System32\<dll> via NTFS
//     - Patches every IAT slot with the live Ring 3 virtual address in the DLL
//
// Zero synthetic trampolines, zero host STL, zero external dependencies.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/executive/mm_baremetal.hpp"
#include "micant/km/drivers/fs/ntfs_baremetal.hpp"

namespace micant::km::pe_baremetal {

#pragma pack(push, 1)

struct DosHeader {
    uint16_t e_magic;     // 0x5A4D "MZ"
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t  e_lfanew;
};

struct FileHeader {
    uint16_t machine;             // 0x8664 AMD64
    uint16_t numberOfSections;
    uint32_t timeDateStamp;
    uint32_t pointerToSymbolTable;
    uint32_t numberOfSymbols;
    uint16_t sizeOfOptionalHeader;
    uint16_t characteristics;
};

struct DataDirectory {
    uint32_t virtualAddress;
    uint32_t size;
};

struct OptionalHeader64 {
    uint16_t magic;               // 0x020B PE32+
    uint8_t  majorLinkerVersion;
    uint8_t  minorLinkerVersion;
    uint32_t sizeOfCode;
    uint32_t sizeOfInitializedData;
    uint32_t sizeOfUninitializedData;
    uint32_t addressOfEntryPoint;
    uint32_t baseOfCode;
    uint64_t imageBase;
    uint32_t sectionAlignment;
    uint32_t fileAlignment;
    uint16_t majorOperatingSystemVersion;
    uint16_t minorOperatingSystemVersion;
    uint16_t majorImageVersion;
    uint16_t minorImageVersion;
    uint16_t majorSubsystemVersion;
    uint16_t minorSubsystemVersion;
    uint32_t win32VersionValue;
    uint32_t sizeOfImage;
    uint32_t sizeOfHeaders;
    uint32_t checkSum;
    uint16_t subsystem;
    uint16_t dllCharacteristics;
    uint64_t sizeOfStackReserve;
    uint64_t sizeOfStackCommit;
    uint64_t sizeOfHeapReserve;
    uint64_t sizeOfHeapCommit;
    uint32_t loaderFlags;
    uint32_t numberOfRvaAndSizes;
    DataDirectory dataDirectory[16];
};

struct NtHeaders64 {
    uint32_t         signature; // 0x00004550 "PE\0\0"
    FileHeader       fileHeader;
    OptionalHeader64 optionalHeader;
};

struct SectionHeader {
    char     name[8];
    uint32_t virtualSize;
    uint32_t virtualAddress;
    uint32_t sizeOfRawData;
    uint32_t pointerToRawData;
    uint32_t pointerToRelocations;
    uint32_t pointerToLinenumbers;
    uint16_t numberOfRelocations;
    uint16_t numberOfLinenumbers;
    uint32_t characteristics;
};

struct BaseRelocationBlock {
    uint32_t virtualAddress;
    uint32_t sizeOfBlock;
};

struct ExportDirectory {
    uint32_t characteristics;
    uint32_t timeDateStamp;
    uint16_t majorVersion;
    uint16_t minorVersion;
    uint32_t name;
    uint32_t base;
    uint32_t numberOfFunctions;
    uint32_t numberOfNames;
    uint32_t addressOfFunctions;
    uint32_t addressOfNames;
    uint32_t addressOfNameOrdinals;
};

struct ImportDescriptor {
    uint32_t originalFirstThunk;
    uint32_t timeDateStamp;
    uint32_t forwarderChain;
    uint32_t name;
    uint32_t firstThunk;
};

struct ImportByName {
    uint16_t hint;
    char     name[1];
};

struct ImageTlsDirectory64 {
    uint64_t startAddressOfRawData;
    uint64_t endAddressOfRawData;
    uint64_t addressOfIndex;
    uint64_t addressOfCallBacks;
    uint32_t sizeOfZeroFill;
    uint32_t characteristics;
};

#pragma pack(pop)

inline constexpr uint32_t DIR_EXPORT    = 0;
inline constexpr uint32_t DIR_IMPORT    = 1;
inline constexpr uint32_t DIR_EXCEPTION = 3;
inline constexpr uint32_t DIR_BASERELOC = 5;
inline constexpr uint32_t DIR_TLS       = 9;

inline constexpr uint16_t REL_ABSOLUTE = 0;
inline constexpr uint16_t REL_HIGHLOW  = 3;
inline constexpr uint16_t REL_DIR64    = 10;

inline constexpr uint32_t MAX_FORWARDER_HOPS = 8;

struct LoadedPeModule {
    bool     inUse{false};
    char     name[64]{};
    uint8_t* mappedBase{nullptr};
    uint64_t baseVa{0};
    uint32_t sizeOfImage{0};
    uint64_t entryPointVa{0};
    uint32_t exportDirRva{0};
    uint32_t exportDirSize{0};
    uint32_t exceptionDirRva{0};
    uint32_t exceptionDirSize{0};
    uint32_t tlsDirRva{0};
    uint64_t tlsCallbacksVa{0};
    uint64_t tlsStartVa{0};
    uint64_t tlsEndVa{0};
    uint64_t tlsIndexVa{0};
    uint32_t tlsZeroFill{0};
    uint16_t loadCount{0};      // 0xFFFF = static pinned, 1..N = dynamic LoadLibraryW
    uint16_t flags{0};
    uint32_t relocsApplied{0};
    uint32_t importsBound{0};
    uint32_t importsUnresolved{0};
};

// Scratch raw file read buffer for DLL ingestion (512 KB, page-aligned)
alignas(4096) inline uint8_t s_dllRawReadBuf[524288];

class BareMetalPeLoader {
public:
    using MapRangeCallbackFn = bool (*)(uint64_t ctx, uint64_t va, size_t sizeBytes) noexcept;

private:
    static constexpr size_t MAX_MODULES = 32;
    LoadedPeModule m_modules[MAX_MODULES]{};
    size_t         m_moduleCount{0};

    uint8_t*           m_dllArenaBase{nullptr};
    size_t             m_dllArenaSize{0};
    size_t             m_dllArenaOffset{0};
    MapRangeCallbackFn m_mapRangeCb{nullptr};
    uint64_t           m_mapRangeCtx{0};
    char               m_exeDirPath[96]{};

    // Global Milestone 54/64/145 PE32+ Loader telemetry & diagnostic counters (across all processes)
    static inline volatile uint32_t s_forwardedExportsResolved{0};
    static inline volatile uint32_t s_ordinalImportsResolved{0};
    static inline volatile uint32_t s_tlsModulesDetected{0};
    static inline volatile uint32_t s_dynamicLoadsTotal{0};
    static inline volatile uint32_t s_dynamicUnloadsTotal{0};
    static inline volatile uint32_t s_apiSetResolvesTotal{0};
    static inline char              s_lastUnresolvedDll[64]{};
    static inline char              s_lastUnresolvedSym[96]{};

    static inline char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    static bool equalIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a++) != toLowerAscii(*b++)) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static bool equalExact(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (*a++ != *b++) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static void copyName(char* dst, const char* src, size_t cap) noexcept {
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) {
                dst[i] = src[i];
                ++i;
            }
        }
        dst[i] = '\0';
    }

    static size_t alignUp4K(size_t val) noexcept {
        return (val + 4095ULL) & ~4095ULL;
    }

    uint8_t* allocDllRegion(size_t sizeBytes) noexcept {
        size_t aligned = alignUp4K(sizeBytes);
        if (!m_dllArenaBase || m_dllArenaOffset + aligned > m_dllArenaSize) {
            return nullptr;
        }
        uint8_t* ptr = m_dllArenaBase + m_dllArenaOffset;
        if (m_mapRangeCb) {
            if (!m_mapRangeCb(m_mapRangeCtx, reinterpret_cast<uint64_t>(ptr), aligned)) {
                return nullptr;
            }
        }
        m_dllArenaOffset += aligned;
        return ptr;
    }

public:
    static BareMetalPeLoader& get() noexcept {
        static BareMetalPeLoader instance;
        return instance;
    }

    void initialize(
        uint8_t* dllArenaBase,
        size_t dllArenaSize,
        MapRangeCallbackFn mapRangeCb = nullptr,
        uint64_t mapRangeCtx = 0ULL
    ) noexcept {
        m_dllArenaBase   = dllArenaBase;
        m_dllArenaSize   = dllArenaSize;
        m_dllArenaOffset = 0;
        m_mapRangeCb     = mapRangeCb;
        m_mapRangeCtx    = mapRangeCtx;
        m_moduleCount    = 0;
        for (size_t i = 0; i < MAX_MODULES; ++i) {
            m_modules[i] = LoadedPeModule{};
        }
        if (m_dllArenaBase && m_dllArenaSize > 0 && !m_mapRangeCb) {
            std::memset(m_dllArenaBase, 0, m_dllArenaSize);
        }
    }

    [[nodiscard]] size_t getLoadedModuleCount() const noexcept { return m_moduleCount; }
    [[nodiscard]] const LoadedPeModule* getModule(size_t idx) const noexcept {
        return (idx < MAX_MODULES && m_modules[idx].inUse) ? &m_modules[idx] : nullptr;
    }
    [[nodiscard]] size_t getModuleSlotCap() const noexcept { return MAX_MODULES; }

    [[nodiscard]] static uint32_t getForwardedExportsResolved() noexcept { return __atomic_load_n(&s_forwardedExportsResolved, __ATOMIC_RELAXED); }
    [[nodiscard]] static uint32_t getOrdinalImportsResolved() noexcept { return __atomic_load_n(&s_ordinalImportsResolved, __ATOMIC_RELAXED); }
    static void recordApiSetResolve() noexcept { __atomic_fetch_add(&s_apiSetResolvesTotal, 1u, __ATOMIC_RELAXED); }
    [[nodiscard]] static uint32_t getTlsModulesDetected() noexcept { return __atomic_load_n(&s_tlsModulesDetected, __ATOMIC_RELAXED); }
    [[nodiscard]] static uint32_t getDynamicLoadsTotal() noexcept { return __atomic_load_n(&s_dynamicLoadsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] static uint32_t getDynamicUnloadsTotal() noexcept { return __atomic_load_n(&s_dynamicUnloadsTotal, __ATOMIC_RELAXED); }
    [[nodiscard]] static uint32_t getApiSetResolvesTotal() noexcept { return __atomic_load_n(&s_apiSetResolvesTotal, __ATOMIC_RELAXED); }

    LoadedPeModule* findModuleMutable(const char* dllName) noexcept {
        if (!dllName) return nullptr;
        char resolvedHost[64]{};
        const char* lookupName = dllName;
        if (micant::abi::resolveApiSetHostAscii(dllName, resolvedHost, sizeof(resolvedHost))) {
            lookupName = resolvedHost;
        }
        for (size_t i = 0; i < MAX_MODULES; ++i) {
            if (m_modules[i].inUse && equalIgnoreCase(m_modules[i].name, lookupName)) {
                return &m_modules[i];
            }
        }
        return nullptr;
    }

    const LoadedPeModule* findModule(const char* dllName) const noexcept {
        if (!dllName) return nullptr;
        char resolvedHost[64]{};
        const char* lookupName = dllName;
        if (micant::abi::resolveApiSetHostAscii(dllName, resolvedHost, sizeof(resolvedHost))) {
            lookupName = resolvedHost;
        }
        for (size_t i = 0; i < MAX_MODULES; ++i) {
            if (m_modules[i].inUse && equalIgnoreCase(m_modules[i].name, lookupName)) {
                return &m_modules[i];
            }
        }
        return nullptr;
    }

    LoadedPeModule* findModuleByBaseMutable(uint64_t baseVa) noexcept {
        if (baseVa == 0) return nullptr;
        for (size_t i = 0; i < MAX_MODULES; ++i) {
            if (m_modules[i].inUse && m_modules[i].baseVa == baseVa) {
                return &m_modules[i];
            }
        }
        return nullptr;
    }

    bool unloadModuleByBase(uint64_t baseVa, bool forceFinalUnload) noexcept {
        auto* mod = findModuleByBaseMutable(baseVa);
        if (!mod) return false;
        if (mod->loadCount == 0xFFFFu) return true; // Pinned static load-time DLL
        if (mod->loadCount > 1u && !forceFinalUnload) {
            mod->loadCount--;
            return true;
        }
        mod->inUse     = false;
        mod->loadCount = 0u;
        if (m_moduleCount > 0) m_moduleCount--;
        __atomic_fetch_add(&s_dynamicUnloadsTotal, 1u, __ATOMIC_RELAXED);
        return true;
    }

    /**
     * @brief Map raw PE32+ image bytes into target virtual buffer and apply Base Relocations.
     */
    bool mapAndRelocateImage(
        const uint8_t* rawBytes,
        size_t rawSize,
        uint8_t* destBuf,
        size_t destCap,
        const char* modName,
        LoadedPeModule& outMod
    ) noexcept {
        outMod = LoadedPeModule{};
        if (!rawBytes || rawSize < sizeof(DosHeader) || !destBuf) return false;

        const auto* dos = reinterpret_cast<const DosHeader*>(rawBytes);
        if (dos->e_magic != 0x5A4D || dos->e_lfanew < 0) return false;
        size_t ntOff = static_cast<size_t>(dos->e_lfanew);
        if (ntOff + sizeof(NtHeaders64) > rawSize) return false;

        const auto* nt = reinterpret_cast<const NtHeaders64*>(rawBytes + ntOff);
        if (nt->signature != 0x00004550u) return false;
        if (nt->fileHeader.machine != 0x8664u) return false;
        if (nt->optionalHeader.magic != 0x020Bu) return false;

        uint32_t imgSize = nt->optionalHeader.sizeOfImage;
        if (imgSize == 0 || imgSize > destCap) return false;

        std::memset(destBuf, 0, imgSize);

        // 1. Copy PE headers
        uint32_t hdrSize = nt->optionalHeader.sizeOfHeaders;
        if (hdrSize > rawSize) hdrSize = static_cast<uint32_t>(rawSize);
        if (hdrSize > imgSize) hdrSize = imgSize;
        std::memcpy(destBuf, rawBytes, hdrSize);

        // 2. Map every PE section
        size_t secTableOff = ntOff + 4 + sizeof(FileHeader) + nt->fileHeader.sizeOfOptionalHeader;
        uint16_t numSec = nt->fileHeader.numberOfSections;
        if (secTableOff + static_cast<size_t>(numSec) * sizeof(SectionHeader) > rawSize) {
            return false;
        }
        const auto* sections = reinterpret_cast<const SectionHeader*>(rawBytes + secTableOff);
        for (uint16_t s = 0; s < numSec; ++s) {
            const auto& sec = sections[s];
            if (sec.sizeOfRawData == 0) continue;
            if (sec.pointerToRawData >= rawSize || sec.virtualAddress >= imgSize) continue;
            size_t copyLen = sec.sizeOfRawData;
            if (sec.pointerToRawData + copyLen > rawSize) copyLen = rawSize - sec.pointerToRawData;
            if (sec.virtualAddress + copyLen > imgSize) copyLen = imgSize - sec.virtualAddress;
            std::memcpy(destBuf + sec.virtualAddress, rawBytes + sec.pointerToRawData, copyLen);
        }

        uint64_t actualBase = reinterpret_cast<uint64_t>(destBuf);
        int64_t delta = static_cast<int64_t>(actualBase - nt->optionalHeader.imageBase);

        // 3. Apply authentic PE32+ Base Relocations (.reloc)
        uint32_t relocsApplied = 0;
        if (delta != 0 && nt->optionalHeader.numberOfRvaAndSizes > DIR_BASERELOC) {
            const auto& relDir = nt->optionalHeader.dataDirectory[DIR_BASERELOC];
            if (relDir.virtualAddress != 0 && relDir.size != 0 &&
                relDir.virtualAddress + relDir.size <= imgSize) {
                uint32_t pos = relDir.virtualAddress;
                uint32_t end = relDir.virtualAddress + relDir.size;
                while (pos + sizeof(BaseRelocationBlock) <= end) {
                    const auto* blk = reinterpret_cast<const BaseRelocationBlock*>(destBuf + pos);
                    if (blk->sizeOfBlock < sizeof(BaseRelocationBlock) || pos + blk->sizeOfBlock > end) break;
                    uint32_t entryCnt = (blk->sizeOfBlock - sizeof(BaseRelocationBlock)) / sizeof(uint16_t);
                    const auto* entries = reinterpret_cast<const uint16_t*>(destBuf + pos + sizeof(BaseRelocationBlock));
                    for (uint32_t i = 0; i < entryCnt; ++i) {
                        uint16_t type = static_cast<uint16_t>(entries[i] >> 12);
                        uint16_t off  = static_cast<uint16_t>(entries[i] & 0x0FFF);
                        uint32_t targetRva = blk->virtualAddress + off;
                        if (type == REL_DIR64 && targetRva + 8 <= imgSize) {
                            uint64_t v = 0;
                            std::memcpy(&v, destBuf + targetRva, sizeof(uint64_t));
                            v = static_cast<uint64_t>(static_cast<int64_t>(v) + delta);
                            std::memcpy(destBuf + targetRva, &v, sizeof(uint64_t));
                            relocsApplied++;
                        } else if (type == REL_HIGHLOW && targetRva + 4 <= imgSize) {
                            uint32_t v = 0;
                            std::memcpy(&v, destBuf + targetRva, sizeof(uint32_t));
                            v = static_cast<uint32_t>(static_cast<int64_t>(v) + delta);
                            std::memcpy(destBuf + targetRva, &v, sizeof(uint32_t));
                            relocsApplied++;
                        }
                    }
                    pos += blk->sizeOfBlock;
                }
            }
        }

        outMod.inUse = true;
        copyName(outMod.name, modName, sizeof(outMod.name));
        outMod.mappedBase = destBuf;
        outMod.baseVa = actualBase;
        outMod.sizeOfImage = imgSize;
        outMod.entryPointVa = nt->optionalHeader.addressOfEntryPoint
            ? (actualBase + nt->optionalHeader.addressOfEntryPoint)
            : 0;
        if (nt->optionalHeader.numberOfRvaAndSizes > DIR_EXPORT) {
            outMod.exportDirRva  = nt->optionalHeader.dataDirectory[DIR_EXPORT].virtualAddress;
            outMod.exportDirSize = nt->optionalHeader.dataDirectory[DIR_EXPORT].size;
        }
        if (nt->optionalHeader.numberOfRvaAndSizes > DIR_EXCEPTION) {
            outMod.exceptionDirRva  = nt->optionalHeader.dataDirectory[DIR_EXCEPTION].virtualAddress;
            outMod.exceptionDirSize = nt->optionalHeader.dataDirectory[DIR_EXCEPTION].size;
        }
        if (nt->optionalHeader.numberOfRvaAndSizes > DIR_TLS) {
            const auto& tlsDir = nt->optionalHeader.dataDirectory[DIR_TLS];
            if (tlsDir.virtualAddress != 0 &&
                tlsDir.virtualAddress + sizeof(ImageTlsDirectory64) <= imgSize) {
                outMod.tlsDirRva = tlsDir.virtualAddress;
                const auto* tls = reinterpret_cast<const ImageTlsDirectory64*>(destBuf + tlsDir.virtualAddress);
                if (tls->startAddressOfRawData >= actualBase &&
                    tls->endAddressOfRawData >= tls->startAddressOfRawData &&
                    tls->endAddressOfRawData <= actualBase + imgSize) {
                    outMod.tlsStartVa  = tls->startAddressOfRawData;
                    outMod.tlsEndVa    = tls->endAddressOfRawData;
                    outMod.tlsZeroFill = tls->sizeOfZeroFill;
                }
                if (tls->addressOfIndex >= actualBase &&
                    tls->addressOfIndex + sizeof(uint32_t) <= actualBase + imgSize) {
                    outMod.tlsIndexVa = tls->addressOfIndex;
                    *reinterpret_cast<uint32_t*>(tls->addressOfIndex) = 0u;
                }
                if (tls->addressOfCallBacks >= actualBase &&
                    tls->addressOfCallBacks + sizeof(uint64_t) <= actualBase + imgSize) {
                    outMod.tlsCallbacksVa = tls->addressOfCallBacks;
                    __atomic_fetch_add(&s_tlsModulesDetected, 1u, __ATOMIC_RELAXED);
                }
            }
        }
        outMod.relocsApplied = relocsApplied;
        return true;
    }

    /**
     * @brief Check if an export RVA falls inside the module's Export Directory (PE32+ Forwarder string).
     */
    static bool isForwardedRva(const LoadedPeModule& mod, uint32_t fnRva) noexcept {
        return (mod.exportDirRva != 0 && mod.exportDirSize != 0 &&
                fnRva >= mod.exportDirRva && fnRva < mod.exportDirRva + mod.exportDirSize);
    }

    /**
     * @brief Resolve a PE32+ Forwarder string ("TARGETDLL.FuncName" or "TARGETDLL.#Ordinal")
     *        loading TARGETDLL.dll dynamically off NTFS 3.1 with an 8-hop cycle guard!
     */
    uint64_t resolveForwarderString(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* fwdStr,
        uint32_t hopDepth
    ) noexcept {
        if (!fwdStr || hopDepth >= MAX_FORWARDER_HOPS) return 0;
        const char* dot = nullptr;
        for (const char* p = fwdStr; *p; ++p) {
            if (*p == '.') { dot = p; break; }
        }
        if (!dot || dot == fwdStr || dot[1] == '\0') return 0;

        char targetDll[64]{};
        size_t dllLen = static_cast<size_t>(dot - fwdStr);
        if (dllLen + 5 >= sizeof(targetDll)) return 0;
        for (size_t i = 0; i < dllLen; ++i) targetDll[i] = fwdStr[i];
        // Append ".dll" if not already present
        bool hasDllExt = (dllLen >= 4 &&
                          toLowerAscii(targetDll[dllLen - 4]) == '.' &&
                          toLowerAscii(targetDll[dllLen - 3]) == 'd' &&
                          toLowerAscii(targetDll[dllLen - 2]) == 'l' &&
                          toLowerAscii(targetDll[dllLen - 1]) == 'l');
        if (!hasDllExt) {
            targetDll[dllLen++] = '.';
            targetDll[dllLen++] = 'd';
            targetDll[dllLen++] = 'l';
            targetDll[dllLen++] = 'l';
        }
        targetDll[dllLen] = '\0';

        const LoadedPeModule* targetMod = loadSystemDllFromNtfs(ntfs, targetDll, false);
        if (!targetMod) return 0;

        const char* targetSym = dot + 1;
        uint64_t resolved = 0;
        if (targetSym[0] == '#') {
            uint32_t ord = 0;
            for (const char* q = targetSym + 1; *q >= '0' && *q <= '9'; ++q) {
                ord = ord * 10u + static_cast<uint32_t>(*q - '0');
            }
            resolved = resolveExportByOrdinalRecursive(ntfs, *targetMod, static_cast<uint16_t>(ord), hopDepth + 1u);
        } else {
            resolved = resolveExportByNameRecursive(ntfs, *targetMod, targetSym, hopDepth + 1u);
        }
        if (resolved != 0) {
            __atomic_fetch_add(&s_forwardedExportsResolved, 1u, __ATOMIC_RELAXED);
        }
        return resolved;
    }

    uint64_t resolveExportByOrdinalRecursive(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const LoadedPeModule& mod,
        uint16_t ordinal,
        uint32_t hopDepth
    ) noexcept {
        if (!mod.inUse || !mod.mappedBase || hopDepth >= MAX_FORWARDER_HOPS) return 0;
        if (mod.exportDirRva == 0 || mod.exportDirRva + sizeof(ExportDirectory) > mod.sizeOfImage) return 0;
        const auto* exp = reinterpret_cast<const ExportDirectory*>(mod.mappedBase + mod.exportDirRva);
        if (exp->addressOfFunctions == 0 || exp->addressOfFunctions + exp->numberOfFunctions * 4 > mod.sizeOfImage) return 0;
        if (ordinal < exp->base) return 0;
        uint32_t idx = static_cast<uint32_t>(ordinal) - exp->base;
        if (idx >= exp->numberOfFunctions) return 0;
        const auto* funcs = reinterpret_cast<const uint32_t*>(mod.mappedBase + exp->addressOfFunctions);
        uint32_t fnRva = funcs[idx];
        if (fnRva == 0 || fnRva >= mod.sizeOfImage) return 0;
        if (isForwardedRva(mod, fnRva)) {
            return resolveForwarderString(ntfs, reinterpret_cast<const char*>(mod.mappedBase + fnRva), hopDepth + 1u);
        }
        return mod.baseVa + fnRva;
    }

    uint64_t resolveExportByNameRecursive(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const LoadedPeModule& mod,
        const char* funcName,
        uint32_t hopDepth
    ) noexcept {
        if (!mod.inUse || !mod.mappedBase || !funcName || hopDepth >= MAX_FORWARDER_HOPS) return 0;
        if (mod.exportDirRva == 0 || mod.exportDirRva + sizeof(ExportDirectory) > mod.sizeOfImage) return 0;
        const auto* exp = reinterpret_cast<const ExportDirectory*>(mod.mappedBase + mod.exportDirRva);
        if (exp->numberOfNames == 0 || exp->addressOfNames == 0 ||
            exp->addressOfNameOrdinals == 0 || exp->addressOfFunctions == 0) return 0;
        if (exp->addressOfNames + exp->numberOfNames * 4 > mod.sizeOfImage) return 0;
        if (exp->addressOfNameOrdinals + exp->numberOfNames * 2 > mod.sizeOfImage) return 0;
        if (exp->addressOfFunctions + exp->numberOfFunctions * 4 > mod.sizeOfImage) return 0;

        const auto* names = reinterpret_cast<const uint32_t*>(mod.mappedBase + exp->addressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(mod.mappedBase + exp->addressOfNameOrdinals);
        const auto* funcs = reinterpret_cast<const uint32_t*>(mod.mappedBase + exp->addressOfFunctions);

        for (uint32_t i = 0; i < exp->numberOfNames; ++i) {
            uint32_t nameRva = names[i];
            if (nameRva >= mod.sizeOfImage) continue;
            const char* candidate = reinterpret_cast<const char*>(mod.mappedBase + nameRva);
            if (equalExact(candidate, funcName)) {
                uint16_t ordIdx = ords[i];
                if (ordIdx >= exp->numberOfFunctions) return 0;
                uint32_t fnRva = funcs[ordIdx];
                if (fnRva == 0 || fnRva >= mod.sizeOfImage) return 0;
                if (isForwardedRva(mod, fnRva)) {
                    return resolveForwarderString(ntfs, reinterpret_cast<const char*>(mod.mappedBase + fnRva), hopDepth + 1u);
                }
                return mod.baseVa + fnRva;
            }
        }
        return 0;
    }

    /**
     * @brief Walk a mapped PE32+ DLL's authentic Export Directory Table (EAT) by function name (non-forwarding static helper).
     */
    static uint64_t resolveExportByName(const LoadedPeModule& mod, const char* funcName) noexcept {
        if (!mod.inUse || !mod.mappedBase || !funcName) return 0;
        if (mod.exportDirRva == 0 || mod.exportDirRva + sizeof(ExportDirectory) > mod.sizeOfImage) {
            return 0;
        }

        const auto* exp = reinterpret_cast<const ExportDirectory*>(mod.mappedBase + mod.exportDirRva);
        if (exp->numberOfNames == 0 || exp->addressOfNames == 0 ||
            exp->addressOfNameOrdinals == 0 || exp->addressOfFunctions == 0) {
            return 0;
        }
        if (exp->addressOfNames + exp->numberOfNames * 4 > mod.sizeOfImage) return 0;
        if (exp->addressOfNameOrdinals + exp->numberOfNames * 2 > mod.sizeOfImage) return 0;
        if (exp->addressOfFunctions + exp->numberOfFunctions * 4 > mod.sizeOfImage) return 0;

        const auto* names = reinterpret_cast<const uint32_t*>(mod.mappedBase + exp->addressOfNames);
        const auto* ords  = reinterpret_cast<const uint16_t*>(mod.mappedBase + exp->addressOfNameOrdinals);
        const auto* funcs = reinterpret_cast<const uint32_t*>(mod.mappedBase + exp->addressOfFunctions);

        for (uint32_t i = 0; i < exp->numberOfNames; ++i) {
            uint32_t nameRva = names[i];
            if (nameRva >= mod.sizeOfImage) continue;
            const char* candidate = reinterpret_cast<const char*>(mod.mappedBase + nameRva);
            if (equalExact(candidate, funcName)) {
                uint16_t ordIdx = ords[i];
                if (ordIdx >= exp->numberOfFunctions) return 0;
                uint32_t fnRva = funcs[ordIdx];
                if (fnRva == 0 || fnRva >= mod.sizeOfImage) return 0;
                return mod.baseVa + fnRva;
            }
        }
        return 0;
    }

    static void clearLastUnresolved() noexcept {
        s_lastUnresolvedDll[0] = '\0';
        s_lastUnresolvedSym[0] = '\0';
    }
    static const char* getLastUnresolvedDll() noexcept { return s_lastUnresolvedDll; }
    static const char* getLastUnresolvedSym() noexcept { return s_lastUnresolvedSym; }

    void setExeDirFromPath(const char* exePath) noexcept {
        m_exeDirPath[0] = '\0';
        if (!exePath || !exePath[0]) return;
        const char* p = exePath;
        if (((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':') p += 2;
        const char* lastSlash = nullptr;
        for (const char* q = p; *q; ++q) {
            if (*q == '\\' || *q == '/') lastSlash = q;
        }
        if (!lastSlash) {
            m_exeDirPath[0] = '\\';
            m_exeDirPath[1] = '\0';
            return;
        }
        size_t len = static_cast<size_t>(lastSlash - p) + 1u;
        size_t out = 0u;
        if (p[0] != '\\' && p[0] != '/' && out + 1u < sizeof(m_exeDirPath)) {
            m_exeDirPath[out++] = '\\';
        }
        for (size_t i = 0u; i < len && out + 1u < sizeof(m_exeDirPath); ++i) {
            m_exeDirPath[out++] = (p[i] == '/') ? '\\' : p[i];
        }
        m_exeDirPath[out] = '\0';
    }

    /**
     * @brief Dynamically load a System32 (or side-by-side EXE directory) DLL directly off the live
     *        mounted NTFS 3.1 partition via AHCI/NVMe DMA (supports multi-MB retail DLLs up to 8 MiB!).
     */
    const LoadedPeModule* loadSystemDllFromNtfs(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        const char* dllName,
        bool isDynamicLoad = false
    ) noexcept {
        if (!dllName || !ntfs.isMounted()) return nullptr;
        // Authentic Windows 10/11 API-Set Schema v6 contract resolution (api-ms-win-* -> host DLL)!
        char apiSetHost[64]{};
        if (micant::abi::resolveApiSetHostAscii(dllName, apiSetHost, sizeof(apiSetHost))) {
            __atomic_fetch_add(&s_apiSetResolvesTotal, 1u, __ATOMIC_RELAXED);
            dllName = apiSetHost;
        }
        if (auto* existing = findModuleMutable(dllName)) {
            if (isDynamicLoad && existing->loadCount != 0xFFFFu) {
                existing->loadCount++;
                __atomic_fetch_add(&s_dynamicLoadsTotal, 1u, __ATOMIC_RELAXED);
            }
            return existing;
        }

        // Find free module slot (supports slot reuse after FreeLibrary / NtUnloadDll!)
        size_t slot = MAX_MODULES;
        for (size_t i = 0; i < MAX_MODULES; ++i) {
            if (!m_modules[i].inUse) { slot = i; break; }
        }
        if (slot >= MAX_MODULES) return nullptr;

        // Authentic Win32 DLL search order: 1) EXE directory (side-by-side e.g. 7z.dll), 2) \Windows\System32\, 3) root
        auto buildPath = [](char* dst, size_t cap, const char* prefix, const char* leaf) noexcept {
            size_t pos = 0u;
            while (prefix[pos] && pos + 1u < cap) { dst[pos] = prefix[pos]; ++pos; }
            for (size_t i = 0u; leaf[i] && pos + 1u < cap; ++i) dst[pos++] = leaf[i];
            dst[pos] = '\0';
        };

        ntfs_baremetal::NtfsDirEntry dirEnt{};
        bool found = false;
        char fullPath[128]{};
        if (m_exeDirPath[0] != '\0' && !equalIgnoreCase(m_exeDirPath, "\\Windows\\System32\\")) {
            buildPath(fullPath, sizeof(fullPath), m_exeDirPath, dllName);
            found = ntfs.findPath(fullPath, dirEnt) && !dirEnt.isDirectory;
        }
        if (!found) {
            buildPath(fullPath, sizeof(fullPath), "\\Windows\\System32\\", dllName);
            found = ntfs.findPath(fullPath, dirEnt) && !dirEnt.isDirectory;
        }
        if (!found) {
            buildPath(fullPath, sizeof(fullPath), "\\", dllName);
            found = ntfs.findPath(fullPath, dirEnt) && !dirEnt.isDirectory;
        }
        if (!found || dirEnt.fileSize < sizeof(DosHeader) || dirEnt.fileSize > 32u * 1024u * 1024u) {
            return nullptr;
        }

        const uint8_t* rawBuf = s_dllRawReadBuf;
        size_t bytesRead = 0u;
        uint64_t stagePhys = 0ULL;
        size_t stagePages = 0u;
        size_t fileBytes = static_cast<size_t>(dirEnt.fileSize);

        if (fileBytes <= sizeof(s_dllRawReadBuf)) {
            if (!ntfs.readFileRange(dirEnt.mftRecordNumber, 0ULL, s_dllRawReadBuf, sizeof(s_dllRawReadBuf), bytesRead) ||
                bytesRead < sizeof(DosHeader)) {
                return nullptr;
            }
        } else {
            // Multi-MB retail DLL (e.g. 7z.dll 1.90 MiB): temporary contiguous PFNs reclaimed immediately!
            stagePages = (fileBytes + 4095u) / 4096u;
            stagePhys = mm_baremetal::BareMetalPfnAllocator::get().allocateContiguousPages(stagePages);
            if (stagePhys == 0ULL) return nullptr;
            auto* stagePtr = reinterpret_cast<uint8_t*>(stagePhys);
            while (bytesRead < fileBytes) {
                size_t chunk = fileBytes - bytesRead;
                if (chunk > 262144u) chunk = 262144u;
                size_t got = 0u;
                if (!ntfs.readFileRange(dirEnt.mftRecordNumber, bytesRead, stagePtr + bytesRead, chunk, got) || got == 0u) {
                    mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
                    return nullptr;
                }
                bytesRead += got;
            }
            rawBuf = stagePtr;
        }

        // Peek SizeOfImage to allocate exact page-aligned space in Ring 3 DLL arena
        const auto* dos = reinterpret_cast<const DosHeader*>(rawBuf);
        if (dos->e_magic != 0x5A4D || dos->e_lfanew < 0) {
            if (stagePhys) mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
            return nullptr;
        }
        size_t ntOff = static_cast<size_t>(dos->e_lfanew);
        if (ntOff + sizeof(NtHeaders64) > bytesRead) {
            if (stagePhys) mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
            return nullptr;
        }
        const auto* nt = reinterpret_cast<const NtHeaders64*>(rawBuf + ntOff);
        if (nt->signature != 0x00004550u || nt->optionalHeader.magic != 0x020Bu) {
            if (stagePhys) mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
            return nullptr;
        }

        uint32_t imgSize = nt->optionalHeader.sizeOfImage;
        uint8_t* destMem = allocDllRegion(imgSize);
        if (!destMem) {
            if (stagePhys) mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
            return nullptr;
        }

        bool mappedOk = mapAndRelocateImage(rawBuf, bytesRead, destMem, imgSize, dllName, m_modules[slot]);
        if (stagePhys) {
            mm_baremetal::BareMetalPfnAllocator::get().freeContiguousPages(stagePhys, stagePages);
        }
        if (!mappedOk) {
            return nullptr;
        }
        m_modules[slot].loadCount = isDynamicLoad ? 1u : 0xFFFFu;
        m_moduleCount++;
        if (isDynamicLoad) {
            __atomic_fetch_add(&s_dynamicLoadsTotal, 1u, __ATOMIC_RELAXED);
        }

        // Recursively bind any imports this DLL requires from other System32 / side-by-side DLLs
        bindImportsFromNtfs(ntfs, m_modules[slot]);
        return &m_modules[slot];
    }

    /**
     * @brief Walk a mapped module's real PE32+ Import Table and patch every IAT slot
     *        (supporting Import-By-Name, Import-By-Ordinal, AND Forwarded Exports!)
     */
    bool bindImportsFromNtfs(
        ntfs_baremetal::BareMetalNtfsVolume& ntfs,
        LoadedPeModule& mod
    ) noexcept {
        if (!mod.inUse || !mod.mappedBase) return false;

        const auto* dos = reinterpret_cast<const DosHeader*>(mod.mappedBase);
        const auto* nt  = reinterpret_cast<const NtHeaders64*>(mod.mappedBase + dos->e_lfanew);
        if (nt->optionalHeader.numberOfRvaAndSizes <= DIR_IMPORT) return true;

        const auto& impDir = nt->optionalHeader.dataDirectory[DIR_IMPORT];
        if (impDir.virtualAddress == 0 || impDir.size == 0) return true;
        if (impDir.virtualAddress + sizeof(ImportDescriptor) > mod.sizeOfImage) return false;

        const auto* desc = reinterpret_cast<const ImportDescriptor*>(mod.mappedBase + impDir.virtualAddress);
        while (desc->name != 0 && desc->firstThunk != 0 &&
               desc->name < mod.sizeOfImage && desc->firstThunk < mod.sizeOfImage) {
            const char* dllName = reinterpret_cast<const char*>(mod.mappedBase + desc->name);
            const LoadedPeModule* depMod = loadSystemDllFromNtfs(ntfs, dllName, false);

            uint32_t thunkRva = desc->originalFirstThunk ? desc->originalFirstThunk : desc->firstThunk;
            if (thunkRva >= mod.sizeOfImage) { ++desc; continue; }

            const auto* intArr = reinterpret_cast<const uint64_t*>(mod.mappedBase + thunkRva);
            auto*       iatArr = reinterpret_cast<uint64_t*>(mod.mappedBase + desc->firstThunk);

            for (size_t idx = 0; ; ++idx) {
                if (thunkRva + (idx + 1) * sizeof(uint64_t) > mod.sizeOfImage) break;
                if (desc->firstThunk + (idx + 1) * sizeof(uint64_t) > mod.sizeOfImage) break;
                uint64_t entry = intArr[idx];
                if (entry == 0) break;

                uint64_t resolvedVa = 0;
                if ((entry & (1ULL << 63)) != 0) {
                    // Authentic PE32+ Import-By-Ordinal (IMAGE_ORDINAL_FLAG64)!
                    uint16_t ord = static_cast<uint16_t>(entry & 0xFFFFu);
                    resolvedVa = depMod ? resolveExportByOrdinalRecursive(ntfs, *depMod, ord, 0u) : 0;
                    if (resolvedVa != 0) {
                        __atomic_fetch_add(&s_ordinalImportsResolved, 1u, __ATOMIC_RELAXED);
                    }
                } else {
                    uint32_t ibnRva = static_cast<uint32_t>(entry & 0xFFFFFFFFu);
                    if (ibnRva + 2 < mod.sizeOfImage) {
                        const auto* ibn = reinterpret_cast<const ImportByName*>(mod.mappedBase + ibnRva);
                        resolvedVa = depMod ? resolveExportByNameRecursive(ntfs, *depMod, ibn->name, 0u) : 0;
                    }
                }

                if (resolvedVa != 0) {
                    iatArr[idx] = resolvedVa;
                    mod.importsBound++;
                } else {
                    mod.importsUnresolved++;
                    if (s_lastUnresolvedSym[0] == '\0') {
                        copyName(s_lastUnresolvedDll, dllName, sizeof(s_lastUnresolvedDll));
                        if ((entry & (1ULL << 63)) != 0) {
                            uint16_t ord = static_cast<uint16_t>(entry & 0xFFFFu);
                            s_lastUnresolvedSym[0] = '#';
                            char digs[8]{};
                            int d = 0;
                            uint32_t v = ord;
                            do { digs[d++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && d < 7);
                            for (int k = 0; k < d; ++k) s_lastUnresolvedSym[1 + k] = digs[d - 1 - k];
                            s_lastUnresolvedSym[1 + d] = '\0';
                        } else {
                            uint32_t ibnRva = static_cast<uint32_t>(entry & 0xFFFFFFFFu);
                            if (ibnRva + 2 < mod.sizeOfImage) {
                                const auto* ibn = reinterpret_cast<const ImportByName*>(mod.mappedBase + ibnRva);
                                copyName(s_lastUnresolvedSym, ibn->name, sizeof(s_lastUnresolvedSym));
                            } else {
                                copyName(s_lastUnresolvedSym, "<bad-rva>", sizeof(s_lastUnresolvedSym));
                            }
                        }
                    }
                }
            }
            ++desc;
        }
        return mod.importsUnresolved == 0;
    }
};

} // namespace micant::km::pe_baremetal
