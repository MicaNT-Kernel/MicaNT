// ============================================================================
// MicaNT: Freestanding Bare-Metal NT Section Object Manager (Shared Memory
//         & Memory-Mapped Files Across Isolated Per-Process CR3 Address Spaces)
// (include/micant/km/executive/section_baremetal.hpp)
//
// Description:
//   Clean-room ISO C++23 Ring-0 implementation of Dave Cutler's NT Section
//   Object subsystem:
//     - NtCreateSection (0x4A): Named/anonymous pagefile-backed shared memory
//       OR file-backed sections over NVMe NTFS 3.1 (C:\) / AHCI Ext4 (E:\)
//     - NtOpenSection (0x3A): Case-insensitive Object Manager lookup across
//       isolated Ring-3 processes
//     - NtMapViewOfSection (0x28): Maps shared physical 4 KiB PFNs into each
//       caller's private PML4[1] with PTE_SHARED_SECTION + W^X/RO enforcement
//     - NtUnmapViewOfSection (0x2A) & NtClose (0x0F): Reference-counted PFN
//       reclamation (0 double-frees, 0 leaked pages on normal or crash exit)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/mm.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::section_baremetal {

class BareMetalSectionManager {
public:
    static constexpr size_t MAX_SECTIONS        = 64;
    static constexpr size_t MAX_SECTION_PAGES   = 64; // Up to 256 KiB per section
    static constexpr size_t MAX_SECTION_HANDLES = 128;
    static constexpr size_t MAX_SECTION_VIEWS   = 128;

    static constexpr uint32_t STATUS_SUCCESS                 = 0x00000000u;
    static constexpr uint32_t STATUS_OBJECT_NAME_EXISTS      = 0x40000000u; // NT_SUCCESS informational!
    static constexpr uint32_t STATUS_UNSUCCESSFUL            = 0xC0000001u;
    static constexpr uint32_t STATUS_INVALID_HANDLE          = 0xC0000008u;
    static constexpr uint32_t STATUS_INVALID_PARAMETER       = 0xC000000Du;
    static constexpr uint32_t STATUS_NO_MEMORY               = 0xC0000017u;
    static constexpr uint32_t STATUS_ACCESS_DENIED           = 0xC0000022u;
    static constexpr uint32_t STATUS_OBJECT_NAME_NOT_FOUND   = 0xC0000034u;
    static constexpr uint32_t STATUS_INSUFFICIENT_RESOURCES  = 0xC000009Au;

private:
    struct SectionObject {
        bool     inUse{false};
        bool     isFileBacked{false};
        bool     ccBacked{false};
        uint32_t ccMapIdx{0xFFFFFFFFu};
        char     name[64]{};
        uint32_t maxProtect{0};
        uint32_t pageCount{0};
        uint64_t logicalSize{0};
        uint64_t pagePhys[MAX_SECTION_PAGES]{};
        uint32_t handleRefCount{0};
        uint32_t viewRefCount{0};
    };

    struct SectionHandleEntry {
        bool     inUse{false};
        uint32_t sectionIdx{0};
        uint32_t ownerPid{0};
        uint32_t grantedAccess{0};
    };

    struct SectionViewEntry {
        bool     inUse{false};
        uint32_t sectionIdx{0};
        uint32_t ownerPid{0};
        uint64_t ownerCr3{0};
        uint64_t baseVa{0};
        uint32_t startPage{0};
        uint32_t mappedPages{0};
        uint32_t protect{0};
    };

    using CcReleaseSectionSinkFn = void (*)(uint32_t ccMapIdx, bool flushIfDirty) noexcept;
    using CcMarkDirtyMaskSinkFn  = void (*)(uint32_t ccMapIdx, uint32_t startPage, uint32_t pageCount, bool flushNow) noexcept;

    SectionObject          m_sections[MAX_SECTIONS]{};
    SectionHandleEntry     m_handles[MAX_SECTION_HANDLES]{};
    SectionViewEntry       m_views[MAX_SECTION_VIEWS]{};
    uint64_t               m_totalCreated{0};
    uint64_t               m_totalMappedViews{0};
    uint64_t               m_totalPagesAllocated{0};
    uint64_t               m_totalPagesReclaimed{0};
    CcReleaseSectionSinkFn m_ccReleaseSink{nullptr};
    CcMarkDirtyMaskSinkFn  m_ccMarkDirtySink{nullptr};
    volatile uint32_t      m_lock{0};

    uint64_t lockIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    static bool equalIgnoreCase(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (toLowerAscii(*a++) != toLowerAscii(*b++)) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static void copyName(char* dst, const char* src, size_t cap) noexcept {
        size_t i = 0;
        if (src) {
            while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    static bool isWriteProtect(uint32_t prot) noexcept {
        uint32_t b = prot & 0xFFu;
        return (b == mm_baremetal::PAGE_READWRITE || b == mm_baremetal::PAGE_EXECUTE_READWRITE);
    }

    static bool isCopyOnWriteProtect(uint32_t prot) noexcept {
        uint32_t b = prot & 0xFFu;
        return (b == mm_baremetal::PAGE_WRITECOPY || b == mm_baremetal::PAGE_EXECUTE_WRITECOPY);
    }

    static bool isExecProtect(uint32_t prot) noexcept {
        uint32_t b = prot & 0xFFu;
        return (b == mm_baremetal::PAGE_EXECUTE || b == mm_baremetal::PAGE_EXECUTE_READ ||
                b == mm_baremetal::PAGE_EXECUTE_READWRITE || b == mm_baremetal::PAGE_EXECUTE_WRITECOPY);
    }

    static bool isValidSectionProtect(uint32_t prot) noexcept {
        uint32_t b = prot & 0xFFu;
        return (b == mm_baremetal::PAGE_READONLY || b == mm_baremetal::PAGE_READWRITE ||
                b == mm_baremetal::PAGE_WRITECOPY || b == mm_baremetal::PAGE_EXECUTE_READ ||
                b == mm_baremetal::PAGE_EXECUTE_READWRITE || b == mm_baremetal::PAGE_EXECUTE_WRITECOPY);
    }

    int findSectionByNameLocked(const char* name) const noexcept {
        if (!name || name[0] == '\0') return -1;
        for (size_t i = 0; i < MAX_SECTIONS; ++i) {
            if (m_sections[i].inUse && m_sections[i].name[0] != '\0' &&
                equalIgnoreCase(m_sections[i].name, name)) {
                return static_cast<int>(i);
            }
        }
        return -1;
    }

    uint64_t allocHandleLocked(uint32_t sectionIdx, uint32_t ownerPid, uint32_t access) noexcept {
        for (size_t i = 0; i < MAX_SECTION_HANDLES; ++i) {
            if (!m_handles[i].inUse) {
                m_handles[i].inUse         = true;
                m_handles[i].sectionIdx    = sectionIdx;
                m_handles[i].ownerPid      = ownerPid;
                m_handles[i].grantedAccess = access;
                m_sections[sectionIdx].handleRefCount++;
                return micant::abi::MICA_SECTION_HANDLE_TAG | static_cast<uint64_t>(i + 1);
            }
        }
        return 0;
    }

    int resolveHandleIdxLocked(uint64_t handle) const noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_SECTION_HANDLE_TAG) return -1;
        uint64_t idx1 = handle & 0x00FFFFFFULL;
        if (idx1 == 0 || idx1 > MAX_SECTION_HANDLES) return -1;
        size_t idx = static_cast<size_t>(idx1 - 1);
        return m_handles[idx].inUse ? static_cast<int>(idx) : -1;
    }

    void tryReclaimSectionLocked(uint32_t sectionIdx, uint32_t& outDeferredCcMapIdx) noexcept {
        outDeferredCcMapIdx = 0xFFFFFFFFu;
        if (sectionIdx >= MAX_SECTIONS) return;
        auto& sec = m_sections[sectionIdx];
        if (!sec.inUse || sec.handleRefCount != 0 || sec.viewRefCount != 0) return;

        if (sec.ccBacked) {
            outDeferredCcMapIdx = sec.ccMapIdx;
            m_totalPagesReclaimed += sec.pageCount;
        } else {
            auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
            for (uint32_t p = 0; p < sec.pageCount && p < MAX_SECTION_PAGES; ++p) {
                if (sec.pagePhys[p] != 0) {
                    pfn.freePage(sec.pagePhys[p]);
                    sec.pagePhys[p] = 0;
                    m_totalPagesReclaimed++;
                }
            }
        }
        sec = SectionObject{};
    }

public:
    static BareMetalSectionManager& get() noexcept {
        static BareMetalSectionManager instance;
        return instance;
    }

    void setCcSinks(CcReleaseSectionSinkFn releaseSink, CcMarkDirtyMaskSinkFn markDirtySink) noexcept {
        m_ccReleaseSink   = releaseSink;
        m_ccMarkDirtySink = markDirtySink;
    }

    void initialize() noexcept {
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_SECTIONS; ++i) m_sections[i] = SectionObject{};
        for (size_t i = 0; i < MAX_SECTION_HANDLES; ++i) m_handles[i] = SectionHandleEntry{};
        for (size_t i = 0; i < MAX_SECTION_VIEWS; ++i) m_views[i] = SectionViewEntry{};
        m_totalCreated = 0;
        m_totalMappedViews = 0;
        m_totalPagesAllocated = 0;
        m_totalPagesReclaimed = 0;
        unlockIrqRestore(flags);
    }

    [[nodiscard]] uint64_t getTotalCreated() const noexcept { return m_totalCreated; }
    [[nodiscard]] uint64_t getTotalMappedViews() const noexcept { return m_totalMappedViews; }
    [[nodiscard]] uint64_t getTotalPagesAllocated() const noexcept { return m_totalPagesAllocated; }
    [[nodiscard]] uint64_t getTotalPagesReclaimed() const noexcept { return m_totalPagesReclaimed; }

    /**
     * @brief Create (or open existing named) NT Section Object backed by physical PFNs.
     */
    uint32_t createSection(
        const char* name,
        uint64_t maxSize,
        uint32_t pageProtect,
        uint32_t ownerPid,
        bool isFileBacked,
        const uint8_t* fileData,
        size_t fileLen,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        if (!isValidSectionProtect(pageProtect)) return STATUS_INVALID_PARAMETER;

        uint64_t effectiveSize = maxSize;
        if (effectiveSize == 0 && isFileBacked) {
            effectiveSize = fileLen;
        }
        if (effectiveSize == 0) return STATUS_INVALID_PARAMETER;
        uint64_t pages64 = (effectiveSize + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB;
        if (pages64 == 0 || pages64 > MAX_SECTION_PAGES) return STATUS_NO_MEMORY;
        uint32_t pageCount = static_cast<uint32_t>(pages64);

        uint64_t flags = lockIrqSave();

        // Real Windows NT CreateFileMappingW semantics: opening an existing named section returns STATUS_OBJECT_NAME_EXISTS
        if (name && name[0] != '\0') {
            int existing = findSectionByNameLocked(name);
            if (existing >= 0) {
                uint64_t h = allocHandleLocked(static_cast<uint32_t>(existing), ownerPid, pageProtect);
                unlockIrqRestore(flags);
                if (h == 0) return STATUS_INSUFFICIENT_RESOURCES;
                outHandle = h;
                return STATUS_OBJECT_NAME_EXISTS;
            }
        }

        size_t freeSec = MAX_SECTIONS;
        for (size_t i = 0; i < MAX_SECTIONS; ++i) {
            if (!m_sections[i].inUse) { freeSec = i; break; }
        }
        if (freeSec >= MAX_SECTIONS) {
            unlockIrqRestore(flags);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
        auto& sec = m_sections[freeSec];
        sec = SectionObject{};
        for (uint32_t p = 0; p < pageCount; ++p) {
            uint64_t phys = pfn.allocatePage();
            if (phys == 0) {
                for (uint32_t r = 0; r < p; ++r) {
                    pfn.freePage(sec.pagePhys[r]);
                    sec.pagePhys[r] = 0;
                }
                unlockIrqRestore(flags);
                return STATUS_NO_MEMORY;
            }
            sec.pagePhys[p] = phys;
        }

        // Hydrate file-backed section PFNs from backing NTFS / Ext4 file bytes (tail remains zero-filled)
        if (isFileBacked && fileData && fileLen > 0) {
            size_t rem = fileLen;
            size_t maxCopy = static_cast<size_t>(pageCount) * mm_baremetal::PAGE_SIZE_4KB;
            if (rem > maxCopy) rem = maxCopy;
            size_t off = 0;
            for (uint32_t p = 0; p < pageCount && off < rem; ++p) {
                size_t chunk = ((rem - off) > mm_baremetal::PAGE_SIZE_4KB)
                    ? mm_baremetal::PAGE_SIZE_4KB : (rem - off);
                std::memcpy(reinterpret_cast<void*>(sec.pagePhys[p]), fileData + off, chunk);
                off += chunk;
            }
        }

        sec.inUse          = true;
        sec.isFileBacked   = isFileBacked;
        copyName(sec.name, name, sizeof(sec.name));
        sec.maxProtect     = pageProtect & 0xFFu;
        sec.pageCount      = pageCount;
        sec.logicalSize    = effectiveSize;
        sec.handleRefCount = 0;
        sec.viewRefCount   = 0;

        uint64_t h = allocHandleLocked(static_cast<uint32_t>(freeSec), ownerPid, sec.maxProtect);
        if (h == 0) {
            for (uint32_t p = 0; p < pageCount; ++p) {
                pfn.freePage(sec.pagePhys[p]);
                sec.pagePhys[p] = 0;
            }
            sec = SectionObject{};
            unlockIrqRestore(flags);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        m_totalCreated++;
        m_totalPagesAllocated += pageCount;
        outHandle = h;
        unlockIrqRestore(flags);
        return STATUS_SUCCESS;
    }

    /**
     * @brief Create a Cc-coherent file-backed NT Section Object sharing the exact
     *        physical VACB PFNs owned by BareMetalCacheManager (single-page coherency!).
     */
    uint32_t createCcBackedSection(
        const char* name,
        uint32_t ccMapIdx,
        const uint64_t* ccPagePhys,
        uint32_t pageCount,
        uint64_t logicalSize,
        uint32_t pageProtect,
        uint32_t ownerPid,
        uint64_t& outHandle,
        bool& outReusedExisting
    ) noexcept {
        outHandle = 0;
        outReusedExisting = false;
        if (!isValidSectionProtect(pageProtect) || !ccPagePhys || pageCount == 0 || pageCount > MAX_SECTION_PAGES) {
            return STATUS_INVALID_PARAMETER;
        }

        uint64_t flags = lockIrqSave();
        if (name && name[0] != '\0') {
            int existing = findSectionByNameLocked(name);
            if (existing >= 0) {
                uint64_t h = allocHandleLocked(static_cast<uint32_t>(existing), ownerPid, pageProtect);
                unlockIrqRestore(flags);
                if (h == 0) return STATUS_INSUFFICIENT_RESOURCES;
                outHandle = h;
                outReusedExisting = true;
                return STATUS_OBJECT_NAME_EXISTS;
            }
        }

        size_t freeSec = MAX_SECTIONS;
        for (size_t i = 0; i < MAX_SECTIONS; ++i) {
            if (!m_sections[i].inUse) { freeSec = i; break; }
        }
        if (freeSec >= MAX_SECTIONS) {
            unlockIrqRestore(flags);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        auto& sec = m_sections[freeSec];
        sec = SectionObject{};
        sec.inUse        = true;
        sec.isFileBacked = true;
        sec.ccBacked     = true;
        sec.ccMapIdx     = ccMapIdx;
        copyName(sec.name, name, sizeof(sec.name));
        sec.maxProtect   = pageProtect & 0xFFu;
        sec.pageCount    = pageCount;
        sec.logicalSize  = logicalSize;
        for (uint32_t p = 0; p < pageCount; ++p) {
            sec.pagePhys[p] = ccPagePhys[p];
        }

        uint64_t h = allocHandleLocked(static_cast<uint32_t>(freeSec), ownerPid, sec.maxProtect);
        if (h == 0) {
            sec = SectionObject{};
            unlockIrqRestore(flags);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        m_totalCreated++;
        m_totalPagesAllocated += pageCount;
        outHandle = h;
        unlockIrqRestore(flags);
        return STATUS_SUCCESS;
    }

    /**
     * @brief Look up whether a Ring-3 VA range belongs to a Cc-backed file section view
     *        so NtFlushVirtualMemory (FlushViewOfFile) can flush modified VACB PFNs to disk.
     */
    bool lookupViewCcRange(
        uint32_t ownerPid,
        uint64_t va,
        uint32_t& outCcMapIdx,
        uint32_t& outStartPage,
        uint32_t& outMappedPages,
        bool& outWritable
    ) noexcept {
        outCcMapIdx = 0xFFFFFFFFu;
        outStartPage = 0;
        outMappedPages = 0;
        outWritable = false;
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_SECTION_VIEWS; ++i) {
            const auto& v = m_views[i];
            if (!v.inUse || v.ownerPid != ownerPid) continue;
            uint64_t viewEnd = v.baseVa + static_cast<uint64_t>(v.mappedPages) * mm_baremetal::PAGE_SIZE_4KB;
            if (va >= v.baseVa && va < viewEnd) {
                const auto& sec = m_sections[v.sectionIdx];
                if (sec.inUse && sec.ccBacked) {
                    outCcMapIdx    = sec.ccMapIdx;
                    outStartPage   = v.startPage;
                    outMappedPages = v.mappedPages;
                    outWritable    = isWriteProtect(v.protect);
                    unlockIrqRestore(flags);
                    return true;
                }
                break;
            }
        }
        unlockIrqRestore(flags);
        return false;
    }

    /**
     * @brief Open an existing named NT Section Object (NtOpenSection 0x3A).
     */
    uint32_t openSection(
        const char* name,
        uint32_t desiredAccess,
        uint32_t ownerPid,
        uint64_t& outHandle
    ) noexcept {
        outHandle = 0;
        if (!name || name[0] == '\0') return STATUS_INVALID_PARAMETER;

        uint64_t flags = lockIrqSave();
        int idx = findSectionByNameLocked(name);
        if (idx < 0) {
            unlockIrqRestore(flags);
            return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        uint32_t granted = m_sections[idx].maxProtect;
        if ((desiredAccess & micant::abi::MICA_FILE_MAP_WRITE) != 0 && !isWriteProtect(granted)) {
            unlockIrqRestore(flags);
            return STATUS_ACCESS_DENIED;
        }
        uint64_t h = allocHandleLocked(static_cast<uint32_t>(idx), ownerPid, granted);
        unlockIrqRestore(flags);
        if (h == 0) return STATUS_INSUFFICIENT_RESOURCES;
        outHandle = h;
        return STATUS_SUCCESS;
    }

    /**
     * @brief Map a view of an NT Section Object into the caller's isolated hardware CR3 (NtMapViewOfSection 0x28).
     */
    uint32_t mapViewOfSection(
        uint64_t sectionHandle,
        uint32_t ownerPid,
        uint64_t ownerCr3,
        mm_baremetal::BareMetalVadTable& vadTable,
        uint64_t sectionOffset,
        uint64_t requestedViewSize,
        uint32_t win32Protect,
        uint64_t& outBaseVa,
        uint64_t& outViewSize
    ) noexcept {
        outBaseVa = 0;
        outViewSize = 0;
        if (ownerCr3 == 0 || (sectionOffset & mm_baremetal::PAGE_MASK_4KB) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        if (!isValidSectionProtect(win32Protect)) return STATUS_INVALID_PARAMETER;

        uint64_t flags = lockIrqSave();
        int hIdx = resolveHandleIdxLocked(sectionHandle);
        if (hIdx < 0) {
            unlockIrqRestore(flags);
            return STATUS_INVALID_HANDLE;
        }
        uint32_t secIdx = m_handles[hIdx].sectionIdx;
        auto& sec = m_sections[secIdx];
        if (!sec.inUse) {
            unlockIrqRestore(flags);
            return STATUS_INVALID_HANDLE;
        }

        // Enforce NT Section protection ceilings (RO sections block shared RW/X, but ALLOW PAGE_WRITECOPY!)
        if (isWriteProtect(win32Protect) && !isWriteProtect(sec.maxProtect)) {
            unlockIrqRestore(flags);
            return STATUS_ACCESS_DENIED;
        }
        if (isExecProtect(win32Protect) && !isExecProtect(sec.maxProtect)) {
            unlockIrqRestore(flags);
            return STATUS_ACCESS_DENIED;
        }
        (void)isCopyOnWriteProtect(win32Protect);

        uint32_t startPage = static_cast<uint32_t>(sectionOffset / mm_baremetal::PAGE_SIZE_4KB);
        if (startPage >= sec.pageCount) {
            unlockIrqRestore(flags);
            return STATUS_INVALID_PARAMETER;
        }
        uint32_t availPages = sec.pageCount - startPage;
        uint32_t mapPages = availPages;
        if (requestedViewSize > 0) {
            uint64_t reqPages = (requestedViewSize + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB;
            if (reqPages == 0 || reqPages > availPages) {
                unlockIrqRestore(flags);
                return STATUS_INVALID_PARAMETER;
            }
            mapPages = static_cast<uint32_t>(reqPages);
        }

        size_t freeView = MAX_SECTION_VIEWS;
        for (size_t i = 0; i < MAX_SECTION_VIEWS; ++i) {
            if (!m_views[i].inUse) { freeView = i; break; }
        }
        if (freeView >= MAX_SECTION_VIEWS) {
            unlockIrqRestore(flags);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        size_t mappedBytes = static_cast<size_t>(mapPages) * mm_baremetal::PAGE_SIZE_4KB;
        uint64_t baseVa = vadTable.allocateSectionVa(mappedBytes, win32Protect & 0xFFu);
        if (baseVa == 0) {
            unlockIrqRestore(flags);
            return STATUS_NO_MEMORY;
        }

        uint64_t pteFlags = mm_baremetal::BareMetalPaging::win32ProtectToUserPteFlags(win32Protect)
                          | mm_baremetal::PTE_SHARED_SECTION;

        for (uint32_t p = 0; p < mapPages; ++p) {
            uint64_t va   = baseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB;
            uint64_t phys = sec.pagePhys[startPage + p];
            if (!mm_baremetal::BareMetalPaging::mapVirtualPage(ownerCr3, va, phys, pteFlags)) {
                for (uint32_t r = 0; r < p; ++r) {
                    mm_baremetal::BareMetalPaging::unmapVirtualPage(
                        ownerCr3, baseVa + static_cast<uint64_t>(r) * mm_baremetal::PAGE_SIZE_4KB, false
                    );
                }
                vadTable.removeSectionVad(baseVa);
                unlockIrqRestore(flags);
                return STATUS_NO_MEMORY;
            }
        }

        m_views[freeView].inUse       = true;
        m_views[freeView].sectionIdx  = secIdx;
        m_views[freeView].ownerPid    = ownerPid;
        m_views[freeView].ownerCr3    = ownerCr3;
        m_views[freeView].baseVa      = baseVa;
        m_views[freeView].startPage   = startPage;
        m_views[freeView].mappedPages = mapPages;
        m_views[freeView].protect     = win32Protect & 0xFFu;
        sec.viewRefCount++;
        m_totalMappedViews++;

        outBaseVa   = baseVa;
        outViewSize = mappedBytes;
        unlockIrqRestore(flags);
        return STATUS_SUCCESS;
    }

    /**
     * @brief Milestone 83: Map a view of an NT Section Object at an explicit fixed VA,
     *        supporting MapViewOfFile3(..., MEM_REPLACE_PLACEHOLDER, ...) ring-buffer aliasing!
     */
    uint32_t mapViewOfSectionAtVa(
        uint64_t sectionHandle,
        uint32_t ownerPid,
        uint64_t ownerCr3,
        mm_baremetal::BareMetalVadTable& vadTable,
        uint64_t fixedBaseVa,
        uint64_t sectionOffset,
        uint64_t requestedViewSize,
        uint32_t win32Protect,
        bool replacePlaceholder,
        uint64_t& outBaseVa,
        uint64_t& outViewSize
    ) noexcept {
        if (!replacePlaceholder && fixedBaseVa == 0ULL) {
            return mapViewOfSection(
                sectionHandle, ownerPid, ownerCr3, vadTable,
                sectionOffset, requestedViewSize, win32Protect, outBaseVa, outViewSize
            );
        }
        outBaseVa = 0;
        outViewSize = 0;
        if (ownerCr3 == 0 || (sectionOffset & mm_baremetal::PAGE_MASK_4KB) != 0 ||
            fixedBaseVa == 0ULL || (fixedBaseVa & mm_baremetal::PAGE_MASK_4KB) != 0) {
            return STATUS_INVALID_PARAMETER;
        }
        if (!isValidSectionProtect(win32Protect)) return STATUS_INVALID_PARAMETER;

        uint64_t flags = lockIrqSave();
        int hIdx = resolveHandleIdxLocked(sectionHandle);
        if (hIdx < 0) {
            unlockIrqRestore(flags);
            return STATUS_INVALID_HANDLE;
        }
        uint32_t secIdx = m_handles[hIdx].sectionIdx;
        auto& sec = m_sections[secIdx];
        if (!sec.inUse) {
            unlockIrqRestore(flags);
            return STATUS_INVALID_HANDLE;
        }
        if (isWriteProtect(win32Protect) && !isWriteProtect(sec.maxProtect)) {
            unlockIrqRestore(flags);
            return STATUS_ACCESS_DENIED;
        }
        if (isExecProtect(win32Protect) && !isExecProtect(sec.maxProtect)) {
            unlockIrqRestore(flags);
            return STATUS_ACCESS_DENIED;
        }

        uint32_t startPage = static_cast<uint32_t>(sectionOffset / mm_baremetal::PAGE_SIZE_4KB);
        if (startPage >= sec.pageCount) {
            unlockIrqRestore(flags);
            return STATUS_INVALID_PARAMETER;
        }
        uint32_t availPages = sec.pageCount - startPage;
        uint32_t mapPages = availPages;
        if (requestedViewSize > 0) {
            uint64_t reqPages = (requestedViewSize + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB;
            if (reqPages == 0 || reqPages > availPages) {
                unlockIrqRestore(flags);
                return STATUS_INVALID_PARAMETER;
            }
            mapPages = static_cast<uint32_t>(reqPages);
        }

        size_t freeView = MAX_SECTION_VIEWS;
        for (size_t i = 0; i < MAX_SECTION_VIEWS; ++i) {
            if (!m_views[i].inUse) { freeView = i; break; }
        }
        if (freeView >= MAX_SECTION_VIEWS) {
            unlockIrqRestore(flags);
            return STATUS_INSUFFICIENT_RESOURCES;
        }

        size_t mappedBytes = static_cast<size_t>(mapPages) * mm_baremetal::PAGE_SIZE_4KB;
        if (replacePlaceholder) {
            if (!vadTable.replacePlaceholderForSection(fixedBaseVa, mappedBytes, win32Protect & 0xFFu)) {
                unlockIrqRestore(flags);
                return 0xC0000018u; // STATUS_CONFLICTING_ADDRESSES
            }
        } else {
            unlockIrqRestore(flags);
            return STATUS_INVALID_PARAMETER;
        }

        uint64_t pteFlags = mm_baremetal::BareMetalPaging::win32ProtectToUserPteFlags(win32Protect)
                          | mm_baremetal::PTE_SHARED_SECTION;

        for (uint32_t p = 0; p < mapPages; ++p) {
            uint64_t va   = fixedBaseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB;
            uint64_t phys = sec.pagePhys[startPage + p];
            if (!mm_baremetal::BareMetalPaging::mapVirtualPage(ownerCr3, va, phys, pteFlags)) {
                for (uint32_t r = 0; r < p; ++r) {
                    mm_baremetal::BareMetalPaging::unmapVirtualPage(
                        ownerCr3, fixedBaseVa + static_cast<uint64_t>(r) * mm_baremetal::PAGE_SIZE_4KB, false
                    );
                }
                vadTable.restoreSectionVadToPlaceholder(fixedBaseVa);
                unlockIrqRestore(flags);
                return STATUS_NO_MEMORY;
            }
        }

        m_views[freeView].inUse       = true;
        m_views[freeView].sectionIdx  = secIdx;
        m_views[freeView].ownerPid    = ownerPid;
        m_views[freeView].ownerCr3    = ownerCr3;
        m_views[freeView].baseVa      = fixedBaseVa;
        m_views[freeView].startPage   = startPage;
        m_views[freeView].mappedPages = mapPages;
        m_views[freeView].protect     = win32Protect & 0xFFu;
        sec.viewRefCount++;
        m_totalMappedViews++;

        outBaseVa   = fixedBaseVa;
        outViewSize = mappedBytes;
        unlockIrqRestore(flags);
        return STATUS_SUCCESS;
    }

    /**
     * @brief Unmap a section view from the caller's CR3 without prematurely freeing shared PFNs (NtUnmapViewOfSection 0x2A).
     */
    uint32_t unmapViewOfSection(
        uint32_t ownerPid,
        uint64_t ownerCr3,
        mm_baremetal::BareMetalVadTable& vadTable,
        uint64_t baseVa
    ) noexcept {
        uint64_t alignedVa = baseVa & ~mm_baremetal::PAGE_MASK_4KB;
        uint32_t deferredCcMapIdx = 0xFFFFFFFFu;
        uint32_t dirtyCcMapIdx = 0xFFFFFFFFu;
        uint32_t dirtyStartPage = 0;
        uint32_t dirtyPageCount = 0;
        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_SECTION_VIEWS; ++i) {
            auto& v = m_views[i];
            if (v.inUse && v.ownerPid == ownerPid && v.baseVa == alignedVa) {
                uint32_t secIdx = v.sectionIdx;
                bool trackCcDirty = m_sections[secIdx].inUse && m_sections[secIdx].ccBacked && isWriteProtect(v.protect);
                bool anyDirty = false;
                for (uint32_t p = 0; p < v.mappedPages; ++p) {
                    uint64_t va = v.baseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB;
                    if (trackCcDirty) {
                        uint64_t raw = mm_baremetal::BareMetalPaging::getRawPte(ownerCr3, va);
                        if ((raw & mm_baremetal::PTE_PRESENT) != 0 &&
                            (raw & mm_baremetal::PTE_SHARED_SECTION) != 0 &&
                            (raw & mm_baremetal::PTE_DIRTY) != 0) {
                            anyDirty = true;
                        }
                    }
                    // freePhysical=true safely reclaims any private CoW-split PFNs (which cleared PTE_SHARED_SECTION)
                    // while NEVER touching unmodified shared section PFNs (protected by PTE_SHARED_SECTION)!
                    mm_baremetal::BareMetalPaging::unmapVirtualPage(ownerCr3, va, true);
                }
                if (anyDirty) {
                    dirtyCcMapIdx  = m_sections[secIdx].ccMapIdx;
                    dirtyStartPage = v.startPage;
                    dirtyPageCount = v.mappedPages;
                }
                vadTable.removeSectionVad(v.baseVa);
                v = SectionViewEntry{};
                if (m_sections[secIdx].inUse && m_sections[secIdx].viewRefCount > 0) {
                    m_sections[secIdx].viewRefCount--;
                    tryReclaimSectionLocked(secIdx, deferredCcMapIdx);
                }
                unlockIrqRestore(flags);
                if (dirtyCcMapIdx != 0xFFFFFFFFu && m_ccMarkDirtySink) {
                    m_ccMarkDirtySink(dirtyCcMapIdx, dirtyStartPage, dirtyPageCount, false);
                }
                if (deferredCcMapIdx != 0xFFFFFFFFu && m_ccReleaseSink) {
                    m_ccReleaseSink(deferredCcMapIdx, true);
                }
                return STATUS_SUCCESS;
            }
        }
        unlockIrqRestore(flags);
        return STATUS_INVALID_PARAMETER;
    }

    /**
     * @brief Close a Section Object handle (NtClose 0x0F on MICA_SECTION_HANDLE_TAG).
     */
    bool closeSectionHandle(uint64_t handle) noexcept {
        uint32_t deferredCcMapIdx = 0xFFFFFFFFu;
        uint64_t flags = lockIrqSave();
        int hIdx = resolveHandleIdxLocked(handle);
        if (hIdx < 0) {
            unlockIrqRestore(flags);
            return false;
        }
        uint32_t secIdx = m_handles[hIdx].sectionIdx;
        m_handles[hIdx] = SectionHandleEntry{};
        if (m_sections[secIdx].inUse && m_sections[secIdx].handleRefCount > 0) {
            m_sections[secIdx].handleRefCount--;
            tryReclaimSectionLocked(secIdx, deferredCcMapIdx);
        }
        unlockIrqRestore(flags);
        if (deferredCcMapIdx != 0xFFFFFFFFu && m_ccReleaseSink) {
            m_ccReleaseSink(deferredCcMapIdx, true);
        }
        return true;
    }

    /**
     * @brief Tear down any remaining section views & handles owned by a terminating process
     *        BEFORE destroyProcessPml4(), guaranteeing zero leaks and zero shared-PFN double-frees.
     */
    void cleanupProcessObjects(uint32_t dyingPid, uint64_t dyingCr3) noexcept {
        uint32_t deferredMaps[MAX_SECTIONS]{};
        uint32_t deferredCnt = 0;
        struct DirtyRange { uint32_t ccMapIdx; uint32_t startPage; uint32_t pageCount; };
        DirtyRange dirtyRanges[MAX_SECTION_VIEWS]{};
        uint32_t dirtyCnt = 0;

        uint64_t flags = lockIrqSave();
        for (size_t i = 0; i < MAX_SECTION_VIEWS; ++i) {
            auto& v = m_views[i];
            if (v.inUse && v.ownerPid == dyingPid) {
                uint32_t secIdx = v.sectionIdx;
                bool trackCcDirty = (dyingCr3 != 0) && m_sections[secIdx].inUse &&
                                    m_sections[secIdx].ccBacked && isWriteProtect(v.protect);
                bool anyDirty = false;
                if (dyingCr3 != 0) {
                    for (uint32_t p = 0; p < v.mappedPages; ++p) {
                        uint64_t va = v.baseVa + static_cast<uint64_t>(p) * mm_baremetal::PAGE_SIZE_4KB;
                        if (trackCcDirty) {
                            uint64_t raw = mm_baremetal::BareMetalPaging::getRawPte(dyingCr3, va);
                            if ((raw & mm_baremetal::PTE_PRESENT) != 0 &&
                                (raw & mm_baremetal::PTE_SHARED_SECTION) != 0 &&
                                (raw & mm_baremetal::PTE_DIRTY) != 0) {
                                anyDirty = true;
                            }
                        }
                        mm_baremetal::BareMetalPaging::unmapVirtualPage(dyingCr3, va, true);
                    }
                }
                if (anyDirty && dirtyCnt < MAX_SECTION_VIEWS) {
                    dirtyRanges[dirtyCnt++] = { m_sections[secIdx].ccMapIdx, v.startPage, v.mappedPages };
                }
                v = SectionViewEntry{};
                if (m_sections[secIdx].inUse && m_sections[secIdx].viewRefCount > 0) {
                    m_sections[secIdx].viewRefCount--;
                    uint32_t defMap = 0xFFFFFFFFu;
                    tryReclaimSectionLocked(secIdx, defMap);
                    if (defMap != 0xFFFFFFFFu && deferredCnt < MAX_SECTIONS) deferredMaps[deferredCnt++] = defMap;
                }
            }
        }
        for (size_t i = 0; i < MAX_SECTION_HANDLES; ++i) {
            auto& h = m_handles[i];
            if (h.inUse && h.ownerPid == dyingPid) {
                uint32_t secIdx = h.sectionIdx;
                h = SectionHandleEntry{};
                if (m_sections[secIdx].inUse && m_sections[secIdx].handleRefCount > 0) {
                    m_sections[secIdx].handleRefCount--;
                    uint32_t defMap = 0xFFFFFFFFu;
                    tryReclaimSectionLocked(secIdx, defMap);
                    if (defMap != 0xFFFFFFFFu && deferredCnt < MAX_SECTIONS) deferredMaps[deferredCnt++] = defMap;
                }
            }
        }
        unlockIrqRestore(flags);

        if (m_ccMarkDirtySink) {
            for (uint32_t d = 0; d < dirtyCnt; ++d) {
                m_ccMarkDirtySink(dirtyRanges[d].ccMapIdx, dirtyRanges[d].startPage, dirtyRanges[d].pageCount, false);
            }
        }
        if (m_ccReleaseSink) {
            for (uint32_t r = 0; r < deferredCnt; ++r) {
                m_ccReleaseSink(deferredMaps[r], true);
            }
        }
    }
};

} // namespace micant::km::section_baremetal
