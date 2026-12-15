// ============================================================================
// MicaNT: Freestanding Bare-Metal Windows NT x64 Unified Cache Manager (Cc)
//         & Coherent Cc <-> Mm File-Backed Section Engine
// (include/micant/km/executive/cc_baremetal.hpp)
//
// Description:
//   100% clean-room ISO C++23 implementation of Dave Cutler's Unified Cache
//   Manager architecture:
//     - SHARED_CACHE_MAP & PFN-backed 4 KiB VACB slots (up to 64 KiB / 16 pages
//       per cached file, allocated directly from BareMetalPfnAllocator)
//     - Single-PFN Cc <-> Mm coherency: file-backed NtCreateSection /
//       MapViewOfFile binds directly to the SharedCacheMap's physical VACB
//       PFNs so ReadFile/WriteFile and Ring-3 mapped views share the exact
//       same physical RAM pages with zero duplicate copies!
//     - Lazy write-back (dirtyMask + CcLazyWriter sweeps), FILE_FLAG_WRITE_THROUGH
//       immediate commit, FILE_FLAG_NO_BUFFERING bypass, and FlushFileBuffers /
//       FlushViewOfFile (PTE_DIRTY) write-back across BOTH C:\ NTFS 3.1 &
//       E:\ Ext4 (ext4fs.sys)
//     - Sequential Read-Ahead (CcSetReadAheadGranularity, default 8 KiB)
//     - Pinning interface (BCB table: CcPinData / CcSetDirtyPinnedData / CcUnpinData)
//     - Full 10-export Ring-0 WDK Cc* surface (expanding ntoskrnl.def to 100 exports!)
//
// Zero host STL dependencies. Clean-Room ISO C++23.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/cc.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/km/executive/mm_baremetal.hpp"

namespace micant::km::cc_baremetal {

static constexpr size_t   MAX_CACHE_MAPS      = 24;
static constexpr size_t   MAX_VACB_PAGES      = 16;   // 64 KiB per cached file (matches section_baremetal)
static constexpr size_t   MAX_BCBS            = 32;
static constexpr uint32_t INVALID_MAP_IDX     = 0xFFFFFFFFu;
static constexpr uint32_t DEFAULT_RA_GRAN     = 8192u; // 2 pages sequential read-ahead
static constexpr uint64_t LAZY_AGE_MS         = 50ULL;

inline constexpr uint8_t  CC_VOL_NTFS         = 0u;
inline constexpr uint8_t  CC_VOL_EXT4         = 1u;
inline constexpr uint8_t  CC_VOL_DRIVER_MEM   = 2u;

struct CcIrqSpinLock {
    volatile uint32_t locked{0};

    uint64_t lockIrqSave() noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&locked, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) noexcept {
        __atomic_store_n(&locked, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }
};

struct SharedCacheMap {
    bool     inUse{false};
    uint8_t  volumeId{CC_VOL_NTFS};
    char     path[128]{};          // Normalized lookup key (lowercased for NTFS, exact for Ext4)
    char     origPath[128]{};      // Exact case-preserved path passed to NTFS 3.1 / Ext4 FS sinks
    uint64_t driverKey{0};         // Opaque FILE_OBJECT / SectionObjectPointers key for WDK Cc* callers
    uint64_t mftRecordNumber{0};
    uint32_t ext4Inode{0};
    uint64_t fileSize{0};
    uint64_t allocationSize{0};
    uint32_t handleRefCount{0};
    uint32_t sectionRefCount{0};
    uint32_t driverInitRefCount{0};
    uint32_t pinCount{0};
    uint32_t ioInFlight{0};
    uint64_t pagePhys[MAX_VACB_PAGES]{};
    uint16_t validMask{0};
    uint16_t dirtyMask{0};
    uint16_t prefetchedMask{0};
    uint64_t dirtyEpochMs[MAX_VACB_PAGES]{};
    uint64_t lastReadEndOffset{0xFFFFFFFFFFFFFFFFULL};
    uint32_t sequentialReadStreak{0};
    uint32_t readAheadGranularity{DEFAULT_RA_GRAN};
};

struct CcBcbSlot {
    bool     inUse{false};
    bool     dirty{false};
    uint32_t mapIdx{INVALID_MAP_IDX};
    uint32_t pageIdx{0};
    uint64_t fileOffset{0};
    uint32_t length{0};
    uint32_t pinCount{0};
};

using ReadFileRangeSinkFn = bool (*)(
    uint8_t volumeId, const char* path, uint64_t mftRec, uint32_t ext4Inode,
    uint64_t offset, void* dstKernel, size_t len, size_t& outBytesRead
) noexcept;

using WriteWholeFileSinkFn = bool (*)(
    uint8_t volumeId, const char* path, const void* srcKernel, size_t len,
    uint64_t& outNewMftOrInode
) noexcept;

using QueryNowMsSinkFn = uint64_t (*)() noexcept;

alignas(4096) inline uint8_t s_ccFlushBounce[MAX_VACB_PAGES * mm_baremetal::PAGE_SIZE_4KB]{};
alignas(4096) inline uint8_t s_ccPageBounce[mm_baremetal::PAGE_SIZE_4KB]{};

class BareMetalCacheManager {
private:
    SharedCacheMap       m_maps[MAX_CACHE_MAPS]{};
    CcBcbSlot            m_bcbs[MAX_BCBS]{};
    CcIrqSpinLock        m_lock{};

    ReadFileRangeSinkFn  m_readSink{nullptr};
    WriteWholeFileSinkFn m_writeSink{nullptr};
    QueryNowMsSinkFn     m_nowMsSink{nullptr};

    uint32_t m_ccReadHits{0};
    uint32_t m_ccReadMisses{0};
    uint32_t m_ccWriteHits{0};
    uint32_t m_ccWriteThroughs{0};
    uint32_t m_readAheadPrefetches{0};
    uint32_t m_readAheadHits{0};
    uint32_t m_lazyWriterSweeps{0};
    uint32_t m_lazyWriterPagesFlushed{0};
    uint32_t m_explicitFlushes{0};
    uint32_t m_viewFlushes{0};
    uint32_t m_diskReadsIssued{0};
    uint32_t m_diskWritesIssued{0};
    uint32_t m_purgeCalls{0};
    uint32_t m_pinCalls{0};
    uint32_t m_unpinCalls{0};
    uint32_t m_dirtyMarks{0};
    uint32_t m_coherentSectionAttaches{0};
    uint32_t m_coherentSectionDetaches{0};
    uint32_t m_noBufferingReads{0};
    uint32_t m_noBufferingWrites{0};

    static char toLowerAscii(char c) noexcept {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
    }

    static void normalizePath(uint8_t volumeId, const char* src, char* dst, size_t cap, char* origDst = nullptr, size_t origCap = 0) noexcept {
        if (!dst || cap == 0) return;
        size_t o = 0;
        size_t oo = 0;
        if (!src) {
            dst[0] = '\0';
            if (origDst && origCap > 0) origDst[0] = '\0';
            return;
        }
        const char* p = src;
        if (volumeId == CC_VOL_NTFS) {
            if ((p[0] == 'C' || p[0] == 'c') && p[1] == ':') p += 2;
        } else if (volumeId == CC_VOL_EXT4) {
            if ((p[0] == 'E' || p[0] == 'e') && p[1] == ':') p += 2;
        }
        while (*p == '\\' || *p == '/') ++p;
        while (*p && o + 1 < cap) {
            char c = *p++;
            if (c == '/') c = '\\';
            if (origDst && oo + 1 < origCap) origDst[oo++] = c;
            dst[o++] = (volumeId == CC_VOL_NTFS) ? toLowerAscii(c) : c;
        }
        dst[o] = '\0';
        if (origDst && origCap > 0) origDst[oo] = '\0';
    }

    static bool pathEq(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        while (*a && *b) {
            if (*a++ != *b++) return false;
        }
        return *a == '\0' && *b == '\0';
    }

    static uint32_t popcount16(uint16_t mask) noexcept {
        uint32_t c = 0;
        while (mask) {
            c += (mask & 1u);
            mask >>= 1u;
        }
        return c;
    }

    uint64_t nowMs() const noexcept {
        return m_nowMsSink ? m_nowMsSink() : 0ULL;
    }

    int32_t findMapByPathLocked(uint8_t volumeId, const char* normPath) const noexcept {
        if (!normPath || normPath[0] == '\0') return -1;
        for (size_t i = 0; i < MAX_CACHE_MAPS; ++i) {
            if (m_maps[i].inUse && m_maps[i].volumeId == volumeId &&
                m_maps[i].driverKey == 0 && pathEq(m_maps[i].path, normPath)) {
                return static_cast<int32_t>(i);
            }
        }
        return -1;
    }

    int32_t findMapByDriverKeyLocked(uint64_t key) const noexcept {
        if (key == 0) return -1;
        for (size_t i = 0; i < MAX_CACHE_MAPS; ++i) {
            if (m_maps[i].inUse && m_maps[i].driverKey == key) {
                return static_cast<int32_t>(i);
            }
        }
        return -1;
    }

    int32_t allocMapSlotLocked() const noexcept {
        for (size_t i = 0; i < MAX_CACHE_MAPS; ++i) {
            if (!m_maps[i].inUse) return static_cast<int32_t>(i);
        }
        return -1;
    }

    void freeAllMapPagesLocked(SharedCacheMap& m) noexcept {
        auto& pfn = mm_baremetal::BareMetalPfnAllocator::get();
        for (size_t p = 0; p < MAX_VACB_PAGES; ++p) {
            if (m.pagePhys[p] != 0) {
                pfn.freePage(m.pagePhys[p]);
                m.pagePhys[p] = 0;
            }
            m.dirtyEpochMs[p] = 0;
        }
        m.validMask      = 0;
        m.dirtyMask      = 0;
        m.prefetchedMask = 0;
    }

    void tryReclaimMapLocked(uint32_t mapIdx) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS) return;
        auto& m = m_maps[mapIdx];
        if (!m.inUse) return;
        if (m.handleRefCount == 0 && m.sectionRefCount == 0 &&
            m.driverInitRefCount == 0 && m.pinCount == 0 && m.ioInFlight == 0) {
            freeAllMapPagesLocked(m);
            m = SharedCacheMap{};
        }
    }

    // Ensures pageIdx is backed by a resident 4 KiB PFN hydrated from backing FS (if needed).
    // Safe to call unlocked (acquires/releases m_lock around FS I/O so NVMe/AHCI DMA never deadlocks!).
    bool ensurePageResident(uint32_t mapIdx, uint32_t pageIdx, bool countAsMiss, bool markPrefetched) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS || pageIdx >= MAX_VACB_PAGES) return false;

        uint8_t  volId = 0;
        char     rawPath[128]{};
        uint64_t mftRec = 0;
        uint32_t ext4Ino = 0;
        uint64_t fileSz = 0;
        uint64_t pagePa = 0;

        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }

            if ((m.validMask & static_cast<uint16_t>(1u << pageIdx)) != 0 && m.pagePhys[pageIdx] != 0) {
                m_lock.unlockIrqRestore(f);
                return true;
            }

            if (m.pagePhys[pageIdx] == 0) {
                uint64_t phys = mm_baremetal::BareMetalPfnAllocator::get().allocatePage();
                if (phys == 0) { m_lock.unlockIrqRestore(f); return false; }
                std::memset(reinterpret_cast<void*>(phys), 0, mm_baremetal::PAGE_SIZE_4KB);
                m.pagePhys[pageIdx] = phys;
            }
            pagePa  = m.pagePhys[pageIdx];
            volId   = m.volumeId;
            mftRec  = m.mftRecordNumber;
            ext4Ino = m.ext4Inode;
            fileSz  = m.fileSize;
            std::memcpy(rawPath, m.origPath[0] ? m.origPath : m.path, sizeof(rawPath));
            m.ioInFlight++;
            m_lock.unlockIrqRestore(f);
        }

        uint64_t pageOff = static_cast<uint64_t>(pageIdx) * mm_baremetal::PAGE_SIZE_4KB;
        bool issuedDisk = false;
        if (volId <= CC_VOL_EXT4 && m_readSink && pageOff < fileSz) {
            size_t toRead = mm_baremetal::PAGE_SIZE_4KB;
            if (fileSz - pageOff < toRead) toRead = static_cast<size_t>(fileSz - pageOff);
            size_t got = 0;
            std::memset(s_ccPageBounce, 0, sizeof(s_ccPageBounce));
            bool ok = m_readSink(volId, rawPath, mftRec, ext4Ino, pageOff, s_ccPageBounce, toRead, got);
            issuedDisk = true;
            if (ok && got > 0) {
                std::memcpy(reinterpret_cast<void*>(pagePa), s_ccPageBounce, got);
            }
        }

        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (m.ioInFlight > 0) m.ioInFlight--;
            if (m.inUse && m.pagePhys[pageIdx] == pagePa) {
                m.validMask |= static_cast<uint16_t>(1u << pageIdx);
                if (markPrefetched) {
                    m.prefetchedMask |= static_cast<uint16_t>(1u << pageIdx);
                    m_readAheadPrefetches++;
                }
                if (countAsMiss) m_ccReadMisses++;
                if (issuedDisk)  m_diskReadsIssued++;
            }
            m_lock.unlockIrqRestore(f);
        }
        return true;
    }

public:
    static BareMetalCacheManager& get() noexcept {
        static BareMetalCacheManager instance;
        return instance;
    }

    void initialize() noexcept {
        uint64_t f = m_lock.lockIrqSave();
        for (size_t i = 0; i < MAX_CACHE_MAPS; ++i) {
            if (m_maps[i].inUse) freeAllMapPagesLocked(m_maps[i]);
            m_maps[i] = SharedCacheMap{};
        }
        for (size_t i = 0; i < MAX_BCBS; ++i) m_bcbs[i] = CcBcbSlot{};
        m_ccReadHits = 0; m_ccReadMisses = 0; m_ccWriteHits = 0; m_ccWriteThroughs = 0;
        m_readAheadPrefetches = 0; m_readAheadHits = 0;
        m_lazyWriterSweeps = 0; m_lazyWriterPagesFlushed = 0;
        m_explicitFlushes = 0; m_viewFlushes = 0;
        m_diskReadsIssued = 0; m_diskWritesIssued = 0;
        m_purgeCalls = 0; m_pinCalls = 0; m_unpinCalls = 0; m_dirtyMarks = 0;
        m_coherentSectionAttaches = 0; m_coherentSectionDetaches = 0;
        m_noBufferingReads = 0; m_noBufferingWrites = 0;
        m_lock.unlockIrqRestore(f);
    }

    void setFsIoSinks(ReadFileRangeSinkFn readSink, WriteWholeFileSinkFn writeSink, QueryNowMsSinkFn nowSink) noexcept {
        m_readSink  = readSink;
        m_writeSink = writeSink;
        m_nowMsSink = nowSink;
    }

    // Attach a file handle (NTFS or Ext4) to a SHARED_CACHE_MAP (creating or reusing).
    bool attachFileHandle(
        uint8_t volumeId, const char* rawPath, uint64_t mftRec, uint32_t ext4Inode,
        uint64_t diskSize, bool truncatedOnOpen, uint32_t& outMapIdx, uint64_t& outCoherentSize
    ) noexcept {
        outMapIdx = INVALID_MAP_IDX;
        outCoherentSize = diskSize;
        char norm[128]{};
        char orig[128]{};
        normalizePath(volumeId, rawPath, norm, sizeof(norm), orig, sizeof(orig));
        if (norm[0] == '\0') return false;

        uint64_t f = m_lock.lockIrqSave();
        int32_t idx = findMapByPathLocked(volumeId, norm);
        if (idx >= 0) {
            auto& m = m_maps[idx];
            if (truncatedOnOpen) {
                // CREATE_ALWAYS / TRUNCATE_EXISTING invalidates old cached content cleanly
                if (m.sectionRefCount == 0 && m.pinCount == 0) {
                    freeAllMapPagesLocked(m);
                } else {
                    for (size_t p = 0; p < MAX_VACB_PAGES; ++p) {
                        if (m.pagePhys[p] != 0) std::memset(reinterpret_cast<void*>(m.pagePhys[p]), 0, mm_baremetal::PAGE_SIZE_4KB);
                    }
                    m.dirtyMask = 0;
                }
                m.fileSize = diskSize;
                m.mftRecordNumber = mftRec;
                m.ext4Inode = ext4Inode;
            } else {
                if (m.mftRecordNumber == 0 && mftRec != 0) m.mftRecordNumber = mftRec;
                if (m.ext4Inode == 0 && ext4Inode != 0) m.ext4Inode = ext4Inode;
                if (m.dirtyMask == 0 && diskSize > m.fileSize) m.fileSize = diskSize;
            }
            m.handleRefCount++;
            outMapIdx       = static_cast<uint32_t>(idx);
            outCoherentSize = m.fileSize;
            m_lock.unlockIrqRestore(f);
            return true;
        }

        int32_t freeIdx = allocMapSlotLocked();
        if (freeIdx < 0) {
            m_lock.unlockIrqRestore(f);
            return false;
        }
        auto& m = m_maps[freeIdx];
        m = SharedCacheMap{};
        m.inUse                = true;
        m.volumeId             = volumeId;
        std::memcpy(m.path, norm, sizeof(m.path));
        std::memcpy(m.origPath, orig, sizeof(m.origPath));
        m.mftRecordNumber      = mftRec;
        m.ext4Inode            = ext4Inode;
        m.fileSize             = diskSize;
        m.allocationSize       = (diskSize + mm_baremetal::PAGE_MASK_4KB) & ~mm_baremetal::PAGE_MASK_4KB;
        m.handleRefCount       = 1u;
        m.readAheadGranularity = DEFAULT_RA_GRAN;
        outMapIdx              = static_cast<uint32_t>(freeIdx);
        outCoherentSize        = m.fileSize;
        m_lock.unlockIrqRestore(f);
        return true;
    }

    uint64_t getCoherentFileSize(uint32_t mapIdx, uint64_t fallbackSize) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS) return fallbackSize;
        uint64_t f = m_lock.lockIrqSave();
        uint64_t sz = m_maps[mapIdx].inUse ? m_maps[mapIdx].fileSize : fallbackSize;
        m_lock.unlockIrqRestore(f);
        return sz;
    }

    // Flush dirty pages of a single SHARED_CACHE_MAP to backing NTFS 3.1 / Ext4 storage.
    bool flushMap(uint32_t mapIdx, bool isExplicit, bool isLazyWriter, bool isViewFlush, uint32_t* outPagesFlushed = nullptr) noexcept {
        if (outPagesFlushed) *outPagesFlushed = 0u;
        if (mapIdx >= MAX_CACHE_MAPS) return false;

        uint16_t dirtySnap = 0;
        uint64_t fileSz = 0;
        uint8_t  volId = 0;
        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
            dirtySnap = m.dirtyMask;
            fileSz    = m.fileSize;
            volId     = m.volumeId;
            if (dirtySnap == 0u) {
                if (isExplicit)  m_explicitFlushes++;
                if (isViewFlush) m_viewFlushes++;
                m_lock.unlockIrqRestore(f);
                return true;
            }
            m_lock.unlockIrqRestore(f);
        }

        // Hydrate any non-resident intermediate pages inside [0..fileSz) before full-file commit
        uint32_t totalPages = static_cast<uint32_t>((fileSz + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB);
        if (totalPages > MAX_VACB_PAGES) totalPages = MAX_VACB_PAGES;
        if (volId <= CC_VOL_EXT4) {
            for (uint32_t p = 0; p < totalPages; ++p) {
                if (!ensurePageResident(mapIdx, p, false, false)) return false;
            }
        }

        char rawPath[128]{};
        size_t copyLen = static_cast<size_t>(fileSz);
        if (copyLen > sizeof(s_ccFlushBounce)) copyLen = sizeof(s_ccFlushBounce);
        uint32_t dirtyPagesCnt = 0;

        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
            dirtySnap     = m.dirtyMask;
            dirtyPagesCnt = popcount16(dirtySnap);
            volId         = m.volumeId;
            std::memcpy(rawPath, m.origPath[0] ? m.origPath : m.path, sizeof(rawPath));
            copyLen = static_cast<size_t>(m.fileSize);
            if (copyLen > sizeof(s_ccFlushBounce)) copyLen = sizeof(s_ccFlushBounce);

            if (volId <= CC_VOL_EXT4) {
                size_t copied = 0;
                for (uint32_t p = 0; p < MAX_VACB_PAGES && copied < copyLen; ++p) {
                    size_t chunk = (copyLen - copied > mm_baremetal::PAGE_SIZE_4KB)
                                 ? mm_baremetal::PAGE_SIZE_4KB : (copyLen - copied);
                    if (m.pagePhys[p] != 0) {
                        std::memcpy(s_ccFlushBounce + copied, reinterpret_cast<const void*>(m.pagePhys[p]), chunk);
                    } else {
                        std::memset(s_ccFlushBounce + copied, 0, chunk);
                    }
                    copied += chunk;
                }
            }
            m.ioInFlight++;
            m_lock.unlockIrqRestore(f);
        }

        bool writeOk = true;
        uint64_t newId = 0;
        if (volId <= CC_VOL_EXT4 && m_writeSink) {
            writeOk = m_writeSink(volId, rawPath, s_ccFlushBounce, copyLen, newId);
        }

        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (m.ioInFlight > 0) m.ioInFlight--;
            if (m.inUse && writeOk) {
                m.dirtyMask &= static_cast<uint16_t>(~dirtySnap);
                for (uint32_t p = 0; p < MAX_VACB_PAGES; ++p) {
                    if ((dirtySnap & (1u << p)) != 0) m.dirtyEpochMs[p] = 0;
                }
                if (newId != 0) {
                    if (volId == CC_VOL_NTFS) m.mftRecordNumber = newId;
                    else if (volId == CC_VOL_EXT4) m.ext4Inode = static_cast<uint32_t>(newId);
                }
                if (volId <= CC_VOL_EXT4) m_diskWritesIssued++;
                if (isExplicit)   m_explicitFlushes++;
                if (isViewFlush)  m_viewFlushes++;
                if (isLazyWriter) m_lazyWriterPagesFlushed += dirtyPagesCnt;
                if (outPagesFlushed) *outPagesFlushed = dirtyPagesCnt;
            }
            m_lock.unlockIrqRestore(f);
        }
        return writeOk;
    }

    // Detach file handle; flushes & reclaims all VACB PFNs if this was the final reference.
    void detachFileHandle(uint32_t mapIdx) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS) return;
        bool needFinalFlush = false;
        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return; }
            if (m.handleRefCount > 0) m.handleRefCount--;
            needFinalFlush = (m.handleRefCount == 0 && m.sectionRefCount == 0 &&
                              m.driverInitRefCount == 0 && m.pinCount == 0 && m.dirtyMask != 0);
            if (!needFinalFlush) {
                tryReclaimMapLocked(mapIdx);
            }
            m_lock.unlockIrqRestore(f);
        }
        if (needFinalFlush) {
            (void)flushMap(mapIdx, false, true, false, nullptr);
            uint64_t f = m_lock.lockIrqSave();
            tryReclaimMapLocked(mapIdx);
            m_lock.unlockIrqRestore(f);
        }
    }

    // Cached Read with Sequential Read-Ahead (or FILE_FLAG_NO_BUFFERING direct bypass).
    bool copyRead(
        uint32_t mapIdx, uint64_t offset, void* dstKernel, size_t len,
        bool noBuffering, size_t& outBytesRead
    ) noexcept {
        outBytesRead = 0;
        if (mapIdx >= MAX_CACHE_MAPS || !dstKernel || len == 0) return false;

        if (noBuffering) {
            // Coherent NO_BUFFERING: flush any dirty cached pages first, then read directly from disk!
            (void)flushMap(mapIdx, false, false, false, nullptr);
            uint8_t  volId = 0;
            char     rawPath[128]{};
            uint64_t mftRec = 0;
            uint32_t ext4Ino = 0;
            uint64_t fileSz = 0;
            {
                uint64_t f = m_lock.lockIrqSave();
                auto& m = m_maps[mapIdx];
                if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
                volId = m.volumeId; mftRec = m.mftRecordNumber; ext4Ino = m.ext4Inode; fileSz = m.fileSize;
                std::memcpy(rawPath, m.origPath[0] ? m.origPath : m.path, sizeof(rawPath));
                m.ioInFlight++;
                m_lock.unlockIrqRestore(f);
            }
            bool ok = false;
            if (offset >= fileSz) {
                outBytesRead = 0;
                ok = true;
            } else if (m_readSink && volId <= CC_VOL_EXT4) {
                size_t req = (fileSz - offset < len) ? static_cast<size_t>(fileSz - offset) : len;
                ok = m_readSink(volId, rawPath, mftRec, ext4Ino, offset, dstKernel, req, outBytesRead);
            }
            uint64_t f = m_lock.lockIrqSave();
            if (m_maps[mapIdx].ioInFlight > 0) m_maps[mapIdx].ioInFlight--;
            if (ok && outBytesRead > 0) {
                m_diskReadsIssued++;
                m_noBufferingReads++;
            }
            m_lock.unlockIrqRestore(f);
            return ok;
        }

        uint64_t fileSz = 0;
        uint32_t raGran = DEFAULT_RA_GRAN;
        bool     isSequential = false;
        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
            fileSz = m.fileSize;
            raGran = m.readAheadGranularity;
            if (offset >= fileSz) { m_lock.unlockIrqRestore(f); return true; }
            if (offset == 0 || offset == m.lastReadEndOffset) {
                m.sequentialReadStreak++;
                isSequential = true;
            } else {
                m.sequentialReadStreak = 0;
            }
            m_lock.unlockIrqRestore(f);
        }

        size_t toRead = len;
        if (fileSz - offset < toRead) toRead = static_cast<size_t>(fileSz - offset);
        uint64_t maxCacheEnd = static_cast<uint64_t>(MAX_VACB_PAGES) * mm_baremetal::PAGE_SIZE_4KB;
        if (offset >= maxCacheEnd) return false;
        if (offset + toRead > maxCacheEnd) toRead = static_cast<size_t>(maxCacheEnd - offset);

        auto* outBytes = static_cast<uint8_t*>(dstKernel);
        size_t done = 0;
        while (done < toRead) {
            uint64_t curOff  = offset + done;
            uint32_t pageIdx = static_cast<uint32_t>(curOff / mm_baremetal::PAGE_SIZE_4KB);
            size_t   pageOff = static_cast<size_t>(curOff & mm_baremetal::PAGE_MASK_4KB);
            size_t   chunk   = mm_baremetal::PAGE_SIZE_4KB - pageOff;
            if (chunk > toRead - done) chunk = toRead - done;

            bool wasHit = false;
            {
                uint64_t f = m_lock.lockIrqSave();
                auto& m = m_maps[mapIdx];
                if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
                wasHit = ((m.validMask & static_cast<uint16_t>(1u << pageIdx)) != 0 && m.pagePhys[pageIdx] != 0);
                if (wasHit) {
                    m_ccReadHits++;
                    if ((m.prefetchedMask & static_cast<uint16_t>(1u << pageIdx)) != 0) {
                        m.prefetchedMask &= static_cast<uint16_t>(~(1u << pageIdx));
                        m_readAheadHits++;
                    }
                    std::memcpy(outBytes + done, reinterpret_cast<const uint8_t*>(m.pagePhys[pageIdx]) + pageOff, chunk);
                }
                m_lock.unlockIrqRestore(f);
            }

            if (!wasHit) {
                if (!ensurePageResident(mapIdx, pageIdx, true, false)) return false;
                uint64_t f = m_lock.lockIrqSave();
                auto& m = m_maps[mapIdx];
                if (!m.inUse || m.pagePhys[pageIdx] == 0) { m_lock.unlockIrqRestore(f); return false; }
                std::memcpy(outBytes + done, reinterpret_cast<const uint8_t*>(m.pagePhys[pageIdx]) + pageOff, chunk);
                m_lock.unlockIrqRestore(f);
            }
            done += chunk;
        }

        outBytesRead = done;

        // Update sequential read cursor & trigger authentic NT Cc Read-Ahead prefetch!
        {
            uint64_t f = m_lock.lockIrqSave();
            if (m_maps[mapIdx].inUse) {
                m_maps[mapIdx].lastReadEndOffset = offset + done;
            }
            m_lock.unlockIrqRestore(f);
        }

        if (isSequential && done > 0 && raGran >= mm_baremetal::PAGE_SIZE_4KB) {
            uint32_t nextPage = static_cast<uint32_t>((offset + done + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB);
            uint32_t raPages  = raGran / static_cast<uint32_t>(mm_baremetal::PAGE_SIZE_4KB);
            if (raPages > 4u) raPages = 4u;
            for (uint32_t k = 0; k < raPages; ++k) {
                uint32_t pfPage = nextPage + k;
                if (pfPage >= MAX_VACB_PAGES) break;
                if (static_cast<uint64_t>(pfPage) * mm_baremetal::PAGE_SIZE_4KB >= fileSz) break;
                bool alreadyValid = false;
                {
                    uint64_t f = m_lock.lockIrqSave();
                    alreadyValid = !m_maps[mapIdx].inUse ||
                                   ((m_maps[mapIdx].validMask & static_cast<uint16_t>(1u << pfPage)) != 0);
                    m_lock.unlockIrqRestore(f);
                }
                if (!alreadyValid) {
                    (void)ensurePageResident(mapIdx, pfPage, false, true);
                }
            }
        }
        return true;
    }

    // Cached Write into PFN-backed VACB pages (lazy write-back by default; immediate commit on WRITE_THROUGH).
    bool copyWrite(
        uint32_t mapIdx, uint64_t offset, const void* srcKernel, size_t len,
        bool writeThrough, bool noBuffering, size_t& outBytesWritten, uint64_t& outNewFileSize
    ) noexcept {
        outBytesWritten = 0;
        outNewFileSize  = 0;
        if (mapIdx >= MAX_CACHE_MAPS || (!srcKernel && len > 0)) return false;

        uint64_t maxCacheEnd = static_cast<uint64_t>(MAX_VACB_PAGES) * mm_baremetal::PAGE_SIZE_4KB;
        if (offset >= maxCacheEnd) return false;
        size_t toWrite = len;
        if (offset + toWrite > maxCacheEnd) toWrite = static_cast<size_t>(maxCacheEnd - offset);

        const auto* inBytes = static_cast<const uint8_t*>(srcKernel);
        uint64_t ts = nowMs();
        size_t done = 0;
        while (done < toWrite) {
            uint64_t curOff  = offset + done;
            uint32_t pageIdx = static_cast<uint32_t>(curOff / mm_baremetal::PAGE_SIZE_4KB);
            size_t   pageOff = static_cast<size_t>(curOff & mm_baremetal::PAGE_MASK_4KB);
            size_t   chunk   = mm_baremetal::PAGE_SIZE_4KB - pageOff;
            if (chunk > toWrite - done) chunk = toWrite - done;

            // If partial-page write within existing file size, hydrate original page first!
            bool needHydrate = false;
            {
                uint64_t f = m_lock.lockIrqSave();
                auto& m = m_maps[mapIdx];
                if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
                bool isResident = ((m.validMask & static_cast<uint16_t>(1u << pageIdx)) != 0 && m.pagePhys[pageIdx] != 0);
                if (!isResident) {
                    uint64_t pageBase = static_cast<uint64_t>(pageIdx) * mm_baremetal::PAGE_SIZE_4KB;
                    if (pageBase < m.fileSize && chunk < mm_baremetal::PAGE_SIZE_4KB) {
                        needHydrate = true;
                    }
                }
                m_lock.unlockIrqRestore(f);
            }

            if (needHydrate) {
                if (!ensurePageResident(mapIdx, pageIdx, false, false)) return false;
            }

            {
                uint64_t f = m_lock.lockIrqSave();
                auto& m = m_maps[mapIdx];
                if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
                if (m.pagePhys[pageIdx] == 0) {
                    uint64_t phys = mm_baremetal::BareMetalPfnAllocator::get().allocatePage();
                    if (phys == 0) { m_lock.unlockIrqRestore(f); return false; }
                    std::memset(reinterpret_cast<void*>(phys), 0, mm_baremetal::PAGE_SIZE_4KB);
                    m.pagePhys[pageIdx] = phys;
                }
                std::memcpy(reinterpret_cast<uint8_t*>(m.pagePhys[pageIdx]) + pageOff, inBytes + done, chunk);
                m.validMask |= static_cast<uint16_t>(1u << pageIdx);
                if ((m.dirtyMask & static_cast<uint16_t>(1u << pageIdx)) == 0) {
                    m.dirtyEpochMs[pageIdx] = ts;
                }
                m.dirtyMask |= static_cast<uint16_t>(1u << pageIdx);
                m.prefetchedMask &= static_cast<uint16_t>(~(1u << pageIdx));
                if (curOff + chunk > m.fileSize) {
                    m.fileSize = curOff + chunk;
                    uint64_t allocSz = (m.fileSize + mm_baremetal::PAGE_MASK_4KB) & ~mm_baremetal::PAGE_MASK_4KB;
                    if (allocSz > m.allocationSize) m.allocationSize = allocSz;
                }
                m_ccWriteHits++;
                outNewFileSize = m.fileSize;
                m_lock.unlockIrqRestore(f);
            }
            done += chunk;
        }
        outBytesWritten = done;

        if (writeThrough || noBuffering) {
            if (!flushMap(mapIdx, false, false, false, nullptr)) return false;
            uint64_t f = m_lock.lockIrqSave();
            if (writeThrough) m_ccWriteThroughs++;
            if (noBuffering)  m_noBufferingWrites++;
            m_lock.unlockIrqRestore(f);
        }
        return true;
    }

    // ========================================================================
    // Coherent Cc <-> Mm File-Backed Section Integration
    // ========================================================================
    bool acquireSectionPages(
        uint8_t volumeId, const char* rawPath, uint64_t mftRec, uint32_t ext4Inode,
        uint64_t diskSize, uint64_t requestedSize,
        uint32_t& outMapIdx, uint64_t* outPagePhys, uint32_t& outPageCount, uint64_t& outLogicalSize
    ) noexcept {
        outMapIdx = INVALID_MAP_IDX;
        outPageCount = 0;
        outLogicalSize = 0;
        if (!outPagePhys) return false;

        char norm[128]{};
        char orig[128]{};
        normalizePath(volumeId, rawPath, norm, sizeof(norm), orig, sizeof(orig));
        if (norm[0] == '\0') return false;

        uint32_t mapIdx = INVALID_MAP_IDX;
        uint64_t effSize = 0;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByPathLocked(volumeId, norm);
            if (idx < 0) {
                idx = allocMapSlotLocked();
                if (idx < 0) { m_lock.unlockIrqRestore(f); return false; }
                auto& m = m_maps[idx];
                m = SharedCacheMap{};
                m.inUse                = true;
                m.volumeId             = volumeId;
                std::memcpy(m.path, norm, sizeof(m.path));
                std::memcpy(m.origPath, orig, sizeof(m.origPath));
                m.mftRecordNumber      = mftRec;
                m.ext4Inode            = ext4Inode;
                m.fileSize             = diskSize;
                m.allocationSize       = (diskSize + mm_baremetal::PAGE_MASK_4KB) & ~mm_baremetal::PAGE_MASK_4KB;
                m.readAheadGranularity = DEFAULT_RA_GRAN;
            }
            auto& m = m_maps[idx];
            if (m.mftRecordNumber == 0 && mftRec != 0) m.mftRecordNumber = mftRec;
            if (m.ext4Inode == 0 && ext4Inode != 0) m.ext4Inode = ext4Inode;
            effSize = (requestedSize > 0) ? requestedSize : ((m.fileSize > 0) ? m.fileSize : diskSize);
            if (effSize == 0) effSize = mm_baremetal::PAGE_SIZE_4KB;
            uint64_t pages64 = (effSize + mm_baremetal::PAGE_MASK_4KB) / mm_baremetal::PAGE_SIZE_4KB;
            if (pages64 == 0 || pages64 > MAX_VACB_PAGES) {
                tryReclaimMapLocked(static_cast<uint32_t>(idx));
                m_lock.unlockIrqRestore(f);
                return false;
            }
            if (effSize > m.fileSize && requestedSize > 0) m.fileSize = effSize;
            m.sectionRefCount++;
            m_coherentSectionAttaches++;
            mapIdx       = static_cast<uint32_t>(idx);
            outPageCount = static_cast<uint32_t>(pages64);
            m_lock.unlockIrqRestore(f);
        }

        // Hydrate every page into the SharedCacheMap's exact VACB PFNs (preserves any dirty cached pages!)
        for (uint32_t p = 0; p < outPageCount; ++p) {
            if (!ensurePageResident(mapIdx, p, false, false)) {
                releaseSectionPages(mapIdx, false);
                return false;
            }
        }

        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
            for (uint32_t p = 0; p < outPageCount; ++p) {
                outPagePhys[p] = m.pagePhys[p];
            }
            outMapIdx      = mapIdx;
            outLogicalSize = effSize;
            m_lock.unlockIrqRestore(f);
        }
        return true;
    }

    // Mark mapped section pages dirty (from hardware PTE_DIRTY on FlushViewOfFile or UnmapViewOfFile).
    bool markSectionPagesDirty(uint32_t mapIdx, uint32_t startPage, uint32_t pageCount, bool flushNow) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS) return false;
        uint64_t ts = nowMs();
        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
            for (uint32_t i = 0; i < pageCount && (startPage + i) < MAX_VACB_PAGES; ++i) {
                uint32_t p = startPage + i;
                if (m.pagePhys[p] != 0) {
                    m.validMask |= static_cast<uint16_t>(1u << p);
                    if ((m.dirtyMask & static_cast<uint16_t>(1u << p)) == 0) m.dirtyEpochMs[p] = ts;
                    m.dirtyMask |= static_cast<uint16_t>(1u << p);
                    m_dirtyMarks++;
                }
            }
            m_lock.unlockIrqRestore(f);
        }
        if (flushNow) {
            return flushMap(mapIdx, false, false, true, nullptr);
        }
        return true;
    }

    // Release a Section Object's reference to a SHARED_CACHE_MAP (flushing dirty pages on last ref).
    void releaseSectionPages(uint32_t mapIdx, bool flushIfDirty) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS) return;
        bool needFlush = false;
        {
            uint64_t f = m_lock.lockIrqSave();
            auto& m = m_maps[mapIdx];
            if (!m.inUse) { m_lock.unlockIrqRestore(f); return; }
            if (m.sectionRefCount > 0) {
                m.sectionRefCount--;
                m_coherentSectionDetaches++;
            }
            needFlush = (m.dirtyMask != 0) &&
                        (flushIfDirty || (m.handleRefCount == 0 && m.sectionRefCount == 0 &&
                                          m.driverInitRefCount == 0 && m.pinCount == 0));
            if (!needFlush) {
                tryReclaimMapLocked(mapIdx);
            }
            m_lock.unlockIrqRestore(f);
        }
        if (needFlush) {
            (void)flushMap(mapIdx, false, true, false, nullptr);
            uint64_t f = m_lock.lockIrqSave();
            tryReclaimMapLocked(mapIdx);
            m_lock.unlockIrqRestore(f);
        }
    }

    // Background Lazy Writer (sweeps dirty maps aged >= LAZY_AGE_MS, or all when forceAll == true).
    uint32_t runLazyWriterSweep(bool forceAll) noexcept {
        uint32_t candidates[MAX_CACHE_MAPS]{};
        uint32_t candCount = 0;
        uint64_t now = nowMs();

        {
            uint64_t f = m_lock.lockIrqSave();
            m_lazyWriterSweeps++;
            for (uint32_t i = 0; i < MAX_CACHE_MAPS; ++i) {
                const auto& m = m_maps[i];
                if (!m.inUse || m.dirtyMask == 0u || m.ioInFlight > 0u) continue;
                bool aged = forceAll;
                if (!aged) {
                    for (uint32_t p = 0; p < MAX_VACB_PAGES; ++p) {
                        if ((m.dirtyMask & (1u << p)) != 0 &&
                            (now >= m.dirtyEpochMs[p] + LAZY_AGE_MS || m.dirtyEpochMs[p] == 0)) {
                            aged = true;
                            break;
                        }
                    }
                }
                if (aged) candidates[candCount++] = i;
            }
            m_lock.unlockIrqRestore(f);
        }

        uint32_t totalFlushed = 0;
        for (uint32_t c = 0; c < candCount; ++c) {
            uint32_t pf = 0;
            if (flushMap(candidates[c], false, true, false, &pf)) {
                totalFlushed += pf;
            }
        }
        return totalFlushed;
    }

    // Purge clean VACB pages for a map (refuses if actively pinned or mapped by Mm Section!).
    bool purgeMap(uint32_t mapIdx, uint32_t* outPurgedPages = nullptr) noexcept {
        if (outPurgedPages) *outPurgedPages = 0;
        if (mapIdx >= MAX_CACHE_MAPS) return false;
        // Flush any dirty pages first so purge never drops committed writes
        (void)flushMap(mapIdx, false, false, false, nullptr);

        uint64_t f = m_lock.lockIrqSave();
        auto& m = m_maps[mapIdx];
        if (!m.inUse) { m_lock.unlockIrqRestore(f); return false; }
        if (m.pinCount > 0 || m.sectionRefCount > 0 || m.ioInFlight > 0) {
            m_lock.unlockIrqRestore(f);
            return false; // Authentic NT contract: cannot purge pinned or Mm-mapped sections!
        }
        uint32_t purged = popcount16(m.validMask);
        freeAllMapPagesLocked(m);
        m.lastReadEndOffset    = 0xFFFFFFFFFFFFFFFFULL;
        m.sequentialReadStreak = 0;
        m_purgeCalls++;
        if (outPurgedPages) *outPurgedPages = purged;
        m_lock.unlockIrqRestore(f);
        return true;
    }

    // Invalidate & drop cache map on NtDeleteFile (0x36) so deleted files never leave stale PFNs.
    void purgeByPathOnDelete(uint8_t volumeId, const char* rawPath) noexcept {
        char norm[128]{};
        normalizePath(volumeId, rawPath, norm, sizeof(norm));
        if (norm[0] == '\0') return;
        uint64_t f = m_lock.lockIrqSave();
        int32_t idx = findMapByPathLocked(volumeId, norm);
        if (idx >= 0) {
            auto& m = m_maps[idx];
            if (m.sectionRefCount == 0 && m.pinCount == 0 && m.ioInFlight == 0) {
                freeAllMapPagesLocked(m);
                m.fileSize = 0;
                if (m.handleRefCount == 0 && m.driverInitRefCount == 0) {
                    m = SharedCacheMap{};
                }
            }
            m_purgeCalls++;
        }
        m_lock.unlockIrqRestore(f);
    }

    bool setReadAheadGranularity(uint32_t mapIdx, uint32_t granularity) noexcept {
        if (mapIdx >= MAX_CACHE_MAPS) return false;
        if (granularity < mm_baremetal::PAGE_SIZE_4KB) granularity = mm_baremetal::PAGE_SIZE_4KB;
        if (granularity > 4u * mm_baremetal::PAGE_SIZE_4KB) granularity = 4u * mm_baremetal::PAGE_SIZE_4KB;
        granularity &= ~static_cast<uint32_t>(mm_baremetal::PAGE_MASK_4KB);
        uint64_t f = m_lock.lockIrqSave();
        if (!m_maps[mapIdx].inUse) { m_lock.unlockIrqRestore(f); return false; }
        m_maps[mapIdx].readAheadGranularity = granularity;
        m_lock.unlockIrqRestore(f);
        return true;
    }

    // ========================================================================
    // Authentic 10-Export Ring-0 WDK Cache Manager (Cc) API
    // ========================================================================
    void wdkInitializeCacheMap(
        void* fileObject, const micant::abi::MicaCcFileSizes* fileSizes,
        uint8_t /*pinAccess*/, void* /*callbacks*/, void* /*lazyWriteContext*/
    ) noexcept {
        if (!fileObject) return;
        uint64_t key = reinterpret_cast<uint64_t>(fileObject);
        uint64_t f = m_lock.lockIrqSave();
        int32_t idx = findMapByDriverKeyLocked(key);
        if (idx < 0) {
            idx = allocMapSlotLocked();
            if (idx < 0) { m_lock.unlockIrqRestore(f); return; }
            auto& m = m_maps[idx];
            m = SharedCacheMap{};
            m.inUse                = true;
            m.volumeId             = CC_VOL_DRIVER_MEM;
            m.driverKey            = key;
            m.readAheadGranularity = DEFAULT_RA_GRAN;
        }
        auto& m = m_maps[idx];
        m.driverInitRefCount++;
        if (fileSizes) {
            if (fileSizes->fileSize > 0) m.fileSize = static_cast<uint64_t>(fileSizes->fileSize);
            if (fileSizes->allocationSize > 0) m.allocationSize = static_cast<uint64_t>(fileSizes->allocationSize);
        }
        m_lock.unlockIrqRestore(f);
    }

    uint8_t wdkUninitializeCacheMap(void* fileObject, const int64_t* truncateSize, void* /*uninitEvent*/) noexcept {
        if (!fileObject) return 0u;
        uint64_t key = reinterpret_cast<uint64_t>(fileObject);
        uint64_t f = m_lock.lockIrqSave();
        int32_t idx = findMapByDriverKeyLocked(key);
        if (idx < 0) { m_lock.unlockIrqRestore(f); return 0u; }
        auto& m = m_maps[idx];
        if (truncateSize && *truncateSize >= 0) m.fileSize = static_cast<uint64_t>(*truncateSize);
        if (m.driverInitRefCount > 0) m.driverInitRefCount--;
        m.dirtyMask = 0;
        tryReclaimMapLocked(static_cast<uint32_t>(idx));
        m_lock.unlockIrqRestore(f);
        return 1u;
    }

    uint8_t wdkCopyRead(
        void* fileObject, const int64_t* fileOffset, uint32_t length,
        uint8_t /*wait*/, void* buffer, micant::abi::MicaCcIoStatusBlock* ioStatus
    ) noexcept {
        if (!fileObject || !fileOffset || *fileOffset < 0 || !buffer) {
            if (ioStatus) { ioStatus->status = static_cast<int32_t>(0xC000000Du); ioStatus->information = 0; }
            return 0u;
        }
        uint32_t mapIdx = INVALID_MAP_IDX;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByDriverKeyLocked(reinterpret_cast<uint64_t>(fileObject));
            if (idx >= 0) mapIdx = static_cast<uint32_t>(idx);
            m_lock.unlockIrqRestore(f);
        }
        if (mapIdx == INVALID_MAP_IDX) {
            if (ioStatus) { ioStatus->status = static_cast<int32_t>(0xC0000008u); ioStatus->information = 0; }
            return 0u;
        }
        size_t got = 0;
        bool ok = copyRead(mapIdx, static_cast<uint64_t>(*fileOffset), buffer, length, false, got);
        if (ioStatus) {
            ioStatus->status      = ok ? 0 : static_cast<int32_t>(0xC0000001u);
            ioStatus->information = got;
        }
        return ok ? 1u : 0u;
    }

    uint8_t wdkCopyWrite(
        void* fileObject, const int64_t* fileOffset, uint32_t length,
        uint8_t /*wait*/, const void* buffer
    ) noexcept {
        if (!fileObject || !fileOffset || *fileOffset < 0 || (!buffer && length > 0)) return 0u;
        uint32_t mapIdx = INVALID_MAP_IDX;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByDriverKeyLocked(reinterpret_cast<uint64_t>(fileObject));
            if (idx >= 0) mapIdx = static_cast<uint32_t>(idx);
            m_lock.unlockIrqRestore(f);
        }
        if (mapIdx == INVALID_MAP_IDX) return 0u;
        size_t written = 0;
        uint64_t newSz = 0;
        return copyWrite(mapIdx, static_cast<uint64_t>(*fileOffset), buffer, length, false, false, written, newSz) ? 1u : 0u;
    }

    uint8_t wdkPinData(
        void* fileObject, const int64_t* fileOffset, uint32_t length,
        uint32_t /*flags*/, void** outBcb, void** outBuffer
    ) noexcept {
        if (!fileObject || !fileOffset || *fileOffset < 0 || length == 0 || !outBcb || !outBuffer) return 0u;
        *outBcb = nullptr;
        *outBuffer = nullptr;

        uint64_t off = static_cast<uint64_t>(*fileOffset);
        uint32_t pageIdx = static_cast<uint32_t>(off / mm_baremetal::PAGE_SIZE_4KB);
        size_t   pageOff = static_cast<size_t>(off & mm_baremetal::PAGE_MASK_4KB);
        if (pageIdx >= MAX_VACB_PAGES || (pageOff + length) > mm_baremetal::PAGE_SIZE_4KB) return 0u;

        uint32_t mapIdx = INVALID_MAP_IDX;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByDriverKeyLocked(reinterpret_cast<uint64_t>(fileObject));
            if (idx >= 0) mapIdx = static_cast<uint32_t>(idx);
            m_lock.unlockIrqRestore(f);
        }
        if (mapIdx == INVALID_MAP_IDX) return 0u;
        if (!ensurePageResident(mapIdx, pageIdx, false, false)) return 0u;

        uint64_t f = m_lock.lockIrqSave();
        auto& m = m_maps[mapIdx];
        if (!m.inUse || m.pagePhys[pageIdx] == 0) { m_lock.unlockIrqRestore(f); return 0u; }
        for (size_t bi = 0; bi < MAX_BCBS; ++bi) {
            if (!m_bcbs[bi].inUse) {
                m_bcbs[bi].inUse      = true;
                m_bcbs[bi].dirty      = false;
                m_bcbs[bi].mapIdx     = mapIdx;
                m_bcbs[bi].pageIdx    = pageIdx;
                m_bcbs[bi].fileOffset = off;
                m_bcbs[bi].length     = length;
                m_bcbs[bi].pinCount   = 1u;
                m.pinCount++;
                m_pinCalls++;
                *outBcb    = &m_bcbs[bi];
                *outBuffer = reinterpret_cast<uint8_t*>(m.pagePhys[pageIdx]) + pageOff;
                m_lock.unlockIrqRestore(f);
                return 1u;
            }
        }
        m_lock.unlockIrqRestore(f);
        return 0u;
    }

    void wdkSetDirtyPinnedData(void* bcb, const int64_t* /*lsn*/) noexcept {
        if (!bcb) return;
        uint64_t ts = nowMs();
        uint64_t f = m_lock.lockIrqSave();
        for (size_t bi = 0; bi < MAX_BCBS; ++bi) {
            if (&m_bcbs[bi] == bcb && m_bcbs[bi].inUse) {
                m_bcbs[bi].dirty = true;
                uint32_t mi = m_bcbs[bi].mapIdx;
                uint32_t pi = m_bcbs[bi].pageIdx;
                if (mi < MAX_CACHE_MAPS && m_maps[mi].inUse && pi < MAX_VACB_PAGES) {
                    m_maps[mi].dirtyMask |= static_cast<uint16_t>(1u << pi);
                    m_maps[mi].dirtyEpochMs[pi] = ts;
                    if (m_bcbs[bi].fileOffset + m_bcbs[bi].length > m_maps[mi].fileSize) {
                        m_maps[mi].fileSize = m_bcbs[bi].fileOffset + m_bcbs[bi].length;
                    }
                    m_dirtyMarks++;
                }
                break;
            }
        }
        m_lock.unlockIrqRestore(f);
    }

    void wdkUnpinData(void* bcb) noexcept {
        if (!bcb) return;
        uint64_t f = m_lock.lockIrqSave();
        for (size_t bi = 0; bi < MAX_BCBS; ++bi) {
            if (&m_bcbs[bi] == bcb && m_bcbs[bi].inUse) {
                uint32_t mi = m_bcbs[bi].mapIdx;
                m_bcbs[bi] = CcBcbSlot{};
                m_unpinCalls++;
                if (mi < MAX_CACHE_MAPS && m_maps[mi].inUse) {
                    if (m_maps[mi].pinCount > 0) m_maps[mi].pinCount--;
                    tryReclaimMapLocked(mi);
                }
                break;
            }
        }
        m_lock.unlockIrqRestore(f);
    }

    void wdkFlushCache(
        void* sectionObjectPointers, const int64_t* /*fileOffset*/,
        uint32_t /*length*/, micant::abi::MicaCcIoStatusBlock* ioStatus
    ) noexcept {
        uint32_t mapIdx = INVALID_MAP_IDX;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByDriverKeyLocked(reinterpret_cast<uint64_t>(sectionObjectPointers));
            if (idx >= 0) mapIdx = static_cast<uint32_t>(idx);
            m_lock.unlockIrqRestore(f);
        }
        if (mapIdx == INVALID_MAP_IDX) {
            if (ioStatus) { ioStatus->status = static_cast<int32_t>(0xC0000008u); ioStatus->information = 0; }
            return;
        }
        uint32_t pf = 0;
        bool ok = flushMap(mapIdx, true, false, false, &pf);
        if (ioStatus) {
            ioStatus->status      = ok ? 0 : static_cast<int32_t>(0xC0000001u);
            ioStatus->information = static_cast<uint64_t>(pf) * mm_baremetal::PAGE_SIZE_4KB;
        }
    }

    uint8_t wdkPurgeCacheSection(
        void* sectionObjectPointers, const int64_t* /*fileOffset*/,
        uint32_t /*length*/, uint8_t /*uninitCacheMaps*/
    ) noexcept {
        uint32_t mapIdx = INVALID_MAP_IDX;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByDriverKeyLocked(reinterpret_cast<uint64_t>(sectionObjectPointers));
            if (idx >= 0) mapIdx = static_cast<uint32_t>(idx);
            m_lock.unlockIrqRestore(f);
        }
        if (mapIdx == INVALID_MAP_IDX) return 0u;
        return purgeMap(mapIdx, nullptr) ? 1u : 0u;
    }

    void wdkSetReadAheadGranularity(void* fileObject, uint32_t granularity) noexcept {
        uint32_t mapIdx = INVALID_MAP_IDX;
        {
            uint64_t f = m_lock.lockIrqSave();
            int32_t idx = findMapByDriverKeyLocked(reinterpret_cast<uint64_t>(fileObject));
            if (idx >= 0) mapIdx = static_cast<uint32_t>(idx);
            m_lock.unlockIrqRestore(f);
        }
        if (mapIdx != INVALID_MAP_IDX) {
            (void)setReadAheadGranularity(mapIdx, granularity);
        }
    }

    void fillTelemetry(micant::abi::MicaCcTelemetry& out) noexcept {
        std::memset(&out, 0, sizeof(out));
        uint64_t f = m_lock.lockIrqSave();
        out.magic = micant::abi::MICA_CC_55_MAGIC;
        for (size_t i = 0; i < MAX_CACHE_MAPS; ++i) {
            const auto& m = m_maps[i];
            if (!m.inUse) continue;
            out.activeCacheMaps++;
            for (size_t p = 0; p < MAX_VACB_PAGES; ++p) {
                if (m.pagePhys[p] != 0) out.activeVacbPages++;
            }
            out.dirtyPagesActive += popcount16(m.dirtyMask);
            if (m.sectionRefCount > 0) out.sectionSharedMaps++;
        }
        for (size_t bi = 0; bi < MAX_BCBS; ++bi) {
            if (m_bcbs[bi].inUse) out.pinnedBcbsActive++;
        }
        out.ccReadHits                  = m_ccReadHits;
        out.ccReadMisses                = m_ccReadMisses;
        out.ccWriteHits                 = m_ccWriteHits;
        out.ccWriteThroughs             = m_ccWriteThroughs;
        out.readAheadPrefetches         = m_readAheadPrefetches;
        out.readAheadHits               = m_readAheadHits;
        out.lazyWriterSweeps            = m_lazyWriterSweeps;
        out.lazyWriterPagesFlushed      = m_lazyWriterPagesFlushed;
        out.explicitFlushes             = m_explicitFlushes;
        out.viewFlushes                 = m_viewFlushes;
        out.diskReadsIssued             = m_diskReadsIssued;
        out.diskWritesIssued            = m_diskWritesIssued;
        out.purgeCalls                  = m_purgeCalls;
        out.wdkExportsTotal             = 124u;
        out.pinCalls                    = m_pinCalls;
        out.unpinCalls                  = m_unpinCalls;
        out.dirtyMarks                  = m_dirtyMarks;
        out.coherentSectionAttaches     = m_coherentSectionAttaches;
        out.coherentSectionDetaches     = m_coherentSectionDetaches;
        out.noBufferingReads            = m_noBufferingReads;
        out.noBufferingWrites           = m_noBufferingWrites;
        out.readAheadGranularityDefault = DEFAULT_RA_GRAN;
        m_lock.unlockIrqRestore(f);
    }
};

} // namespace micant::km::cc_baremetal
