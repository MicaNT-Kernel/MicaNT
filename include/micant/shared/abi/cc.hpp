// ============================================================================
// MicaNT: Canonical Unified Cache Manager (Cc) & Coherent Mm Section ABI
// (include/micant/shared/abi/cc.hpp)
//
// Shared across Ring-0 ntoskrnl.exe, ntdll.dll, kernel32.dll, and native
// Ring-3 applications. Zero host STL dependencies. Clean-Room ISO C++23.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint32_t MICA_CC_55_MAGIC                = 0x43433535u; // 'CC55'

// Authentic Win32 CreateFileW Caching Flags (forwarded via NtCreateFile arg4)
inline constexpr uint32_t MICA_FILE_FLAG_WRITE_THROUGH    = 0x80000000u;
inline constexpr uint32_t MICA_FILE_FLAG_NO_BUFFERING     = 0x20000000u;

// Authentic Win32 SetFilePointer Move Methods
inline constexpr uint32_t MICA_FILE_BEGIN                 = 0u;
inline constexpr uint32_t MICA_FILE_CURRENT               = 1u;
inline constexpr uint32_t MICA_FILE_END                   = 2u;

// SSN 0xDC NtControlCacheMica Operation Codes
inline constexpr uint32_t MICA_CC_CTRL_TRIGGER_LAZY_WRITE = 1u;
inline constexpr uint32_t MICA_CC_CTRL_PURGE_FILE_HANDLE  = 2u;
inline constexpr uint32_t MICA_CC_CTRL_SET_READAHEAD_GRAN = 3u;

#pragma pack(push, 1)

// SSN 0xDA: NtQueryCcTelemetryMica (Live Unified Cache Manager Telemetry)
struct MicaCcTelemetry {
    uint32_t magic;                       // MICA_CC_55_MAGIC ('CC55')
    uint32_t activeCacheMaps;             // Live SHARED_CACHE_MAP slots in RAM
    uint32_t activeVacbPages;             // Live PFN-backed 4 KiB VACB pages held by Cc
    uint32_t dirtyPagesActive;            // Dirty 4 KiB VACB pages awaiting flush/lazy write
    uint32_t pinnedBcbsActive;            // Currently pinned BCB slots (CcPinData)
    uint32_t sectionSharedMaps;           // SHARED_CACHE_MAPs actively shared with Mm Section objects
    uint32_t ccReadHits;                  // Cached page hits (0 disk reads)
    uint32_t ccReadMisses;                // Cold cache misses hydrated from NTFS 3.1 / Ext4
    uint32_t ccWriteHits;                 // Cached writes dirtied into VACB PFNs
    uint32_t ccWriteThroughs;             // FILE_FLAG_WRITE_THROUGH immediate flushes
    uint32_t readAheadPrefetches;         // Sequential read-ahead page prefetches issued
    uint32_t readAheadHits;               // Subsequent reads satisfied from prefetched VACB pages
    uint32_t lazyWriterSweeps;            // Background CcLazyWriter sweeps executed
    uint32_t lazyWriterPagesFlushed;      // Dirty pages written to disk by CcLazyWriter
    uint32_t explicitFlushes;             // FlushFileBuffers / CcFlushCache commits
    uint32_t viewFlushes;                 // FlushViewOfFile / NtFlushVirtualMemory coherent write-backs
    uint32_t diskReadsIssued;             // Underlying NTFS/Ext4 DMA reads issued by Cc
    uint32_t diskWritesIssued;            // Underlying NTFS/Ext4 DMA writes issued by Cc
    uint32_t purgeCalls;                  // CcPurgeCacheSection invalidations
    uint32_t wdkExportsTotal;             // 100 authentic Ring-0 WDK exports in ntoskrnl.def
    uint32_t pinCalls;                    // Total CcPinData calls
    uint32_t unpinCalls;                  // Total CcUnpinData calls
    uint32_t dirtyMarks;                  // Total CcSetDirtyPinnedData / PTE_DIRTY marks
    uint32_t coherentSectionAttaches;     // File-backed Mm Sections bound directly to Cc VACB PFNs
    uint32_t coherentSectionDetaches;     // File-backed Mm Sections cleanly detached from Cc
    uint32_t noBufferingReads;            // FILE_FLAG_NO_BUFFERING direct reads
    uint32_t noBufferingWrites;           // FILE_FLAG_NO_BUFFERING direct writes
    uint32_t readAheadGranularityDefault; // Default read-ahead granularity (8192 B = 2 pages)
    uint32_t reserved[4];
};

// SSN 0xDB: NtSetFilePointerMica (Win32 SetFilePointer / SetFilePointerEx)
struct MicaSetFilePointerReq {
    uint64_t fileHandle;
    int64_t  distanceToMove;
    uint32_t moveMethod;                  // MICA_FILE_BEGIN / CURRENT / END
    uint32_t reserved;
    uint64_t outNewPosition;
};

// SSN 0xDC: NtControlCacheMica (Lazy Writer Sweep / Purge / Read-Ahead Granularity)
struct MicaCcControlReq {
    uint32_t op;                          // MICA_CC_CTRL_*
    uint32_t param;                       // Granularity bytes / force flag
    uint64_t fileHandle;                  // Target file handle (for purge/readahead)
    uint32_t outValue;                    // Flushed pages / purged pages / new granularity
    uint32_t reserved;
};

#pragma pack(pop)

static_assert(sizeof(MicaCcTelemetry) == 128, "MicaCcTelemetry ABI mismatch");
static_assert(sizeof(MicaSetFilePointerReq) == 32, "MicaSetFilePointerReq ABI mismatch");
static_assert(sizeof(MicaCcControlReq) == 24, "MicaCcControlReq ABI mismatch");

} // namespace micant::abi
