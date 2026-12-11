// ============================================================================
// MicaNT: Canonical Shared Memory Manager & NT Section Object ABI
// (include/micant/shared/abi/mm.hpp)
//
// Description:
//   Single canonical freestanding ABI contract shared across Ring-0 ntoskrnl.exe
//   (BareMetalMemoryManager / BareMetalSectionManager) and Ring-3 System32 DLLs
//   (ntdll.dll / kernel32.dll) for:
//     - NtCreateSection (0x4A) / NtOpenSection (0x3A)
//     - NtMapViewOfSection (0x28) / NtUnmapViewOfSection (0x2A)
//     - NtProtectVirtualMemory (0x50) / NtQueryVirtualMemory (0x23)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

inline constexpr uint64_t MICA_SECTION_HANDLE_TAG = 0x5E000000ULL;

// Win32 / NT Virtual Memory State & Type Flags
inline constexpr uint32_t MICA_MEM_COMMIT         = 0x00001000u;
inline constexpr uint32_t MICA_MEM_RESERVE        = 0x00002000u;
inline constexpr uint32_t MICA_MEM_DECOMMIT       = 0x00004000u;
inline constexpr uint32_t MICA_MEM_RELEASE        = 0x00008000u;
inline constexpr uint32_t MICA_MEM_FREE           = 0x00010000u;
inline constexpr uint32_t MICA_MEM_PRIVATE        = 0x00020000u;
inline constexpr uint32_t MICA_MEM_MAPPED         = 0x00040000u;
inline constexpr uint32_t MICA_MEM_RESET          = 0x00080000u;
inline constexpr uint32_t MICA_MEM_IMAGE          = 0x01000000u;
inline constexpr uint32_t MICA_MEM_LARGE_PAGES    = 0x20000000u;
inline constexpr uint32_t MICA_MEM_HUGE_1GB       = 0x40000000u; // Hardware 1 GiB Huge Page (PDPTE.PS = 1)

// Milestone 51 Working-Set & NUMA Flags
inline constexpr uint32_t MICA_WS_TRIM_TO_MODIFIED      = 0x00000001u; // Move trimmed dirty pages to NT Modified Page List
inline constexpr uint32_t MICA_FLUSH_MOD_RUN_WRITER     = 0x00000001u; // Trigger MiModifiedPageWriter -> HMB 2.0 + Standby
inline constexpr uint32_t MICA_FLUSH_MOD_RUN_ZERO_THRD  = 0x00000002u; // Trigger MiZeroPageThread Free -> Zeroed scrub
inline constexpr uint32_t MICA_NUMA_NO_PREFERRED_NODE   = 0xFFFFFFFFu;

// NT QuerySystemInformation / SetInformationProcess Memory Classes
inline constexpr uint32_t MICA_SYSINFO_PERFORMANCE       = 0x02u; // GlobalMemoryStatusEx (MicaMemoryStatusEx)
inline constexpr uint32_t MICA_PROCESS_INFO_QUOTA_LIMITS = 0x01u; // SetProcessWorkingSetSize / EmptyWorkingSet

// Win32 / NT Page Protection Flags
inline constexpr uint32_t MICA_PAGE_NOACCESS          = 0x00000001u;
inline constexpr uint32_t MICA_PAGE_READONLY          = 0x00000002u;
inline constexpr uint32_t MICA_PAGE_READWRITE         = 0x00000004u;
inline constexpr uint32_t MICA_PAGE_WRITECOPY         = 0x00000008u;
inline constexpr uint32_t MICA_PAGE_EXECUTE           = 0x00000010u;
inline constexpr uint32_t MICA_PAGE_EXECUTE_READ      = 0x00000020u;
inline constexpr uint32_t MICA_PAGE_EXECUTE_READWRITE = 0x00000040u;
inline constexpr uint32_t MICA_PAGE_EXECUTE_WRITECOPY = 0x00000080u;
inline constexpr uint32_t MICA_PAGE_GUARD             = 0x00000100u;

// NT Section Allocation & View Access Flags
inline constexpr uint32_t MICA_SEC_COMMIT          = 0x08000000u;
inline constexpr uint32_t MICA_FILE_MAP_COPY       = 0x00000001u;
inline constexpr uint32_t MICA_FILE_MAP_WRITE      = 0x00000002u;
inline constexpr uint32_t MICA_FILE_MAP_READ       = 0x00000004u;
inline constexpr uint32_t MICA_FILE_MAP_ALL_ACCESS = 0x000F001Fu;

// NT Memory Exception Status Codes
inline constexpr uint32_t MICA_STATUS_GUARD_PAGE_VIOLATION = 0x80000001u;
inline constexpr uint32_t MICA_STATUS_STACK_OVERFLOW       = 0xC00000FDu;

#pragma pack(push, 1)

struct MicaCreateSectionReq {
    uint64_t fileHandle;           // 0 or ~0ULL = pagefile-backed shared memory; else open NTFS/Ext4 file handle
    uint64_t maximumSize;          // Requested byte size (0 = inherit backing file size)
    uint32_t pageProtection;       // PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, etc.
    uint32_t allocationAttributes; // SEC_COMMIT
    uint64_t outSectionHandle;     // Returned MICA_SECTION_HANDLE_TAG | slot
    char     name[64];             // Optional case-insensitive Object Manager name (e.g. "Global\\MicaNtSec32")
};

struct MicaMapViewReq {
    uint64_t sectionHandle;
    uint64_t baseAddress;          // 0 = kernel selects free VA in caller's CR3 VAD table
    uint64_t sectionOffset;        // Must be 4 KiB aligned
    uint64_t viewSize;             // 0 = entire section from sectionOffset
    uint32_t win32Protect;         // Requested PAGE_* protection (clamped by section maxProtect)
    uint32_t reserved;
    uint64_t outBaseAddress;       // Mapped virtual address in caller's isolated CR3
    uint64_t outViewSize;          // Actual page-aligned mapped view byte length
};

struct MicaProtectVmReq {
    uint64_t baseAddress;
    uint64_t regionSize;
    uint32_t newProtect;
    uint32_t outOldProtect;
};

// Binary-compatible with 64-bit Windows MEMORY_BASIC_INFORMATION (48 bytes exact)
struct MicaMemoryBasicInfo {
    uint64_t baseAddress;
    uint64_t allocationBase;
    uint32_t allocationProtect;
    uint16_t partitionId;
    uint16_t reserved0;
    uint64_t regionSize;
    uint32_t state;
    uint32_t protect;
    uint32_t type;
    uint32_t reserved1;
};

// Binary-compatible with 64-bit Windows MEMORYSTATUSEX (64 bytes exact)
struct MicaMemoryStatusEx {
    uint32_t dwLength;
    uint32_t dwMemoryLoad;
    uint64_t ullTotalPhys;
    uint64_t ullAvailPhys;
    uint64_t ullTotalPageFile;
    uint64_t ullAvailPageFile;
    uint64_t ullTotalVirtual;
    uint64_t ullAvailVirtual;
    uint64_t ullAvailExtendedVirtual;
};

// NtSetInformationProcess (Class 0x01 = ProcessQuotaLimits) / SetProcessWorkingSetSize
struct MicaWorkingSetQuotaReq {
    uint64_t minWorkingSetSize; // ~0ULL = EmptyWorkingSet (trim all unlocked dirty pages to HMB 2.0!)
    uint64_t maxWorkingSetSize; // ~0ULL = EmptyWorkingSet
    uint32_t outPagesTrimmed;
    uint32_t flags;
};

// NtLockVirtualMemory (0xB9) / NtUnlockVirtualMemory (0xBA) / NtFlushVirtualMemory (0xBB)
struct MicaLockVmReq {
    uint64_t baseAddress;
    uint64_t regionSize;
    uint32_t outPagesAffected;
    uint32_t reserved;
};

// Milestone 48: Full HMB 2.0 + Windows NT Memory Manager (Mm/VMM) Live Hardware Telemetry (SSN 0xB8)
struct MicaHmbMmTelemetry {
    uint64_t hmbMagic;               // 0x4D454D4E45564148 ("HAVENMEM")
    uint32_t hmbVersion;             // 0x00020000 (HMB Spec 2.0)
    uint32_t hmbMounted;             // 1 if C:\pagefile.hmb verified & mounted via NVMe/AHCI DMA
    uint64_t hmbBaseLba;             // Physical disk LBA of Slot 0 (O(1) stride: LBA = Base + (slot << 3))
    uint64_t hmbTotalSlots;          // Total 4 KiB HMB swap slots
    uint64_t hmbActiveSlots;         // Currently occupied HMB swap slots (must drop to 0 on exit!)
    uint64_t hmbFreeSlots;           // Available HMB swap slots
    uint64_t hmbPageOuts;            // Total HMB page-outs across all tiers
    uint64_t hmbPageIns;             // Total HMB page-ins across all tiers
    uint64_t hmbZeroDedupHits;       // Tier 1a: 1-bit Zero-Page Deduplication hits (4096 B -> 0 B)
    uint64_t hmbPatternDedupHits;    // Tier 1b: 8-byte Repeating-Quadword Pattern Dedup hits (4096 B -> 8 B)
    uint64_t hmbZSwapHits;           // Tier 2: In-RAM Bit-Packed Z-Swap decompression hits
    uint64_t hmbZSwapActiveSlots;    // Currently active Tier 2 compressed RAM slots
    uint64_t hmbDiskSwapOuts;        // Tier 3: Real NVMe/AHCI DMA writes to C:\pagefile.hmb
    uint64_t hmbDiskSwapIns;         // Tier 3: Real NVMe/AHCI DMA reads from C:\pagefile.hmb
    uint64_t hmbSectorsWritten;      // Real 512B hardware DMA sectors written to pagefile.hmb
    uint64_t hmbSectorsRead;         // Real 512B hardware DMA sectors read from pagefile.hmb
    uint64_t hmbBytesSaved;          // Cumulative bytes saved by Tier 1a/1b dedup + Tier 2 compression
    uint64_t hmbClusterBursts;       // 32 KiB clustered DMA burst prefetches
    uint64_t pfnTotalPages;          // HMB 64-bit bit-vector PFN DB total 4 KiB frames
    uint64_t pfnFreePages;           // Free 4 KiB physical frames
    uint64_t pfnAllocatedPages;      // Allocated 4 KiB physical frames
    uint64_t pfnLockedPages;         // VirtualLock / MmProbeAndLockPages pinned frames
    uint64_t pfnLargePages2Mb;       // Active hardware 2 MiB Large Pages (PDE.PS == 1)
    uint64_t mmTransitionFaults;     // Total transparent #PF PTE_TRANSITION resolutions (all cores)
    uint64_t mmApTransitionFaults;   // Physical AP Core 1..3 transparent #PF PTE_TRANSITION resolutions
    uint64_t mmWorkingSetTrims;      // Total EmptyWorkingSet / SetProcessWorkingSetSize trim passes
    uint64_t mmPagesTrimmed;         // Total pages paged out via HMB working-set trim
    uint64_t mmResetPagesDiscarded;  // Total pages discarded via MEM_RESET -> Tier-1 Zero
    uint64_t mmFlushedSectionPages;  // Total dirty file-backed section pages flushed via NtFlushVirtualMemory
    uint64_t kpoolTotalSlots;        // HMB 64-bit bit-vector Kernel Pool total fixed-stride slots
    uint64_t kpoolActiveSlots;       // HMB Kernel Pool currently active slots
    uint64_t kpoolTotalAllocs;       // Total ExAllocatePoolWithTag / ExAllocatePool2 calls
    uint64_t kpoolTotalFrees;        // Total ExFreePool true O(1) bit-clear reclamations
    uint64_t kpoolBytesInUse;        // Current active bytes in HMB Kernel Pool
    char     hmbTransport[16];       // "NVMe 1.4 DMA" or "AHCI SATA DMA"
};

// Milestone 51: NtAllocateVirtualMemoryEx (SSN 0xC7) — NUMA-Aware & 1 GiB Huge Page Allocator
struct MicaAllocVmExReq {
    uint64_t baseAddress;            // Optional requested VA (0 = kernel selects)
    uint64_t regionSize;             // Requested byte length
    uint32_t allocType;              // MEM_COMMIT | MEM_RESERVE | MEM_LARGE_PAGES | MICA_MEM_HUGE_1GB
    uint32_t protect;                // PAGE_* protection
    uint32_t preferredNode;          // ACPI SRAT NUMA node (0..3) or MICA_NUMA_NO_PREFERRED_NODE
    uint32_t reserved0;
    uint64_t outBaseAddress;         // Mapped virtual address in caller's CR3
    uint64_t outPhysAddr;            // Backing physical address of first frame (proves SRAT range / 1 GiB align)
    uint32_t outNodeId;              // Actual SRAT NUMA node ID backing the allocated frames
    uint32_t outPageSizeShift;       // 12 (4 KiB), 21 (2 MiB PDE.PS=1), or 30 (1 GiB PDPTE.PS=1)
};

// Milestone 51: NtFlushModifiedPagesMica (SSN 0xCB) — MiModifiedPageWriter & MiZeroPageThread Control
struct MicaFlushModifiedReq {
    uint32_t maxPagesToWrite;        // 0 = flush all currently queued modified pages
    uint32_t flags;                  // MICA_FLUSH_MOD_RUN_WRITER | MICA_FLUSH_MOD_RUN_ZERO_THRD
    uint32_t outPagesWrittenToHmb;   // Pages drained from Modified List into HMB 2.0 (Tier 1/2/3)
    uint32_t outPagesMovedToStandby; // Cleaned physical frames placed onto NT Standby Page List
    uint32_t outPagesZeroed;         // Free frames scrubbed by MiZeroPageThread onto Zeroed List
    uint32_t reserved0;
};

// Milestone 51: Production-Scale Mm/HMB 2.0 + Scheduler/SMP Telemetry (SSN 0xCA)
struct MicaMmSchedScaleTelemetry {
    uint32_t magic;                  // 0x4D533531 ('MS51')
    uint32_t pfnSegmentCount;        // Base Segment 0 + dynamically discovered UEFI EfiConventionalMemory segments
    uint64_t pfnTotalPagesAllSegments;
    uint64_t pfnFreePagesAllSegments;
    uint32_t numaNodeCount;          // Hardware ACPI SRAT NUMA proximity domains (1..4)
    uint32_t cpuSupports1GbPages;    // CPUID 0x80000001 EDX[26] (Page1GB)
    uint64_t numaNodePages[4];       // Total 4 KiB frames per SRAT NUMA node
    uint64_t numaNodeFreePages[4];   // Free 4 KiB frames per SRAT NUMA node
    uint64_t numaNodeAllocs[4];      // Cumulative NUMA-targeted allocations per node
    uint32_t hugePages1GbTotal;      // Clean 1 GiB-aligned UEFI conventional RAM arenas discovered
    uint32_t hugePages1GbActive;     // Currently mapped hardware 1 GiB PDPTE.PS=1 huge pages
    uint64_t hugePages1GbAllocCount; // Total 1 GiB huge page allocations
    uint64_t hugePages1GbFreeCount;  // Total 1 GiB huge page reclamations
    uint32_t zeroedListCount;        // Current pages on NT Zeroed Page List
    uint32_t freeListCount;          // Current pages on NT Free Page List (unscrubbed)
    uint32_t standbyListCount;       // Current pages on NT Standby Page List (soft-fault reclaimable!)
    uint32_t modifiedListCount;      // Current pages on NT Modified Page List (awaiting MiModifiedPageWriter)
    uint64_t softFaultsFromModified; // 0-I/O soft-fault transitions reclaimed directly from Modified List
    uint64_t softFaultsFromStandby;  // 0-I/O soft-fault transitions reclaimed directly from Standby List
    uint64_t modifiedWriterRuns;     // MiModifiedPageWriter passes executed
    uint64_t modifiedPagesFlushed;   // Dirty pages written to HMB 2.0 & moved to Standby List
    uint64_t zeroThreadRuns;         // MiZeroPageThread passes executed
    uint64_t zeroThreadPagesScrubbed;// Free pages zeroed & promoted to Zeroed List
    uint32_t kpoolDynamicPagesActive;// Active dynamically expanded PFN slab pages in HMB Kernel Pool
    uint32_t kpoolDynamicPagesPeak;  // Peak dynamic PFN slab pages in HMB Kernel Pool
    uint64_t kpoolDynamicAllocs;     // Allocations served from dynamic slab pages
    uint64_t kpoolDynamicFrees;      // Frees returned to dynamic slab pages
    uint32_t kpoolBigPoolActive;     // Active > 4 KiB contiguous big-pool allocations
    uint32_t activeGroupCount;       // NT Processor Groups active (>= 1)
    uint64_t kpoolBigPoolAllocs;     // Cumulative > 4 KiB big-pool allocations
    uint64_t kpoolBigPoolFrees;      // Cumulative > 4 KiB big-pool frees
    uint64_t kpoolBigPoolBytesInUse; // Active big-pool bytes in use
    uint32_t maxGroupCount;          // Maximum NT Processor Groups supported
    uint32_t cpuSetCount;            // Active Windows CPU Set descriptors populated from MADT+SRAT
    uint64_t cpuSetDispatches;       // Scheduler dispatches constrained by Process/Thread CPU Sets
    uint64_t groupAffinitySwitches;  // Group affinity transitions applied
    uint64_t jobCpuRateThrottles;    // Hard-cap Job Object CPU Rate throttle events enforced by 100 Hz timer
    uint64_t jobCpuRateWindowResets; // 200 ms CPU Rate budget window replenishments
};

#pragma pack(pop)

static_assert(sizeof(MicaMemoryBasicInfo) == 48, "MicaMemoryBasicInfo must match x64 MEMORY_BASIC_INFORMATION (48 B)");
static_assert(sizeof(MicaMemoryStatusEx) == 64, "MicaMemoryStatusEx must match x64 MEMORYSTATUSEX (64 B)");
static_assert(sizeof(MicaWorkingSetQuotaReq) == 24, "MicaWorkingSetQuotaReq ABI mismatch");
static_assert(sizeof(MicaLockVmReq) == 24, "MicaLockVmReq ABI mismatch");
static_assert(sizeof(MicaHmbMmTelemetry) == 288, "MicaHmbMmTelemetry ABI mismatch");
static_assert(sizeof(MicaAllocVmExReq) == 56, "MicaAllocVmExReq ABI mismatch");
static_assert(sizeof(MicaFlushModifiedReq) == 24, "MicaFlushModifiedReq ABI mismatch");
static_assert(sizeof(MicaMmSchedScaleTelemetry) == 312, "MicaMmSchedScaleTelemetry ABI mismatch");

} // namespace micant::abi
