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

#pragma pack(pop)

static_assert(sizeof(MicaMemoryBasicInfo) == 48, "MicaMemoryBasicInfo must match x64 MEMORY_BASIC_INFORMATION (48 B)");
static_assert(sizeof(MicaMemoryStatusEx) == 64, "MicaMemoryStatusEx must match x64 MEMORYSTATUSEX (64 B)");
static_assert(sizeof(MicaWorkingSetQuotaReq) == 24, "MicaWorkingSetQuotaReq ABI mismatch");
static_assert(sizeof(MicaLockVmReq) == 24, "MicaLockVmReq ABI mismatch");
static_assert(sizeof(MicaHmbMmTelemetry) == 288, "MicaHmbMmTelemetry ABI mismatch");

} // namespace micant::abi
