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
inline constexpr uint32_t MICA_MEM_IMAGE          = 0x01000000u;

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

#pragma pack(pop)

static_assert(sizeof(MicaMemoryBasicInfo) == 48, "MicaMemoryBasicInfo must match x64 MEMORY_BASIC_INFORMATION (48 B)");

} // namespace micant::abi
