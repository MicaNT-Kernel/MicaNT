// ============================================================================
// MicaNT: Canonical Configuration Manager (Cm) & PE32+ Dynamic Loader (Ldr) ABI
// (include/micant/shared/abi/cm_ldr.hpp)
//
// Shared across Ring-0 ntoskrnl.exe, ntdll.dll, kernel32.dll, advapi32.dll,
// kernelbase.dll, shlwapi.dll, and native Ring-3 applications.
// Zero host STL dependencies. Clean-Room ISO C++23.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/security.hpp"

namespace micant::abi {

inline constexpr uint32_t MICA_CM_LDR_54_MAGIC           = 0x434C3534u; // 'CL54'

// Authentic Windows NT Registry Create Options
inline constexpr uint32_t MICA_REG_OPTION_NON_VOLATILE   = 0x00000000u;
inline constexpr uint32_t MICA_REG_OPTION_VOLATILE       = 0x00000001u;
inline constexpr uint32_t MICA_REG_OPTION_CREATE_LINK    = 0x00000002u;
inline constexpr uint32_t MICA_REG_OPTION_OPEN_LINK      = 0x00000008u;

// Registry Value Types (supplemental)
inline constexpr uint32_t MICA_REG_LINK                  = 6u;

// Authentic Win32 RegNotifyChangeKeyValue Filter Flags
inline constexpr uint32_t MICA_REG_NOTIFY_CHANGE_NAME       = 0x00000001u;
inline constexpr uint32_t MICA_REG_NOTIFY_CHANGE_ATTRIBUTES = 0x00000002u;
inline constexpr uint32_t MICA_REG_NOTIFY_CHANGE_LAST_SET   = 0x00000004u;
inline constexpr uint32_t MICA_REG_NOTIFY_CHANGE_SECURITY   = 0x00000008u;

// Supplemental Registry Key Access Rights (core MICA_KEY_* live in security.hpp)
inline constexpr uint32_t MICA_KEY_ENUMERATE_SUB_KEYS    = 0x0008u;
inline constexpr uint32_t MICA_KEY_NOTIFY                = 0x0010u;
inline constexpr uint32_t MICA_KEY_CREATE_LINK           = 0x0020u;
inline constexpr uint32_t MICA_KEY_DELETE                = 0x00010000u;

// Authentic PEB Module Entry Flags (MicaPebModuleEntry::flags)
inline constexpr uint32_t MICA_LDR_FLAG_EXE              = 0x00000001u;
inline constexpr uint32_t MICA_LDR_FLAG_DLL              = 0x00000002u;
inline constexpr uint32_t MICA_LDR_FLAG_DLLMAIN_CALLED   = 0x00000004u;
inline constexpr uint32_t MICA_LDR_FLAG_HAS_TLS          = 0x00000008u;
inline constexpr uint32_t MICA_LDR_LOADCOUNT_SHIFT       = 16u;
inline constexpr uint32_t MICA_LDR_LOADCOUNT_PINNED      = 0xFFFFu;

// Authentic DllMain / TLS Callback Reasons
inline constexpr uint32_t MICA_DLL_PROCESS_DETACH        = 0u;
inline constexpr uint32_t MICA_DLL_PROCESS_ATTACH        = 1u;
inline constexpr uint32_t MICA_DLL_THREAD_ATTACH         = 2u;
inline constexpr uint32_t MICA_DLL_THREAD_DETACH         = 3u;

#pragma pack(push, 1)

// SSN 0xD3: NtCreateKeyExMica (Volatile keys, Symbolic Link keys, custom options)
struct MicaCmCreateKeyExReq {
    uint64_t rootHandle;
    uint32_t options;          // MICA_REG_OPTION_NON_VOLATILE / VOLATILE / CREATE_LINK / OPEN_LINK
    uint32_t desiredAccess;
    uint32_t createIfMissing;  // 1 = CreateKeyEx, 0 = OpenKeyEx
    uint32_t outDisposition;   // 1 = CREATED_NEW_KEY, 2 = OPENED_EXISTING_KEY
    uint64_t outHandle;
    char     subKey[128];
    char     symlinkTarget[96]; // Optional initial SymbolicLinkValue when MICA_REG_OPTION_CREATE_LINK
};
static_assert(sizeof(MicaCmCreateKeyExReq) == 256, "MicaCmCreateKeyExReq must be 256 bytes");

// SSN 0xD5: NtQueryKey
struct MicaCmQueryKeyReq {
    uint64_t keyHandle;
    uint32_t outSubKeyCount;
    uint32_t outValueCount;
    uint32_t outIsVolatile;
    uint32_t outIsSymlink;
    uint32_t outHiveIdx;
    uint32_t outHasCustomSd;
    uint32_t outHiveSequence;
    uint32_t reserved;
    char     outKeyName[48];
};
static_assert(sizeof(MicaCmQueryKeyReq) == 88, "MicaCmQueryKeyReq must be 88 bytes");

// SSN 0xD6: NtNotifyChangeKey (RegNotifyChangeKeyValue)
struct MicaCmNotifyKeyReq {
    uint64_t keyHandle;
    uint64_t eventHandle;
    uint32_t watchSubtree;
    uint32_t notifyFilter;
    uint32_t asynchronous;
    uint32_t reserved;
};
static_assert(sizeof(MicaCmNotifyKeyReq) == 32, "MicaCmNotifyKeyReq must be 32 bytes");

// SSN 0xD2: NtQueryCmLdrTelemetry (Live Cm 5-Hive + Callback + PE32+ Ldr Metrics)
struct MicaCmLdrTelemetry {
    uint32_t magic;                      // MICA_CM_LDR_54_MAGIC ('CL54')
    uint32_t cmLoadedHivesMask;          // Bit 0=SYSTEM, 1=SOFTWARE, 2=SAM, 3=SECURITY, 4=DEFAULT
    uint32_t cmLoadedHiveCount;          // 5 when all canonical NT hives mounted
    uint32_t cmTotalKeys;
    uint32_t cmTotalValues;
    uint32_t cmActiveKeyHandles;
    uint32_t cmVolatileKeysActive;
    uint32_t cmSymlinkKeysActive;
    uint32_t cmCustomSdKeysActive;
    uint32_t cmActiveNotifyWatchers;
    uint32_t cmNotificationsDelivered;
    uint32_t cmRegisteredCallbacks;
    uint32_t cmCallbackInvocations;
    uint32_t cmCallbackBlocks;
    uint32_t cmKeysDeletedTotal;
    uint32_t cmHiveFlushesTotal;
    uint32_t ldrProcessModuleCount;
    uint32_t ldrForwardedExportsResolved;
    uint32_t ldrOrdinalImportsResolved;
    uint32_t ldrTlsModulesDetected;
    uint32_t ldrDynamicLoadsTotal;
    uint32_t ldrDynamicUnloadsTotal;
    uint32_t wdkExportsTotal;            // 90 authentic Ring-0 WDK exports!
    uint32_t reserved0;
    uint64_t ldrExeTlsCallbacksVa;
    uint64_t reserved[3];
};
static_assert(sizeof(MicaCmLdrTelemetry) == 128, "MicaCmLdrTelemetry must be 128 bytes");

// kernelbase.dll / shlwapi.dll DllMain stats reply (exported for live Ring-3 verification)
struct MicaDllMainStats {
    uint32_t magic;
    uint32_t attachCount;
    uint32_t detachCount;
    uint32_t lastReason;
    uint64_t lastModuleBase;
};
static_assert(sizeof(MicaDllMainStats) == 24, "MicaDllMainStats must be 24 bytes");

#pragma pack(pop)

} // namespace micant::abi
