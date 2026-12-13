// ============================================================================
// MicaNT: Canonical NT I/O Manager (Io), I/O Completion Ports (IOCP) &
//         Asynchronous OVERLAPPED I/O ABI
// (include/micant/shared/abi/io.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, and native Win32 applications:
//     - Kernel I/O Completion Port handles (MICA_IOCP_HANDLE_TAG = 0x3E000000)
//     - Canonical 32-byte Windows x64 OVERLAPPED layout (MicaOverlapped)
//     - NtCreateIoCompletion (0x7E), NtSetIoCompletion (0x7F),
//       NtRemoveIoCompletion (0xA4), NtAsyncIoFile (0xA5),
//       NtCancelIoFileEx (0xA6), NtQueryIoTelemetry (0xA7)
//     - Supports BOTH BSP & Physical AP Core IOCP Worker Thread Pools,
//       offset-addressed NTFS/Ext4 async I/O, genuinely pending async NPFS
//       Pipe I/O (STATUS_PENDING -> ERROR_IO_PENDING 997), automatic
//       OVERLAPPED.hEvent signaling + IOCP packet delivery, & CancelIoEx!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include "micant/shared/abi/sync.hpp"

namespace micant::abi {

// Disjoint 8-bit handle tag for Kernel I/O Completion Port handles
inline constexpr uint64_t MICA_IOCP_HANDLE_TAG = 0x3E000000ULL;

// Authentic Windows NT Async I/O Status Codes
inline constexpr uint32_t MICA_STATUS_PENDING           = 0x00000103u; // ERROR_IO_PENDING (997)
inline constexpr uint32_t MICA_STATUS_CANCELLED         = 0xC0000120u; // ERROR_OPERATION_ABORTED (995)
inline constexpr uint32_t MICA_STATUS_NOT_FOUND         = 0xC0000225u; // ERROR_NOT_FOUND (1168)

// Canonical Windows x64 OVERLAPPED Structure (exact 32-byte Win32 layout!)
struct MicaOverlapped {
    uint64_t internal{0};     // NTSTATUS (STATUS_PENDING while pending; 0 or error on completion)
    uint64_t internalHigh{0}; // Number of bytes transferred
    uint32_t offset{0};       // File byte offset (low 32 bits)
    uint32_t offsetHigh{0};   // File byte offset (high 32 bits)
    uint64_t hEvent{0};       // Optional Event handle (bit 0 == 1 suppresses IOCP packet queuing!)
};
static_assert(sizeof(MicaOverlapped) == 32);

// Completion Packet dequeued from an IOCP
struct MicaIoCompletionPacket {
    uint64_t completionKey{0};
    uint64_t overlappedVa{0};
    uint32_t status{0};
    uint32_t bytesTransferred{0};
};
static_assert(sizeof(MicaIoCompletionPacket) == 24);

// SSN 0x7E: NtCreateIoCompletion (Create new IOCP OR associate file/pipe handle with IOCP)
struct MicaCreateIocpReq {
    uint64_t fileHandle{0};             // 0 or INVALID_HANDLE_VALUE -> create standalone IOCP; else associate!
    uint64_t existingIocpHandle{0};     // 0 -> create new IOCP; else associate fileHandle with existing IOCP
    uint64_t completionKey{0};
    uint32_t maxConcurrency{0};
    uint32_t reserved{0};
    uint64_t outIocpHandle{0};
};
static_assert(sizeof(MicaCreateIocpReq) == 40);

// SSN 0x7F: NtSetIoCompletion (PostQueuedCompletionStatus)
struct MicaSetIocpReq {
    uint64_t iocpHandle{0};
    uint64_t completionKey{0};
    uint64_t overlappedVa{0};
    uint32_t status{0};
    uint32_t bytesTransferred{0};
};
static_assert(sizeof(MicaSetIocpReq) == 32);

// SSN 0xA4: NtRemoveIoCompletion (GetQueuedCompletionStatus)
struct MicaRemoveIocpReq {
    uint64_t iocpHandle{0};
    uint64_t timeoutMs{0};              // 0=poll, 0xFFFFFFFF=INFINITE, else ms deadline
    uint64_t outCompletionKey{0};
    uint64_t outOverlappedVa{0};
    uint32_t outStatus{0};
    uint32_t outBytesTransferred{0};
    uint64_t internalDeadlineMs{0};     // Kernel retry deadline persistence across rip-=2 waits!
};
static_assert(sizeof(MicaRemoveIocpReq) == 48);

// SSN 0xA5: NtAsyncIoFile (Async OVERLAPPED Read/Write for NTFS/Ext4 Files & NPFS Pipes)
struct MicaAsyncIoReq {
    uint64_t fileHandle{0};
    uint32_t isWrite{0};                // 0 = ReadFile, 1 = WriteFile
    uint32_t length{0};
    uint64_t bufferVa{0};
    uint64_t overlappedVa{0};           // Pointer to Ring-3 MicaOverlapped
    uint32_t outBytesTransferred{0};
    uint32_t outStatus{0};
};
static_assert(sizeof(MicaAsyncIoReq) == 40);

// SSN 0xA6: NtCancelIoFileEx (CancelIoEx)
struct MicaCancelIoReq {
    uint64_t fileHandle{0};
    uint64_t overlappedVa{0};           // 0 = cancel ALL pending IRPs on fileHandle; else matching OVERLAPPED*
    uint32_t outCancelledCount{0};
    uint32_t reserved{0};
};
static_assert(sizeof(MicaCancelIoReq) == 24);

// SSN 0xA7: NtQueryIoTelemetry (Live IOCP, Async OVERLAPPED & WDK IRP Accounting)
struct MicaIoTelemetry {
    uint32_t activeIocps{0};
    uint32_t activeIocpHandles{0};
    uint32_t activeHandleAssocs{0};
    uint32_t pendingAsyncIrps{0};
    uint64_t totalIocpsCreated{0};
    uint64_t totalIocpsDestroyed{0};
    uint64_t totalPacketsPosted{0};
    uint64_t totalPacketsDequeued{0};
    uint64_t totalAsyncIosSubmitted{0};
    uint64_t totalAsyncIosCompleted{0};
    uint64_t totalAsyncIosCancelled{0};
    uint64_t totalOverlappedEventsSignaled{0};
};
static_assert(sizeof(MicaIoTelemetry) == 80);

// ============================================================================
// Milestone 53: I/O Manager Layered Stack, PnP DevNode Tree, Power Manager (Po)
//               & Filesystem Filter Manager (FltMgr) ABI (SSNs 0xCF..0xD1)
// ============================================================================

inline constexpr uint32_t MICA_IO_PNP_PO_53_MAGIC   = 0x494F3533u; // 'IO53'
inline constexpr uint32_t MICA_PNP_MAX_DEVNODES     = 16u;

// Authentic Win32 SetThreadExecutionState flags (ES_*)
inline constexpr uint32_t MICA_ES_SYSTEM_REQUIRED   = 0x00000001u;
inline constexpr uint32_t MICA_ES_DISPLAY_REQUIRED  = 0x00000002u;
inline constexpr uint32_t MICA_ES_AWAYMODE_REQUIRED = 0x00000040u;
inline constexpr uint32_t MICA_ES_CONTINUOUS        = 0x80000000u;

// PnP DevNode Lifecycle States
inline constexpr uint8_t  MICA_PNP_STATE_INIT       = 0u;
inline constexpr uint8_t  MICA_PNP_STATE_STARTED    = 1u;
inline constexpr uint8_t  MICA_PNP_STATE_QUERY_REM  = 2u;
inline constexpr uint8_t  MICA_PNP_STATE_REMOVED    = 3u;

#pragma pack(push, 1)

struct MicaPnpDevNodeInfo {
    uint32_t devNodeId;
    uint32_t parentId;
    uint8_t  bus;
    uint8_t  dev;
    uint8_t  func;
    uint8_t  classCode;
    uint8_t  subClass;
    uint8_t  progIf;
    uint8_t  pnpState;
    uint8_t  powerStateD;     // 1=D0, 2=D1, 3=D2, 4=D3
    uint16_t vendorId;
    uint16_t deviceId;
    uint8_t  pmCapSupported;  // 1 if hardware PCIe Power Management Cap (CapID 0x01) present
    uint8_t  pmCapOffset;     // PCI config space offset of PM capability
    uint8_t  stackDepth;      // 1=PDO, 2=PDO+FDO, 3+=PDO+FDO+Filter(s)
    uint8_t  isPci;
    char     instanceId[48];
    char     hardwareId[32];
    char     driverName[24];
};
static_assert(sizeof(MicaPnpDevNodeInfo) == 128, "MicaPnpDevNodeInfo must be 128 bytes");

struct MicaPnpTreeSnapshot {
    uint32_t           totalDevNodes;
    uint32_t           startedDevNodes;
    uint32_t           pciDevNodes;
    uint32_t           attachedFilters;
    uint32_t           pnpIrpsDispatched;
    uint32_t           pmCapableDevices;
    uint32_t           reserved0;
    uint32_t           reserved1;
    MicaPnpDevNodeInfo nodes[MICA_PNP_MAX_DEVNODES];
};
static_assert(sizeof(MicaPnpTreeSnapshot) == 32 + 16 * 128, "MicaPnpTreeSnapshot ABI mismatch");

struct MicaIoPnpPoScaleTelemetry {
    uint32_t magic;                      // MICA_IO_PNP_PO_53_MAGIC ('IO53')
    uint32_t pnpTotalDevNodes;
    uint32_t pnpStartedDevNodes;
    uint32_t pnpPciDevNodes;
    uint32_t pnpAttachedFilters;
    uint32_t pnpIrpsDispatched;
    uint32_t ioLayeredIrpsCalled;
    uint32_t ioCompletionsUnwound;
    uint32_t ioAllocatedIrpsActive;
    uint32_t poSystemState;              // 1 = PowerSystemWorking (S0)
    uint32_t poSupportedSStatesMask;     // Bitmask: (1<<0)=S0, (1<<3)=S3, (1<<4)=S4, (1<<5)=S5
    uint32_t poCallerExecState;          // Caller process ES_* flags
    uint32_t poSystemRequiredRefs;       // Global active ES_SYSTEM_REQUIRED refcount
    uint32_t poDisplayRequiredRefs;      // Global active ES_DISPLAY_REQUIRED refcount
    uint32_t poPowerIrpsDispatched;
    uint32_t poDStateTransitions;
    uint32_t poPciPmDevices;
    uint32_t fltRegisteredFilters;
    uint32_t fltActiveFilters;
    uint32_t fltPreOpsTotal;
    uint32_t fltPostOpsTotal;
    uint32_t fltBlockedOpsTotal;
    uint32_t fltAltitudeOrderViolations;
    uint32_t wdkExportsTotal;            // 88 authentic Ring-0 WDK exports
    uint64_t ioTotalIrpsAllDrivers;
    uint64_t poLastTransitionDevId;
    uint32_t poLastFromD;
    uint32_t poLastToD;
    uint64_t fltBytesObservedTotal;
    uint64_t reserved[4];
};
static_assert(sizeof(MicaIoPnpPoScaleTelemetry) == 160, "MicaIoPnpPoScaleTelemetry must be 160 bytes");

#pragma pack(pop)

} // namespace micant::abi
