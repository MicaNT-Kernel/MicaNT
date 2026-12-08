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

} // namespace micant::abi
