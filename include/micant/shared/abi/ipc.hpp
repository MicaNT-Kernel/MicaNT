// ============================================================================
// MicaNT: Canonical NT Inter-Process Communication ABI
//         (NPFS Named & Anonymous Pipes, ALPC Ports & STARTUPINFO Stdio)
// (include/micant/shared/abi/ipc.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll, kernel32.dll, and native Win32 applications:
//     - NPFS Named & Anonymous Pipes (MICA_PIPE_HANDLE_TAG = 0x34000000):
//         * Byte-stream AND Message-framed modes (PIPE_TYPE_BYTE / PIPE_TYPE_MESSAGE)
//         * Duplex / Inbound / Outbound access, PeekNamedPipe, ConnectNamedPipe,
//           DisconnectNamedPipe, WaitNamedPipeW, CreatePipe, ERROR_BROKEN_PIPE EOF
//     - Authentic Windows NT ALPC Local Procedure Call Ports (MICA_ALPC_HANDLE_TAG = 0x38000000):
//         * Named \RPC Control\<name> server connection ports
//         * NtAlpcCreatePort, NtAlpcConnectPort, NtAlpcAcceptConnectPort,
//           NtAlpcSendWaitReceivePort with canonical PORT_MESSAGE headers
//           (ClientId.UniqueProcess / UniqueThread / MessageId kernel-stamped!)
//     - Authentic Win32 STARTUPINFOW (STARTF_USESTDHANDLES = 0x100) + PEB stdio
//       handle slots (PEB+0x90 StdInput, PEB+0x98 StdOutput, PEB+0xA0 StdError)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>

namespace micant::abi {

// Disjoint 8-bit handle tags for NPFS Pipes and ALPC Ports
inline constexpr uint64_t MICA_PIPE_HANDLE_TAG = 0x34000000ULL;
inline constexpr uint64_t MICA_ALPC_HANDLE_TAG = 0x38000000ULL;

// Internal Ring-0 sentinel signaling KiSystemCall64MultiProc to block & retry syscall
inline constexpr uint64_t MICA_IPC_WOULD_BLOCK = 0xFFFFFFFFFFFFB10CULL;

// Canonical PEB Stdio Handle Offsets (PEB is at 0x80'00300000, TlsBitmap at +0x80)
inline constexpr uint32_t MICA_PEB_STDIN_OFFSET  = 0x0090u;
inline constexpr uint32_t MICA_PEB_STDOUT_OFFSET = 0x0098u;
inline constexpr uint32_t MICA_PEB_STDERR_OFFSET = 0x00A0u;

// Win32 STARTUPINFO flags
inline constexpr uint32_t MICA_STARTF_USESTDHANDLES = 0x00000100u;
inline constexpr uint32_t MICA_STARTF_USETOKEN      = 0x00010000u; // CreateProcessAsUserW primary token handle

// Canonical NT Pipe & ALPC Status Codes
inline constexpr uint32_t MICA_STATUS_PIPE_CONNECTED     = 0xC00000B2u;
inline constexpr uint32_t MICA_STATUS_PIPE_BUSY          = 0xC00000AEu;
inline constexpr uint32_t MICA_STATUS_PIPE_BROKEN        = 0xC000014Bu; // ERROR_BROKEN_PIPE (109)
inline constexpr uint32_t MICA_STATUS_PIPE_DISCONNECTED  = 0xC00000B0u;
inline constexpr uint32_t MICA_STATUS_PIPE_EMPTY         = 0xC00000D9u;
inline constexpr uint32_t MICA_STATUS_PIPE_LISTENING     = 0xC00000B3u;
inline constexpr uint32_t MICA_STATUS_PORT_DISCONNECTED  = 0xC0000037u;
inline constexpr uint32_t MICA_STATUS_PORT_CONNECTION_REFUSED = 0xC0000041u;
inline constexpr uint32_t MICA_STATUS_BUFFER_TOO_SMALL   = 0xC0000023u;
inline constexpr uint32_t MICA_STATUS_MORE_DATA          = 0x80000005u; // ERROR_MORE_DATA (234)

// Pipe Open & Pipe Mode Flags (Authentic Win32 Constants)
inline constexpr uint32_t MICA_PIPE_ACCESS_INBOUND   = 0x00000001u;
inline constexpr uint32_t MICA_PIPE_ACCESS_OUTBOUND  = 0x00000002u;
inline constexpr uint32_t MICA_PIPE_ACCESS_DUPLEX    = 0x00000003u;
inline constexpr uint32_t MICA_PIPE_TYPE_BYTE        = 0x00000000u;
inline constexpr uint32_t MICA_PIPE_TYPE_MESSAGE     = 0x00000004u;
inline constexpr uint32_t MICA_PIPE_READMODE_BYTE    = 0x00000000u;
inline constexpr uint32_t MICA_PIPE_READMODE_MESSAGE = 0x00000002u;
inline constexpr uint32_t MICA_PIPE_WAIT             = 0x00000000u;
inline constexpr uint32_t MICA_PIPE_NOWAIT           = 0x00000001u;

// Authentic NT Pipe FSCTL Codes (NtFsControlFile SSN 0x66)
inline constexpr uint32_t MICA_FSCTL_PIPE_LISTEN     = 0x00110008u; // ConnectNamedPipe
inline constexpr uint32_t MICA_FSCTL_PIPE_DISCONNECT = 0x00110004u; // DisconnectNamedPipe
inline constexpr uint32_t MICA_FSCTL_PIPE_PEEK       = 0x0011400Cu; // PeekNamedPipe
inline constexpr uint32_t MICA_FSCTL_PIPE_WAIT       = 0x00110018u; // WaitNamedPipeW
inline constexpr uint32_t MICA_FSCTL_PIPE_TRANSCEIVE = 0x0011C017u; // TransactNamedPipe

// Authentic NT ALPC Message Types (PORT_MESSAGE.Type)
inline constexpr uint16_t MICA_LPC_REQUEST            = 1u;
inline constexpr uint16_t MICA_LPC_REPLY              = 2u;
inline constexpr uint16_t MICA_LPC_DATAGRAM           = 3u;
inline constexpr uint16_t MICA_LPC_PORT_CLOSED        = 5u;
inline constexpr uint16_t MICA_LPC_CONNECTION_REQUEST = 10u;

// ALPC SendWaitReceive Flags
inline constexpr uint32_t MICA_ALPC_MSGFLG_NONBLOCK     = 0x00010000u; // Return MICA_IPC_WOULD_BLOCK immediately if empty
inline constexpr uint32_t MICA_ALPC_MSGFLG_SYNC_REQUEST = 0x00020000u;
inline constexpr uint32_t MICA_ALPC_INTERNAL_SENT       = 0x80000000u; // Kernel retry guard (never double-send!)

inline constexpr uint32_t MICA_ALPC_MAX_PAYLOAD = 512u;

// Startup Stdio & Primary Token Payload passed on NtCreateUserProcess (SSN 0x58 arg3)
struct MicaStartupStdio {
    uint32_t flags{0}; // MICA_STARTF_USESTDHANDLES | MICA_STARTF_USETOKEN
    uint32_t reserved{0};
    uint64_t hStdInput{0};
    uint64_t hStdOutput{0};
    uint64_t hStdError{0};
    uint64_t hPrimaryToken{0}; // Optional CreateProcessAsUserW primary token handle
};
static_assert(sizeof(MicaStartupStdio) == 40);

// Request for NtCreateNamedPipeFile (SSN 0x65) — handles both Named Pipes & CreatePipe anonymous pair!
struct MicaCreatePipeReq {
    char     name[64]{};        // Empty -> anonymous CreatePipe pair; else "\Device\NamedPipe\..." or "\\.\pipe\..."
    uint32_t openMode{MICA_PIPE_ACCESS_DUPLEX};
    uint32_t pipeMode{MICA_PIPE_TYPE_BYTE};
    uint32_t maxInstances{4u};
    uint32_t outBufferSize{4096u};
    uint32_t inBufferSize{4096u};
    uint32_t handleAttributes{0}; // MICA_OBJ_INHERIT
    uint64_t outServerOrReadHandle{0};
    uint64_t outWriteHandle{0};   // Populated for anonymous CreatePipe!
};
static_assert(sizeof(MicaCreatePipeReq) == 104);

// Request for NtFsControlFile (SSN 0x66)
struct MicaPipeFsctlReq {
    uint64_t handle{0};
    uint32_t fsctlCode{0};
    uint32_t flags{0};
    uint64_t inBufVa{0};
    uint32_t inBufLen{0};
    uint32_t outBufLen{0};
    uint64_t outBufVa{0};
    uint32_t outBytesRead{0};
    uint32_t outTotalBytesAvail{0};
    uint32_t outBytesLeftThisMsg{0};
    uint32_t timeoutMs{0};
    char     pipeName[64]{}; // Used by FSCTL_PIPE_WAIT (WaitNamedPipeW)
};
static_assert(sizeof(MicaPipeFsctlReq) == 120);

// Canonical 40-byte Windows x64 PORT_MESSAGE Header for ALPC
struct MicaAlpcPortMessage {
    uint16_t dataLength{0};
    uint16_t totalLength{0};
    uint16_t type{0};         // MICA_LPC_REQUEST / REPLY / DATAGRAM / CONNECTION_REQUEST / PORT_CLOSED
    uint16_t dataInfoOffset{0};
    uint32_t clientPid{0};    // Kernel-stamped sender PID (unforgeable!)
    uint32_t clientTid{0};    // Kernel-stamped sender TID
    uint32_t messageId{0};    // Kernel-assigned unique message ID
    uint32_t callbackId{0};
    uint64_t contextValue{0}; // Server port context value
    uint64_t reserved{0};
};
static_assert(sizeof(MicaAlpcPortMessage) == 40);

// Complete Fixed-Capacity ALPC Packet Buffer (Header + up to 512 B payload)
struct MicaAlpcMessagePacket {
    MicaAlpcPortMessage header{};
    uint8_t             data[MICA_ALPC_MAX_PAYLOAD]{};
};
static_assert(sizeof(MicaAlpcMessagePacket) == 552);

struct MicaAlpcCreatePortReq {
    char     portName[64]{}; // e.g. "\RPC Control\MicaM37Port"
    uint32_t maxMessageLength{MICA_ALPC_MAX_PAYLOAD};
    uint32_t flags{0};
    uint64_t outPortHandle{0};
};
static_assert(sizeof(MicaAlpcCreatePortReq) == 80);

struct MicaAlpcConnectPortReq {
    char     portName[64]{};
    uint32_t flags{0};
    uint32_t connectDataLen{0};
    uint64_t connectDataVa{0};
    uint64_t outClientPortHandle{0};
    uint32_t outConnectDataLen{0};
    uint32_t internalState{0}; // Kernel retry state (0=new, >0=connSlot+1 waiting for accept)
};
static_assert(sizeof(MicaAlpcConnectPortReq) == 96);

struct MicaAlpcAcceptPortReq {
    uint64_t connectionPortHandle{0};
    uint32_t acceptConnection{1u}; // 1=Accept, 0=Reject
    uint32_t messageId{0};         // Matches ConnectionRequest messageId
    uint64_t portContext{0};
    uint64_t replyDataVa{0};
    uint32_t replyDataLen{0};
    uint32_t reserved{0};
    uint64_t outServerCommHandle{0};
};
static_assert(sizeof(MicaAlpcAcceptPortReq) == 48);

struct MicaAlpcSendWaitRecvReq {
    uint64_t portHandle{0};
    uint32_t flags{0};
    uint32_t reserved{0};
    uint64_t sendPacketVa{0}; // Optional MicaAlpcMessagePacket* to send
    uint64_t recvPacketVa{0}; // Optional MicaAlpcMessagePacket* to receive
    uint32_t pendingReplyMsgId{0};
    uint32_t outStatus{0};
};
static_assert(sizeof(MicaAlpcSendWaitRecvReq) == 40);

struct MicaIpcTelemetry {
    uint32_t activePipes{0};
    uint32_t activePipeHandles{0};
    uint64_t totalPipesCreated{0};
    uint64_t totalPipesDestroyed{0};
    uint64_t totalPipeBytesTransferred{0};
    uint64_t totalPipeMessagesTransferred{0};
    uint64_t totalBrokenPipes{0};
    uint32_t activeAlpcPorts{0};
    uint32_t activeAlpcHandles{0};
    uint64_t totalAlpcPortsCreated{0};
    uint64_t totalAlpcPortsDestroyed{0};
    uint64_t totalAlpcConnections{0};
    uint64_t totalAlpcMessages{0};
    uint64_t totalAlpcRoundTrips{0};
};
static_assert(sizeof(MicaIpcTelemetry) == 96);

} // namespace micant::abi
