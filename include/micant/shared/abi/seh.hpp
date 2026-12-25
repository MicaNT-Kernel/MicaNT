// ============================================================================
// MicaNT: Canonical x64 PE32+ Structured Exception Handling (.pdata/.xdata SEH),
//         PEB Loaded-Module Table & NT User-Mode Session Boot IPC ABI
// (include/micant/shared/abi/seh.hpp)
//
// Description:
//   Zero-STL freestanding ABI shared across Ring-0 ntoskrnl.exe, Ring-3
//   ntdll.dll / kernel32.dll, and native NT session processes (smss.exe,
//   csrss.exe, services.exe, winlogon.exe):
//     - Binary-exact Microsoft x64 PE32+ .pdata RUNTIME_FUNCTION (12 B)
//     - Authentic .xdata UNWIND_INFO, UNWIND_CODE, UWOP_* opcodes, & SCOPE_TABLE
//     - Canonical DISPATCHER_CONTEXT & EXCEPTION_DISPOSITION for __C_specific_handler
//     - Zero-syscall PEB Loaded-Module Table at PEB + 0x1800 (MicaPebLdrTable)
//       populated by Ring-0 PE loader for RtlLookupFunctionEntry()
//     - Authentic NT Session Boot ALPC & SCM Named Pipe wire contracts:
//         * \SmApiPort        (smss.exe <-> csrss / services / winlogon)
//         * \Windows\ApiPort  (csrss.exe <-> winlogon / Win32 clients)
//         * \\.\pipe\ntsvcs   (services.exe SCM <-> winlogon / sc / clients)
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hal.hpp"

namespace micant::abi {

// ============================================================================
// 1. Canonical Windows x64 SEH Exception Flags & Dispositions
// ============================================================================

inline constexpr uint32_t MICA_EH_NONCONTINUABLE        = 0x00000001u;
inline constexpr uint32_t MICA_EH_UNWINDING             = 0x00000002u;
inline constexpr uint32_t MICA_EH_EXIT_UNWIND           = 0x00000004u;
inline constexpr uint32_t MICA_EH_STACK_INVALID         = 0x00000008u;
inline constexpr uint32_t MICA_EH_NESTED_CALL           = 0x00000010u;
inline constexpr uint32_t MICA_EH_TARGET_UNWIND         = 0x00000020u;
inline constexpr uint32_t MICA_EH_COLLIDED_UNWIND       = 0x00000040u;
inline constexpr uint32_t MICA_EH_UNWIND_MASK           = 0x00000066u; // UNWINDING | EXIT_UNWIND | TARGET_UNWIND | COLLIDED_UNWIND

// Canonical EXCEPTION_DISPOSITION returned by language handlers (__C_specific_handler)
inline constexpr uint32_t MICA_DISP_CONTINUE_EXECUTION  = 0u; // ExceptionContinueExecution
inline constexpr uint32_t MICA_DISP_CONTINUE_SEARCH     = 1u; // ExceptionContinueSearch
inline constexpr uint32_t MICA_DISP_NESTED_EXCEPTION    = 2u; // ExceptionNestedException
inline constexpr uint32_t MICA_DISP_COLLIDED_UNWIND     = 3u; // ExceptionCollidedUnwind

// Canonical x64 UNWIND_INFO Flags (high 5 bits of byte 0)
inline constexpr uint8_t  MICA_UNW_FLAG_NHANDLER        = 0x00u;
inline constexpr uint8_t  MICA_UNW_FLAG_EHANDLER        = 0x01u;
inline constexpr uint8_t  MICA_UNW_FLAG_UHANDLER        = 0x02u;
inline constexpr uint8_t  MICA_UNW_FLAG_CHAININFO       = 0x04u;

// Canonical x64 UNWIND_OP_CODES (4-bit opcode in UNWIND_CODE)
inline constexpr uint8_t  MICA_UWOP_PUSH_NONVOL         = 0u;
inline constexpr uint8_t  MICA_UWOP_ALLOC_LARGE         = 1u;
inline constexpr uint8_t  MICA_UWOP_ALLOC_SMALL         = 2u;
inline constexpr uint8_t  MICA_UWOP_SET_FPREG           = 3u;
inline constexpr uint8_t  MICA_UWOP_SAVE_NONVOL         = 4u;
inline constexpr uint8_t  MICA_UWOP_SAVE_NONVOL_FAR     = 5u;
inline constexpr uint8_t  MICA_UWOP_EPILOG              = 6u;
inline constexpr uint8_t  MICA_UWOP_SPARE_CODE          = 7u;
inline constexpr uint8_t  MICA_UWOP_SAVE_XMM128         = 8u;
inline constexpr uint8_t  MICA_UWOP_SAVE_XMM128_FAR     = 9u;
inline constexpr uint8_t  MICA_UWOP_PUSH_MACHFRAME      = 10u;

// ============================================================================
// 2. Binary-Compatible PE32+ .pdata / .xdata Structures
// ============================================================================

struct MicaRuntimeFunction {
    uint32_t beginAddress;
    uint32_t endAddress;
    uint32_t unwindData;
};
static_assert(sizeof(MicaRuntimeFunction) == 12, "MicaRuntimeFunction must match x64 RUNTIME_FUNCTION (12 B)");

struct MicaUnwindCode {
    uint8_t codeOffset;
    uint8_t unwindOpAndInfo; // low 4 bits = UnwindOp, high 4 bits = OpInfo
};
static_assert(sizeof(MicaUnwindCode) == 2, "MicaUnwindCode must be 2 bytes");

struct MicaUnwindInfoHeader {
    uint8_t versionAndFlags; // low 3 bits = Version (1 or 2), high 5 bits = Flags
    uint8_t sizeOfProlog;
    uint8_t countOfCodes;
    uint8_t frameRegAndOff;  // low 4 bits = FrameRegister, high 4 bits = FrameOffset (x16)
};
static_assert(sizeof(MicaUnwindInfoHeader) == 4, "MicaUnwindInfoHeader must be 4 bytes");

struct MicaScopeRecord {
    uint32_t beginAddress;
    uint32_t endAddress;
    uint32_t handlerAddress;
    uint32_t jumpTarget;
};
static_assert(sizeof(MicaScopeRecord) == 16, "MicaScopeRecord must be 16 bytes");

struct MicaScopeTable {
    uint32_t        count;
    MicaScopeRecord scopeRecord[1];
};

// Binary-compatible with Microsoft x64 DISPATCHER_CONTEXT
struct MicaDispatcherContext {
    uint64_t                   controlPc;
    uint64_t                   imageBase;
    const MicaRuntimeFunction* functionEntry;
    uint64_t                   establisherFrame;
    uint64_t                   targetIp;
    MicaContext64*             contextRecord;
    void*                      languageHandler;
    void*                      handlerData;
    void*                      historyTable;
    uint32_t                   scopeIndex;
    uint32_t                   fill0;
};
static_assert(sizeof(MicaDispatcherContext) == 80, "MicaDispatcherContext must match x64 DISPATCHER_CONTEXT (80 B)");

// NtRaiseException (SSN 0x45) parameter block
struct MicaRaiseExceptionReq {
    uint64_t exceptionRecordVa;
    uint64_t contextRecordVa;
    uint32_t firstChance;
    uint32_t reserved;
};
static_assert(sizeof(MicaRaiseExceptionReq) == 24, "MicaRaiseExceptionReq must be 24 bytes");

// ============================================================================
// 3. Canonical Zero-Syscall PEB Layout (32 KiB: PEB+0x0000 .. PEB+0x7FFF)
//    - +0x0010: ImageBaseAddress (canonical Windows x64 PEB offset!)
//    - +0x0068: ApiSetMap pointer -> PEB+0x4000 (Windows 10/11 API-Set v6!)
//    - +0x1000: CommandLine ASCII (512 B)
//    - +0x1400: CommandLine UTF-16LE (512 B)
//    - +0x1600: Environment Block UTF-16LE (512 B)
//    - +0x1800: PEB Loaded-Module Table (32 modules, 2,064 B)
//    - +0x3800: Static TLS Pointer Array (TEB+0x58 ThreadLocalStoragePointer)
//    - +0x3880: Static TLS Module 0 Data Block (up to 1,920 B)
//    - +0x4000: Binary Windows 10/11 API_SET_NAMESPACE v6 (16 KiB)
// ============================================================================

inline constexpr uint32_t MICA_PEB_IMAGE_BASE_OFFSET    = 0x0010u;
inline constexpr uint32_t MICA_PEB_APISET_PTR_OFFSET    = 0x0068u;
inline constexpr uint32_t MICA_TEB_TLS_PTR_OFFSET       = 0x0058u;
inline constexpr uint32_t MICA_PEB_ENV_OFFSET           = 0x1600u;
inline constexpr uint32_t MICA_PEB_LDR_TABLE_OFFSET     = 0x1800u;
inline constexpr uint32_t MICA_PEB_TLS_ARRAY_OFFSET     = 0x3800u;
inline constexpr uint32_t MICA_PEB_TLS_DATA_OFFSET      = 0x3880u;
inline constexpr uint32_t MICA_PEB_APISET_TABLE_OFFSET  = 0x4000u;
inline constexpr uint32_t MICA_PEB_APISET_TABLE_SIZE    = 49152u; // 48 KiB (PEB+0x4000..0xFFFF, scales to 350+ API-Set v6 contracts)
inline constexpr uint32_t MICA_PEB_LDR_MAGIC            = 0x52444C4Du; // "MLDR"
inline constexpr uint32_t MICA_PEB_LDR_MAX_MODULES      = 32u;

struct MicaPebModuleEntry {
    uint64_t imageBase;
    uint32_t sizeOfImage;
    uint32_t pdataRva;
    uint32_t pdataSize;
    uint32_t flags;        // bit 0 = EXE, bit 1 = DLL
    uint64_t entryPointVa;
    char     name[32];
};
static_assert(sizeof(MicaPebModuleEntry) == 64, "MicaPebModuleEntry must be 64 bytes");

struct MicaPebLdrTable {
    uint32_t           magic;
    uint32_t           count;
    uint64_t           reserved;
    MicaPebModuleEntry entries[MICA_PEB_LDR_MAX_MODULES];
};
static_assert(sizeof(MicaPebLdrTable) == 2064, "MicaPebLdrTable must be 2064 bytes (32 modules)");

// ============================================================================
// 4. Canonical NT User-Mode Session Boot IPC Wire Contracts
// ============================================================================

inline constexpr uint32_t MICA_SMSS_OP_REGISTER_SUBSYS = 1u;
inline constexpr uint32_t MICA_SMSS_OP_QUERY_SESSION   = 2u;
inline constexpr uint32_t MICA_SMSS_OP_SHUTDOWN        = 3u;

inline constexpr uint32_t MICA_SUBSYS_CSRSS            = 1u;
inline constexpr uint32_t MICA_SUBSYS_SERVICES         = 2u;
inline constexpr uint32_t MICA_SUBSYS_WINLOGON         = 3u;

struct MicaSmssIpcMsg {
    uint32_t op;
    uint32_t subsysId;
    uint32_t sessionId;
    uint32_t status;
    uint32_t smssPid;
    uint32_t csrssPid;
    uint32_t servicesPid;
    uint32_t winlogonPid;
    uint32_t registeredMask; // bit 0=CSRSS, bit 1=SERVICES, bit 2=WINLOGON
    uint32_t callerPidVerified;
};
static_assert(sizeof(MicaSmssIpcMsg) == 40, "MicaSmssIpcMsg must be 40 bytes");

inline constexpr uint32_t MICA_CSRSS_OP_REGISTER_LOGON = 1u;
inline constexpr uint32_t MICA_CSRSS_OP_QUERY_STATUS   = 2u;
inline constexpr uint32_t MICA_CSRSS_OP_SHUTDOWN       = 3u;

struct MicaCsrssIpcMsg {
    uint32_t op;
    uint32_t sessionId;
    uint32_t clientPid;
    uint32_t csrssPid;
    uint32_t registeredLogons;
    uint32_t status;
    char     stationName[16]; // "WinSta0"
};
static_assert(sizeof(MicaCsrssIpcMsg) == 40, "MicaCsrssIpcMsg must be 40 bytes");

inline constexpr uint32_t MICA_SCM_OP_ENUM_SERVICES    = 1u;
inline constexpr uint32_t MICA_SCM_OP_QUERY_SERVICE    = 2u;
inline constexpr uint32_t MICA_SCM_OP_SHUTDOWN         = 3u;

struct MicaScmPipeReq {
    uint32_t op;
    uint32_t flags;
    char     serviceName[24];
};
static_assert(sizeof(MicaScmPipeReq) == 32, "MicaScmPipeReq must be 32 bytes");

struct MicaScmPipeRep {
    uint32_t status;
    uint32_t scmPid;
    uint32_t serviceCount;
    uint32_t currentState; // 4 = SERVICE_RUNNING
    uint32_t startType;    // 0 = BOOT, 2 = AUTO, 3 = DEMAND
    uint32_t servicePid;
    char     serviceList[64]; // comma-separated active services
};
static_assert(sizeof(MicaScmPipeRep) == 88, "MicaScmPipeRep must be 88 bytes");

} // namespace micant::abi
