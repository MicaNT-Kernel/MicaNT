// ============================================================================
// MicaNT: Canonical Shared Boot, HAL, CPU Security & Hardware Exception ABI
// (include/micant/shared/abi/hal.hpp)
//
// Description:
//   Single canonical freestanding ABI contract shared across Ring-0 ntoskrnl.exe
//   (HAL / ACPI 2.0 / HPET / CPU Security / Exception Dispatcher) and Ring-3
//   System32 DLLs (ntdll.dll / kernel32.dll) for:
//     - NtQueryPerformanceCounter (0x31) -> QueryPerformanceCounter / Frequency
//     - NtContinue (0x43)                -> KiUserExceptionDispatcher recovery
//     - NtRegisterExceptionDispatcher (0x44) -> AddVectoredExceptionHandler
//     - NtQueryHalSecurityInfo (0x7D)    -> Live CPU/ACPI/HPET/Exception audit
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>

namespace micant::abi {

// Canonical Windows NT Hardware Exception Codes
inline constexpr uint32_t MICA_STATUS_BREAKPOINT               = 0x80000003u; // #BP (Vector 0x03)
inline constexpr uint32_t MICA_STATUS_SINGLE_STEP              = 0x80000004u; // #DB (Vector 0x01)
inline constexpr uint32_t MICA_STATUS_DATATYPE_MISALIGNMENT    = 0x80000002u; // #AC (Vector 0x11)
inline constexpr uint32_t MICA_STATUS_ACCESS_VIOLATION         = 0xC0000005u; // #PF (Vector 0x0E) / #SS / #NP
inline constexpr uint32_t MICA_STATUS_ILLEGAL_INSTRUCTION      = 0xC000001Du; // #UD (Vector 0x06)
inline constexpr uint32_t MICA_STATUS_ARRAY_BOUNDS_EXCEEDED    = 0xC000008Cu; // #BR (Vector 0x05)
inline constexpr uint32_t MICA_STATUS_FLOAT_INVALID_OPERATION  = 0xC0000090u; // #MF/#XM (0x10/0x13)
inline constexpr uint32_t MICA_STATUS_INTEGER_DIVIDE_BY_ZERO   = 0xC0000094u; // #DE (Vector 0x00)
inline constexpr uint32_t MICA_STATUS_INTEGER_OVERFLOW         = 0xC0000095u; // #OF (Vector 0x04)
inline constexpr uint32_t MICA_STATUS_PRIVILEGED_INSTRUCTION   = 0xC0000096u; // #GP (Vector 0x0D, incl. UMIP)

// Vectored Exception Handler Return Values (Windows ABI exact)
inline constexpr int32_t MICA_EXCEPTION_CONTINUE_EXECUTION     = -1;
inline constexpr int32_t MICA_EXCEPTION_CONTINUE_SEARCH        = 0;

// Context Flags (exact Windows x64 CONTEXT_* constants)
inline constexpr uint32_t MICA_CONTEXT_AMD64                   = 0x00100000u;
inline constexpr uint32_t MICA_CONTEXT_CONTROL                 = MICA_CONTEXT_AMD64 | 0x00000001u;
inline constexpr uint32_t MICA_CONTEXT_INTEGER                 = MICA_CONTEXT_AMD64 | 0x00000002u;
inline constexpr uint32_t MICA_CONTEXT_SEGMENTS                = MICA_CONTEXT_AMD64 | 0x00000004u;
inline constexpr uint32_t MICA_CONTEXT_FLOATING_POINT          = MICA_CONTEXT_AMD64 | 0x00000008u;
inline constexpr uint32_t MICA_CONTEXT_DEBUG_REGISTERS         = MICA_CONTEXT_AMD64 | 0x00000010u;
inline constexpr uint32_t MICA_CONTEXT_FULL                    = MICA_CONTEXT_CONTROL | MICA_CONTEXT_INTEGER | MICA_CONTEXT_FLOATING_POINT;

// Tag stored in P6Home by Ring-0 hardware exception delivery & RtlRaiseException
// so RtlUnwindEx distinguishes hardware-trap frames from direct libunwind calls.
inline constexpr uint64_t MICA_CONTEXT_HW_FAULT_TAG            = 0x4D494341464C5431ULL; // "MICAFLT1"

// Binary-compatible with 64-bit Windows EXCEPTION_RECORD (152 bytes exact)
struct MicaExceptionRecord {
    uint32_t exceptionCode;
    uint32_t exceptionFlags;
    uint64_t exceptionRecord;
    uint64_t exceptionAddress;
    uint32_t numberParameters;
    uint32_t reserved0;
    uint64_t exceptionInformation[15];
};
static_assert(sizeof(MicaExceptionRecord) == 152, "MicaExceptionRecord must match x64 EXCEPTION_RECORD (152 B)");

// Binary-exact 1,232-byte (0x4D0) Windows x64 CONTEXT structure (16-byte aligned).
// Every register offset matches official Microsoft x64 <winnt.h> CONTEXT so unmodified
// retail Windows PE32+ binaries, LLVM libunwind, MSVC CRT, and C++ EH interoperate natively!
struct alignas(16) MicaContext64 {
    // Register parameter home addresses (0x00..0x2F); P1Home..P3Home carry kernel fault metadata
    uint32_t vector;        // +0x00 (P1Home low)
    uint32_t p1HomeHi;      // +0x04 (P1Home high)
    uint64_t errorCode;     // +0x08 (P2Home)
    uint64_t faultCr2;      // +0x10 (P3Home)
    uint64_t p4Home;        // +0x18 (P4Home)
    uint64_t p5Home;        // +0x20 (P5Home)
    uint64_t p6Home;        // +0x28 (P6Home: MICA_CONTEXT_HW_FAULT_TAG on kernel traps)

    // Control flags & segment/status registers (0x30..0x47)
    uint32_t contextFlags;  // +0x30
    uint32_t mxCsr;         // +0x34
    uint16_t segCs;         // +0x38
    uint16_t segDs;         // +0x3A
    uint16_t segEs;         // +0x3C
    uint16_t segFs;         // +0x3E
    uint16_t segGs;         // +0x40
    uint16_t segSs;         // +0x42
    uint32_t rflags;        // +0x44 (Windows EFlags)

    // Debug registers (0x48..0x77)
    uint64_t dr0;           // +0x48
    uint64_t dr1;           // +0x50
    uint64_t dr2;           // +0x58
    uint64_t dr3;           // +0x60
    uint64_t dr6;           // +0x68
    uint64_t dr7;           // +0x70

    // Integer general-purpose registers & RIP (0x78..0xFF)
    uint64_t rax;           // +0x78
    uint64_t rcx;           // +0x80
    uint64_t rdx;           // +0x88
    uint64_t rbx;           // +0x90
    uint64_t rsp;           // +0x98
    uint64_t rbp;           // +0xA0
    uint64_t rsi;           // +0xA8
    uint64_t rdi;           // +0xB0
    uint64_t r8;            // +0xB8
    uint64_t r9;            // +0xC0
    uint64_t r10;           // +0xC8
    uint64_t r11;           // +0xD0
    uint64_t r12;           // +0xD8
    uint64_t r13;           // +0xE0
    uint64_t r14;           // +0xE8
    uint64_t r15;           // +0xF0
    uint64_t rip;           // +0xF8

    // XSAVE/FXSAVE floating-point & XMM0..XMM15 state (0x100..0x2FF; Xmm0 @ 0x1A0..Xmm15 @ 0x290)
    alignas(16) uint8_t fltSave[512];

    // VectorRegister[26] + VectorControl + DebugControl/LastBranch/LastException (0x300..0x4CF)
    uint8_t  vectorAndDebug[0x1D0];
};
static_assert(sizeof(MicaContext64) == 1232, "MicaContext64 must match x64 CONTEXT (1232 B / 0x4D0)");
static_assert(offsetof(MicaContext64, contextFlags) == 0x30);
static_assert(offsetof(MicaContext64, segCs)        == 0x38);
static_assert(offsetof(MicaContext64, segSs)        == 0x42);
static_assert(offsetof(MicaContext64, rflags)       == 0x44);
static_assert(offsetof(MicaContext64, dr0)          == 0x48);
static_assert(offsetof(MicaContext64, rax)          == 0x78);
static_assert(offsetof(MicaContext64, rcx)          == 0x80);
static_assert(offsetof(MicaContext64, rdx)          == 0x88);
static_assert(offsetof(MicaContext64, rbx)          == 0x90);
static_assert(offsetof(MicaContext64, rsp)          == 0x98);
static_assert(offsetof(MicaContext64, rbp)          == 0xA0);
static_assert(offsetof(MicaContext64, rsi)          == 0xA8);
static_assert(offsetof(MicaContext64, rdi)          == 0xB0);
static_assert(offsetof(MicaContext64, r8)           == 0xB8);
static_assert(offsetof(MicaContext64, r15)          == 0xF0);
static_assert(offsetof(MicaContext64, rip)          == 0xF8);
static_assert(offsetof(MicaContext64, fltSave)      == 0x100);

// Binary-compatible with Windows EXCEPTION_POINTERS
struct MicaExceptionPointers {
    MicaExceptionRecord* exceptionRecord;
    MicaContext64*       contextRecord;
};

#pragma pack(push, 1)

struct MicaPerfCounterOut {
    uint64_t counter;
    uint64_t frequency;
};

struct MicaHalSecurityInfo {
    uint32_t onlineCores;
    uint32_t madtCores;
    uint32_t wpCoresMask;          // CR0.WP (bit 16) armed per core
    uint32_t nxeCoresMask;         // EFER.NXE (bit 11) armed per core
    uint32_t smepCoresMask;        // CR4.SMEP (bit 20) armed per core
    uint32_t smapCoresMask;        // CR4.SMAP (bit 21) armed per core
    uint32_t umipCoresMask;        // CR4.UMIP (bit 11) armed per core
    uint32_t fsgsbaseCoresMask;    // CR4.FSGSBASE (bit 16) armed per core
    uint32_t osxmmexcptCoresMask;  // CR4.OSXMMEXCPT (bit 10) armed per core
    uint32_t acpiRevision;
    uint32_t hasFadt;
    uint32_t hasMadt;
    uint32_t hasHpet;
    uint32_t hasMcfg;
    uint32_t ioApicCount;
    uint32_t isoCount;
    uint32_t sciIrq;
    uint32_t pmTimerPort;
    uint32_t pm1aCntPort;
    uint32_t lapicBusHz;
    uint64_t rsdpPhys;
    uint64_t ioApicPhys;
    uint64_t hpetPhys;
    uint64_t hpetFreqHz;
    uint64_t mcfgEcamPhys;
    uint32_t userExceptionsDispatched;
    uint32_t userExceptionsRecovered;
    uint32_t userCrashesIsolated;
    uint32_t idtExceptionVectorsArmed;
    char     cpuVendor[16];
    char     acpiOemId[8];
};

#pragma pack(pop)

} // namespace micant::abi
