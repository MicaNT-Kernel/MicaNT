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

// Context Flags
inline constexpr uint32_t MICA_CONTEXT_AMD64                   = 0x00100000u;
inline constexpr uint32_t MICA_CONTEXT_CONTROL                 = MICA_CONTEXT_AMD64 | 0x00000001u;
inline constexpr uint32_t MICA_CONTEXT_INTEGER                 = MICA_CONTEXT_AMD64 | 0x00000002u;
inline constexpr uint32_t MICA_CONTEXT_FULL                    = MICA_CONTEXT_CONTROL | MICA_CONTEXT_INTEGER;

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

// Hardware x86_64 User-Mode Exception Context (passed to VEH & NtContinue)
struct alignas(16) MicaContext64 {
    uint32_t contextFlags;
    uint32_t vector;
    uint64_t errorCode;
    uint64_t faultCr2;
    uint64_t rax;
    uint64_t rbx;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t rbp;
    uint64_t rsp;
    uint64_t r8;
    uint64_t r9;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t rip;
    uint64_t rflags;
    uint64_t segCs;
    uint64_t segSs;
};
static_assert(sizeof(MicaContext64) == 192, "MicaContext64 must be 192 bytes (16-byte aligned)");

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
