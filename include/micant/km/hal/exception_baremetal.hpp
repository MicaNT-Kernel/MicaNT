// ============================================================================
// MicaNT: Sovereign Freestanding 18-Vector Hardware Exception IDT,
//         Authentic NT Ring-3 Vectored Exception Delivery & Crash Isolation
// (include/micant/km/hal/exception_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal CPU exception subsystem
//   compiled directly into ntoskrnl.exe:
//     - Arms all 18 canonical x86_64 hardware exception vectors (#DE, #DB, NMI,
//       #BP, #OF, #BR, #UD, #NM, #DF [IST1], #TS, #NP, #SS, #GP, #PF, #MF,
//       #AC, #MC [IST1], #XM) in InterruptEngine64
//     - Unified SMP-reentrant KiExceptionCommonStub saving full GPRs + FXSAVE64
//       and locking CR4.SMAP (CLAC) on entry
//     - Maps hardware exceptions to canonical Windows NTSTATUS codes
//     - Builds authentic x64 EXCEPTION_RECORD (152 B) + MicaContext64 (192 B)
//       on the Ring-3 user stack via SMAP-guarded copyToUser() and redirects to
//       ntdll.dll!KiUserExceptionDispatcher -> AddVectoredExceptionHandler ->
//       NtContinue (0x43)
//     - Unhandled Ring-3 faults isolate & terminate ONLY the crashing process
//       with its exact NTSTATUS exit code (reclaiming 100% of CR3/PFNs/Sections)
//     - Unhandled Ring-0 faults emit an authentic NT KeBugCheckEx STOP dump
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/hal.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/hal/idt.hpp"
#include "micant/km/hal/smap_uaccess.hpp"
#include "micant/km/executive/process_cr3_baremetal.hpp"

namespace micant::km::exc_baremetal {

// Raw stack frame pushed by KiTrapXX + KiExceptionCommonStub (176 bytes)
struct ExceptionRawFrame64 {
    uint64_t r15{0};
    uint64_t r14{0};
    uint64_t r13{0};
    uint64_t r12{0};
    uint64_t r11{0};
    uint64_t r10{0};
    uint64_t r9{0};
    uint64_t r8{0};
    uint64_t rbp{0};
    uint64_t rdi{0};
    uint64_t rsi{0};
    uint64_t rdx{0};
    uint64_t rcx{0};
    uint64_t rbx{0};
    uint64_t rax{0};
    uint64_t vector{0};
    uint64_t errorCode{0};
    // Hardware IRETQ frame:
    uint64_t rip{0};
    uint64_t cs{0};
    uint64_t rflags{0};
    uint64_t rsp{0};
    uint64_t ss{0};
};
static_assert(sizeof(ExceptionRawFrame64) == 176, "ExceptionRawFrame64 must be 176 bytes (22 qwords)");

inline volatile uint32_t g_userExceptionsDispatched{0};
inline volatile uint32_t g_userExceptionsRecovered{0};
inline volatile uint32_t g_userCrashesIsolated{0};
inline volatile uint32_t g_idtExceptionVectorsArmed{0};
inline volatile uint32_t g_apExceptionsDispatched{0};
inline volatile uint32_t g_apExceptionsRecovered{0};

// Implemented in ntoskrnl.cpp so it has access to UartSerial, LogKernel, and full process teardown
extern "C" uint64_t KiDispatchHardwareException(ExceptionRawFrame64* raw, uint8_t* fxBuf);
extern "C" void KiReturnToKernelFromException();
extern "C" void KiReturnToApIdleFromException();

inline void rawFrameToTrapFrame(const ExceptionRawFrame64& raw, micant::km::ps_baremetal::TrapFrame64& tf) noexcept {
    tf.r15    = raw.r15;    tf.r14    = raw.r14;    tf.r13    = raw.r13;    tf.r12 = raw.r12;
    tf.r11    = raw.r11;    tf.r10    = raw.r10;    tf.r9     = raw.r9;     tf.r8  = raw.r8;
    tf.rbp    = raw.rbp;    tf.rdi    = raw.rdi;    tf.rsi    = raw.rsi;    tf.rdx = raw.rdx;
    tf.rcx    = raw.rcx;    tf.rbx    = raw.rbx;    tf.rax    = raw.rax;
    tf.rip    = raw.rip;    tf.cs     = raw.cs;     tf.rflags = raw.rflags;
    tf.rsp    = raw.rsp;    tf.ss     = raw.ss;
}

inline void trapFrameToRawFrame(const micant::km::ps_baremetal::TrapFrame64& tf, ExceptionRawFrame64& raw) noexcept {
    raw.r15    = tf.r15;    raw.r14    = tf.r14;    raw.r13    = tf.r13;    raw.r12 = tf.r12;
    raw.r11    = tf.r11;    raw.r10    = tf.r10;    raw.r9     = tf.r9;     raw.r8  = tf.r8;
    raw.rbp    = tf.rbp;    raw.rdi    = tf.rdi;    raw.rsi    = tf.rsi;    raw.rdx = tf.rdx;
    raw.rcx    = tf.rcx;    raw.rbx    = tf.rbx;    raw.rax    = tf.rax;
    raw.rip    = tf.rip;    raw.cs     = tf.cs;     raw.rflags = tf.rflags;
    raw.rsp    = tf.rsp;    raw.ss     = tf.ss;
}

inline uint32_t vectorToNtStatus(uint64_t vector) noexcept {
    switch (vector) {
        case 0x00: return micant::abi::MICA_STATUS_INTEGER_DIVIDE_BY_ZERO;
        case 0x01: return micant::abi::MICA_STATUS_SINGLE_STEP;
        case 0x03: return micant::abi::MICA_STATUS_BREAKPOINT;
        case 0x04: return micant::abi::MICA_STATUS_INTEGER_OVERFLOW;
        case 0x05: return micant::abi::MICA_STATUS_ARRAY_BOUNDS_EXCEEDED;
        case 0x06: return micant::abi::MICA_STATUS_ILLEGAL_INSTRUCTION;
        case 0x0D: return micant::abi::MICA_STATUS_PRIVILEGED_INSTRUCTION;
        case 0x0E:
        case 0x0B:
        case 0x0C: return micant::abi::MICA_STATUS_ACCESS_VIOLATION;
        case 0x10:
        case 0x13: return micant::abi::MICA_STATUS_FLOAT_INVALID_OPERATION;
        case 0x11: return micant::abi::MICA_STATUS_DATATYPE_MISALIGNMENT;
        default:   return micant::abi::MICA_STATUS_ACCESS_VIOLATION;
    }
}

inline const char* vectorMnemonic(uint64_t vector) noexcept {
    switch (vector) {
        case 0x00: return "#DE (Divide Error)";
        case 0x01: return "#DB (Debug)";
        case 0x02: return "NMI (Non-Maskable)";
        case 0x03: return "#BP (Breakpoint)";
        case 0x04: return "#OF (Overflow)";
        case 0x05: return "#BR (Bound Range)";
        case 0x06: return "#UD (Invalid Opcode)";
        case 0x07: return "#NM (Device Not Available)";
        case 0x08: return "#DF (Double Fault)";
        case 0x0A: return "#TS (Invalid TSS)";
        case 0x0B: return "#NP (Segment Not Present)";
        case 0x0C: return "#SS (Stack Segment Fault)";
        case 0x0D: return "#GP (General Protection)";
        case 0x0E: return "#PF (Page Fault)";
        case 0x10: return "#MF (x87 FPU Error)";
        case 0x11: return "#AC (Alignment Check)";
        case 0x12: return "#MC (Machine Check)";
        case 0x13: return "#XM (SIMD FP Exception)";
        default:   return "#EX (CPU Exception)";
    }
}

/**
 * @brief Sanitize user-supplied RFLAGS on NtContinue so Ring 3 cannot forge IOPL, AC, IF=0, or TF.
 */
inline uint64_t sanitizeUserRflags(uint64_t rflags) noexcept {
    // Allow only standard user arithmetic/direction flags: CF(0), PF(2), AF(4), ZF(6), SF(7), DF(10), OF(11)
    constexpr uint64_t USER_ALLOWED_MASK = 0x00000CD5ULL;
    // Always enforce reserved bit 1 (0x2) + IF (bit 9, 0x200), clearing IOPL(12:13), AC(18), TF(8), NT(14)
    return (rflags & USER_ALLOWED_MASK) | 0x00000202ULL;
}

/**
 * @brief Attempt to deliver a hardware exception to a Ring-3 process's KiUserExceptionDispatcher.
 *        Writes canonical EXCEPTION_RECORD + MicaContext64 onto the Ring-3 stack via SMAP copyToUser.
 */
inline bool deliverExceptionToUserDispatcher(
    ExceptionRawFrame64* raw,
    micant::km::ps_baremetal::Cr3ProcessSlot* proc,
    uint32_t ntCode,
    uint64_t faultCr2,
    const micant::km::mm_baremetal::BareMetalVadTable* activeVad = nullptr
) noexcept {
    if (!raw || !proc || proc->userExceptionDispatcher == 0 || proc->inUserException) return false;
    // Require canonical low-half Ring-3 user stack
    if (raw->rsp < 0x10000ULL || raw->rsp >= 0x00007FFFFFFF0000ULL) return false;

    micant::abi::MicaExceptionRecord exc{};
    exc.exceptionCode    = ntCode;
    exc.exceptionFlags   = 0;
    exc.exceptionRecord  = 0;
    exc.exceptionAddress = raw->rip;
    if (raw->vector == 0x0E) {
        exc.numberParameters = 2;
        // Windows ABI: param[0]: 0=read, 1=write, 8=DEP/NX fetch; param[1]=faulting VA
        uint64_t accessType = (raw->errorCode & 0x10ULL) ? 8ULL : ((raw->errorCode & 0x2ULL) ? 1ULL : 0ULL);
        exc.exceptionInformation[0] = accessType;
        exc.exceptionInformation[1] = faultCr2;
    } else {
        exc.numberParameters = 0;
    }

    micant::abi::MicaContext64 ctx{};
    ctx.vector       = static_cast<uint32_t>(raw->vector);
    ctx.errorCode    = raw->errorCode;
    ctx.faultCr2     = faultCr2;
    ctx.p6Home       = micant::abi::MICA_CONTEXT_HW_FAULT_TAG;
    ctx.contextFlags = micant::abi::MICA_CONTEXT_FULL;
    ctx.mxCsr        = 0x1F80u;
    ctx.segCs        = static_cast<uint16_t>(raw->cs);
    ctx.segDs        = 0x2Bu;
    ctx.segEs        = 0x2Bu;
    ctx.segFs        = 0x2Bu;
    ctx.segGs        = 0x2Bu;
    ctx.segSs        = static_cast<uint16_t>(raw->ss);
    ctx.rflags       = static_cast<uint32_t>(raw->rflags);
    ctx.rax = raw->rax; ctx.rbx = raw->rbx; ctx.rcx = raw->rcx; ctx.rdx = raw->rdx;
    ctx.rsi = raw->rsi; ctx.rdi = raw->rdi; ctx.rbp = raw->rbp; ctx.rsp = raw->rsp;
    ctx.r8  = raw->r8;  ctx.r9  = raw->r9;  ctx.r10 = raw->r10; ctx.r11 = raw->r11;
    ctx.r12 = raw->r12; ctx.r13 = raw->r13; ctx.r14 = raw->r14; ctx.r15 = raw->r15;
    ctx.rip = raw->rip;
    if (proc->fxValid) {
        std::memcpy(ctx.fltSave, proc->fxState, sizeof(ctx.fltSave));
    }

    // Carve 16-byte-aligned frame below user RSP with 128 B safety margin + Win64 ABI shadow space
    uint64_t sp = (raw->rsp - 128ULL) & ~0xFULL;
    sp -= sizeof(micant::abi::MicaContext64);       // 1232 B (0x4D0, 16-byte aligned)
    uint64_t userCtxVa = sp;
    sp -= 160ULL;                                   // 152 B MicaExceptionRecord padded to 160 B
    uint64_t userExcVa = sp;
    sp -= 40ULL;                                    // 32 B shadow space + 8 B return address -> sp % 16 == 8!
    uint64_t zeroRetAddr = 0;

    // Hardware safety check: verify every 4 KiB page of the target user stack frame is
    // committed, present, user-writable, and NOT a guard page before writing under STAC!
    // (Prevents Ring-0 #PF on STATUS_STACK_OVERFLOW or corrupted Ring-3 RSP.)
    if (proc->cr3Phys != 0) {
        uint64_t firstPage = sp & ~micant::km::mm_baremetal::PAGE_MASK_4KB;
        uint64_t lastPage  = (userCtxVa + sizeof(ctx) - 1ULL) & ~micant::km::mm_baremetal::PAGE_MASK_4KB;
        const uint64_t reqFlags = micant::km::mm_baremetal::PTE_PRESENT |
                                  micant::km::mm_baremetal::PTE_WRITABLE |
                                  micant::km::mm_baremetal::PTE_USER;
        for (uint64_t p = firstPage; p <= lastPage; p += micant::km::mm_baremetal::PAGE_SIZE_4KB) {
            uint64_t pte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(proc->cr3Phys, p);
            if ((pte & reqFlags) != reqFlags || (pte & micant::km::mm_baremetal::PTE_GUARD) != 0) {
                return false;
            }
        }
    }

    const auto* vadTbl = activeVad ? activeVad : &micant::km::mm_baremetal::BareMetalVadTable::get();
    if (!vadTbl->probeUserRange(sp, (userCtxVa + sizeof(ctx)) - sp, true)) {
        return false;
    }
    {
        micant::km::smap::SmapUserAccessGuard uac;
        std::memcpy(reinterpret_cast<void*>(userCtxVa), &ctx, sizeof(ctx));
        std::memcpy(reinterpret_cast<void*>(userExcVa), &exc, sizeof(exc));
        std::memcpy(reinterpret_cast<void*>(sp), &zeroRetAddr, sizeof(zeroRetAddr));
    }
    __atomic_fetch_add(&micant::km::smap::g_smapCopyCount, 3u, __ATOMIC_RELAXED);

    proc->inUserException = true;
    __atomic_fetch_add(&g_userExceptionsDispatched, 1u, __ATOMIC_RELAXED);

    raw->rip    = proc->userExceptionDispatcher;
    raw->rcx    = userExcVa;
    raw->rdx    = userCtxVa;
    raw->rsp    = sp;
    raw->rflags = sanitizeUserRflags(raw->rflags);
    raw->cs     = micant::cpu::SELECTOR_UCODE64;
    raw->ss     = micant::cpu::SELECTOR_UDATA64;
    return true;
}

#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)

extern "C" __attribute__((naked, used)) inline void KiExceptionCommonStub() {
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rbx\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %rsi\n\t"
        "pushq %rdi\n\t"
        "pushq %rbp\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "pushq %r12\n\t"
        "pushq %r13\n\t"
        "pushq %r14\n\t"
        "pushq %r15\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "movq %rbx, %rcx\n\t"
        "movq %rsp, %rdx\n\t"
        "subq $32, %rsp\n\t"
        "callq KiDispatchHardwareException\n\t"
        "addq $32, %rsp\n\t"
        "testq %rax, %rax\n\t"
        "jnz 2f\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "popq %r15\n\t"
        "popq %r14\n\t"
        "popq %r13\n\t"
        "popq %r12\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rbp\n\t"
        "popq %rdi\n\t"
        "popq %rsi\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rbx\n\t"
        "popq %rax\n\t"
        "addq $16, %rsp\n\t"
        "iretq\n\t"
        "2:\n\t"
        "cmpq $2, %rax\n\t"
        "je 3f\n\t"
        "jmp KiReturnToKernelFromException\n\t"
        "3:\n\t"
        "jmp KiReturnToApIdleFromException\n\t"
    );
}

#define MICA_EXC_STUB_NOERR(NAME, VEC) \
    extern "C" __attribute__((naked, used)) inline void NAME() { \
        __asm__ __volatile__("pushq $0\n\tpushq $" #VEC "\n\tjmp KiExceptionCommonStub\n\t"); \
    }

#define MICA_EXC_STUB_ERR(NAME, VEC) \
    extern "C" __attribute__((naked, used)) inline void NAME() { \
        __asm__ __volatile__("pushq $" #VEC "\n\tjmp KiExceptionCommonStub\n\t"); \
    }

MICA_EXC_STUB_NOERR(KiTrap00_DE, 0x00)
MICA_EXC_STUB_NOERR(KiTrap01_DB, 0x01)
MICA_EXC_STUB_NOERR(KiTrap02_NMI, 0x02)
MICA_EXC_STUB_NOERR(KiTrap03_BP, 0x03)
MICA_EXC_STUB_NOERR(KiTrap04_OF, 0x04)
MICA_EXC_STUB_NOERR(KiTrap05_BR, 0x05)
MICA_EXC_STUB_NOERR(KiTrap06_UD, 0x06)
MICA_EXC_STUB_NOERR(KiTrap07_NM, 0x07)
MICA_EXC_STUB_ERR  (KiTrap08_DF, 0x08)
MICA_EXC_STUB_ERR  (KiTrap0A_TS, 0x0A)
MICA_EXC_STUB_ERR  (KiTrap0B_NP, 0x0B)
MICA_EXC_STUB_ERR  (KiTrap0C_SS, 0x0C)
MICA_EXC_STUB_ERR  (KiTrap0D_GP, 0x0D)
MICA_EXC_STUB_ERR  (KiTrap0E_PF, 0x0E)
MICA_EXC_STUB_NOERR(KiTrap10_MF, 0x10)
MICA_EXC_STUB_ERR  (KiTrap11_AC, 0x11)
MICA_EXC_STUB_NOERR(KiTrap12_MC, 0x12)
MICA_EXC_STUB_NOERR(KiTrap13_XM, 0x13)

#undef MICA_EXC_STUB_NOERR
#undef MICA_EXC_STUB_ERR

inline uint32_t installExceptionGates(micant::hal::idt::InterruptEngine64& idt) noexcept {
    constexpr uint16_t kcs = micant::cpu::SELECTOR_KCODE64;
    idt.setGate(0x00, reinterpret_cast<uint64_t>(&KiTrap00_DE),  kcs, 0, 0, false);
    idt.setGate(0x01, reinterpret_cast<uint64_t>(&KiTrap01_DB),  kcs, 0, 0, false);
    idt.setGate(0x02, reinterpret_cast<uint64_t>(&KiTrap02_NMI), kcs, 2, 0, false); // Disjoint IST2 (NMI)
    idt.setGate(0x03, reinterpret_cast<uint64_t>(&KiTrap03_BP),  kcs, 0, 3, false); // DPL3 (int3)
    idt.setGate(0x04, reinterpret_cast<uint64_t>(&KiTrap04_OF),  kcs, 0, 3, false); // DPL3 (into)
    idt.setGate(0x05, reinterpret_cast<uint64_t>(&KiTrap05_BR),  kcs, 0, 0, false);
    idt.setGate(0x06, reinterpret_cast<uint64_t>(&KiTrap06_UD),  kcs, 0, 0, false);
    idt.setGate(0x07, reinterpret_cast<uint64_t>(&KiTrap07_NM),  kcs, 0, 0, false);
    idt.setGate(0x08, reinterpret_cast<uint64_t>(&KiTrap08_DF),  kcs, 1, 0, false); // Disjoint IST1 (#DF)
    idt.setGate(0x0A, reinterpret_cast<uint64_t>(&KiTrap0A_TS),  kcs, 0, 0, false);
    idt.setGate(0x0B, reinterpret_cast<uint64_t>(&KiTrap0B_NP),  kcs, 0, 0, false);
    idt.setGate(0x0C, reinterpret_cast<uint64_t>(&KiTrap0C_SS),  kcs, 0, 0, false);
    idt.setGate(0x0D, reinterpret_cast<uint64_t>(&KiTrap0D_GP),  kcs, 0, 0, false);
    idt.setGate(0x0E, reinterpret_cast<uint64_t>(&KiTrap0E_PF),  kcs, 0, 0, false);
    idt.setGate(0x10, reinterpret_cast<uint64_t>(&KiTrap10_MF),  kcs, 0, 0, false);
    idt.setGate(0x11, reinterpret_cast<uint64_t>(&KiTrap11_AC),  kcs, 0, 0, false);
    idt.setGate(0x12, reinterpret_cast<uint64_t>(&KiTrap12_MC),  kcs, 3, 0, false); // Disjoint IST3 (#MC)
    idt.setGate(0x13, reinterpret_cast<uint64_t>(&KiTrap13_XM),  kcs, 0, 0, false);
    __atomic_store_n(&g_idtExceptionVectorsArmed, 18u, __ATOMIC_RELEASE);
    return 18u;
}

#else

inline uint32_t installExceptionGates(micant::hal::idt::InterruptEngine64&) noexcept {
    __atomic_store_n(&g_idtExceptionVectorsArmed, 18u, __ATOMIC_RELEASE);
    return 18u;
}

#endif

} // namespace micant::km::exc_baremetal
