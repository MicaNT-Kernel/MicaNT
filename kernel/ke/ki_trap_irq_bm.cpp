/**
 * @file ki_trap_irq_bm.cpp
 * @brief Freestanding Bare-Metal NT Hardware Trap, Exception, Page-Fault & IRQ Dispatch (TU 2/7).
 *
 * Extracted from kernel/init/ntoskrnl.cpp in Milestone 74 modularization.
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include "micant/km/core/ntoskrnl_internal.hpp"

namespace micant::kernel {

// ============================================================================
// Milestone 130: True Minimal-Trampoline .kvadata & .kvacode KVA Shadow Switchers
//   - g_kvaTrampolineState lives exclusively in .kvadata (mapped in userCr3)
//   - KiKvaEnterKernelCr3 / KiKvaExitToUserCr3 live exclusively in .kvacode (R-X in userCr3)
//   - 100% of ntoskrnl.exe .text / .rdata / MZ header remain strictly P=0 in Ring 3!
// ============================================================================
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)

extern "C" __attribute__((section(".kvadata"), aligned(64)))
micant::km::cpu_sec_baremetal::KvaTrampolineState g_kvaTrampolineState{};

extern "C" __attribute__((section(".kvacode"), noinline, used, target("no-sse")))
uint64_t KiKvaEnterKernelCr3() noexcept {
    if (__atomic_load_n(&g_kvaTrampolineState.active, __ATOMIC_ACQUIRE) == 0u) return 0ULL;
    uint64_t curCr3 = 0ULL;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(curCr3));
    uint64_t curPhys = curCr3 & 0x000FFFFFFFFFF000ULL;
    for (size_t i = 0u; i < micant::km::cpu_sec_baremetal::KPTI_MAX_PROCESS_SLOTS; ++i) {
        if (__atomic_load_n(&g_kvaTrampolineState.bindings[i].userCr3Phys, __ATOMIC_ACQUIRE) == curPhys) {
            uint64_t kPhys = __atomic_load_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE);
            if (kPhys != 0ULL) {
                uint64_t targetCr3 = (__atomic_load_n(&g_kvaTrampolineState.pcideActive, __ATOMIC_RELAXED) != 0u)
                                     ? (kPhys | 1ULL | (1ULL << 63)) : kPhys;
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(targetCr3) : "memory");
                // Inline 32-deep Return Stack Buffer (RSB) stuffing inside .kvacode!
                __asm__ __volatile__(
                    "movl $16, %%ecx\n\t"
                    "1:\n\t"
                    "call 2f\n\t"
                    "pause\n\t"
                    "lfence\n\t"
                    "jmp 1b\n\t"
                    "2:\n\t"
                    "call 3f\n\t"
                    "pause\n\t"
                    "lfence\n\t"
                    "jmp 2b\n\t"
                    "3:\n\t"
                    "addq $16, %%rsp\n\t"
                    "decl %%ecx\n\t"
                    "jnz 1b\n\t"
                    "lfence\n\t"
                    : : : "ecx", "cc", "memory"
                );
                __atomic_fetch_add(&g_kvaTrampolineState.rsbStuffsTotal, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&g_kvaTrampolineState.entriesTotal,   1ULL, __ATOMIC_RELAXED);
                return 1ULL;
            }
        }
    }
    return 0ULL;
}

extern "C" __attribute__((section(".kvacode"), noinline, used, target("no-sse")))
void KiKvaExitToUserCr3() noexcept {
    if (__atomic_load_n(&g_kvaTrampolineState.active, __ATOMIC_ACQUIRE) == 0u) return;
    uint64_t curCr3 = 0ULL;
    __asm__ __volatile__("mov %%cr3, %0" : "=r"(curCr3));
    uint64_t curPhys = curCr3 & 0x000FFFFFFFFFF000ULL;
    for (size_t i = 0u; i < micant::km::cpu_sec_baremetal::KPTI_MAX_PROCESS_SLOTS; ++i) {
        if (__atomic_load_n(&g_kvaTrampolineState.bindings[i].kernelCr3Phys, __ATOMIC_ACQUIRE) == curPhys) {
            uint64_t uPhys   = __atomic_load_n(&g_kvaTrampolineState.bindings[i].userCr3Phys, __ATOMIC_ACQUIRE);
            uint64_t uPml4Va = __atomic_load_n(&g_kvaTrampolineState.bindings[i].userPml4Va,  __ATOMIC_ACQUIRE);
            if (uPhys != 0ULL && uPml4Va != 0ULL) {
                const auto* kPml4 = reinterpret_cast<const uint64_t*>(curPhys);
                auto*       uPml4 = reinterpret_cast<uint64_t*>(uPml4Va);
                uPml4[1] = kPml4[1];
                // Execute hardware VERW MDS/TAA/RFDS microarchitectural buffer scrub on EVERY Ring-3 return!
                uint16_t kds = micant::cpu::SELECTOR_KDATA64;
                __asm__ __volatile__("verw %0" : : "m"(kds) : "cc", "memory");
                __atomic_fetch_add(&g_kvaTrampolineState.verwExecTotal, 1ULL, __ATOMIC_RELAXED);
                if (__atomic_load_n(&g_kvaTrampolineState.hasMdClear, __ATOMIC_RELAXED) != 0u) {
                    __atomic_fetch_add(&g_kvaTrampolineState.verwMdClearTotal, 1ULL, __ATOMIC_RELAXED);
                }
                __atomic_fetch_add(&g_kvaTrampolineState.exitsTotal, 1ULL, __ATOMIC_RELAXED);
                uint64_t targetCr3 = (__atomic_load_n(&g_kvaTrampolineState.pcideActive, __ATOMIC_RELAXED) != 0u)
                                     ? (uPhys | 2ULL) : uPhys;
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(targetCr3) : "memory");
                return;
            }
        }
    }
}

extern "C" __attribute__((naked, used, section(".kvacode"))) void KiExceptionCommonStub() {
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
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "movq %rbx, %rcx\n\t"
        "leaq 32(%rsp), %rdx\n\t"
        "callq KiDispatchHardwareException\n\t"
        "addq $32, %rsp\n\t"
        "testq %rax, %rax\n\t"
        "jnz 2f\n\t"
        "testq $3, 144(%rbx)\n\t"
        "jnz 4f\n\t"
        "testq %r12, %r12\n\t"
        "jz 5f\n\t"
        "4:\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "addq $32, %rsp\n\t"
        "5:\n\t"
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
    extern "C" __attribute__((naked, used, section(".kvacode"))) void NAME() { \
        __asm__ __volatile__("pushq $0\n\tpushq $" #VEC "\n\tjmp KiExceptionCommonStub\n\t"); \
    }

#define MICA_EXC_STUB_ERR(NAME, VEC) \
    extern "C" __attribute__((naked, used, section(".kvacode"))) void NAME() { \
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

#endif

extern "C" uint64_t KiSystemCall64TrapHandler(micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf) {
    return KiSystemCall64TrapHandlerImpl(frame, fxBuf);
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiSystemCall64Entry() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movq %rsp, s_savedUserRsp(%rip)\n\t"
        "movq s_kernelStackTopVal(%rip), %rsp\n\t"
        "pushq $0x002B\n\t"
        "pushq s_savedUserRsp(%rip)\n\t"
        "pushq %r11\n\t"
        "pushq $0x0033\n\t"
        "pushq %rcx\n\t"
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
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rbx, %rcx\n\t"
        "leaq 32(%rsp), %rdx\n\t"
        "callq KiSystemCall64TrapHandler\n\t"
        "addq $32, %rsp\n\t"
        "testq %rax, %rax\n\t"
        "jnz 2f\n\t"
        "testq $3, 128(%rbx)\n\t"
        "jz 3f\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "addq $32, %rsp\n\t"
        "3:\n\t"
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
        "iretq\n\t"
        "2:\n\t"
        "movq 0*8+s_kernelSavedGprs(%rip), %rbx\n\t"
        "movq 1*8+s_kernelSavedGprs(%rip), %rbp\n\t"
        "movq 2*8+s_kernelSavedGprs(%rip), %rdi\n\t"
        "movq 3*8+s_kernelSavedGprs(%rip), %rsi\n\t"
        "movq 4*8+s_kernelSavedGprs(%rip), %r12\n\t"
        "movq 5*8+s_kernelSavedGprs(%rip), %r13\n\t"
        "movq 6*8+s_kernelSavedGprs(%rip), %r14\n\t"
        "movq 7*8+s_kernelSavedGprs(%rip), %r15\n\t"
        "movq s_kernelReturnRspVal(%rip), %rsp\n\t"
        "movq s_kernelReturnRipVal(%rip), %rax\n\t"
        "jmpq *%rax\n\t"
    );
#endif
}

extern "C" __attribute__((naked)) void UserlandPayloadTemplate() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        // 1. Verify Userland Privilege Level (CPL == 3)
        "movw %cs, %ax\n\t"
        "movzwq %ax, %rdx\n\t"     // Pass user CS in RDX (Arg1)
        "movq %rdx, %r8\n\t"
        "andq $3, %r8\n\t"          // Pass user CPL in R8 (Arg2)
        "cmpq $3, %r8\n\t"
        "jne 3f\n\t"                 // If not Ring 3, fail

        // 2. Syscall 1: NtQuerySystemInformation (SSN 0x11)
        "movq $0x11, %rax\n\t"
        "syscall\n\t"

        // 3. Syscall 2: NtWriteFile (SSN 0x25) - 'SMSS_OK'
        "movq $0x25, %rax\n\t"
        "movabsq $0x534D53535F4F4B, %rdx\n\t"
        "movq $7, %r8\n\t"
        "syscall\n\t"

        // 4. Syscall 3: NtYieldExecution (SSN 0x46) -> Context switch to csrss.exe
        "movq $0x46, %rax\n\t"
        "syscall\n\t"

        // 5. Syscall 4: NtWriteFile (SSN 0x25) - 'CSRSS_OK'
        "movq $0x25, %rax\n\t"
        "movabsq $0x43535253535F4F4B, %rdx\n\t"
        "movq $8, %r8\n\t"
        "syscall\n\t"

        // 6. Syscall 5: NtYieldExecution (SSN 0x46) -> Context switch to surshell.exe
        "movq $0x46, %rax\n\t"
        "syscall\n\t"

        // 7. Syscall 6: NtWriteFile (SSN 0x25) - 'SURSHELL'
        "movq $0x25, %rax\n\t"
        "movabsq $0x5355525348454C4C, %rdx\n\t"
        "movq $8, %r8\n\t"
        "syscall\n\t"

        // 8. Syscall 7: NtGdiGetVideoInfo (SSN 0x80)
        "movq $0x80, %rax\n\t"
        "movq %gs:0x60, %rdx\n\t"
        "testq %rdx, %rdx\n\t"
        "jz 5f\n\t"
        "addq $1024, %rdx\n\t"
        "5:\n\t"
        "syscall\n\t"

        // 9. Syscall 8: NtGdiPresentSurface (SSN 0x81)
        "movq $0x81, %rax\n\t"
        "movq %gs:0x60, %rdx\n\t"
        "testq %rdx, %rdx\n\t"
        "jz 6f\n\t"
        "addq $1056, %rdx\n\t"
        "6:\n\t"
        "syscall\n\t"

        // 10. Syscall 9: NtTerminateProcess (SSN 0x01)
        "movq $0x01, %rax\n\t"
        "xorq %rdx, %rdx\n\t"
        "xorq %r8, %r8\n\t"
        "syscall\n\t"

        // Fallback pause loop
        "3:\n\t"
        "4: pause\n\t"
        "jmp 4b\n\t"
    );
#endif
}

extern "C" void OnResilientFault(uint64_t faultRip, uint64_t faultCs, uint64_t errorCode, uint64_t faultRsp) {
    char buf[128] = "[Fault] RIP=0x";
    const char hex[] = "0123456789ABCDEF";
    char hexStr[19] = "0000000000000000";
    for (int i = 60, idx = 0; i >= 0; i -= 4, ++idx) hexStr[idx] = hex[(faultRip >> i) & 0xF];
    hexStr[16] = '\0';
    concatStr(buf, hexStr, sizeof(buf));
    concatStr(buf, " CS=0x", sizeof(buf));
    char csStr[5] = {hex[(faultCs >> 12) & 0xF], hex[(faultCs >> 8) & 0xF], hex[(faultCs >> 4) & 0xF], hex[faultCs & 0xF], '\0'};
    concatStr(buf, csStr, sizeof(buf));
    concatStr(buf, " Err=0x", sizeof(buf));
    char errStr[9] = {hex[(errorCode >> 28) & 0xF], hex[(errorCode >> 24) & 0xF], hex[(errorCode >> 20) & 0xF], hex[(errorCode >> 16) & 0xF],
                      hex[(errorCode >> 12) & 0xF], hex[(errorCode >> 8) & 0xF], hex[(errorCode >> 4) & 0xF], hex[errorCode & 0xF], '\0'};
    concatStr(buf, errStr, sizeof(buf));
    LogKernel(buf);
}

extern "C" __attribute__((naked)) void KiResilientExceptionStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %rsi\n\t"
        "pushq %rdi\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "movq 80(%rsp), %rcx\n\t"
        "movq 88(%rsp), %rdx\n\t"
        "movq 72(%rsp), %r8\n\t"
        "movq 104(%rsp), %r9\n\t"
        "subq $40, %rsp\n\t"
        "callq OnResilientFault\n\t"
        "addq $40, %rsp\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdi\n\t"
        "popq %rsi\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "addq $8, %rsp\n\t"
        "movq 0*8+s_kernelSavedGprs(%rip), %rbx\n\t"
        "movq 1*8+s_kernelSavedGprs(%rip), %rbp\n\t"
        "movq 2*8+s_kernelSavedGprs(%rip), %rdi\n\t"
        "movq 3*8+s_kernelSavedGprs(%rip), %rsi\n\t"
        "movq 4*8+s_kernelSavedGprs(%rip), %r12\n\t"
        "movq 5*8+s_kernelSavedGprs(%rip), %r13\n\t"
        "movq 6*8+s_kernelSavedGprs(%rip), %r14\n\t"
        "movq 7*8+s_kernelSavedGprs(%rip), %r15\n\t"
        "movq s_kernelReturnRspVal(%rip), %rsp\n\t"
        "movq s_kernelReturnRipVal(%rip), %rax\n\t"
        "testq %rax, %rax\n\t"
        "jz 2f\n\t"
        "jmpq *%rax\n\t"
        "2: hlt\n\t"
        "jmp 2b\n\t"
    );
#endif
}

extern "C" bool MmPageFaultHandler(uint64_t faultVa, uint64_t errorCode, uint64_t faultRip, uint64_t faultRsp) {
    bool ok = micant::km::mm_baremetal::BareMetalMemoryManager::get().handlePageFault(
        faultVa, errorCode, faultRip, faultRsp
    );
    if (ok) {
        UartSerial::print("[Mm] Demand Page Resolved: VA=0x");
        UartSerial::printHex64(faultVa);
        UartSerial::print(" (Auto-mapped for Ring 3 RIP=0x");
        UartSerial::printHex64(faultRip);
        UartSerial::print(")\r\n");
    } else {
        UartSerial::print("[Mm] STATUS_ACCESS_VIOLATION (0xC0000005): FaultVA=0x");
        UartSerial::printHex64(faultVa);
        UartSerial::print(" | ErrorCode=0x");
        UartSerial::printHex64(errorCode);
        UartSerial::print(" | RIP=0x");
        UartSerial::printHex64(faultRip);
        UartSerial::print("\r\n");
    }
    return ok;
}

extern "C" __attribute__((naked)) void KiReturnToKernelFromException() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movq 0*8+s_kernelSavedGprs(%rip), %rbx\n\t"
        "movq 1*8+s_kernelSavedGprs(%rip), %rbp\n\t"
        "movq 2*8+s_kernelSavedGprs(%rip), %rdi\n\t"
        "movq 3*8+s_kernelSavedGprs(%rip), %rsi\n\t"
        "movq 4*8+s_kernelSavedGprs(%rip), %r12\n\t"
        "movq 5*8+s_kernelSavedGprs(%rip), %r13\n\t"
        "movq 6*8+s_kernelSavedGprs(%rip), %r14\n\t"
        "movq 7*8+s_kernelSavedGprs(%rip), %r15\n\t"
        "movq s_kernelReturnRspVal(%rip), %rsp\n\t"
        "movq s_kernelReturnRipVal(%rip), %rax\n\t"
        "testq %rax, %rax\n\t"
        "jz 2f\n\t"
        "jmpq *%rax\n\t"
        "2: cli; hlt\n\t"
        "jmp 2b\n\t"
    );
#endif
}

extern "C" __attribute__((naked)) void KiReturnToApIdleFromException() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "movq %gs:0x50, %rbx\n\t"
        "movq %gs:0x58, %rbp\n\t"
        "movq %gs:0x60, %rdi\n\t"
        "movq %gs:0x68, %rsi\n\t"
        "movq %gs:0x70, %r12\n\t"
        "movq %gs:0x78, %r13\n\t"
        "movq %gs:0x80, %r14\n\t"
        "movq %gs:0x88, %r15\n\t"
        "movq %gs:0x48, %rsp\n\t"
        "movq %gs:0x40, %rax\n\t"
        "jmpq *%rax\n\t"
    );
#endif
}



static micant::km::mm_baremetal::PageFaultResult HalpResolveApPageFault(
    micant::km::ps_baremetal::Cr3ProcessSlot* apProc,
    uint64_t faultVa,
    uint64_t errorCode
) noexcept {
    using namespace micant::km::mm_baremetal;
    if (!apProc || apProc->cr3Phys == 0) return PageFaultResult::AccessViolation;
    bool isPresent = (errorCode & 0x01ULL) != 0;
    bool isWrite   = (errorCode & 0x02ULL) != 0;
    bool isUser    = (errorCode & 0x04ULL) != 0;
    bool isExec    = (errorCode & 0x10ULL) != 0;
    if (faultVa < USER_SPACE_MIN || (isUser && faultVa >= 0xFFFF8000'00000000ULL)) {
        return PageFaultResult::AccessViolation;
    }
    uint64_t cr3Phys   = apProc->cr3Phys & PTE_PHYS_MASK;
    uint64_t faultPage = faultVa & ~PAGE_MASK_4KB;
    uint64_t rawPte    = BareMetalPaging::getRawPte(cr3Phys, faultPage);
    const auto* vad    = apProc->vadTable.findVad(faultPage);

    // CoW split on AP core
    if (isPresent && isWrite && (rawPte & PTE_COW) != 0 && (rawPte & PTE_USER) != 0) {
        uint64_t oldPhys = rawPte & PTE_PHYS_MASK;
        uint64_t newPhys = BareMetalPfnAllocator::get().allocatePage();
        if (newPhys == 0) return PageFaultResult::AccessViolation;
        if (oldPhys != 0) std::memcpy(reinterpret_cast<void*>(newPhys), reinterpret_cast<const void*>(oldPhys), PAGE_SIZE_4KB);
        uint64_t newFlags = ((rawPte & ~PTE_PHYS_MASK) & ~(PTE_COW | PTE_SHARED_SECTION)) | PTE_PRESENT | PTE_WRITABLE;
        if (!BareMetalPaging::setRawLeafPte(cr3Phys, faultPage, (newPhys & PTE_PHYS_MASK) | newFlags)) {
            BareMetalPfnAllocator::get().freePage(newPhys);
            return PageFaultResult::AccessViolation;
        }
        return PageFaultResult::ResolvedSilent;
    }
    // One-shot PAGE_GUARD on AP core
    if (!isPresent && (rawPte & PTE_GUARD) != 0) {
        uint64_t phys = ((rawPte & PTE_DEMAND_ZERO) != 0) ? BareMetalPfnAllocator::get().allocatePage() : (rawPte & PTE_PHYS_MASK);
        if (phys == 0) return PageFaultResult::AccessViolation;
        uint64_t clearedFlags = ((rawPte & ~PTE_PHYS_MASK) & ~(PTE_GUARD | PTE_DEMAND_ZERO)) | PTE_PRESENT;
        if (!BareMetalPaging::setRawLeafPte(cr3Phys, faultPage, (phys & PTE_PHYS_MASK) | clearedFlags)) {
            return PageFaultResult::AccessViolation;
        }
        if (vad && vad->isStack && faultPage >= vad->startVa + PAGE_SIZE_4KB) {
            uint64_t nextGuardVa = faultPage - PAGE_SIZE_4KB;
            if (nextGuardVa >= vad->startVa + PAGE_SIZE_4KB && BareMetalPaging::getRawPte(cr3Phys, nextGuardVa) == 0) {
                uint64_t nextGuardPte = (BareMetalPaging::win32ProtectToUserPteFlags(PAGE_READWRITE | PAGE_GUARD) & ~PTE_PRESENT)
                                      | PTE_DEMAND_ZERO;
                BareMetalPaging::setRawLeafPte(cr3Phys, nextGuardVa, nextGuardPte);
            }
            if (apProc->tebVa != 0ULL) {
                uint64_t tebPa = BareMetalPaging::getPhysicalAddress(cr3Phys, apProc->tebVa);
                if (tebPa != 0ULL && *reinterpret_cast<const uint64_t*>(tebPa + 0x30) == apProc->tebVa) {
                    auto* tebStackLim = reinterpret_cast<uint64_t*>(tebPa + 0x10);
                    if (*tebStackLim > faultPage) *tebStackLim = faultPage;
                }
            }
            return PageFaultResult::ResolvedSilent;
        }
        return PageFaultResult::GuardPageViolation;
    }
    // Lazy Demand-Zero on AP core
    if (!isPresent && (rawPte & PTE_DEMAND_ZERO) != 0) {
        if ((rawPte & PTE_USER) == 0 ||
            (isWrite && (rawPte & PTE_WRITABLE) == 0 && (rawPte & PTE_COW) == 0) ||
            (isExec  && (rawPte & PTE_NO_EXECUTE) != 0)) {
            return PageFaultResult::AccessViolation;
        }
        uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
        if (phys == 0) return PageFaultResult::AccessViolation;
        uint64_t liveFlags = ((rawPte & ~PTE_PHYS_MASK) & ~PTE_DEMAND_ZERO) | PTE_PRESENT;
        if (!BareMetalPaging::setRawLeafPte(cr3Phys, faultPage, (phys & PTE_PHYS_MASK) | liveFlags)) {
            BareMetalPfnAllocator::get().freePage(phys);
            return PageFaultResult::AccessViolation;
        }
        return PageFaultResult::ResolvedSilent;
    }
    // HMB 2.0 Transition PTE (P=0, PTE_TRANSITION=1) directly on Physical AP Cores 1..3!
    if (!isPresent && (rawPte & PTE_TRANSITION) != 0) {
        return BareMetalMemoryManager::get().resolveTransitionPte(
            cr3Phys, faultPage, rawPte, vad, isWrite, isExec, true
        );
    }
    // Stack VAD auto-grow on AP core
    if (!isPresent && rawPte == 0 && vad && vad->isStack) {
        if (faultPage < vad->startVa + PAGE_SIZE_4KB) return PageFaultResult::StackOverflow;
        uint64_t phys = BareMetalPfnAllocator::get().allocatePage();
        if (phys == 0) return PageFaultResult::AccessViolation;
        uint64_t stackFlags = BareMetalPaging::win32ProtectToUserPteFlags(PAGE_READWRITE);
        if (!BareMetalPaging::mapVirtualPage(cr3Phys, faultPage, phys, stackFlags)) {
            BareMetalPfnAllocator::get().freePage(phys);
            return PageFaultResult::AccessViolation;
        }
        if (apProc->tebVa != 0ULL) {
            uint64_t tebPa = BareMetalPaging::getPhysicalAddress(cr3Phys, apProc->tebVa);
            if (tebPa != 0ULL && *reinterpret_cast<const uint64_t*>(tebPa + 0x30) == apProc->tebVa) {
                auto* tebStackLim = reinterpret_cast<uint64_t*>(tebPa + 0x10);
                if (*tebStackLim > faultPage) *tebStackLim = faultPage;
            }
        }
        return PageFaultResult::ResolvedSilent;
    }
    return PageFaultResult::AccessViolation;
}

static uint64_t KiDispatchHardwareExceptionImpl(
    micant::km::exc_baremetal::ExceptionRawFrame64* raw,
    uint8_t* fxBuf
) {
    micant::km::smap::clacIfSmap();
    if (!raw) return 1;

    uint64_t faultCr2 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("mov %%cr2, %0" : "=r"(faultCr2));
#endif

    uint32_t ntCode = micant::km::exc_baremetal::vectorToNtStatus(raw->vector);
    bool fromRing3  = ((raw->cs & 3ULL) == 3ULL);

    // Milestone 43: Full 4-Core SMP-Aware Hardware Exception Delivery directly on Physical AP Cores 1..3!
    auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    uint32_t coreIdx = hwSmp.getCurrentLogicalCoreIdx();

    // Milestone 133: Ring-0 Safe-Probe Exception Fixup Table (used for live CR4.PKS / IA32_PKRS #PF.PK=1 traps!)
    if (!fromRing3 && raw->vector == 0x0E && coreIdx < 32u) {
        auto& probe = micant::km::cpusec133::g_r0SafeProbe[coreIdx];
        if (probe.active != 0u && raw->rip >= probe.probeStart && raw->rip < probe.probeEnd) {
            probe.faulted   = 1u;
            probe.errorCode = static_cast<uint32_t>(raw->errorCode);
            probe.faultCr2  = faultCr2;
            probe.active    = 0u;
            raw->rip        = probe.fixupRip;
            return 0ULL;
        }
    }
    if (coreIdx > 0u) {
        auto* kpcr = hwSmp.getKpcrMut(coreIdx);
        auto& mp   = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        uint64_t procSlotIdx = kpcr ? __atomic_load_n(&kpcr->prcb.activeProcessSlot, __ATOMIC_ACQUIRE)
                                    : micant::km::smp_baremetal::INVALID_PROC_SLOT;
        auto* apProc = (procSlotIdx != micant::km::smp_baremetal::INVALID_PROC_SLOT)
            ? mp.getSlotMut(static_cast<size_t>(procSlotIdx)) : nullptr;

        if (raw->vector == 0x0E && apProc) {
            auto pfRes = HalpResolveApPageFault(apProc, faultCr2, raw->errorCode);
            if (pfRes == micant::km::mm_baremetal::PageFaultResult::ResolvedSilent) {
                return 0ULL;
            }
            if (pfRes == micant::km::mm_baremetal::PageFaultResult::GuardPageViolation) {
                ntCode = micant::abi::MICA_STATUS_GUARD_PAGE_VIOLATION;
            } else if (pfRes == micant::km::mm_baremetal::PageFaultResult::StackOverflow) {
                ntCode = micant::abi::MICA_STATUS_STACK_OVERFLOW;
            } else {
                ntCode = micant::abi::MICA_STATUS_ACCESS_VIOLATION;
            }
        }

        if (fromRing3 && apProc) {
            // Tier 1 on AP Core: Deliver authentic EXCEPTION_RECORD + MicaContext64 directly to VEH on this AP!
            if (micant::km::exc_baremetal::deliverExceptionToUserDispatcher(
                    raw, apProc, ntCode, faultCr2, &apProc->vadTable)) {
                __atomic_fetch_add(&micant::km::exc_baremetal::g_apExceptionsDispatched, 1u, __ATOMIC_RELAXED);
                s_apUartLock.lock();
                UartSerial::print("[Ke] AP Core ");
                UartSerial::printDec(coreIdx);
                UartSerial::print(" Ring-3 Exception ");
                UartSerial::print(micant::km::exc_baremetal::vectorMnemonic(raw->vector));
                UartSerial::print(" (NTSTATUS=0x");
                UartSerial::printHex32(ntCode);
                UartSerial::print(", CR2=0x");
                UartSerial::printHex64(faultCr2);
                UartSerial::print(") -> Dispatched to Ring-3 VEH/SEH on AP (PID=");
                UartSerial::printDec(apProc->pid);
                UartSerial::print(")\r\n");
                s_apUartLock.unlock();
                return 0ULL;
            }

            // Tier 2 on AP Core: Unhandled Ring-3 crash -> bounce cleanly to BSP for full Tier 2 crash teardown!
            micant::km::ps_baremetal::TrapFrame64 tf{};
            micant::km::exc_baremetal::rawFrameToTrapFrame(*raw, tf);
            mp.bounceProcessFromApToBsp(coreIdx, static_cast<size_t>(procSlotIdx), &tf, fxBuf, true);
            __atomic_store_n(&kpcr->prcb.activeProcessSlot, micant::km::smp_baremetal::INVALID_PROC_SLOT, __ATOMIC_RELEASE);
            __atomic_store_n(&kpcr->prcb.currentPid, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&kpcr->prcb.currentTid, 0u, __ATOMIC_RELEASE);
            uint64_t kCr3 = mp.getKernelCr3Phys();
            micant::cpu::cpuWrmsr(micant::cpu::MSR_GS_BASE, kpcr->self);
            micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0ULL);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (kCr3 != 0) __asm__ __volatile__("mov %0, %%cr3" : : "r"(kCr3) : "memory");
#else
            (void)kCr3;
#endif
            return 2ULL;
        }
    }

    // 1. BSP Core 0 #PF (Vector 0x0E): run authentic NT MM resolver (CoW, PAGE_GUARD, Demand-Zero, Stack Expansion/Overflow)
    if (raw->vector == 0x0E) {
        auto& mm = micant::km::mm_baremetal::BareMetalMemoryManager::get();
        uint64_t cowBefore   = mm.getTelemetry().cowSplits;
        uint64_t stackBefore = mm.getTelemetry().stackExpansions;
        uint64_t dzBefore    = mm.getTelemetry().demandPagesResolved;
        uint64_t hmbBefore   = mm.getTelemetry().transitionFaults;
        auto pfRes = mm.resolveHardwarePageFault(faultCr2, raw->errorCode, raw->rip, raw->rsp);
        if (pfRes == micant::km::mm_baremetal::PageFaultResult::ResolvedSilent) {
            uint64_t curCr3 = 0;
#if defined(__x86_64__)
            __asm__ __volatile__("mov %%cr3, %0" : "=r"(curCr3));
#endif
            uint64_t newPa = micant::km::mm_baremetal::BareMetalPaging::getPhysicalAddress(
                curCr3 & micant::km::mm_baremetal::PTE_PHYS_MASK, faultCr2 & ~micant::km::mm_baremetal::PAGE_MASK_4KB
            );
            if (mm.getTelemetry().transitionFaults > hmbBefore) {
                UartSerial::print("[Mm/HMB] Transition #PF Restored: VA=0x");
                UartSerial::printHex64(faultCr2 & ~micant::km::mm_baremetal::PAGE_MASK_4KB);
                UartSerial::print(" -> PhysPA=0x");
                UartSerial::printHex64(newPa);
                UartSerial::print(" (HmbActive=");
                UartSerial::printDec(static_cast<uint32_t>(micant::km::hmb_pagefile::HmbPagefileManager::get().getAllocatedSlots()));
                UartSerial::print(") -> IRETQ Retry!\r\n");
            } else if (mm.getTelemetry().cowSplits > cowBefore) {
                UartSerial::print("[Mm] Hardware Copy-on-Write #PF Split: VA=0x");
                UartSerial::printHex64(faultCr2 & ~micant::km::mm_baremetal::PAGE_MASK_4KB);
                UartSerial::print(" -> NewPrivatePA=0x");
                UartSerial::printHex64(newPa);
                UartSerial::print(" (CR3=0x");
                UartSerial::printHex64(curCr3 & micant::km::mm_baremetal::PTE_PHYS_MASK);
                UartSerial::print(") -> IRETQ Retry!\r\n");
            } else if (mm.getTelemetry().stackExpansions > stackBefore) {
                UartSerial::print("[Mm] Automatic Stack Guard Expansion: VA=0x");
                UartSerial::printHex64(faultCr2 & ~micant::km::mm_baremetal::PAGE_MASK_4KB);
                UartSerial::print(" -> StackPA=0x");
                UartSerial::printHex64(newPa);
                UartSerial::print(" -> IRETQ Retry!\r\n");
            } else if (mm.getTelemetry().demandPagesResolved > dzBefore) {
                UartSerial::print("[Mm] Lazy Demand-Zero #PF Committed: VA=0x");
                UartSerial::printHex64(faultCr2 & ~micant::km::mm_baremetal::PAGE_MASK_4KB);
                UartSerial::print(" -> ZeroPA=0x");
                UartSerial::printHex64(newPa);
                UartSerial::print(" -> IRETQ Retry!\r\n");
            }
            return 0;
        }
        if (pfRes == micant::km::mm_baremetal::PageFaultResult::GuardPageViolation) {
            ntCode = micant::abi::MICA_STATUS_GUARD_PAGE_VIOLATION;
        } else if (pfRes == micant::km::mm_baremetal::PageFaultResult::StackOverflow) {
            ntCode = micant::abi::MICA_STATUS_STACK_OVERFLOW;
        } else {
            ntCode = micant::abi::MICA_STATUS_ACCESS_VIOLATION;
        }
    }

    if (fromRing3) {
        auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
        if (mp.isActive()) {
            auto* curP = mp.getCurrentProcess();
            // Milestone 62: Authentic NT DbgkForwardException — First-Chance Hardware #BP (Vector 3) &
            // #DB (Vector 1 Single-Step/DR0-3) intercept when an active Ring-3 debugger is attached!
            if (curP && curP->debuggerPid != 0u && (raw->vector == 0x03 || raw->vector == 0x01)) {
                micant::km::ps_baremetal::TrapFrame64 dbgTf{};
                micant::km::exc_baremetal::rawFrameToTrapFrame(*raw, dbgTf);
                if (raw->vector == 0x01) {
                    // Clear RFLAGS.TF so ContinueDebugEvent does not single-step endlessly unless re-armed!
                    dbgTf.rflags &= ~(1ULL << 8);
                }
                micant::abi::MicaDebugEvent dbgEv{};
                dbgEv.dwDebugEventCode = micant::abi::MICA_DBG_EVENT_EXCEPTION;
                dbgEv.dwProcessId      = curP->pid;
                dbgEv.dwThreadId       = curP->tid;
                dbgEv.firstChance      = 1u;
                dbgEv.exceptionCode    = (raw->vector == 0x03) ? 0x80000003u : 0x80000004u;
                dbgEv.exceptionAddress = (raw->vector == 0x03 && raw->rip > 0ULL) ? (raw->rip - 1ULL) : raw->rip;

                uint32_t dbgPid = 0u;
                if (micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().enqueueEventForTargetPid(
                        curP->pid, dbgEv, dbgPid)) {
                    UartSerial::print("[Dbgk] Hardware ");
                    UartSerial::print(raw->vector == 0x03 ? "#BP (int3)" : "#DB (SingleStep)");
                    UartSerial::print(" in PID=");
                    UartSerial::printDec(curP->pid);
                    UartSerial::print(" Addr=0x");
                    UartSerial::printHex64(dbgEv.exceptionAddress);
                    UartSerial::print(" -> Suspended & Delivered to Debugger PID=");
                    UartSerial::printDec(dbgPid);
                    UartSerial::print("\r\n");

                    uint32_t pausedPid = 0u, nextPid = 0u;
                    if (mp.suspendCurrentProcessForDebug(
                            &dbgTf, fxBuf, pausedPid, nextPid,
                            &HalpQueryMonotonicMs, &KiDispatchReadyProcessesToIdleAps)) {
                        micant::km::exc_baremetal::trapFrameToRawFrame(dbgTf, *raw);
                        return 0ULL;
                    }
                }
            }
            // Tier 1: Deliver authentic x64 EXCEPTION_RECORD + MicaContext64 to Ring-3 KiUserExceptionDispatcher
            if (curP && micant::km::exc_baremetal::deliverExceptionToUserDispatcher(
                    raw, curP, ntCode, faultCr2, &micant::km::mm_baremetal::BareMetalVadTable::get())) {
                UartSerial::print("[Ke] Ring-3 Hardware Exception ");
                UartSerial::print(micant::km::exc_baremetal::vectorMnemonic(raw->vector));
                UartSerial::print(" (NTSTATUS=0x");
                UartSerial::printHex32(ntCode);
                UartSerial::print(", CR2=0x");
                UartSerial::printHex64(faultCr2);
                UartSerial::print(", Err=0x");
                UartSerial::printHex32(static_cast<uint32_t>(raw->errorCode));
                UartSerial::print(") -> Dispatched to Ring-3 VEH/SEH (PID=");
                UartSerial::printDec(curP->pid);
                UartSerial::print(")\r\n");
                return 0;
            }

            // Tier 2: Unhandled Ring-3 crash -> cleanly isolate & terminate ONLY the faulting process!
            __atomic_fetch_add(&micant::km::exc_baremetal::g_userCrashesIsolated, 1u, __ATOMIC_RELAXED);
            if (curP) {
                uint32_t dyingPid = curP->pid;
                UartSerial::print("[Ke] Unhandled Ring-3 ");
                UartSerial::print(micant::km::exc_baremetal::vectorMnemonic(raw->vector));
                UartSerial::print(" in PID=");
                UartSerial::printDec(dyingPid);
                UartSerial::print(" RIP=0x");
                UartSerial::printHex64(raw->rip);
                UartSerial::print(" CR2=0x");
                UartSerial::printHex64(faultCr2);
                UartSerial::print(" Err=0x");
                UartSerial::printHex32(static_cast<uint32_t>(raw->errorCode));
                UartSerial::print(" -> Isolating & Terminating Process (NTSTATUS=0x");
                UartSerial::printHex32(ntCode);
                UartSerial::print(")\r\n");

                micant::km::win32k_baremetal::BareMetalWin32kCompositor::get().destroyWindowsForPid(dyingPid);
                micant::km::smp_baremetal::BareMetalSmpEngine::get().waitAllThreadsForProcess(dyingPid);
                micant::km::job_apc_baremetal::BareMetalApcManager::get().cleanupProcessApcs(dyingPid);
                {
                    micant::km::job_apc_baremetal::JobIocpBatch jobBatch{};
                    micant::km::job_apc_baremetal::BareMetalJobManager::get().notifyProcessExit(dyingPid, ntCode, true, jobBatch);
                    HalpDispatchJobIocpBatch(jobBatch);
                }
                {
                    uint32_t killPids[16]{};
                    size_t killCnt = 0;
                    micant::km::job_apc_baremetal::BareMetalJobManager::get().cleanupProcessJobHandles(dyingPid, killPids, killCnt, 16);
                    for (size_t ki = 0; ki < killCnt; ++ki) {
                        if (killPids[ki] != dyingPid) HalpTerminateNonCurrentProcessFull(killPids[ki], 1u, false);
                    }
                }
                micant::km::section_baremetal::BareMetalSectionManager::get().cleanupProcessObjects(dyingPid, curP->cr3Phys);
                {
                    uint32_t abIds[8]{};
                    size_t abCnt = micant::km::ob_sync::BareMetalDispatcherManager::get().cleanupProcessObjects(dyingPid, abIds, 8);
                    if (abCnt > 0) {
                        UartSerial::print("[Ob] Crash-Isolated Abandoned ");
                        UartSerial::printDec(static_cast<uint32_t>(abCnt));
                        UartSerial::print(" Mutant(s) from PID=");
                        UartSerial::printDec(dyingPid);
                        UartSerial::print(" -> waking blocked waiters with STATUS_ABANDONED_WAIT_0 (0x80)!\r\n");
                    }
                    mp.wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
                }
                micant::km::ipc_baremetal::BareMetalPipeManager::get().cleanupProcessPipes(dyingPid);
                micant::km::ipc_baremetal::BareMetalAlpcManager::get().cleanupProcessPorts(dyingPid);
                micant::km::srm_baremetal::BareMetalSecurityMonitor::get().cleanupProcessTokens(dyingPid);
                micant::km::net_stack::BareMetalNdisAfdEngine::get().cleanupProcessSockets(dyingPid);
                micant::km::storage_stack::BareMetalStorageStack::get().cleanupProcessAliases(dyingPid);
                micant::km::hdaudio_baremetal::BareMetalHdAudioEngine::get().cleanupProcessStreams(dyingPid);
            micant::km::cng_ci::BareMetalCngCiEngine::get().cleanupProcess(dyingPid);
            micant::km::scm_baremetal::BareMetalScmEngine::get().cleanupProcess(dyingPid);
            micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().cleanupProcess(dyingPid);
            micant::km::sspi_baremetal::BareMetalSspiEngine::get().cleanupProcess(dyingPid);
            micant::km::net_wts_baremetal::BareMetalNetWtsEngine::get().cleanupProcess(dyingPid);
            micant::km::pnp_power76_baremetal::BareMetalPnpPower76Engine::get().cleanupProcess(dyingPid);
            micant::km::dns_trust77_baremetal::BareMetalDnsTrust77Engine::get().cleanupProcess(dyingPid);
            micant::km::com_runtime78_baremetal::BareMetalComRuntime78Engine::get().cleanupProcess(dyingPid);
            micant::km::dwm_dxgi79_baremetal::BareMetalDwmDxgi79Engine::get().cleanupProcess(dyingPid);
            micant::km::d3d_d2d80_baremetal::BareMetalD3dD2d80Engine::get().cleanupProcess(dyingPid);
            micant::km::d3d12_dwrite81_baremetal::BareMetalD3d12DWrite81Engine::get().cleanupProcess(dyingPid);
            micant::km::ktm_wnf_ksp82_baremetal::BareMetalKtmWnfKsp82Engine::get().cleanupProcess(dyingPid);
            micant::km::ioring_vm_theme83_baremetal::BareMetalIoRingVmTheme83Engine::get().cleanupProcess(dyingPid);
            micant::km::cfg_hid_authz_pdh84_baremetal::BareMetalCfgHidAuthzPdh84Engine::get().cleanupProcess(dyingPid);
            micant::km::wininet_avrt_imm_msimg85_baremetal::BareMetalM85Engine::get().cleanupProcess(dyingPid);
            micant::km::cab_mpr_xinput_dsound86_baremetal::BareMetalM86Engine::get().cleanupProcess(dyingPid);
            micant::km::propsys_wer_cryptnet_oleacc87_baremetal::BareMetalM87Engine::get().cleanupProcess(dyingPid);
            micant::km::net_wlan_bth88_baremetal::BareMetalM88Engine::get().cleanupProcess(dyingPid);
            micant::km::http_url_cred_scard89_baremetal::BareMetalM89Engine::get().cleanupProcess(dyingPid);
            micant::km::ras_norm_cms_vhd90_baremetal::BareMetalM90Engine::get().cleanupProcess(dyingPid);
            micant::km::gl_d3d9_di_img91_baremetal::BareMetalM91Engine::get().cleanupProcess(dyingPid);
            micant::km::mf_msi_tapi_snmp92_baremetal::BareMetalM92Engine::get().cleanupProcess(dyingPid);
            micant::km::d3dc_xml_flt_wfp93_baremetal::BareMetalM93Engine::get().cleanupProcess(dyingPid);
            micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get().cleanupProcess(dyingPid);
            micant::km::acm_glu_d3d10_clfs95_baremetal::BareMetalM95Engine::get().cleanupProcess(dyingPid);
            micant::km::usp_vfw_ntds_lz96_baremetal::BareMetalM96Engine::get().cleanupProcess(dyingPid);
            micant::km::rm_slc_sfc_sens97_baremetal::BareMetalM97Engine::get().cleanupProcess(dyingPid);
            micant::km::ese_tdh_dxva_wic98_baremetal::BareMetalM98Engine::get().cleanupProcess(dyingPid);
            micant::km::gdip_cui_t2e_frep99_baremetal::BareMetalM99Engine::get().cleanupProcess(dyingPid);
            micant::km::oledlg_rt_mgmt_sr100_baremetal::BareMetalM100Engine::get().cleanupProcess(dyingPid);
            micant::km::tbs_wsc_dav_csc101_baremetal::BareMetalM101Engine::get().cleanupProcess(dyingPid);
            micant::km::ndev_lperf_odbcc_pt102_baremetal::BareMetalM102Engine::get().cleanupProcess(dyingPid);
            micant::km::dmo_dd_dc_dci103_baremetal::BareMetalM103Engine::get().cleanupProcess(dyingPid);
            micant::km::hlink_icm_txf_gp104_baremetal::BareMetalM104Engine::get().cleanupProcess(dyingPid);
            micant::km::avicap_shf_url_ras105_baremetal::BareMetalM105Engine::get().cleanupProcess(dyingPid);
            micant::km::scard_mq_qos_ndf106_baremetal::BareMetalM106Engine::get().cleanupProcess(dyingPid);
            micant::km::acl_ads_clus_tc107_baremetal::BareMetalM107Engine::get().cleanupProcess(dyingPid);
            micant::km::ws_cps_wsk_mfrw108_baremetal::BareMetalM108Engine::get().cleanupProcess(dyingPid);
            micant::km::wds_evr_p2p_sch109_baremetal::BareMetalM109Engine::get().cleanupProcess(dyingPid);
            micant::km::mf_lan_sti_sam110_baremetal::BareMetalM110Engine::get().cleanupProcess(dyingPid);
            micant::km::p2pg_mpr_dp_dh6_111_baremetal::BareMetalM111Engine::get().cleanupProcess(dyingPid);
            micant::km::ks_dbg_avi_rns112_baremetal::BareMetalM112Engine::get().cleanupProcess(dyingPid);
            micant::km::rtm_pat_mapi_xi9_113_baremetal::BareMetalM113Engine::get().cleanupProcess(dyingPid);
            micant::km::m114_baremetal::BareMetalM114Engine::get().cleanupProcess(dyingPid);
            micant::km::m115_baremetal::BareMetalM115Engine::get().cleanupProcess(dyingPid);
            micant::km::m116_baremetal::BareMetalM116Engine::get().cleanupProcess(dyingPid);
            micant::km::m117_baremetal::BareMetalM117Engine::get().cleanupProcess(dyingPid);
            micant::km::m118_baremetal::BareMetalM118Engine::get().cleanupProcess(dyingPid);
            micant::km::m119_baremetal::BareMetalM119Engine::get().cleanupProcess(dyingPid);
            micant::km::m120_baremetal::BareMetalM120Engine::get().cleanupProcess(dyingPid);
            micant::km::m121_baremetal::BareMetalM121Engine::get().cleanupProcess(dyingPid);
            micant::km::m122_baremetal::BareMetalM122Engine::get().cleanupProcess(dyingPid);
            micant::km::m123_baremetal::BareMetalM123Engine::get().cleanupProcess(dyingPid);
        micant::km::m124_baremetal::BareMetalM124Engine::get().cleanupProcess(dyingPid);
        micant::km::m125_baremetal::BareMetalM125Engine::get().cleanupProcess(dyingPid);
        micant::km::m126_baremetal::BareMetalM126Engine::get().cleanupProcess(dyingPid);
        micant::km::m127_baremetal::BareMetalM127Engine::get().cleanupProcess(dyingPid);
        micant::km::cpusec130::BareMetalCpuSec130Engine::get().cleanupProcess(dyingPid);
                {
                    uint32_t orphans[16]{};
                    size_t orphanCnt = 0;
                    uint32_t wokenDbg = 0u;
                    micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().onProcessExitAndCleanup(
                        dyingPid, ntCode, curP->imageName, orphans, orphanCnt, 16, wokenDbg
                    );
                    for (size_t oi = 0; oi < orphanCnt; ++oi) {
                        mp.setProcessBeingDebugged(orphans[oi], 0u, 0u, false);
                        mp.resumeProcessFromDebug(orphans[oi]);
                    }
                }
                micant::km::io_baremetal::BareMetalIoCompletionManager::get().cleanupProcessIo(dyingPid);
                PumpPendingAsyncPipeIrps();
                mp.wakeWaitersForIpc();
                releaseKernelFileHandlesForPid(dyingPid);
            }
            micant::km::ps_baremetal::TrapFrame64 tf{};
            micant::km::exc_baremetal::rawFrameToTrapFrame(*raw, tf);
            uint32_t exitedPid = 0, nextPid = 0, wokenPid = 0;
            uint64_t nextCr3 = 0;
            bool allDone = mp.onTerminateSyscall(
                &tf, ntCode, exitedPid, nextPid, nextCr3, wokenPid, fxBuf,
                &HalpQueryMonotonicMs, &KiDispatchReadyProcessesToIdleAps
            );
            if (!allDone) HalpMaybeDeliverDeferredApc(&tf);
            micant::km::exc_baremetal::trapFrameToRawFrame(tf, *raw);
            UartSerial::print("[Ps] Crash-Isolated Process Exit: PID=");
            UartSerial::printDec(exitedPid);
            UartSerial::print(" ExitCode=0x");
            UartSerial::printHex32(ntCode);
            UartSerial::print(" [ReclaimedPFN=");
            UartSerial::printDec(static_cast<uint32_t>(mp.getTotalPagesReclaimed()));
            UartSerial::print(" FreePFN=");
            UartSerial::printDec(static_cast<uint32_t>(micant::km::mm_baremetal::BareMetalPfnAllocator::get().getFreePages()));
            UartSerial::print(" SecPFN=");
            UartSerial::printDec(static_cast<uint32_t>(micant::km::section_baremetal::BareMetalSectionManager::get().getTotalPagesReclaimed()));
            UartSerial::print("/");
            UartSerial::printDec(static_cast<uint32_t>(micant::km::section_baremetal::BareMetalSectionManager::get().getTotalPagesAllocated()));
            UartSerial::print("]\r\n");
            LogKernel("[Ke] Ring-3 Hardware Fault Isolated -> Process Terminated Cleanly (Kernel & Shell Safe!)");
            return allDone ? 1ULL : 0ULL;
        }
        // Single-process boot verification fallback
        OnResilientFault(raw->rip, raw->cs, raw->errorCode, raw->rsp);
        return 1ULL;
    }

    // Tier 3: Fatal Ring-0 Kernel-Mode Exception -> Authentic NT KeBugCheckEx STOP Dump!
    uint64_t cr0 = 0, cr3 = 0, cr4 = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    __asm__ __volatile__("mov %%cr0, %0; mov %%cr3, %1; mov %%cr4, %2" : "=r"(cr0), "=r"(cr3), "=r"(cr4));
#endif
    UartSerial::print("\r\n*** STOP: 0x0000007E (SYSTEM_THREAD_EXCEPTION_NOT_HANDLED / KeBugCheckEx) ***\r\n");
    UartSerial::print("  Vector:   0x"); UartSerial::printHex32(static_cast<uint32_t>(raw->vector));
    UartSerial::print(" "); UartSerial::print(micant::km::exc_baremetal::vectorMnemonic(raw->vector)); UartSerial::print("\r\n");
    UartSerial::print("  NTSTATUS: 0x"); UartSerial::printHex32(ntCode);
    UartSerial::print(" | Err=0x"); UartSerial::printHex64(raw->errorCode);
    UartSerial::print(" | CR2=0x"); UartSerial::printHex64(faultCr2); UartSerial::print("\r\n");
    UartSerial::print("  RIP=0x"); UartSerial::printHex64(raw->rip);
    UartSerial::print(" CS=0x"); UartSerial::printHex32(static_cast<uint32_t>(raw->cs));
    UartSerial::print(" RSP=0x"); UartSerial::printHex64(raw->rsp);
    UartSerial::print(" RFLAGS=0x"); UartSerial::printHex64(raw->rflags); UartSerial::print("\r\n");
    UartSerial::print("  CR0=0x"); UartSerial::printHex64(cr0);
    UartSerial::print(" CR3=0x"); UartSerial::printHex64(cr3);
    UartSerial::print(" CR4=0x"); UartSerial::printHex64(cr4); UartSerial::print("\r\n");
    LogKernel("*** STOP: KeBugCheckEx (Ring-0 Hardware Exception — System Halted) ***");
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
    while (true) { __asm__ __volatile__("cli; hlt"); }
#endif
    return 1ULL;
}

extern "C" uint64_t KiDispatchHardwareException(
    micant::km::exc_baremetal::ExceptionRawFrame64* raw,
    uint8_t* fxBuf
) {
    return KiDispatchHardwareExceptionImpl(raw, fxBuf);
}

extern "C" __attribute__((naked)) void KiPageFaultStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %rsi\n\t"
        "pushq %rdi\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"

        "movq %cr2, %rcx\n\t"     // arg1: faultVa
        "movq 72(%rsp), %rdx\n\t" // arg2: errorCode
        "movq 80(%rsp), %r8\n\t"  // arg3: faultRip
        "movq 104(%rsp), %r9\n\t" // arg4: faultRsp

        "subq $40, %rsp\n\t"
        "callq MmPageFaultHandler\n\t"
        "addq $40, %rsp\n\t"

        "testb %al, %al\n\t"
        "jz 1f\n\t"

        // Demand page successfully resolved!
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdi\n\t"
        "popq %rsi\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "addq $8, %rsp\n\t"
        "iretq\n\t"

        "1:\n\t"
        // Fatal access violation: restore registers and jump to KiResilientExceptionStub
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdi\n\t"
        "popq %rsi\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "jmp KiResilientExceptionStub\n\t"
    );
#endif
}

extern "C" void KiClockPreemptHandler(micant::km::ps_baremetal::TrapFrame64* frame, uint8_t* fxBuf) {
    micant::km::smap::clacIfSmap();
    auto& irql = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();
    uint8_t prevIrql = irql.raiseIrql(micant::abi::MICA_CLOCK_LEVEL, 0);

    auto& intEngine = micant::hal::idt::InterruptEngine64::get();
    bool quantumExpired = intEngine.updateSystemTime();
    intEngine.sendEoi();
    micant::km::sec_baremetal::BareMetalKernelSec::get().updateKuserSharedDataTick(HalpQueryMonotonicMs());

    // Enqueue authentic kernel clock DPC -> automatically retired at DISPATCH_LEVEL upon KeLowerIrql!
    irql.insertQueueDpc(HalpGetClockTickDpc(0u), nullptr, nullptr, 0u, 0u);
    irql.lowerIrql(prevIrql, 0);

    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    mp.syncSchedTickFromMs(HalpQueryMonotonicMs());
    if (auto* bspKpcr = micant::km::smp_baremetal::BareMetalSmpEngine::get().getKpcrMut(0u)) {
        if (frame && (frame->cs & 3ULL) == 3ULL) {
            __atomic_fetch_add(&bspKpcr->prcb.userTicks, 1ULL, __ATOMIC_RELAXED);
        } else if (mp.isActive() && mp.getCurrentProcess() &&
                   mp.getCurrentProcess()->state == micant::km::ps_baremetal::Cr3ProcState::Running &&
                   mp.getCurrentProcess()->runningOnCore == 0u) {
            __atomic_fetch_add(&bspKpcr->prcb.kernelTicks, 1ULL, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&bspKpcr->prcb.idleTicks, 1ULL, __ATOMIC_RELAXED);
        }
    }
    if (mp.isActive() && frame && (frame->cs & 3ULL) == 3ULL) {
        uint32_t oldPid = 0, newPid = 0;
        uint64_t oldCr3 = 0, newCr3 = 0;
        uint64_t savedRip = frame->rip;
        if (mp.onClockInterrupt(frame, quantumExpired, oldPid, newPid, oldCr3, newCr3, fxBuf, HalpQueryMonotonicMs())) {
            if (mp.getTotalPreemptiveSwitches() <= 10) {
                UartSerial::print("[LAPIC Vector 0x30] PREEMPTIVE SWITCH #");
                UartSerial::printDec(static_cast<uint32_t>(mp.getTotalPreemptiveSwitches()));
                UartSerial::print(": PID ");
                UartSerial::printDec(oldPid);
                UartSerial::print(" (CR3=0x");
                UartSerial::printHex64(oldCr3);
                UartSerial::print(" @ RIP=0x");
                UartSerial::printHex64(savedRip);
                UartSerial::print(") -> PID ");
                UartSerial::printDec(newPid);
                UartSerial::print(" (CR3=0x");
                UartSerial::printHex64(newCr3);
                UartSerial::print(" @ RIP=0x");
                UartSerial::printHex64(frame->rip);
                UartSerial::print(")\r\n");
            }
            HalpMaybeDeliverDeferredApc(frame);
        }
        KiDispatchReadyProcessesToIdleAps();
    }
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiClockInterruptStub() {
#if defined(__x86_64__)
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
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "movq %rbx, %rcx\n\t"
        "leaq 32(%rsp), %rdx\n\t"
        "callq KiClockPreemptHandler\n\t"
        "testq $3, 128(%rbx)\n\t"
        "jnz 1f\n\t"
        "testq %r12, %r12\n\t"
        "jz 2f\n\t"
        "1:\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "2:\n\t"
        "addq $32, %rsp\n\t"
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
        "iretq\n\t"
    );
#endif
}

extern "C" void KiNvmeMsiHandler() {
    micant::km::smap::clacIfSmap();
    micant::km::nvme_baremetal::BareMetalNvmeController::get().onMsiInterrupt();
    micant::hal::idt::InterruptEngine64::get().sendEoi();
}

extern "C" void KiNicMsiHandler() {
    micant::km::smap::clacIfSmap();
    micant::km::e1000_baremetal::BareMetalE1000Engine::get().onMsiInterrupt();
    micant::hal::idt::InterruptEngine64::get().sendEoi();
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiNicMsiInterruptStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "pushq %rbx\n\t"
        "pushq %r12\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "callq KiNicMsiHandler\n\t"
        "testq %r12, %r12\n\t"
        "jz 1f\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "1:\n\t"
        "addq $32, %rsp\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "popq %r12\n\t"
        "popq %rbx\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "iretq\n\t"
    );
#endif
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiNvmeMsiInterruptStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "pushq %rbx\n\t"
        "pushq %r12\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "callq KiNvmeMsiHandler\n\t"
        "testq %r12, %r12\n\t"
        "jz 1f\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "1:\n\t"
        "addq $32, %rsp\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "popq %r12\n\t"
        "popq %rbx\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "iretq\n\t"
    );
#endif
}

extern "C" void KiRtcIrqHandler() {
    micant::km::smap::clacIfSmap();
    micant::km::hal_ioapic::BareMetalRtcEngine::get().onRtcInterrupt();
    micant::hal::idt::InterruptEngine64::get().sendEoi();
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiRtcIrqStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "pushq %rbx\n\t"
        "pushq %r12\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "callq KiRtcIrqHandler\n\t"
        "testq %r12, %r12\n\t"
        "jz 1f\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "1:\n\t"
        "addq $32, %rsp\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "popq %r12\n\t"
        "popq %rbx\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "iretq\n\t"
    );
#endif
}

extern "C" void KiKbdIrqHandler() {
    micant::km::smap::clacIfSmap();
    micant::km::hal_ioapic::BareMetalRtcEngine::get().recordKeyboardIrq();
    micant::hal::idt::InterruptEngine64::get().recordKeyboardInterrupt();
    micant::hal::idt::InterruptEngine64::get().sendEoi();
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiKbdIrqStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "pushq %rbx\n\t"
        "pushq %r12\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "callq KiKbdIrqHandler\n\t"
        "testq %r12, %r12\n\t"
        "jz 1f\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "1:\n\t"
        "addq $32, %rsp\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "popq %r12\n\t"
        "popq %rbx\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "iretq\n\t"
    );
#endif
}

extern "C" __attribute__((used)) void KiAcpiSciHandler() {
    micant::km::smap::clacIfSmap();
    micant::km::hal_clock_irq::BareMetalHalInterruptController::get().onAcpiSciInterrupt();
    micant::hal::idt::InterruptEngine64::get().sendEoi();
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiAcpiSciStub() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "pushq %rax\n\t"
        "pushq %rcx\n\t"
        "pushq %rdx\n\t"
        "pushq %r8\n\t"
        "pushq %r9\n\t"
        "pushq %r10\n\t"
        "pushq %r11\n\t"
        "pushq %rbx\n\t"
        "pushq %r12\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "callq KiAcpiSciHandler\n\t"
        "testq %r12, %r12\n\t"
        "jz 1f\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "1:\n\t"
        "addq $32, %rsp\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "popq %r12\n\t"
        "popq %rbx\n\t"
        "popq %r11\n\t"
        "popq %r10\n\t"
        "popq %r9\n\t"
        "popq %r8\n\t"
        "popq %rdx\n\t"
        "popq %rcx\n\t"
        "popq %rax\n\t"
        "iretq\n\t"
    );
#endif
}

extern "C" __attribute__((used)) void KiHalDynamicVectorHandler(uint32_t vector) {
    micant::km::smap::clacIfSmap();
    auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    uint32_t coreIdx = hwSmp.getCurrentLogicalCoreIdx();
    uint32_t apicId  = hwSmp.readSelfApicId();
    micant::km::hal_clock_irq::BareMetalHalInterruptController::get().dispatchDynamicVector(vector, coreIdx, apicId);
}

#define MICA_DEFINE_HAL_DYN_STUB(NAME, VEC_IMM)                  \
    extern "C" __attribute__((naked, section(".kvacode"))) void NAME() { \
        __asm__ __volatile__(                                    \
            "pushq %%rax\n\t"                                    \
            "pushq %%rcx\n\t"                                    \
            "pushq %%rdx\n\t"                                    \
            "pushq %%r8\n\t"                                     \
            "pushq %%r9\n\t"                                     \
            "pushq %%r10\n\t"                                    \
            "pushq %%r11\n\t"                                    \
            "pushq %%rbx\n\t"                                    \
            "pushq %%r12\n\t"                                    \
            "movq %%rsp, %%rbx\n\t"                              \
            "andq $-16, %%rsp\n\t"                               \
            "subq $512, %%rsp\n\t"                               \
            "fxsave64 (%%rsp)\n\t"                               \
            "subq $32, %%rsp\n\t"                                \
            "callq KiKvaEnterKernelCr3\n\t"                      \
            "movq %%rax, %%r12\n\t"                              \
            "movl $" #VEC_IMM ", %%ecx\n\t"                      \
            "callq KiHalDynamicVectorHandler\n\t"                \
            "testq %%r12, %%r12\n\t"                             \
            "jz 1f\n\t"                                          \
            "callq KiKvaExitToUserCr3\n\t"                       \
            "1:\n\t"                                             \
            "addq $32, %%rsp\n\t"                                \
            "fxrstor64 (%%rsp)\n\t"                              \
            "movq %%rbx, %%rsp\n\t"                              \
            "popq %%r12\n\t"                                     \
            "popq %%rbx\n\t"                                     \
            "popq %%r11\n\t"                                     \
            "popq %%r10\n\t"                                     \
            "popq %%r9\n\t"                                      \
            "popq %%r8\n\t"                                      \
            "popq %%rdx\n\t"                                     \
            "popq %%rcx\n\t"                                     \
            "popq %%rax\n\t"                                     \
            "iretq\n\t"                                          \
            ::: "memory"                                         \
        );                                                       \
    }

#if defined(__x86_64__)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec50Stub, 0x50)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec51Stub, 0x51)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec52Stub, 0x52)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec53Stub, 0x53)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec54Stub, 0x54)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec55Stub, 0x55)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec56Stub, 0x56)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec57Stub, 0x57)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec58Stub, 0x58)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec59Stub, 0x59)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec5AStub, 0x5A)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec5BStub, 0x5B)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec5CStub, 0x5C)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec5DStub, 0x5D)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec5EStub, 0x5E)
MICA_DEFINE_HAL_DYN_STUB(KiHalDynVec5FStub, 0x5F)
#endif
#undef MICA_DEFINE_HAL_DYN_STUB

extern "C" __attribute__((used)) void KiApIpiHandler() {
    micant::km::smap::clacIfSmap();
    micant::km::smp_baremetal::BareMetalSmpEngine::get().onApIpiInterrupt();
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiApIpiStub() {
#if defined(__x86_64__)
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
        "testq $3, 128(%rsp)\n\t"
        "jz 1f\n\t"
        "swapgs\n\t"
        "1:\n\t"
        "movq %rsp, %rbx\n\t"
        "andq $-16, %rsp\n\t"
        "subq $512, %rsp\n\t"
        "fxsave64 (%rsp)\n\t"
        "subq $32, %rsp\n\t"
        "callq KiKvaEnterKernelCr3\n\t"
        "movq %rax, %r12\n\t"
        "callq KiApIpiHandler\n\t"
        "testq %r12, %r12\n\t"
        "jz 3f\n\t"
        "callq KiKvaExitToUserCr3\n\t"
        "3:\n\t"
        "addq $32, %rsp\n\t"
        "fxrstor64 (%rsp)\n\t"
        "movq %rbx, %rsp\n\t"
        "testq $3, 128(%rsp)\n\t"
        "jz 2f\n\t"
        "swapgs\n\t"
        "2:\n\t"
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
        "iretq\n\t"
    );
#endif
}



KernelTuSingletonAddrs KeTrapProbeTuSingletons74() noexcept {
    return HalpCaptureLocalSingletons74();
}

} // namespace micant::kernel
