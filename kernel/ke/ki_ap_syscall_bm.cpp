/**
 * @file ki_ap_syscall_bm.cpp
 * @brief Freestanding Bare-Metal NT Physical AP-Core SMP Syscall & Clock Preemption Engine (TU 3/7).
 *
 * Extracted from kernel/init/ntoskrnl.cpp in Milestone 74 modularization.
 * Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
 */

#include "micant/km/core/ntoskrnl_internal.hpp"

namespace micant::kernel {

static bool ApProbeUserRange(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint64_t userVa,
    size_t len,
    bool forWrite
) noexcept {
    if (userVa == 0 || len == 0) return false;
    if (th) {
        if (th->userStackTop >= 0x20000ULL) {
            uint64_t stEnd  = th->userStackTop + 8ULL;
            uint64_t stBase = stEnd - 0x20000ULL;
            if (userVa >= stBase && userVa < stEnd && len <= (stEnd - userVa)) return true;
        }
        if (th->tebVa != 0 && userVa >= th->tebVa && userVa < th->tebVa + 0x3000ULL && len <= (th->tebVa + 0x3000ULL - userVa)) {
            return true;
        }
    }
    return ownerProc && ownerProc->vadTable.probeUserRange(userVa, len, forWrite);
}

static bool ApCopyFromUser(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    void* kDst,
    uint64_t userVa,
    size_t len
) noexcept {
    if (!ApProbeUserRange(th, ownerProc, userVa, len, false)) return false;
    {
        micant::km::smap::SmapUserAccessGuard apUac;
        std::memcpy(kDst, reinterpret_cast<const void*>(userVa), len);
    }
    __atomic_fetch_add(&micant::km::smap::g_smapCopyCount, 1u, __ATOMIC_RELAXED);
    return true;
}

static bool ApCopyToUser(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint64_t userVa,
    const void* kSrc,
    size_t len
) noexcept {
    if (!ApProbeUserRange(th, ownerProc, userVa, len, true)) return false;
    {
        micant::km::smap::SmapUserAccessGuard apUac;
        std::memcpy(reinterpret_cast<void*>(userVa), kSrc, len);
    }
    __atomic_fetch_add(&micant::km::smap::g_smapCopyCount, 1u, __ATOMIC_RELAXED);
    return true;
}

static bool HalpTryDeliverUserApcAp(
    micant::km::ps_baremetal::TrapFrame64* frame,
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t targetTid
) noexcept {
    if (!frame || !ownerProc || targetTid == 0 || ownerProc->userApcDispatcher == 0 || ownerProc->cr3Phys == 0) return false;
    auto& apcMgr = micant::km::job_apc_baremetal::BareMetalApcManager::get();
    if (!apcMgr.hasPendingApc(targetTid)) return false;

    uint64_t newRsp   = (frame->rsp - 128ULL) & ~0xFULL;
    uint64_t ctxVa    = newRsp - sizeof(micant::abi::MicaContext64);
    uint64_t apcVa    = ctxVa  - sizeof(micant::abi::MicaApcCallFrame);
    uint64_t entryRsp = apcVa  - 40ULL; // 32B Win64 shadow space + 8B ret addr -> entryRsp % 16 == 8
    if (entryRsp < 0x10000ULL || newRsp >= 0x00007FFFFFFF0000ULL || entryRsp >= newRsp) return false;
    if (!ApProbeUserRange(th, ownerProc, entryRsp, static_cast<size_t>(newRsp - entryRsp), true)) return false;

    const uint64_t needFlags = micant::km::mm_baremetal::PTE_PRESENT |
                               micant::km::mm_baremetal::PTE_WRITABLE |
                               micant::km::mm_baremetal::PTE_USER;
    for (uint64_t pg = entryRsp & ~0xFFFULL; pg <= ((newRsp - 1ULL) & ~0xFFFULL); pg += 4096ULL) {
        uint64_t pte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(ownerProc->cr3Phys, pg);
        if ((pte & needFlags) != needFlags) return false;
    }

    micant::abi::MicaApcCallFrame apc{};
    if (!apcMgr.dequeueApc(targetTid, apc, true)) return false;

    micant::abi::MicaContext64 kCtx{};
    kCtx.contextFlags = 0x0010001Fu;
    kCtx.rax    = frame->rax; kCtx.rbx = frame->rbx; kCtx.rcx = frame->rcx; kCtx.rdx = frame->rdx;
    kCtx.rsi    = frame->rsi; kCtx.rdi = frame->rdi; kCtx.rbp = frame->rbp; kCtx.rsp = frame->rsp;
    kCtx.r8     = frame->r8;  kCtx.r9  = frame->r9;  kCtx.r10 = frame->r10; kCtx.r11 = frame->r11;
    kCtx.r12    = frame->r12; kCtx.r13 = frame->r13; kCtx.r14 = frame->r14; kCtx.r15 = frame->r15;
    kCtx.rip    = frame->rip;
    kCtx.rflags = static_cast<uint32_t>(frame->rflags);
    kCtx.segCs  = static_cast<uint16_t>(frame->cs);
    kCtx.segSs  = static_cast<uint16_t>(frame->ss);
    kCtx.mxCsr  = 0x1F80u;

    uint64_t dummyRet = 0;
    if (!ApCopyToUser(th, ownerProc, ctxVa, &kCtx, sizeof(kCtx)) ||
        !ApCopyToUser(th, ownerProc, apcVa, &apc, sizeof(apc)) ||
        !ApCopyToUser(th, ownerProc, entryRsp, &dummyRet, sizeof(dummyRet))) {
        return false;
    }

    frame->rip    = ownerProc->userApcDispatcher;
    frame->rsp    = entryRsp;
    frame->rcx    = apcVa;
    frame->rdx    = ctxVa;
    frame->r8     = 0;
    frame->r9     = 0;
    frame->rflags = micant::km::exc_baremetal::sanitizeUserRflags(frame->rflags);
    frame->cs     = micant::cpu::SELECTOR_UCODE64;
    frame->ss     = micant::cpu::SELECTOR_UDATA64;
    return true;
}

static uint64_t KiApClockPreemptHandlerImpl(
    micant::km::smp_baremetal::KpcrBareMetal64* kpcr,
    micant::km::ps_baremetal::TrapFrame64* frame,
    uint8_t* fxBuf
) {
    micant::km::smap::clacIfSmap();
    auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    auto& irql  = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();
    uint32_t coreIdx = kpcr ? kpcr->logicalCoreIdx : hwSmp.getCurrentLogicalCoreIdx();

    // Authentic NT Per-CPU Hardware CR8 IRQL & 100 Hz AP Clock DPC Retirement!
    uint8_t prevIrql = irql.raiseIrql(micant::abi::MICA_CLOCK_LEVEL, coreIdx);
    hwSmp.sendSelfLapicEoi();

    if (kpcr) {
        __atomic_fetch_add(&kpcr->prcb.apClockTicks, 1ULL, __ATOMIC_RELAXED);
        if (frame && (frame->cs & 3ULL) == 3ULL) {
            __atomic_fetch_add(&kpcr->prcb.userTicks, 1ULL, __ATOMIC_RELAXED);
        } else {
            __atomic_fetch_add(&kpcr->prcb.kernelTicks, 1ULL, __ATOMIC_RELAXED);
        }
    }

    irql.insertQueueDpc(HalpGetClockTickDpc(coreIdx), nullptr, nullptr, coreIdx, coreIdx);
    irql.lowerIrql(prevIrql, coreIdx);

    if (!kpcr || !frame || (frame->cs & 3ULL) != 3ULL) return 0ULL;

    // Milestone 149: If owning process initiated NtTerminateProcess, unwind background AP worker threads cleanly!
    uint64_t actThSlot = __atomic_load_n(&kpcr->activeThreadSlot, __ATOMIC_ACQUIRE);
    if (actThSlot != micant::km::smp_baremetal::INVALID_THREAD_SLOT) {
        auto* actTh = hwSmp.getThreadSlot(static_cast<size_t>(actThSlot));
        if (actTh && __atomic_load_n(&actTh->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
            hwSmp.completeApRing3Thread(kpcr, 0u);
            return 1ULL;
        }
    }

    uint64_t procSlotIdx = __atomic_load_n(&kpcr->prcb.activeProcessSlot, __ATOMIC_ACQUIRE);
    if (procSlotIdx == micant::km::smp_baremetal::INVALID_PROC_SLOT) return 0ULL;

    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
    mp.syncSchedTickFromMs(HalpQueryMonotonicMs());
    uint32_t q = __atomic_fetch_add(&kpcr->prcb.quantumCounter, 1u, __ATOMIC_RELAXED) + 1u;
    bool reschedKick = (__atomic_exchange_n(&kpcr->prcb.reschedulePending, 0u, __ATOMIC_ACQ_REL) != 0u);
    if (q < 2u && !reschedKick) return 0ULL;
    if (q >= 2u) __atomic_store_n(&kpcr->prcb.quantumCounter, 0u, __ATOMIC_RELAXED);

    size_t newSlot = 0;
    uint32_t newPid = 0, newTid = 0;
    uint64_t newCr3 = 0, newTeb = 0;
    auto outcome = mp.onApClockOrYield(
        kpcr->logicalCoreIdx, static_cast<size_t>(procSlotIdx), frame, fxBuf,
        /*isPreemptTick=*/true, /*forceSwitch=*/false, /*forceRelease=*/false,
        newSlot, newPid, newTid, newCr3, newTeb
    );

    if (outcome == micant::km::ps_baremetal::ApSwitchOutcome::SwitchedCr3) {
        __atomic_store_n(&kpcr->prcb.activeProcessSlot, static_cast<uint64_t>(newSlot), __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr->prcb.currentPid, newPid, __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr->prcb.currentTid, newTid, __ATOMIC_RELEASE);
        __atomic_fetch_add(&kpcr->prcb.cr3Switches, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&kpcr->prcb.apPreemptions, 1ULL, __ATOMIC_RELAXED);
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, newTeb);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("mov %0, %%cr3" : : "r"(newCr3) : "memory");
#endif
        if (auto* newProc = mp.getSlotMut(newSlot); newProc && newProc->apcPendingReturn) {
            newProc->apcPendingReturn = false;
            HalpTryDeliverUserApcAp(frame, nullptr, newProc, newTid);
        }
        KiDispatchReadyProcessesToIdleAps();
        return 0ULL;
    }

    if (outcome == micant::km::ps_baremetal::ApSwitchOutcome::ReleaseToIdle) {
        __atomic_store_n(&kpcr->prcb.activeProcessSlot, micant::km::smp_baremetal::INVALID_PROC_SLOT, __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr->prcb.currentPid, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr->prcb.currentTid, 0u, __ATOMIC_RELEASE);
        uint64_t kCr3 = mp.getKernelCr3Phys();
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0ULL);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (kCr3 != 0) __asm__ __volatile__("mov %0, %%cr3" : : "r"(kCr3) : "memory");
#else
        (void)kCr3;
#endif
        KiDispatchReadyProcessesToIdleAps();
        return 1ULL; // Release AP core back to idle loop!
    }

    return 0ULL;
}

// Milestone 130: AP Ring-3 Launch Trampolines strictly inside .kvacode (so mov userCr3 -> iretq runs while .text is P=0!)
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
extern "C" __attribute__((section(".kvacode"), noinline, used, target("no-sse")))
void KiKvaLaunchApThreadRing3(const micant::km::smp_baremetal::ApLaunchArgs* la) noexcept {
    register uint64_t r_la __asm__("r9") = reinterpret_cast<uint64_t>(la);
    __asm__ __volatile__(
        "movq 0x00(%%r9), %%r10\n\t"
        "movq %%rbx, 0x50(%%r10)\n\t"
        "movq %%rbp, 0x58(%%r10)\n\t"
        "movq %%rdi, 0x60(%%r10)\n\t"
        "movq %%rsi, 0x68(%%r10)\n\t"
        "movq %%r12, 0x70(%%r10)\n\t"
        "movq %%r13, 0x78(%%r10)\n\t"
        "movq %%r14, 0x80(%%r10)\n\t"
        "movq %%r15, 0x88(%%r10)\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, 0x40(%%r10)\n\t"
        "movq %%rsp, 0x48(%%r10)\n\t"
        // Switch CR3 to shadow User CR3 strictly inside .kvacode!
        "movq 0x30(%%r9), %%rax\n\t"
        "movq %%rax, %%cr3\n\t"
        "movw $0x002B, %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%fs\n\t"
        "movw %%ax, %%gs\n\t"
        "movl $0xC0000102, %%ecx\n\t"
        "movq %%r10, %%rax\n\t"
        "movq %%r10, %%rdx\n\t"
        "shrq $32, %%rdx\n\t"
        "wrmsr\n\t"
        "movq 0x08(%%r9), %%r11\n\t"
        "movl $0xC0000101, %%ecx\n\t"
        "movq %%r11, %%rax\n\t"
        "movq %%r11, %%rdx\n\t"
        "shrq $32, %%rdx\n\t"
        "wrmsr\n\t"
        "pushq $0x002B\n\t"
        "pushq 0x10(%%r9)\n\t"
        "pushq $0x0202\n\t"
        "pushq $0x0033\n\t"
        "pushq 0x18(%%r9)\n\t"
        "movq 0x20(%%r9), %%rcx\n\t"
        "movq 0x28(%%r9), %%rdx\n\t"
        "xorq %%rax, %%rax\n\t"
        "iretq\n\t"
        "1:\n\t"
        : "+r"(r_la)
        :
        : "rax", "rcx", "rdx", "r8", "r10", "r11", "memory"
    );
}

extern "C" __attribute__((section(".kvacode"), noinline, used, target("no-sse")))
void KiKvaLaunchApProcessRing3(const micant::km::smp_baremetal::ApCr3LaunchArgs* la) noexcept {
    register uint64_t r_la __asm__("r9") = reinterpret_cast<uint64_t>(la);
    __asm__ __volatile__(
        "movq 0x00(%%r9), %%r10\n\t"
        "movq %%rbx, 0x50(%%r10)\n\t"
        "movq %%rbp, 0x58(%%r10)\n\t"
        "movq %%rdi, 0x60(%%r10)\n\t"
        "movq %%rsi, 0x68(%%r10)\n\t"
        "movq %%r12, 0x70(%%r10)\n\t"
        "movq %%r13, 0x78(%%r10)\n\t"
        "movq %%r14, 0x80(%%r10)\n\t"
        "movq %%r15, 0x88(%%r10)\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "movq %%rax, 0x40(%%r10)\n\t"
        "movq %%rsp, 0x48(%%r10)\n\t"
        "movq 0x20(%%r9), %%rax\n\t"
        "testq %%rax, %%rax\n\t"
        "jz 2f\n\t"
        "fxrstor64 (%%rax)\n\t"
        "2:\n\t"
        "movq 0x08(%%r10), %%rdi\n\t"
        "subq $160, %%rdi\n\t"
        "movq 0x18(%%r9), %%rsi\n\t"
        "movq $20, %%rcx\n\t"
        "cld\n\t"
        "rep movsq\n\t"
        // Switch hardware CR3 to shadow User CR3 strictly inside .kvacode!
        "movq 0x10(%%r9), %%rax\n\t"
        "movq %%rax, %%cr3\n\t"
        "movw $0x002B, %%ax\n\t"
        "movw %%ax, %%ds\n\t"
        "movw %%ax, %%es\n\t"
        "movw %%ax, %%fs\n\t"
        "movw %%ax, %%gs\n\t"
        "movq 0x28(%%r9), %%r11\n\t"
        "movl $0xC0000100, %%ecx\n\t"
        "movq %%r11, %%rax\n\t"
        "movq %%r11, %%rdx\n\t"
        "shrq $32, %%rdx\n\t"
        "wrmsr\n\t"
        "movl $0xC0000102, %%ecx\n\t"
        "movq %%r10, %%rax\n\t"
        "movq %%r10, %%rdx\n\t"
        "shrq $32, %%rdx\n\t"
        "wrmsr\n\t"
        "movq 0x08(%%r9), %%r11\n\t"
        "movl $0xC0000101, %%ecx\n\t"
        "movq %%r11, %%rax\n\t"
        "movq %%r11, %%rdx\n\t"
        "shrq $32, %%rdx\n\t"
        "wrmsr\n\t"
        "movq 0x08(%%r10), %%rsp\n\t"
        "subq $160, %%rsp\n\t"
        "popq %%r15\n\t"
        "popq %%r14\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "popq %%r11\n\t"
        "popq %%r10\n\t"
        "popq %%r9\n\t"
        "popq %%r8\n\t"
        "popq %%rbp\n\t"
        "popq %%rdi\n\t"
        "popq %%rsi\n\t"
        "popq %%rdx\n\t"
        "popq %%rcx\n\t"
        "popq %%rbx\n\t"
        "popq %%rax\n\t"
        "iretq\n\t"
        "1:\n\t"
        : "+r"(r_la)
        :
        : "rax", "rcx", "rdx", "r8", "r10", "r11", "memory"
    );
}
#endif

extern "C" __attribute__((used)) uint64_t KiApClockPreemptHandler(
    micant::km::smp_baremetal::KpcrBareMetal64* kpcr,
    micant::km::ps_baremetal::TrapFrame64* frame,
    uint8_t* fxBuf
) {
    return KiApClockPreemptHandlerImpl(kpcr, frame, fxBuf);
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiApClockInterruptStub() {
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
        "movq %gs:0x00, %rcx\n\t"
        "movq %rbx, %rdx\n\t"
        "leaq 32(%rsp), %r8\n\t"
        "callq KiApClockPreemptHandler\n\t"
        "addq $32, %rsp\n\t"
        "testq %rax, %rax\n\t"
        "jnz 3f\n\t"
        "testq $3, 128(%rbx)\n\t"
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
        "3:\n\t"
        "movw $0x0018, %ax\n\t"
        "movw %ax, %ds\n\t"
        "movw %ax, %es\n\t"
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

[[gnu::noinline]] static uint64_t KiApHandleKtmWnfKspOp82(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKtmWnfKspOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaKtmWnfKspOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.name[sizeof(req.name) - 1]     = '\0';
    req.subKey[sizeof(req.subKey) - 1] = '\0';
    uint8_t kIn[512]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[512]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteKtmWnfKspOp82(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    micant::km::cng_ci::secureZero(kIn, sizeof(kIn));
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) {
            micant::km::cng_ci::secureZero(kOut, sizeof(kOut));
            return 0xC0000005ULL;
        }
    }
    micant::km::cng_ci::secureZero(kOut, sizeof(kOut));
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleIoRingVmThemeOp83(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoRingVmThemeOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaIoRingVmThemeOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.className[sizeof(req.className) - 1] = '\0';
    uint8_t kIn[256]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[256]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    struct ApCopyPair83 {
        const micant::km::smp_baremetal::SmpThreadSlot* th;
        const micant::km::ps_baremetal::Cr3ProcessSlot* proc;
    } pair{th, ownerProc};
    UserCopyCtx83 ucopy{
        &pair,
        [](void* c, void* kDst, uint64_t uSrcVa, size_t len) noexcept -> bool {
            auto* p = static_cast<ApCopyPair83*>(c);
            return ApCopyFromUser(p->th, p->proc, kDst, uSrcVa, len);
        },
        [](void* c, uint64_t uDstVa, const void* kSrc, size_t len) noexcept -> bool {
            auto* p = static_cast<ApCopyPair83*>(c);
            return ApCopyToUser(p->th, p->proc, uDstVa, kSrc, len);
        }
    };
    uint32_t st = HalpExecuteIoRingVmThemeOp83(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes,
        ucopy
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleCfgHidAuthzPdhOp84(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCfgHidAuthzPdhOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.pathA[sizeof(req.pathA) - 1] = '\0';
    uint8_t kIn[512]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[512]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteCfgHidAuthzPdhOp84(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM85Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWinInetAvrtImmMsImgOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint8_t kIn[512]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[512]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteM85Op(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM86Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCabMprXInputDsoundOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint8_t kIn[1024]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[1024]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteM86Op(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM87Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaPropWerCryptAccOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaPropWerCryptAccOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint8_t kIn[256]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[256]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteM87Op(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM88Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNetWlanBthOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaNetWlanBthOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint8_t kOut[256]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteM88Op(
        apPid, true, req,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM89Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHttpUrlCredScardOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint8_t kIn[256]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[256]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteM89Op(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM90Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRasNormCmsVhdOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaRasNormCmsVhdOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint8_t kIn[256]{};
    uint32_t inBytes = 0u;
    if (req.inBufVa != 0ULL && req.inBufBytes > 0u) {
        if (req.inBufBytes > sizeof(kIn)) return micant::abi::MICA_STATUS_INVALID_PARAMETER;
        if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, req.inBufBytes)) return 0xC0000005ULL;
        inBytes = req.inBufBytes;
    }
    uint8_t kOut[256]{};
    uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
    uint32_t outBytes = 0u;
    uint32_t st = HalpExecuteM90Op(
        apPid, true, req,
        (inBytes > 0u) ? kIn : nullptr, inBytes,
        (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes
    );
    if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
        if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) return 0xC0000005ULL;
    }
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM91Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaGlD3d9DiImgOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.textA[sizeof(req.textA) - 1] = '\0';
    req.textB[sizeof(req.textB) - 1] = '\0';
    uint32_t st = HalpExecuteM91Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM92Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMfMsiTapiSnmpOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaMfMsiTapiSnmpOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1]   = '\0';
    req.extra[sizeof(req.extra) - 1] = '\0';
    uint32_t st = HalpExecuteM92Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM93Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dcXmlFltWfpOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1]   = '\0';
    req.extra[sizeof(req.extra) - 1] = '\0';
    uint32_t st = HalpExecuteM93Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM94Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaXa2LdapOdbcWusbOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM94Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM95Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAcmGluD3d10ClfsOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM95Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM96Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUspVfwNtdsLzOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaUspVfwNtdsLzOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM96Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM97Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRmSlcSfcSensOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM97Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM98Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaEseTdhDxvaWicOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM98Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM99Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaGdipCuiT2eFrepOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaGdipCuiT2eFrepOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM99Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM100Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaOleRtMgmtSrOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaOleRtMgmtSrOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM100Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM101Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaTbsWscDavCscOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaTbsWscDavCscOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM101Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM102Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNdevLperfOdbccPtOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM102Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM103Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDmoDdDcDciOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDmoDdDcDciOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM103Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM104Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHlinkIcmTxfGpOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM104Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM105Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAviShfUrlRasOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaAviShfUrlRasOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM105Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM106Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaScMqQosNdfOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaScMqQosNdfOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM106Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM107Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAclAdsClusTcOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaAclAdsClusTcOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM107Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM108Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWsCpsWskMfrwOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM108Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM109Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWdsEvrP2pSchOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM109Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM110Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMfLanStiSamOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaMfLanStiSamOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM110Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM111Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaP2pgMprDpDh6OpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM111Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM112Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKsDbgAviRnsOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM112Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM113Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRtmPatMapiXi9OpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM113Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM114Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaXa8D3dc43Xi3SspiOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM114Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM115Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMiUiaDiQtzOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM115Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM116Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDxofCspD3dc46Xi2OpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM116Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM117Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc42Xi1SfcCatOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM117Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM118Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM118Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM119Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc40DsuiRichBcpOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM119Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM120Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc39IcmpVssIpropOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dc39IcmpVssIpropOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM120Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM121Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc38D3dx9PstMsftOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM121Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM122Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dc37Dx942HcsHcnOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM122Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM123Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM123Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM124Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx940WhveDrmDismOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDx940WhveDrmDismOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM124Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM125Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx939WslXapoX3dOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDx939WslXapoX3dOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM125Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM126Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx938MfpBcprimXiuapOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM126Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleM127Op(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint32_t apPid,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDx1143DmlDx1043CbaseOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    req.text[sizeof(req.text) - 1] = '\0';
    uint32_t st = HalpExecuteM127Op(apPid, true, req);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

[[gnu::noinline]] static uint64_t KiApHandleFirmwareOp128(
    const micant::km::smp_baremetal::SmpThreadSlot* th,
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc,
    uint64_t arg1,
    uint64_t arg2
) noexcept {
    if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaFirmwareOpReq)) {
        return micant::abi::MICA_STATUS_INVALID_PARAMETER;
    }
    micant::abi::MicaFirmwareOpReq req{};
    if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) return 0xC0000005ULL;
    struct ApFwCtx {
        const micant::km::smp_baremetal::SmpThreadSlot* th;
        const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc;
    } ctx{th, ownerProc};
    auto apIn = [](void* c, void* dst, uint64_t srcVa, size_t len) noexcept -> bool {
        auto* p = static_cast<ApFwCtx*>(c);
        return ApCopyFromUser(p->th, p->ownerProc, dst, srcVa, len);
    };
    auto apOut = [](void* c, uint64_t dstVa, const void* src, size_t len) noexcept -> bool {
        auto* p = static_cast<ApFwCtx*>(c);
        return ApCopyToUser(p->th, p->ownerProc, dstVa, src, len);
    };
    uint32_t st = HalpExecuteFirmwareOp128(true, req, apIn, apOut, &ctx);
    return ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
}

static uint64_t KiApSyscallDispatchImpl(
    micant::km::smp_baremetal::KpcrBareMetal64* kpcr,
    micant::km::ps_baremetal::TrapFrame64* frame,
    uint8_t* fxBuf
) {
    micant::km::smap::clacIfSmap();
    if (!kpcr || !frame) return 1;
    uint64_t ssn  = frame->rax;
    uint64_t arg1 = frame->rdx;
    uint64_t arg2 = frame->r8;
    uint64_t arg3 = frame->r9;
    __atomic_fetch_add(&kpcr->r3SyscallsHandled, 1u, __ATOMIC_RELAXED);

    auto& hwSmp = micant::km::smp_baremetal::BareMetalSmpEngine::get();
    auto& mp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();

    uint64_t procSlotIdx = __atomic_load_n(&kpcr->prcb.activeProcessSlot, __ATOMIC_ACQUIRE);
    const bool isCr3Proc = (procSlotIdx != micant::km::smp_baremetal::INVALID_PROC_SLOT);
    micant::km::smp_baremetal::SmpThreadSlot* th = nullptr;
    const micant::km::ps_baremetal::Cr3ProcessSlot* ownerProc = nullptr;
    uint32_t apPid = 4u;
    uint32_t apTid = 4u;

    if (isCr3Proc) {
        auto* curProc = mp.getSlotMut(static_cast<size_t>(procSlotIdx));
        if (curProc) {
            curProc->syscallCount++;
            ownerProc = curProc;
            apPid = curProc->pid;
            apTid = curProc->tid;
        }
    } else {
        uint64_t slotIdx = __atomic_load_n(&kpcr->activeThreadSlot, __ATOMIC_RELAXED);
        th = hwSmp.getThreadSlot(static_cast<size_t>(slotIdx));
        if (th) {
            __atomic_fetch_add(&th->syscallsExecuted, 1u, __ATOMIC_RELAXED);
            ownerProc = mp.findProcessByPid(th->ownerPid);
            apPid = th->ownerPid;
            apTid = th->threadId;
        }
    }

    auto bounceCr3ProcToBsp = [&]() noexcept -> uint64_t {
        mp.bounceProcessFromApToBsp(kpcr->logicalCoreIdx, static_cast<size_t>(procSlotIdx), frame, fxBuf, true);
        __atomic_fetch_add(&kpcr->prcb.syscallMigrationsToBsp, 1ULL, __ATOMIC_RELAXED);
        __atomic_store_n(&kpcr->prcb.activeProcessSlot, micant::km::smp_baremetal::INVALID_PROC_SLOT, __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr->prcb.currentPid, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&kpcr->prcb.currentTid, 0u, __ATOMIC_RELEASE);
        uint64_t kCr3 = mp.getKernelCr3Phys();
        micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0ULL);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (kCr3 != 0) __asm__ __volatile__("mov %0, %%cr3" : : "r"(kCr3) : "memory");
#else
        (void)kCr3;
#endif
        return 1ULL;
    };

    if (ssn == 0x5A) { // NtGetCurrentProcessorNumber (lockless per-CPU hardware APIC ID!)
        frame->rax = kpcr->hardwareApicId;
        return 0;
    }
    if (ssn == 0xB2) { // NtQueryKprcbTelemetry (Lock-free Per-CPU KPRCB Snapshot from any core!)
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaKprcbTelemetry tel{};
        HalpFillKprcbTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xB3) { // NtQueryBootHalSecurity from any AP core
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaBootHalSecTelemetry tel{};
        HalpFillBootHalSecTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xB4) { // NtGenRandom from any AP core (IRQ-spinlock ChaCha20 CSPRNG)
        if (arg1 == 0 || arg2 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        size_t reqLen = static_cast<size_t>(arg2);
        if (reqLen > 4096u) reqLen = 4096u;
        uint8_t kRand[4096]{};
        if (!micant::km::sec_baremetal::BareMetalKernelSec::get().generateRandomBytes(kRand, reqLen)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, kRand, reqLen) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xB5) { // NtQueryHalTelemetry from any AP core
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaHalFullTelemetry tel{};
        HalpFillHalFullTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xB6) { // NtQueryCpuSecurityTelemetry from any AP core (live KPTI + per-core security audit!)
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        uint64_t callerKCr3 = ownerProc ? ownerProc->cr3Phys : 0ULL;
        if (callerKCr3 == 0ULL) {
#if defined(__x86_64__)
            __asm__ __volatile__("mov %%cr3, %0" : "=r"(callerKCr3));
#endif
        }
        uint32_t callerMit = ownerProc ? ownerProc->mitigationFlags : micant::abi::MICA_MITFLAG_DEP_PERMANENT;
        micant::abi::MicaCpuSecurityTelemetry tel{};
        HalpFillCpuSecurityTelemetry(tel, callerKCr3, callerMit);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xB7) { // NtQuerySchedulerSmpTelemetry from any AP core!
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaSchedulerSmpTelemetry tel{};
        HalpFillSchedulerSmpTelemetry(tel, ownerProc);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xB8) { // NtQueryHmbMmTelemetry from any AP core!
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaHmbMmTelemetry tel{};
        HalpFillHmbMmTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xF8) { // NtQueryMtThreadTelemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMtThreadTelemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaMtThreadTelemetry tel{};
        HalpFillMtThreadTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xF9 && !isCr3Proc) { // Milestone 67: Multi-Core AP ReadDirectoryChangesW (NtNotifyChangeDirectoryFile)!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDirNotifyReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaDirNotifyReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        auto* he = lookupKernelFileHandle(req.dirHandle);
        if (!he || !he->isDirectory) { frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE; return 0; }
        auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
        char watchDir[128]{};
        if (he->isExt4) { copyStr(watchDir, "E:\\", sizeof(watchDir)); concatStr(watchDir, he->path, sizeof(watchDir)); }
        else { copyStr(watchDir, he->path, sizeof(watchDir)); }
        uint32_t afterSeq = req.afterSeq;
        if (afterSeq == 0u) {
            if (he->watchLastSeq == 0u) he->watchLastSeq = fsNotify.getCurrentEventSeq();
            afterSeq = he->watchLastSeq;
        }
        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t timeoutMs = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs > 15000ULL) ? 15000ULL : req.timeoutMs;
        uint32_t evAction = 0u, evSeq = 0u, evHasMore = 0u;
        char relName[128]{};
        bool matched = false;
        while (true) {
            if (fsNotify.pollMatchingEvent(watchDir, req.watchSubtree != 0u, req.notifyFilter, afterSeq,
                                           evAction, relName, sizeof(relName), evSeq, evHasMore)) {
                matched = true;
                break;
            }
            if (timeoutMs == 0ULL || (HalpQueryMonotonicMs() - startMs) >= timeoutMs) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        if (!matched) { frame->rax = micant::abi::MICA_STATUS_TIMEOUT; return 0; }
        he->watchLastSeq    = evSeq;
        req.afterSeq        = evSeq;
        req.outAction       = evAction;
        req.outHasMore      = evHasMore;
        copyStr(req.outFileName, relName, sizeof(req.outFileName));
        uint32_t nLen = 0u;
        while (req.outFileName[nLen]) ++nLen;
        req.outNameLenChars = nLen;
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xFB) { // NtQueryFs67Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaFs67Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaFs67Telemetry tel{};
        micant::km::fs_notify::BareMetalFsNotifyEngine::get().fillTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xFC) { // Milestone 68: NtQueryNet68Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNet68Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaNet68Telemetry tel{};
        micant::km::net_stack::BareMetalNdisAfdEngine::get().getNet68Telemetry(200u, tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xFD) { // Milestone 69: NtQuerySysInfo69Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSysInfo69Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaSysInfo69Telemetry tel{};
        HalpFillSysInfo69Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xFE) { // Milestone 70: NtScmOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaScmOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaScmOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        micant::abi::MicaScmServiceRecord kEnum[32]{};
        uint32_t enumCap = 0u;
        if (req.op == micant::abi::MICA_SCM_OP_ENUM_SERVICES_EX && req.userBufVa != 0ULL &&
            req.userBufBytes >= sizeof(micant::abi::MicaScmServiceRecord)) {
            enumCap = req.userBufBytes / static_cast<uint32_t>(sizeof(micant::abi::MicaScmServiceRecord));
            if (enumCap > 32u) enumCap = 32u;
        }
        uint32_t st = micant::km::scm_baremetal::BareMetalScmEngine::get().executeOp(
            apPid, req, (enumCap > 0u) ? kEnum : nullptr, enumCap);
        if (st == 0u && enumCap > 0u && req.outCount > 0u) {
            uint32_t copyN = (req.outCount < enumCap) ? req.outCount : enumCap;
            if (!ApCopyToUser(th, ownerProc, req.userBufVa, kEnum, copyN * sizeof(micant::abi::MicaScmServiceRecord))) {
                frame->rax = 0xC0000005ULL;
                return 0;
            }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xFF) { // Milestone 70: NtQueryDiag70Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDiag70Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        auto& sl = micant::km::sys_loader::BareMetalSysDriverLoader::get();
        micant::abi::MicaDiag70Telemetry tel{};
        micant::km::scm_baremetal::BareMetalScmEngine::get().fillTelemetry(
            sl.getBugCheckCallbacksRegistered(), sl.getBugCheckCallbacksActive(),
            sl.getWdkDiagCalls(), 208u, tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x100) { // Milestone 71: NtQueryProcEnv71Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaProcEnv71Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaProcEnv71Telemetry tel{};
        HalpFillProcEnv71Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x101) { // Milestone 72: NtEventLogOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaEventLogOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaEventLogOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.channelName[sizeof(req.channelName) - 1] = '\0';
        req.sourceName[sizeof(req.sourceName) - 1]   = '\0';
        micant::abi::MicaEventLogRecord kRecs[8]{};
        uint32_t recCap = 0u;
        micant::abi::MicaDdkGuid kGuid{};
        char kChans[4][48]{};
        if (req.op == micant::abi::MICA_EVTLOG_OP_REPORT_EVENT) {
            if (req.userBufVa == 0ULL || req.userBufBytes < sizeof(micant::abi::MicaEventLogRecord)) {
                frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
                return 0;
            }
            if (!ApCopyFromUser(th, ownerProc, &kRecs[0], req.userBufVa, sizeof(micant::abi::MicaEventLogRecord))) {
                frame->rax = 0xC0000005ULL;
                return 0;
            }
            kRecs[0].sourceName[sizeof(kRecs[0].sourceName) - 1] = '\0';
            kRecs[0].message[sizeof(kRecs[0].message) - 1]       = '\0';
            recCap = 1u;
        } else if (req.op == micant::abi::MICA_EVTLOG_OP_READ_EVENT && req.userBufVa != 0ULL &&
                   req.userBufBytes >= sizeof(micant::abi::MicaEventLogRecord)) {
            recCap = req.userBufBytes / static_cast<uint32_t>(sizeof(micant::abi::MicaEventLogRecord));
            if (recCap > 8u) recCap = 8u;
        }
        uint32_t st = micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().executeOp(
            apPid, req,
            (recCap > 0u) ? kRecs : nullptr, recCap,
            (req.op == micant::abi::MICA_EVTLOG_OP_UUID_CREATE) ? &kGuid : nullptr,
            (req.op == micant::abi::MICA_EVTLOG_OP_ENUM_CHANNELS) ? kChans : nullptr, 4u
        );
        if (st == 0u && req.op == micant::abi::MICA_EVTLOG_OP_READ_EVENT && recCap > 0u && req.outCount > 0u) {
            uint32_t copyN = (req.outCount < recCap) ? req.outCount : recCap;
            if (!ApCopyToUser(th, ownerProc, req.userBufVa, kRecs, copyN * sizeof(micant::abi::MicaEventLogRecord))) {
                frame->rax = 0xC0000005ULL;
                return 0;
            }
        } else if (st == 0u && req.op == micant::abi::MICA_EVTLOG_OP_UUID_CREATE && req.userBufVa != 0ULL &&
                   req.userBufBytes >= sizeof(micant::abi::MicaDdkGuid)) {
            if (!ApCopyToUser(th, ownerProc, req.userBufVa, &kGuid, sizeof(kGuid))) { frame->rax = 0xC0000005ULL; return 0; }
        } else if (st == 0u && req.op == micant::abi::MICA_EVTLOG_OP_ENUM_CHANNELS && req.userBufVa != 0ULL &&
                   req.userBufBytes >= 48u) {
            uint32_t capCh = req.userBufBytes / 48u;
            if (capCh > 4u) capCh = 4u;
            if (capCh > req.outCount) capCh = req.outCount;
            if (capCh > 0u && !ApCopyToUser(th, ownerProc, req.userBufVa, kChans, capCh * 48u)) {
                frame->rax = 0xC0000005ULL;
                return 0;
            }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x102) { // Milestone 72: NtQueryRpcEvt72Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaRpcEvt72Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaRpcEvt72Telemetry tel{};
        HalpFillRpcEvt72Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x103) { // Milestone 73: NtSspiOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSspiOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaSspiOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.packageName[sizeof(req.packageName) - 1]     = '\0';
        req.principalName[sizeof(req.principalName) - 1] = '\0';
        req.targetName[sizeof(req.targetName) - 1]       = '\0';
        uint8_t kIn[1024]{}, kAux[64]{}, kOut[1024]{};
        uint32_t inLen  = (req.inBufBytes  <= sizeof(kIn))  ? req.inBufBytes  : static_cast<uint32_t>(sizeof(kIn));
        uint32_t auxCap = (req.auxBufBytes <= sizeof(kAux)) ? req.auxBufBytes : static_cast<uint32_t>(sizeof(kAux));
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        if (req.inBufVa != 0ULL && inLen > 0u) {
            if (!ApCopyFromUser(th, ownerProc, kIn, req.inBufVa, inLen)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        if (req.auxBufVa != 0ULL && auxCap > 0u &&
            (req.op == micant::abi::MICA_SSPI_OP_VERIFY_SIG || req.op == micant::abi::MICA_SSPI_OP_DECRYPT_MSG)) {
            if (!ApCopyFromUser(th, ownerProc, kAux, req.auxBufVa, auxCap)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        auto& sspi = micant::km::sspi_baremetal::BareMetalSspiEngine::get();
        sspi.noteApSspiCall();
        uint32_t st = sspi.executeOp(
            apPid, req,
            (req.inBufVa != 0ULL)  ? kIn  : nullptr, inLen,
            (req.auxBufVa != 0ULL) ? kAux : nullptr, auxCap,
            (req.outBufVa != 0ULL) ? kOut : nullptr, outCap
        );
        if (req.outBufVa != 0ULL && req.outBufBytes > 0u && req.outBufBytes <= outCap &&
            (req.outSecStatus == micant::abi::MICA_SEC_E_OK || req.outSecStatus == micant::abi::MICA_SEC_I_CONTINUE_NEEDED)) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, req.outBufBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        if (req.auxBufVa != 0ULL && req.outAuxBytes > 0u && req.outAuxBytes <= auxCap &&
            req.outSecStatus == micant::abi::MICA_SEC_E_OK) {
            if (!ApCopyToUser(th, ownerProc, req.auxBufVa, kAux, req.outAuxBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x104) { // Milestone 73: NtQuerySspiOle73Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSspiOle73Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaSspiOle73Telemetry tel{};
        HalpFillSspiOle73Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x105) { // Milestone 74: NtQueryKernelScale74Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKernelScale74Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaKernelScale74Telemetry tel{};
        HalpFillKernelScale74Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x106) { // Milestone 75: NtNetWtsOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNetWtsOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaNetWtsOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1]   = '\0';
        req.text1[sizeof(req.text1) - 1] = '\0';
        req.text2[sizeof(req.text2) - 1] = '\0';
        uint8_t kOut[2048]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteNetWtsOp75(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x107) { // Milestone 75: NtQueryNetWts75Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaNetWts75Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaNetWts75Telemetry tel{};
        HalpFillNetWts75Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x108) { // Milestone 76: NtPnpPowerOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaPnpPwrOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaPnpPwrOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.text[sizeof(req.text) - 1] = '\0';
        uint8_t kOut[4096]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecutePnpPwrOp76(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x109) { // Milestone 76: NtQueryPnpPwr76Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaPnpPwr76Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaPnpPwr76Telemetry tel{};
        HalpFillPnpPwr76Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x10A) { // Milestone 77: NtDnsTrustOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDnsTrustOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaDnsTrustOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1]   = '\0';
        req.extra[sizeof(req.extra) - 1] = '\0';
        uint8_t kOut[4096]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteDnsTrustOp77(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x10B) { // Milestone 77: NtQueryDnsTrust77Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDnsTrust77Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaDnsTrust77Telemetry tel{};
        HalpFillDnsTrust77Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x10C) { // Milestone 78: NtComRuntimeOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaComRtOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaComRtOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.classId[sizeof(req.classId) - 1] = '\0';
        req.extra[sizeof(req.extra) - 1]     = '\0';
        uint8_t kOut[4096]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteComRtOp78(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x10D) { // Milestone 78: NtQueryComRt78Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaComRt78Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaComRt78Telemetry tel{};
        HalpFillComRt78Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x10E) { // Milestone 79: NtDwmDxgiOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDwmDxgiOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaDwmDxgiOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint8_t kOut[512]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteDwmDxgiOp79(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x10F) { // Milestone 79: NtQueryDwmDxgi79Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaDwmDxgi79Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaDwmDxgi79Telemetry tel{};
        HalpFillDwmDxgi79Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x110) { // Milestone 80: NtD3dD2dOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dD2dOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaD3dD2dOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteD3dD2dOp80(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x111) { // Milestone 80: NtQueryD3dD2d80Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3dD2d80Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaD3dD2d80Telemetry tel{};
        HalpFillD3dD2d80Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x112) { // Milestone 81: NtD3d12DWriteOpMica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3d12DWriteOpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaD3d12DWriteOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint8_t kOut[256]{};
        uint32_t outCap = (req.outBufBytes <= sizeof(kOut)) ? req.outBufBytes : static_cast<uint32_t>(sizeof(kOut));
        uint32_t outBytes = 0u;
        uint32_t st = HalpExecuteD3d12DWriteOp81(apPid, true, req, (req.outBufVa != 0ULL) ? kOut : nullptr, outCap, outBytes);
        if (req.outBufVa != 0ULL && outBytes > 0u && outBytes <= outCap) {
            if (!ApCopyToUser(th, ownerProc, req.outBufVa, kOut, outBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x113) { // Milestone 81: NtQueryD3d12DWrite81Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaD3d12DWrite81Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaD3d12DWrite81Telemetry tel{};
        HalpFillD3d12DWrite81Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x114) { // Milestone 82: NtKtmWnfKspOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleKtmWnfKspOp82(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x115) { // Milestone 82: NtQueryKtmWnfKsp82Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaKtmWnfKsp82Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaKtmWnfKsp82Telemetry tel{};
        HalpFillKtmWnfKsp82Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x116) { // Milestone 83: NtIoRingVmThemeOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleIoRingVmThemeOp83(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x117) { // Milestone 83: NtQueryIoRingVmTheme83Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoRingVmTheme83Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaIoRingVmTheme83Telemetry tel{};
        HalpFillIoRingVmTheme83Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x118) { // Milestone 84: NtCfgHidAuthzPdhOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleCfgHidAuthzPdhOp84(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x119) { // Milestone 84: NtQueryCfgHidAuthzPdh84Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCfgHidAuthzPdh84Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaCfgHidAuthzPdh84Telemetry tel{};
        HalpFillCfgHidAuthzPdh84Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x11A) { // Milestone 85: NtWinInetAvrtImmMsImgOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM85Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x11B) { // Milestone 85: NtQueryM85Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM85Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM85Telemetry tel{};
        HalpFillM85Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x11C) { // Milestone 86: NtCabMprXInputDsoundOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM86Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x11D) { // Milestone 86: NtQueryM86Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM86Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM86Telemetry tel{};
        HalpFillM86Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x11E) { // Milestone 87: NtPropWerCryptAccOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM87Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x11F) { // Milestone 87: NtQueryM87Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM87Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM87Telemetry tel{};
        HalpFillM87Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x120) { // Milestone 88: NtNetWlanBthOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM88Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x121) { // Milestone 88: NtQueryM88Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM88Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM88Telemetry tel{};
        HalpFillM88Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x122) { // Milestone 89: NtHttpUrlCredScardOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM89Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x123) { // Milestone 89: NtQueryM89Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM89Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM89Telemetry tel{};
        HalpFillM89Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x124) { // Milestone 90: NtRasNormCmsVhdOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM90Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x125) { // Milestone 90: NtQueryM90Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM90Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM90Telemetry tel{};
        HalpFillM90Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x126) { // Milestone 91: NtGlD3d9DiImgOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM91Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x127) { // Milestone 91: NtQueryM91Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM91Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM91Telemetry tel{};
        HalpFillM91Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x128) { // Milestone 92: NtMfMsiTapiSnmpOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM92Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x129) { // Milestone 92: NtQueryM92Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM92Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM92Telemetry tel{};
        HalpFillM92Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x12A) { // Milestone 93: NtD3dcXmlFltWfpOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM93Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x12B) { // Milestone 93: NtQueryM93Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM93Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM93Telemetry tel{};
        HalpFillM93Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x12C) { // Milestone 94: NtXa2LdapOdbcWusbOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM94Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x12D) { // Milestone 94: NtQueryM94Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM94Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM94Telemetry tel{};
        HalpFillM94Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x12E) { // Milestone 95: NtAcmGluD3d10ClfsOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM95Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x12F) { // Milestone 95: NtQueryM95Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM95Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM95Telemetry tel{};
        HalpFillM95Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x130) { // Milestone 96: NtUspVfwNtdsLzOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM96Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x131) { // Milestone 96: NtQueryM96Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM96Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM96Telemetry tel{};
        HalpFillM96Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x132) { // Milestone 97: NtRmSlcSfcSensOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM97Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x133) { // Milestone 97: NtQueryM97Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM97Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM97Telemetry tel{};
        HalpFillM97Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x134) { // Milestone 98: NtEseTdhDxvaWicOpMica from any AP core (isolated frame)!
        frame->rax = KiApHandleM98Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x135) { // Milestone 98: NtQueryM98Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM98Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM98Telemetry tel{};
        HalpFillM98Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x136) { // Milestone 99: NtGdipCuiT2eFrepOpMica from any AP core!
        frame->rax = KiApHandleM99Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x137) { // Milestone 99: NtQueryM99Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM99Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM99Telemetry tel{};
        HalpFillM99Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x138) { // Milestone 100 CENTURY SEAL: NtOleRtMgmtSrOpMica from any AP core!
        frame->rax = KiApHandleM100Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x139) { // Milestone 100 CENTURY SEAL: NtQueryM100Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM100Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM100Telemetry tel{};
        HalpFillM100Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x13A) { // Milestone 101: NtTbsWscDavCscOpMica from any AP core!
        frame->rax = KiApHandleM101Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x13B) { // Milestone 101: NtQueryM101Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM101Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM101Telemetry tel{};
        HalpFillM101Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x13C) { // Milestone 102: NtNdevLperfOdbccPtOpMica from any AP core!
        frame->rax = KiApHandleM102Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x13D) { // Milestone 102: NtQueryM102Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM102Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM102Telemetry tel{};
        HalpFillM102Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x13E) { // Milestone 103: NtDmoDdDcDciOpMica from any AP core!
        frame->rax = KiApHandleM103Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x13F) { // Milestone 103: NtQueryM103Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM103Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM103Telemetry tel{};
        HalpFillM103Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x140) { // Milestone 104: NtHlinkIcmTxfGpOpMica from any AP core!
        frame->rax = KiApHandleM104Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x141) { // Milestone 104: NtQueryM104Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM104Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM104Telemetry tel{};
        HalpFillM104Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x142) { // Milestone 105: NtAviShfUrlRasOpMica from any AP core!
        frame->rax = KiApHandleM105Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x143) { // Milestone 105: NtQueryM105Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM105Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM105Telemetry tel{};
        HalpFillM105Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x144) { // Milestone 106: NtScMqQosNdfOpMica from any AP core!
        frame->rax = KiApHandleM106Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x145) { // Milestone 106: NtQueryM106Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM106Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM106Telemetry tel{};
        HalpFillM106Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x146) { // Milestone 107: NtAclAdsClusTcOpMica from any AP core!
        frame->rax = KiApHandleM107Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x147) { // Milestone 107: NtQueryM107Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM107Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM107Telemetry tel{};
        HalpFillM107Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x148) { // Milestone 108: NtWsCpsWskMfrwOpMica from any AP core!
        frame->rax = KiApHandleM108Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x149) { // Milestone 108: NtQueryM108Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM108Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM108Telemetry tel{};
        HalpFillM108Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x14A) { // Milestone 109: NtWdsEvrP2pSchOpMica from any AP core!
        frame->rax = KiApHandleM109Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x14B) { // Milestone 109: NtQueryM109Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM109Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM109Telemetry tel{};
        HalpFillM109Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x14C) { // Milestone 110 LANDMARK 512 WDK: NtMfLanStiSamOpMica from any AP core!
        frame->rax = KiApHandleM110Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x14D) { // Milestone 110 LANDMARK 512 WDK: NtQueryM110Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM110Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM110Telemetry tel{};
        HalpFillM110Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x14E) { // Milestone 111: NtP2pgMprDpDh6OpMica from any AP core!
        frame->rax = KiApHandleM111Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x14F) { // Milestone 111: NtQueryM111Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM111Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM111Telemetry tel{};
        HalpFillM111Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x150) { // Milestone 112: NtKsDbgAviRnsOpMica from any AP core!
        frame->rax = KiApHandleM112Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x151) { // Milestone 112: NtQueryM112Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM112Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM112Telemetry tel{};
        HalpFillM112Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x152) { // Milestone 113: NtRtmPatMapiXi9OpMica from any AP core!
        frame->rax = KiApHandleM113Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x153) { // Milestone 113: NtQueryM113Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM113Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM113Telemetry tel{};
        HalpFillM113Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x154) { // Milestone 114 LANDMARK 170 DLLs: NtXa8D3dc43Xi3SspiOpMica from any AP core!
        frame->rax = KiApHandleM114Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x155) { // Milestone 114 LANDMARK 170 DLLs: NtQueryM114Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM114Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM114Telemetry tel{};
        HalpFillM114Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x156) { // Milestone 115: NtMiUiaDiQtzOpMica from any AP core!
        frame->rax = KiApHandleM115Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x157) { // Milestone 115: NtQueryM115Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM115Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM115Telemetry tel{};
        HalpFillM115Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x158) { // Milestone 116: NtDxofCspD3dc46Xi2OpMica from any AP core!
        frame->rax = KiApHandleM116Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x159) { // Milestone 116: NtQueryM116Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM116Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM116Telemetry tel{};
        HalpFillM116Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x15A) { // Milestone 117 DOUBLE LANDMARK: NtD3dc42Xi1SfcCatOpMica from any AP core!
        frame->rax = KiApHandleM117Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x15B) { // Milestone 117 DOUBLE LANDMARK: NtQueryM117Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM117Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM117Telemetry tel{};
        HalpFillM117Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x15C) { // Milestone 118 LANDMARK 201 API-Sets: NtD3dc41DpnetNtdsbWmiOpMica from any AP core!
        frame->rax = KiApHandleM118Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x15D) { // Milestone 118 LANDMARK 201 API-Sets: NtQueryM118Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM118Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM118Telemetry tel{};
        HalpFillM118Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x15E) { // Milestone 119 LANDMARK #190 DLLs: NtD3dc40DsuiRichBcpOpMica from any AP core!
        frame->rax = KiApHandleM119Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x15F) { // Milestone 119 LANDMARK #190 DLLs: NtQueryM119Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM119Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM119Telemetry tel{};
        HalpFillM119Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x160) { // Milestone 120: NtD3dc39IcmpVssIpropOpMica from any AP core!
        frame->rax = KiApHandleM120Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x161) { // Milestone 120: NtQueryM120Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM120Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM120Telemetry tel{};
        HalpFillM120Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x162) { // Milestone 121 MEGA LANDMARK: NtD3dc38D3dx9PstMsftOpMica from any AP core!
        frame->rax = KiApHandleM121Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x163) { // Milestone 121 MEGA LANDMARK: NtQueryM121Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM121Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM121Telemetry tel{};
        HalpFillM121Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x164) { // Milestone 122 DOUBLE-CENTURY: NtD3dc37Dx942HcsHcnOpMica from any AP core!
        frame->rax = KiApHandleM122Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x165) { // Milestone 122 DOUBLE-CENTURY: NtQueryM122Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM122Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM122Telemetry tel{};
        HalpFillM122Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x166) { // Milestone 123: NtDx941HcsStWhpWebAuthnOpMica from any AP core!
        frame->rax = KiApHandleM123Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x167) { // Milestone 123: NtQueryM123Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM123Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM123Telemetry tel{};
        HalpFillM123Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x168) { // Milestone 124 LANDMARK (#210 DLLs): NtDx940WhveDrmDismOpMica from any AP core!
        frame->rax = KiApHandleM124Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x169) { // Milestone 124 LANDMARK (#210 DLLs): NtQueryM124Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM124Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM124Telemetry tel{};
        HalpFillM124Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x16A) { // Milestone 125 (214 DLLs): NtDx939WslXapoX3dOpMica from any AP core!
        frame->rax = KiApHandleM125Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x16B) { // Milestone 125 (214 DLLs): NtQueryM125Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM125Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM125Telemetry tel{};
        HalpFillM125Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x16C) { // Milestone 126 (218 DLLs): NtDx938MfpBcprimXiuapOpMica from any AP core!
        frame->rax = KiApHandleM126Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x16D) { // Milestone 126 (218 DLLs): NtQueryM126Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM126Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM126Telemetry tel{};
        HalpFillM126Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x16E) { // Milestone 127 LANDMARK (#222 DLLs): NtDx1143DmlDx1043CbaseOpMica from any AP core!
        frame->rax = KiApHandleM127Op(th, ownerProc, apPid, arg1, arg2);
        return 0;
    }
    if (ssn == 0x16F) { // Milestone 127 LANDMARK (#222 DLLs): NtQueryM127Telemetry from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaM127Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaM127Telemetry tel{};
        HalpFillM127Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x170) { // Milestone 128: NtQueryUefiHardening128 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefi128Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaUefi128Telemetry tel{};
        HalpFillUefi128Telemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x171) { // Milestone 128: NtFirmwareEnvAndTableOp128 from any AP core!
        frame->rax = KiApHandleFirmwareOp128(th, ownerProc, arg1, arg2);
        return 0;
    }
    if (ssn == 0x172) { // Milestone 129: NtQueryHalHardening129 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHal129Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaHal129Telemetry tel{};
        HalpFillHal129Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x173) { // Milestone 130: NtQueryCpuSecHardening130 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec130Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaCpuSec130Telemetry tel{};
        uint64_t callerCr3 = ownerProc ? ownerProc->cr3Phys : 0ULL;
        HalpFillCpuSec130Telemetry(tel, apPid, callerCr3, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x174) { // Milestone 130: NtCpuSecControl130 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec130OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaCpuSec130OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint64_t callerCr3 = ownerProc ? ownerProc->cr3Phys : 0ULL;
        uint32_t st = HalpExecuteCpuSecOp130(apPid, callerCr3, true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x175) { // Milestone 131: NtQueryUefiClosure131 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefi131Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaUefi131Telemetry tel{};
        HalpFillUefi131Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x176) { // Milestone 131: NtUefiClosureControl131 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefi131OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaUefi131OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint32_t st = HalpExecuteUefi131Op(true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x177) { // Milestone 132: NtQueryHalClosure132 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHal132Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaHal132Telemetry tel{};
        HalpFillHal132Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x178) { // Milestone 132: NtHalClosureControl132 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHal132OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaHal132OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint32_t st = HalpExecuteHal132Op(true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x179) { // Milestone 133: NtQueryCpuSecClosure133 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec133Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaCpuSec133Telemetry tel{};
        HalpFillCpuSec133Telemetry(tel, apPid, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x17A) { // Milestone 133: NtCpuSecClosureControl133 (Live AP SVM VMRUN / PKS / NPT #NPF!) from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSec133OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaCpuSec133OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint32_t st = HalpExecuteCpuSec133Op(apPid, true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x17B) { // Milestone 134: NtQuerySchedClosure134 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSched134Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaSched134Telemetry tel{};
        HalpFillSched134Telemetry(tel, apPid, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x17C) { // Milestone 134: NtSchedClosureControl134 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSched134OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaSched134OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint32_t st = HalpExecuteSched134Op(apPid, true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x17D) { // Milestone 135: NtQueryMmClosure135 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMm135Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaMm135Telemetry tel{};
        HalpFillMm135Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x17E) { // Milestone 135: NtMmClosureControl135 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMm135OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaMm135OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint64_t apCr3 = ownerProc ? ownerProc->cr3Phys : 0ULL;
        uint32_t st = HalpExecuteMm135Op(apPid, apCr3, true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x17F) { // Milestone 136: NtQueryObSrmClosure136 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaObSrm136Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaObSrm136Telemetry tel{};
        HalpFillObSrm136Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x180) { // Milestone 136: NtObSrmClosureControl136 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaObSrm136OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaObSrm136OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint32_t st = HalpExecuteObSrm136Op(apPid, true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x181) { // Milestone 137: NtQueryIoFsClosure137 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoFs137Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaIoFs137Telemetry tel{};
        HalpFillIoFs137Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x182) { // Milestone 137: NtIoFsClosureControl137 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoFs137OpReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaIoFs137OpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint32_t st = HalpExecuteIoFs137Op(apPid, true, req);
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x183) { // Milestone 138: Live NtGetWriteWatch from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaWriteWatchReq) || !ownerProc || ownerProc->cr3Phys == 0) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaWriteWatchReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint64_t addrs[64]{};
        uint64_t cnt = (req.inOutCount > 64ULL) ? 64ULL : req.inOutCount;
        uint32_t gran = 4096u;
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().getWriteWatch(
            ownerProc->cr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK,
            ownerProc->vadTable, req.flags, req.baseAddress, req.regionSize, addrs, cnt, gran
        );
        req.status = st; req.inOutCount = cnt; req.outGranularity = gran;
        if (st == 0u && cnt > 0ULL && req.outAddressesPtr != 0ULL) {
            if (!ApCopyToUser(th, ownerProc, req.outAddressesPtr, addrs, static_cast<size_t>(cnt * sizeof(uint64_t)))) {
                frame->rax = 0xC0000005ULL; return 0;
            }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x184) { // Milestone 138: Live NtResetWriteWatch from any AP core!
        if (!ownerProc || ownerProc->cr3Phys == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        frame->rax = static_cast<uint64_t>(micant::km::mm138::BareMetalMmHotPath138Engine::get().resetWriteWatch(
            ownerProc->cr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK, ownerProc->vadTable, arg1, arg2
        ));
        return 0;
    }
    if (ssn == 0x185) { // Milestone 138: Live NtAllocateUserPhysicalPages from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAweAllocReq)) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaAweAllocReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint64_t pfns[32]{};
        uint64_t cnt = (req.inOutPageCount > 32ULL) ? 32ULL : req.inOutPageCount;
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().allocateUserPhysicalPages(apPid, req.preferredNode, cnt, pfns);
        req.status = st; req.inOutPageCount = cnt;
        if (st == 0u && cnt > 0ULL && req.pfnArrayPtr != 0ULL) {
            if (!ApCopyToUser(th, ownerProc, req.pfnArrayPtr, pfns, static_cast<size_t>(cnt * sizeof(uint64_t)))) {
                frame->rax = 0xC0000005ULL; return 0;
            }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x186) { // Milestone 138: Live NtMapUserPhysicalPages from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAweMapReq) || !ownerProc || ownerProc->cr3Phys == 0) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaAweMapReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint64_t pfns[32]{};
        const uint64_t* pfnPtr = nullptr;
        if (req.pfnArrayPtr != 0ULL && req.numberOfPages > 0ULL && req.numberOfPages <= 32ULL) {
            if (!ApCopyFromUser(th, ownerProc, pfns, req.pfnArrayPtr, static_cast<size_t>(req.numberOfPages * sizeof(uint64_t)))) {
                frame->rax = 0xC0000005ULL; return 0;
            }
            pfnPtr = pfns;
        }
        uint32_t mapped = 0u;
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().mapUserPhysicalPages(
            apPid, ownerProc->cr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK,
            ownerProc->vadTable, req.virtualAddress, req.numberOfPages, pfnPtr, mapped
        );
        req.status = st; req.mappedCount = mapped;
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x187) { // Milestone 138: Live NtFreeUserPhysicalPages from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaAweAllocReq)) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaAweAllocReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint64_t pfns[32]{};
        uint64_t cnt = (req.inOutPageCount > 32ULL) ? 32ULL : req.inOutPageCount;
        if (cnt > 0ULL && req.pfnArrayPtr != 0ULL) {
            if (!ApCopyFromUser(th, ownerProc, pfns, req.pfnArrayPtr, static_cast<size_t>(cnt * sizeof(uint64_t)))) {
                frame->rax = 0xC0000005ULL; return 0;
            }
        }
        uint32_t st = micant::km::mm138::BareMetalMmHotPath138Engine::get().freeUserPhysicalPages(apPid, cnt, pfns);
        req.status = st; req.inOutPageCount = cnt;
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x188) { // Milestone 138: NtMmPartitionControl138 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMmPartition138Req) || !ownerProc) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaMmPartition138Req req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint32_t st = HalpExecuteMmPartition138Op(apPid, ownerProc->cr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK, true, req);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x189) { // Milestone 138: NtQueryMmHotPath138 from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaMmHotPath138Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaMmHotPath138Telemetry tel{};
        HalpFillMmHotPath138Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x18D) { // Milestone 139: NtQueryIoHotPath139Mica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaIoHotPath139Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaIoHotPath139Telemetry tel{};
        HalpFillIoHotPath139Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x192) { // Milestone 140: NtQueryObHotPath140Mica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaObHotPath140Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaObHotPath140Telemetry tel{};
        HalpFillObHotPath140Telemetry(apPid, tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x193) { // Milestone 141: NtQuerySchedHotPath141Mica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaSchedHotPath141Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaSchedHotPath141Telemetry tel{};
        HalpFillSchedHotPath141Telemetry(apPid, apTid, tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x196) { // Milestone 142: NtQueryCpuSecHotPath142Mica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaCpuSecHotPath142Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaCpuSecHotPath142Telemetry tel{};
        HalpFillCpuSecHotPath142Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x198) { // Milestone 143: NtQueryHalHotPath143Mica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaHalHotPath143Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaHalHotPath143Telemetry tel{};
        HalpFillHalHotPath143Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x19A) { // Milestone 144: NtQueryUefiHotPath144Mica from any AP core!
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaUefiHotPath144Telemetry)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        micant::abi::MicaUefiHotPath144Telemetry tel{};
        HalpFillUefiHotPath144Telemetry(tel, true);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x67 && !isCr3Proc) { // Milestone 72: Multi-Core AP NtAlpcCreatePort
        micant::abi::MicaAlpcCreatePortReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.portName[sizeof(req.portName) - 1] = '\0';
        uint64_t outH = 0ULL;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().createPort(apPid, req.portName, outH);
        micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().noteAlpcRpcApCall();
        if (st == 0u) {
            req.outPortHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                micant::km::ipc_baremetal::BareMetalAlpcManager::get().closeHandle(apPid, outH);
                frame->rax = 0xC0000005ULL;
                return 0;
            }
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x68 && !isCr3Proc) { // Milestone 72: Multi-Core AP NtAlpcConnectPort
        micant::abi::MicaAlpcConnectPortReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.portName[sizeof(req.portName) - 1] = '\0';
        uint8_t kConnBuf[micant::abi::MICA_ALPC_MAX_PAYLOAD]{};
        if (req.internalState == 0u && req.connectDataVa != 0ULL && req.connectDataLen > 0u) {
            uint32_t n = (req.connectDataLen > sizeof(kConnBuf)) ? sizeof(kConnBuf) : req.connectDataLen;
            if (!ApCopyFromUser(th, ownerProc, kConnBuf, req.connectDataVa, n)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        uint8_t kReplyBuf[micant::abi::MICA_ALPC_MAX_PAYLOAD]{};
        micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().noteAlpcRpcApCall();
        uint64_t deadlineMs = HalpQueryMonotonicMs() + 5000ULL;
        uint64_t res = 0ULL;
        while (true) {
            bool wasNew = (req.internalState == 0u);
            res = micant::km::ipc_baremetal::BareMetalAlpcManager::get().connectPort(
                apPid, apTid, req,
                (wasNew && req.connectDataVa != 0ULL && req.connectDataLen > 0u) ? kConnBuf : nullptr,
                kReplyBuf, sizeof(kReplyBuf)
            );
            if (wasNew && res == micant::abi::MICA_IPC_WOULD_BLOCK) mp.wakeWaitersForIpc();
            if (res != micant::abi::MICA_IPC_WOULD_BLOCK) break;
            if (HalpQueryMonotonicMs() >= deadlineMs) { res = micant::abi::MICA_STATUS_TIMEOUT; break; }
            __asm__ __volatile__("pause" ::: "memory");
        }
        if (res == 0ULL && req.connectDataVa != 0ULL && req.outConnectDataLen > 0u) {
            uint32_t n = (req.outConnectDataLen > sizeof(kReplyBuf)) ? sizeof(kReplyBuf) : req.outConnectDataLen;
            if (!ApCopyToUser(th, ownerProc, req.connectDataVa, kReplyBuf, n)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? res : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x69 && !isCr3Proc) { // Milestone 72: Multi-Core AP NtAlpcAcceptConnectPort
        micant::abi::MicaAlpcAcceptPortReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint8_t kRepBuf[micant::abi::MICA_ALPC_MAX_PAYLOAD]{};
        if (req.replyDataVa != 0ULL && req.replyDataLen > 0u) {
            uint32_t n = (req.replyDataLen > sizeof(kRepBuf)) ? sizeof(kRepBuf) : req.replyDataLen;
            if (!ApCopyFromUser(th, ownerProc, kRepBuf, req.replyDataVa, n)) { frame->rax = 0xC0000005ULL; return 0; }
        }
        uint64_t outSrvH = 0ULL;
        uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().acceptConnectPort(
            apPid, req, (req.replyDataVa != 0ULL && req.replyDataLen > 0u) ? kRepBuf : nullptr, outSrvH
        );
        micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().noteAlpcRpcApCall();
        if (st == 0u) {
            req.outServerCommHandle = outSrvH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                if (outSrvH) micant::km::ipc_baremetal::BareMetalAlpcManager::get().closeHandle(apPid, outSrvH);
                frame->rax = 0xC0000005ULL;
                return 0;
            }
            mp.wakeWaitersForIpc();
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x6A && !isCr3Proc) { // Milestone 72: Multi-Core AP NtAlpcSendWaitReceivePort
        micant::abi::MicaAlpcSendWaitRecvReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        micant::abi::MicaAlpcMessagePacket sendPkt{};
        micant::abi::MicaAlpcMessagePacket recvPkt{};
        bool hasSend = (req.sendPacketVa != 0ULL);
        bool hasRecv = (req.recvPacketVa != 0ULL);
        if (hasSend && (req.flags & micant::abi::MICA_ALPC_INTERNAL_SENT) == 0u) {
            if (!ApCopyFromUser(th, ownerProc, &sendPkt, req.sendPacketVa, sizeof(sendPkt))) { frame->rax = 0xC0000005ULL; return 0; }
        }
        micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().noteAlpcRpcApCall();
        bool nonBlock = (req.flags & micant::abi::MICA_ALPC_MSGFLG_NONBLOCK) != 0u;
        uint64_t deadlineMs = HalpQueryMonotonicMs() + 5000ULL;
        uint64_t res = 0ULL;
        while (true) {
            bool wasUnsent = ((req.flags & micant::abi::MICA_ALPC_INTERNAL_SENT) == 0u);
            res = micant::km::ipc_baremetal::BareMetalAlpcManager::get().sendWaitReceive(
                apPid, apTid, req,
                hasSend ? &sendPkt : nullptr,
                hasRecv ? &recvPkt : nullptr
            );
            bool justSent = hasSend && wasUnsent && ((req.flags & micant::abi::MICA_ALPC_INTERNAL_SENT) != 0u || res == 0ULL);
            if (justSent) mp.wakeWaitersForIpc();
            if (res != micant::abi::MICA_IPC_WOULD_BLOCK) break;
            if (nonBlock || HalpQueryMonotonicMs() >= deadlineMs) { res = micant::abi::MICA_STATUS_TIMEOUT; break; }
            __asm__ __volatile__("pause" ::: "memory");
        }
        if (res == 0ULL && hasRecv) {
            if (!ApCopyToUser(th, ownerProc, req.recvPacketVa, &recvPkt, sizeof(recvPkt))) { frame->rax = 0xC0000005ULL; return 0; }
        }
        req.outStatus = static_cast<uint32_t>(res);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? res : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xE1 && !isCr3Proc) { // Milestone 68: Multi-Core AP NtAfdSocketOpMica (IPv4 + IPv6 ::1 + WSAEventSelect!)
        if (arg1 == 0ULL) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaAfdOpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        auto& afd = micant::km::net_stack::BareMetalNdisAfdEngine::get();
        afd.noteApNetSyscall();
        uint8_t ioBuf[2048]{};
        void* kBuf = nullptr;
        uint32_t kCap = 0u;
        const bool isSendOp = (req.op == micant::abi::MICA_AFD_OP_SEND || req.op == micant::abi::MICA_AFD_OP_SENDTO);
        const bool isRecvOp = (req.op == micant::abi::MICA_AFD_OP_RECV || req.op == micant::abi::MICA_AFD_OP_RECVFROM);
        if (isSendOp) {
            uint32_t cpLen = (req.bufLen <= sizeof(ioBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(ioBuf));
            if (cpLen > 0u) {
                if (req.bufVa == 0ULL || !ApCopyFromUser(th, ownerProc, ioBuf, req.bufVa, cpLen)) {
                    req.outWsaError = micant::abi::MICA_WSAEFAULT;
                    (void)ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req));
                    frame->rax = 0xC0000005ULL;
                    return 0;
                }
            }
            kBuf = ioBuf; kCap = cpLen;
        } else if (isRecvOp) {
            uint32_t cpLen = (req.bufLen <= sizeof(ioBuf)) ? req.bufLen : static_cast<uint32_t>(sizeof(ioBuf));
            if (cpLen == 0u || req.bufVa == 0ULL) {
                req.outWsaError = micant::abi::MICA_WSAEFAULT;
                (void)ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req));
                frame->rax = 0xC0000005ULL;
                return 0;
            }
            kBuf = ioBuf; kCap = cpLen;
        }
        uint32_t st = afd.socketOp(apPid, req, kBuf, kCap);
        if (isRecvOp && st == 0u && req.outBytes > 0) {
            if (!ApCopyToUser(th, ownerProc, req.bufVa, ioBuf, static_cast<size_t>(req.outBytes))) {
                frame->rax = 0xC0000005ULL;
                return 0;
            }
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? static_cast<uint64_t>(st) : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xE2 && !isCr3Proc) { // Milestone 68: Multi-Core AP NtAfdPollMica (WSAPoll/select on AP Cores 1..3!)
        if (arg1 == 0ULL) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaAfdPollReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        if (req.fdCount == 0u || req.fdCount > 16u || req.fdsVa == 0ULL) {
            req.outWsaError = micant::abi::MICA_WSAEINVAL;
            (void)ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req));
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaWsaPollFd fds[16]{};
        const size_t fdsBytes = static_cast<size_t>(req.fdCount) * sizeof(micant::abi::MicaWsaPollFd);
        if (!ApCopyFromUser(th, ownerProc, fds, req.fdsVa, fdsBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        auto& afd = micant::km::net_stack::BareMetalNdisAfdEngine::get();
        afd.noteApNetSyscall();
        req.outReadyCount = afd.pollSockets(apPid, fds, req.fdCount);
        req.outWsaError   = micant::abi::MICA_WSA_OK;
        if (!ApCopyToUser(th, ownerProc, req.fdsVa, fds, fdsBytes)) { frame->rax = 0xC0000005ULL; return 0; }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xE3 && !isCr3Proc) { // Milestone 68: Multi-Core AP NtNetQueryStackTablesMica
        auto& net = micant::km::net_stack::BareMetalNdisAfdEngine::get();
        net.noteApNetSyscall();
        if (arg1 == micant::abi::MICA_NET_Q_TELEMETRY) {
            if (arg2 == 0ULL) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
            auto tel = net.getTelemetry(200u);
            frame->rax = ApCopyToUser(th, ownerProc, arg2, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == 0ULL || arg3 == 0ULL) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        uint32_t maxCnt = 0u;
        if (!ApCopyFromUser(th, ownerProc, &maxCnt, arg3, sizeof(maxCnt))) { frame->rax = 0xC0000005ULL; return 0; }
        if (arg1 == micant::abi::MICA_NET_Q_ADAPTERS) {
            if (maxCnt > 4u) maxCnt = 4u;
            micant::abi::MicaNdisAdapterInfo tmp[4]{};
            uint32_t cnt = net.queryAdapters(tmp, maxCnt);
            if (cnt > 0u && !ApCopyToUser(th, ownerProc, arg2, tmp, cnt * sizeof(tmp[0]))) { frame->rax = 0xC0000005ULL; return 0; }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &cnt, sizeof(cnt)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
        return 0;
    }
    if (ssn == 0x18 || ssn == 0x55) { // Milestone 66 / 147: Symmetric All-Core NtAllocateVirtualMemory on AP Cores 1..3!
        auto* ownerMut = mp.findProcessByPidMut(apPid);
        if (!ownerMut || ownerMut->cr3Phys == 0) { frame->rax = 0ULL; return 0; }
        uint64_t baseVa    = arg1;
        size_t regionSize  = static_cast<size_t>(arg2 ? arg2 : 4096ULL);
        uint32_t allocType = static_cast<uint32_t>(arg3 & 0xFFFFFFFFULL);
        uint32_t prot      = static_cast<uint32_t>((arg3 >> 32) & 0xFFFFFFFFULL);
        if (allocType == 0) allocType = micant::km::mm_baremetal::MEM_COMMIT | micant::km::mm_baremetal::MEM_RESERVE;
        if (prot == 0)      prot      = micant::km::mm_baremetal::PAGE_READWRITE;
        if ((ownerMut->mitigationFlags & micant::abi::MICA_MITFLAG_DYNAMIC_CODE_PROHIBIT) != 0u &&
            HalpIsAcgBlockedProtect(prot)) {
            micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().recordAcgViolationBlocked();
            frame->rax = static_cast<uint64_t>(micant::abi::MICA_STATUS_DYNAMIC_CODE_BLOCKED);
            return 0;
        }
        uint32_t partPrefNode = 0xFFFFFFFFu;
        bool     partCharged  = false;
        uint32_t partPages    = 0u;
        if ((allocType & micant::km::mm_baremetal::MEM_COMMIT) != 0u &&
            (allocType & micant::km::mm_baremetal::MEM_PHYSICAL) == 0u &&
            (allocType & micant::km::mm_baremetal::MEM_RESET) == 0u &&
            apPid > 4u) {
            partPages = static_cast<uint32_t>(((static_cast<uint64_t>(regionSize) + 4095ULL) & ~4095ULL) >> 12);
            if (micant::km::mm138::BareMetalMmHotPath138Engine::get().chargeProcessCommit(
                    apPid, partPages, partPrefNode, partCharged) != 0u) {
                frame->rax = 0ULL;
                return 0;
            }
        }
        s_procVmLock.lock();
        micant::NtStatus st = ownerMut->vadTable.allocateVirtualMemory(ownerMut->cr3Phys, baseVa, regionSize, allocType, prot, partPrefNode);
        s_procVmLock.unlock();
        if (NT_SUCCESS(st)) {
            __atomic_fetch_add(&s_apVmAllocs, 1u, __ATOMIC_RELAXED);
            frame->rax = baseVa;
        } else {
            if (partCharged && partPages > 0u) {
                micant::km::mm138::BareMetalMmHotPath138Engine::get().releaseProcessCommit(apPid, partPages);
            }
            frame->rax = 0ULL;
        }
        return 0;
    }
    if (ssn == 0x1B || ssn == 0x1E) { // Milestone 66 / 147: Symmetric All-Core NtFreeVirtualMemory on AP Cores 1..3!
        auto* ownerMut = mp.findProcessByPidMut(apPid);
        if (!ownerMut || ownerMut->cr3Phys == 0) { frame->rax = 0xC0000001ULL; return 0; }
        uint64_t baseVa   = arg1;
        size_t regionSize = static_cast<size_t>(arg2);
        uint32_t freeType = arg3 ? static_cast<uint32_t>(arg3) : micant::km::mm_baremetal::MEM_RELEASE;
        uint64_t relBytes = (static_cast<uint64_t>(regionSize) + 4095ULL) & ~4095ULL;
        s_procVmLock.lock();
        if (relBytes == 0u) {
            if (const auto* vad = ownerMut->vadTable.findVad(baseVa)) {
                if (vad->endVa > vad->startVa) relBytes = vad->endVa - vad->startVa;
            }
        }
        micant::NtStatus st = ownerMut->vadTable.freeVirtualMemory(ownerMut->cr3Phys, baseVa, regionSize, freeType);
        s_procVmLock.unlock();
        if (NT_SUCCESS(st)) {
            __atomic_fetch_add(&s_apVmFrees, 1u, __ATOMIC_RELAXED);
            if (apPid > 4u && relBytes > 0u) {
                micant::km::mm138::BareMetalMmHotPath138Engine::get().releaseProcessCommit(
                    apPid, static_cast<uint32_t>(relBytes >> 12)
                );
            }
        }
        frame->rax = static_cast<uint64_t>(st);
        return 0;
    }
    if (ssn == 0x50) { // Milestone 147: Symmetric All-Core NtProtectVirtualMemory on AP Cores 1..3!
        auto* ownerMut = mp.findProcessByPidMut(apPid);
        if (!ownerMut || ownerMut->cr3Phys == 0) { frame->rax = 0xC0000001ULL; return 0; }
        micant::abi::MicaProtectVmReq kReq{};
        if (!ApCopyFromUser(th, ownerProc, &kReq, arg1, sizeof(kReq))) { frame->rax = 0xC0000005ULL; return 0; }
        if ((ownerMut->mitigationFlags & micant::abi::MICA_MITFLAG_DYNAMIC_CODE_PROHIBIT) != 0u &&
            HalpIsAcgBlockedProtect(kReq.newProtect)) {
            micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().recordAcgViolationBlocked();
            frame->rax = static_cast<uint64_t>(micant::abi::MICA_STATUS_DYNAMIC_CODE_BLOCKED);
            return 0;
        }
        uint32_t oldProt = 0u;
        s_procVmLock.lock();
        micant::NtStatus st = ownerMut->vadTable.protectVirtualMemory(
            ownerMut->cr3Phys, kReq.baseAddress, static_cast<size_t>(kReq.regionSize), kReq.newProtect, oldProt
        );
        s_procVmLock.unlock();
        if (!NT_SUCCESS(st)) {
            frame->rax = static_cast<uint64_t>(static_cast<uint32_t>(st));
            return 0;
        }
        kReq.outOldProtect = oldProt;
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &kReq, sizeof(kReq)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x23 && arg2 == 0 && arg3 != 0) { // Milestone 147: Symmetric All-Core NtQueryVirtualMemory (MemoryBasicInformation)
        auto* ownerMut = mp.findProcessByPidMut(apPid);
        if (!ownerMut || ownerMut->cr3Phys == 0) { frame->rax = 0xC0000001ULL; return 0; }
        micant::abi::MicaMemoryBasicInfo mbi{};
        uint64_t alignedVa = arg1 & ~micant::km::mm_baremetal::PAGE_MASK_4KB;
        mbi.baseAddress = alignedVa;
        s_procVmLock.lock();
        const auto* vad = ownerMut->vadTable.findVad(arg1);
        if (!vad) {
            bool matchedWorker = false;
            if (th && th->userStackTop >= 0x20000ULL) {
                uint64_t stBase = th->userStackTop & ~(micant::km::smp_baremetal::SMP_WORKER_STACK_STRIDE - 1ULL);
                uint64_t stEnd  = stBase + micant::km::smp_baremetal::SMP_WORKER_STACK_STRIDE;
                if (arg1 >= stBase && arg1 < stEnd) {
                    mbi.allocationBase    = stBase;
                    mbi.allocationProtect = 0x04u; // PAGE_READWRITE
                    mbi.regionSize        = stEnd - alignedVa;
                    mbi.state             = micant::abi::MICA_MEM_COMMIT;
                    mbi.protect           = 0x04u;
                    mbi.type              = micant::abi::MICA_MEM_PRIVATE;
                    matchedWorker = true;
                }
            }
            if (!matchedWorker && th && th->tebVa != 0ULL && arg1 >= th->tebVa && arg1 < th->tebVa + 0x3000ULL) {
                mbi.allocationBase    = th->tebVa;
                mbi.allocationProtect = 0x04u;
                mbi.regionSize        = (th->tebVa + 0x3000ULL) - alignedVa;
                mbi.state             = micant::abi::MICA_MEM_COMMIT;
                mbi.protect           = 0x04u;
                mbi.type              = micant::abi::MICA_MEM_PRIVATE;
                matchedWorker = true;
            }
            if (!matchedWorker) {
                mbi.allocationBase    = 0;
                mbi.allocationProtect = 0;
                mbi.regionSize        = micant::km::mm_baremetal::PAGE_SIZE_4KB;
                mbi.state             = micant::abi::MICA_MEM_FREE;
                mbi.protect           = micant::km::mm_baremetal::PAGE_NOACCESS;
                mbi.type              = 0;
            }
        } else {
            uint64_t cr3Phys = ownerMut->cr3Phys & micant::km::mm_baremetal::PTE_PHYS_MASK;
            uint64_t rawPte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(cr3Phys, alignedVa);
            bool pageCommitted = (rawPte != 0);
            uint32_t pageState = pageCommitted ? micant::abi::MICA_MEM_COMMIT : micant::abi::MICA_MEM_RESERVE;
            uint32_t pageProt  = pageCommitted
                ? micant::km::mm_baremetal::BareMetalPaging::userPteFlagsToWin32Protect(rawPte, vad->protection)
                : 0u;
            uint64_t scanVa = alignedVa + micant::km::mm_baremetal::PAGE_SIZE_4KB;
            while (scanVa < vad->endVa) {
                uint64_t nextPte = micant::km::mm_baremetal::BareMetalPaging::getRawPte(cr3Phys, scanVa);
                bool nextCommitted = (nextPte != 0);
                uint32_t nextState = nextCommitted ? micant::abi::MICA_MEM_COMMIT : micant::abi::MICA_MEM_RESERVE;
                uint32_t nextProt  = nextCommitted
                    ? micant::km::mm_baremetal::BareMetalPaging::userPteFlagsToWin32Protect(nextPte, vad->protection)
                    : 0u;
                if (nextState != pageState || nextProt != pageProt) break;
                scanVa += micant::km::mm_baremetal::PAGE_SIZE_4KB;
            }
            mbi.allocationBase    = vad->startVa;
            mbi.allocationProtect = vad->initialProtect ? vad->initialProtect : vad->protection;
            mbi.regionSize        = scanVa - alignedVa;
            mbi.state             = pageState;
            mbi.protect           = pageProt;
            mbi.type              = vad->isSectionView ? micant::abi::MICA_MEM_MAPPED : micant::abi::MICA_MEM_PRIVATE;
        }
        s_procVmLock.unlock();
        frame->rax = ApCopyToUser(th, ownerProc, arg3, &mbi, sizeof(mbi)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x11) { // Milestone 147: Symmetric All-Core NtQuerySystemInformation on AP Cores 1..3!
        if (arg1 == micant::abi::MICA_SYSINFO_BASIC && arg2 != 0 &&
            arg3 >= sizeof(micant::abi::MicaSystemBasicInfo)) {
            micant::abi::MicaSystemBasicInfo bi{};
            HalpFillSysInfoBasic(bi);
            __atomic_add_fetch(&s_sysInfo69Cnt.sysBasicQueries, 1u, __ATOMIC_RELAXED);
            frame->rax = ApCopyToUser(th, ownerProc, arg2, &bi, sizeof(bi)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg1 == micant::abi::MICA_SYSINFO_TIMEOFDAY && arg2 != 0 &&
            arg3 >= sizeof(micant::abi::MicaSystemTimeOfDayInfo)) {
            micant::abi::MicaSystemTimeOfDayInfo tod{};
            HalpFillSysInfoTimeOfDay(tod);
            __atomic_add_fetch(&s_sysInfo69Cnt.sysTimeOfDayQueries, 1u, __ATOMIC_RELAXED);
            frame->rax = ApCopyToUser(th, ownerProc, arg2, &tod, sizeof(tod)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg1 == micant::abi::MICA_SYSINFO_PERFORMANCE && arg2 != 0 &&
            arg3 >= sizeof(micant::abi::MicaMemoryStatusEx)) {
            micant::abi::MicaMemoryStatusEx ms{};
            HalpFillMemoryStatusEx(ms);
            frame->rax = ApCopyToUser(th, ownerProc, arg2, &ms, sizeof(ms)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg1 == micant::abi::MICA_SYSINFO_PERF_COUNTERS && arg2 != 0 &&
            arg3 >= sizeof(micant::abi::MicaPerformanceInfo)) {
            micant::abi::MicaPerformanceInfo pi{};
            HalpFillPerformanceInfo(pi);
            __atomic_add_fetch(&s_sysInfo69Cnt.sysPerfCounterQueries, 1u, __ATOMIC_RELAXED);
            frame->rax = ApCopyToUser(th, ownerProc, arg2, &pi, sizeof(pi)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg1 == micant::abi::MICA_SYSINFO_LOGICAL_PROCESSOR && arg2 != 0 &&
            arg3 >= sizeof(micant::abi::MicaLogicalProcessorInfo)) {
            auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
            micant::abi::MicaLogicalProcessorInfo topo{};
            hwSmp.probeLogicalProcessorTopology(acpi.getSratNumaNodes(), topo);
            frame->rax = ApCopyToUser(th, ownerProc, arg2, &topo, sizeof(topo)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg1 == micant::abi::MICA_SYSINFO_PROCESSOR_PERFORMANCE && arg2 != 0 &&
            arg3 >= sizeof(micant::abi::MicaProcessorPerfInfo)) {
            auto& irql = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();
            uint32_t online = hwSmp.getOnlineCoreCount() ? hwSmp.getOnlineCoreCount() : 1u;
            uint32_t maxSlots = static_cast<uint32_t>(arg3 / sizeof(micant::abi::MicaProcessorPerfInfo));
            uint32_t nOut = (online < maxSlots) ? online : maxSlots;
            if (nOut > 16u) nOut = 16u;
            micant::abi::MicaProcessorPerfInfo tmpArr[16]{};
            for (uint32_t i = 0; i < nOut; ++i) {
                if (const auto* kp = hwSmp.getKpcr(i)) {
                    uint64_t idleT = __atomic_load_n(&kp->prcb.idleTicks, __ATOMIC_ACQUIRE);
                    uint64_t kernT = __atomic_load_n(&kp->prcb.kernelTicks, __ATOMIC_ACQUIRE);
                    uint64_t userT = __atomic_load_n(&kp->prcb.userTicks, __ATOMIC_ACQUIRE);
                    uint64_t dpcs  = irql.getPerCpuDpcsRetired(i);
                    uint64_t irqs  = (i == 0)
                        ? (irql.getPerCpuClockDpcs(0) + __atomic_load_n(&kp->ipiReceived, __ATOMIC_ACQUIRE))
                        : (__atomic_load_n(&kp->prcb.apClockTicks, __ATOMIC_ACQUIRE) +
                           __atomic_load_n(&kp->ipiReceived, __ATOMIC_ACQUIRE));
                    tmpArr[i].idleTime100ns      = idleT * 100000ULL;
                    tmpArr[i].kernelTime100ns    = (idleT + kernT) * 100000ULL + s_ring3Telemetry.syscallDispatchCount * (i == 0 ? 100ULL : 0ULL);
                    tmpArr[i].userTime100ns      = userT * 100000ULL;
                    tmpArr[i].dpcTime100ns       = dpcs * 250ULL;
                    tmpArr[i].interruptTime100ns = irqs * 100ULL;
                    tmpArr[i].interruptCount     = static_cast<uint32_t>(irqs);
                    tmpArr[i].dpcCount           = static_cast<uint32_t>(dpcs);
                }
            }
            frame->rax = ApCopyToUser(th, ownerProc, arg2, tmpArr, nOut * sizeof(tmpArr[0]))
                ? static_cast<uint64_t>(nOut) : 0xC0000005ULL;
            return 0;
        }
        // Other specialized classes fall through to bounceCr3ProcToBsp() for CR3 procs
    }
    if (ssn == 0x19) { // Milestone 147: Symmetric All-Core NtQueryInformationProcess on AP Cores 1..3!
        uint32_t targetPid = (arg1 == 0ULL || arg1 == static_cast<uint64_t>(-1LL))
            ? apPid : static_cast<uint32_t>(arg1);
        if (arg2 == micant::abi::MICA_PROCESS_INFO_MITIGATION_POLICY) {
            micant::abi::MicaProcessMitigationPolicyReq req{};
            if (!ApCopyFromUser(th, ownerProc, &req, arg3, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
            uint32_t outFlags = 0u;
            if (!mp.getProcessMitigationPolicy(targetPid, req.policyId, outFlags)) {
                frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
            }
            req.flags = outFlags;
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_PRIORITY_CLASS) {
            uint32_t cls = micant::abi::MICA_NORMAL_PRIORITY_CLASS;
            if (!mp.getProcessPriorityClass(targetPid, cls)) { frame->rax = 0xC0000008ULL; return 0; }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &cls, sizeof(cls)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_TIMES) {
            micant::abi::MicaProcessTimes pt{};
            if (!mp.queryProcessTimes(targetPid, pt)) { frame->rax = 0xC0000008ULL; return 0; }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &pt, sizeof(pt)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_AFFINITY_MASK) {
            uint32_t onlineCores = hwSmp.getOnlineCoreCount();
            uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
            micant::abi::MicaProcessAffinityInfo info{};
            if (!mp.getProcessAffinityMask(targetPid, onlineMask, info.processAffinityMask, info.systemAffinityMask)) {
                frame->rax = 0xC0000008ULL; return 0;
            }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &info, sizeof(info)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_SESSION_ID) {
            uint32_t sid = mp.getProcessSessionId(targetPid);
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &sid, sizeof(sid)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_WOW64_INFORMATION) {
            uint64_t peb32Va = mp.getProcessPeb32Va(targetPid);
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &peb32Va, sizeof(peb32Va)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_VM_COUNTERS) {
            micant::abi::MicaProcessMemCounters mc{};
            if (!HalpFillProcessMemCounters(targetPid, mc)) { frame->rax = 0xC0000008ULL; return 0; }
            __atomic_add_fetch(&s_sysInfo69Cnt.procVmQueries, 1u, __ATOMIC_RELAXED);
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &mc, sizeof(mc)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_PROCESS_INFO_GROUP_AFFINITY) {
            uint32_t onlineCores = hwSmp.getOnlineCoreCount();
            uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
            micant::abi::MicaGroupAffinity ga{};
            if (!mp.getGroupAffinity(targetPid, onlineMask, ga.group, ga.mask)) { frame->rax = 0xC0000008ULL; return 0; }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &ga, sizeof(ga)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == 0ULL) {
            uint32_t exitCode = 0u;
            bool stillActive = false;
            if (!mp.queryProcessExitCode(targetPid, exitCode, stillActive)) { frame->rax = 0xC0000008ULL; return 0; }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &exitCode, sizeof(exitCode)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
    }
    if (ssn == 0x59 && !isCr3Proc) { // Milestone 66: Nested NtCreateThreadEx Directly from AP Cores 1..3!
        struct NtCreateThreadParamsAp {
            uint64_t startAddress;
            uint64_t parameter;
            uint64_t exitThunkAddress;
            uint32_t preferredCore;
            uint32_t outThreadId;
            uint64_t outThreadHandle;
        };
        NtCreateThreadParamsAp req{};
        if (!ownerProc || !ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint64_t outH = 0;
        uint32_t outTid = 0;
        uint32_t outApic = 0;
        bool createSuspended = (req.preferredCore & 0x80000000u) != 0;
        uint32_t prefCore    = req.preferredCore & 0x7FFFFFFFu;
        bool ok = hwSmp.dispatchRing3ThreadToAp(
            ownerProc->pid,
            ownerProc->cr3Phys,
            ownerProc->pebVa,
            req.startAddress,
            req.parameter,
            req.exitThunkAddress,
            prefCore,
            outH,
            outTid,
            outApic,
            createSuspended,
            ownerProc->exeTlsTemplateVa,
            ownerProc->exeTlsTemplateSize
        );
        if (!ok) {
            frame->rax = 0xC0000001ULL;
            return 0;
        }
        req.outThreadHandle = outH;
        req.outThreadId     = outTid;
        if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        __atomic_fetch_add(&s_apNestedThreadCreates, 1u, __ATOMIC_RELAXED);
        frame->rax = 0ULL;
        return 0;
    }
    if (ssn == 0x5C && !isCr3Proc) { // Milestone 66: NtQueryInformationThread from AP Cores 1..3!
        bool isSelf = (arg1 == static_cast<uint64_t>(-2LL));
        if (arg2 == micant::abi::MICA_THREAD_INFO_BASIC) {
            micant::abi::MicaThreadBasicInfo bi{};
            if (isSelf && th) {
                bi.threadId         = th->threadId;
                bi.ownerPid         = th->ownerPid;
                bi.basePriority     = th->basePriority;
                bi.dynamicPriority  = th->dynamicPriority;
                bi.affinityMask     = th->affinityMask;
                bi.suspendCount     = __atomic_load_n(&th->suspendCount, __ATOMIC_ACQUIRE);
                bi.executedOnApicId = kpcr->hardwareApicId;
                bi.exitCode         = micant::km::smp_baremetal::SMP_STILL_ACTIVE;
                bi.state            = __atomic_load_n(&th->state, __ATOMIC_ACQUIRE);
            } else if (!hwSmp.queryThreadBasicInfo(arg1, bi)) {
                frame->rax = 0xC0000008ULL;
                return 0;
            }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &bi, sizeof(bi)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        if (arg2 == micant::abi::MICA_THREAD_INFO_PRIORITY) {
            int32_t prio = 0;
            if (isSelf && th) {
                prio = th->basePriority;
            } else if (!hwSmp.getThreadPriorityHandle(arg1, prio)) {
                frame->rax = 0xC0000008ULL;
                return 0;
            }
            frame->rax = ApCopyToUser(th, ownerProc, arg3, &prio, sizeof(prio)) ? 0ULL : 0xC0000005ULL;
            return 0;
        }
        uint32_t code = 0;
        if (!hwSmp.queryThreadExitCode(arg1, code)) {
            frame->rax = 0xC0000008ULL;
            return 0;
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg3, &code, sizeof(code)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x61 && !isCr3Proc) { // NtSuspendThread from AP Core (Worker OR Primary Process Thread)
        uint32_t prevCnt = 0;
        bool ok = hwSmp.suspendThreadHandle(arg1, prevCnt);
        if (!ok) {
            uint32_t targetPid = 0u;
            if (mp.findPidByPrimaryThreadHandle(arg1, targetPid) && mp.suspendProcessByPid(targetPid, prevCnt)) {
                __atomic_fetch_add(&s_procEnv71Cnt.primaryThreadsSuspended, 1u, __ATOMIC_RELAXED);
                ok = true;
            }
        }
        if (!ok) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if (arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &prevCnt, sizeof(prevCnt))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = 0ULL;
        return 0;
    }
    if (ssn == 0x62 && !isCr3Proc) { // NtResumeThread from AP Core (Worker OR Primary Process Thread)
        uint32_t prevCnt = 0;
        uint32_t apic = 0xFFFFFFFFu;
        bool ok = hwSmp.resumeThreadHandle(arg1, prevCnt, apic);
        if (!ok) {
            uint32_t targetPid = 0u;
            if (mp.findPidByPrimaryThreadHandle(arg1, targetPid) && mp.resumeProcessByPid(targetPid, prevCnt)) {
                __atomic_fetch_add(&s_procEnv71Cnt.primaryThreadsResumed, 1u, __ATOMIC_RELAXED);
                ok = true;
            }
        }
        if (!ok) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if (arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &prevCnt, sizeof(prevCnt))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = 0ULL;
        return 0;
    }
    if (ssn == 0x01 && !isCr3Proc) { // Milestone 149: NtTerminateProcess invoked from an AP worker thread (e.g. Go runtime os.Exit / throw)!
        if (auto* ownerMut = mp.findProcessByPidMut(apPid)) {
            uint32_t expected = 0u;
            if (__atomic_compare_exchange_n(&ownerMut->apExitRequested, &expected, 1u, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                __atomic_store_n(&ownerMut->apExitCode, static_cast<uint32_t>(arg2), __ATOMIC_RELEASE);
            }
        }
        hwSmp.requestTerminateAllThreadsForProcess(apPid);
        mp.wakeWaitersForIpc();
        mp.wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
        hwSmp.completeApRing3Thread(kpcr, static_cast<uint32_t>(arg2));
        return 1;
    }
    if (ssn == 0x5B && !isCr3Proc) { // NtTerminateThread (abandon any owned Mutexes + clean APCs + exit cleanly back to AP HLT loop!)
        if (th && th->threadId != 0) {
            micant::km::job_apc_baremetal::BareMetalApcManager::get().cleanupThreadApcs(th->threadId);
            auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
            size_t ab = disp.abandonMutantsForThread(th->threadId);
            if (ab > 0) {
                s_apUartLock.lock();
                UartSerial::print("[Ob] AP Core ");
                UartSerial::printDec(kpcr->hardwareApicId);
                UartSerial::print(" Thread TID=");
                UartSerial::printDec(th->threadId);
                UartSerial::print(" exited holding Mutant -> Abandoned (STATUS_ABANDONED_WAIT_0)!\r\n");
                s_apUartLock.unlock();
            }
        }
        hwSmp.completeApRing3Thread(kpcr, static_cast<uint32_t>(arg2));
        return 1;
    }
    if (ssn == 0x31) { // NtQueryPerformanceCounter (Live Hardware HPET from AP Cores!)
        auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        micant::abi::MicaPerfCounterOut out{acpi.queryPerformanceCounter(), acpi.queryPerformanceFrequency()};
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &out, sizeof(out)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    // --- Milestone 36, 41 & 42: Full SMP-Safe Ob/Ke Dispatcher Synchronization + Alertable APCs Directly from Physical AP Cores! ---
    if (ssn == 0x43) { // NtContinue on AP Core (Chaining FIFO User-Mode APCs on Physical AP Cores 1..3!)
        micant::abi::MicaContext64 kCtx{};
        if (arg1 == 0 || !ApCopyFromUser(th, ownerProc, &kCtx, arg1, sizeof(kCtx))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        if (kCtx.rip < 0x10000ULL || kCtx.rip >= 0x00007FFFFFFF0000ULL ||
            kCtx.rsp < 0x10000ULL || kCtx.rsp >= 0x00007FFFFFFF0000ULL) {
            micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().recordMaliciousContextBlocked();
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        if ((kCtx.segCs != 0ULL && (kCtx.segCs & 3ULL) != 3ULL) ||
            (kCtx.segSs != 0ULL && (kCtx.segSs & 3ULL) != 3ULL) ||
            (kCtx.rflags & 0x3000ULL) != 0ULL) {
            micant::km::cpu_sec_baremetal::BareMetalCpuSecurityEngine::get().recordMaliciousContextBlocked();
        }
        frame->rax    = kCtx.rax; frame->rbx = kCtx.rbx; frame->rcx = kCtx.rcx; frame->rdx = kCtx.rdx;
        frame->rsi    = kCtx.rsi; frame->rdi = kCtx.rdi; frame->rbp = kCtx.rbp; frame->rsp = kCtx.rsp;
        frame->r8     = kCtx.r8;  frame->r9  = kCtx.r9;  frame->r10 = kCtx.r10; frame->r11 = kCtx.r11;
        frame->r12    = kCtx.r12; frame->r13 = kCtx.r13; frame->r14 = kCtx.r14; frame->r15 = kCtx.r15;
        frame->rip    = kCtx.rip;
        frame->rflags = micant::km::exc_baremetal::sanitizeUserRflags(static_cast<uint64_t>(kCtx.rflags));
        frame->cs     = micant::cpu::SELECTOR_UCODE64;
        frame->ss     = micant::cpu::SELECTOR_UDATA64;
        if (fxBuf && (kCtx.contextFlags & micant::abi::MICA_CONTEXT_FLOATING_POINT) != 0u) {
            std::memcpy(fxBuf + 0x100, kCtx.fltSave + 0x100, 160u);
        }
        if (isCr3Proc) {
            if (auto* curProcMut = mp.getSlotMut(static_cast<size_t>(procSlotIdx)); curProcMut && curProcMut->inUserException) {
                curProcMut->inUserException = false;
                __atomic_fetch_add(&micant::km::exc_baremetal::g_userExceptionsRecovered, 1u, __ATOMIC_RELAXED);
                __atomic_fetch_add(&micant::km::exc_baremetal::g_apExceptionsRecovered, 1u, __ATOMIC_RELAXED);
            }
        }
        if (arg2 != 0ULL) {
            HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
        }
        return 0;
    }
    if (ssn == 0xAD) { // NtQueueApcThread from Physical AP Core
        micant::abi::MicaQueueApcReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint32_t targetTid = 0, targetPid = 0;
        if (!HalpResolveApcTargetThread(req.threadHandle, apPid, apTid, targetTid, targetPid)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        uint32_t st = micant::km::job_apc_baremetal::BareMetalApcManager::get().queueApc(
            targetTid, targetPid, req.apcRoutineVa, req.arg1, req.arg2, req.arg3
        );
        if (st == 0u) {
            mp.wakeWaiterForUserApc(targetTid);
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0xAE) { // NtTestAlert from Physical AP Core
        if (HalpHasPendingApc(apTid)) {
            frame->rax = micant::abi::MICA_STATUS_ALERTED;
            HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
        } else {
            frame->rax = micant::abi::MICA_STATUS_SUCCESS;
        }
        return 0;
    }
    if (ssn == 0xAF) { // NtDelayExecution (Sleep / Alertable SleepEx on Physical AP Cores 1..3!)
        bool alertable = (arg1 != 0ULL);
        uint64_t delayMs = arg2;
        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t deadlineMs = (delayMs == 0xFFFFFFFFULL || delayMs == ~0ULL) ? ~0ULL : (startMs + delayMs);
        while (true) {
            if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
                hwSmp.completeApRing3Thread(kpcr, 0u);
                return 1;
            }
            if (alertable && HalpHasPendingApc(apTid)) {
                frame->rax = micant::abi::MICA_STATUS_USER_APC;
                HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
                return 0;
            }
            if (delayMs == 0ULL || (deadlineMs != ~0ULL && HalpQueryMonotonicMs() >= deadlineMs)) {
                frame->rax = micant::abi::MICA_STATUS_SUCCESS;
                return 0;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }
    if (ssn == 0x04 || ssn == 0x5D) { // NtWaitForSingleObject / NtWaitForMultipleObjects on AP Core
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (ssn == 0x04 && !isCr3Proc &&
            (arg1 & 0xFF000000ULL) == micant::km::smp_baremetal::SMP_THREAD_HANDLE_TAG) {
            // Milestone 66: AP Worker Thread Waiting on a Child Thread Handle (Nested CreateThread Join!)
            frame->rax = hwSmp.waitForThreadHandle(arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if (ssn == 0x04 && isCr3Proc && !disp.isObHandle(arg1)) {
            // Waiting on a Process PID handle or AP thread handle -> bounce cleanly to BSP!
            return bounceCr3ProcToBsp();
        }
        uint64_t handles[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint32_t count = 1u;
        bool waitAll = false;
        bool alertable = (ssn == 0x04) ? (arg3 != 0ULL) : (arg2 != 0ULL);
        uint64_t timeoutMs = arg2;
        if (ssn == 0x04) {
            handles[0] = arg1;
        } else {
            micant::abi::MicaWaitMultipleReq req{};
            if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) {
                frame->rax = 0xC0000005ULL;
                return 0;
            }
            if (req.count == 0 || req.count > micant::abi::MICA_MAX_WAIT_OBJECTS) {
                frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
                return 0;
            }
            count     = req.count;
            waitAll   = (req.waitType == micant::abi::MICA_WAIT_ALL);
            timeoutMs = req.timeoutMs;
            for (uint32_t i = 0; i < count; ++i) handles[i] = req.handles[i];
        }
        bool allObAp = true;
        for (uint32_t i = 0; i < count; ++i) {
            if (!disp.isObHandle(handles[i])) { allObAp = false; break; }
        }
        if (!allObAp && isCr3Proc) {
            // Mixed/Process/Thread WaitForMultipleObjects on AP CR3 process -> bounce cleanly to BSP!
            return bounceCr3ProcToBsp();
        }
        if (alertable && HalpHasPendingApc(apTid)) {
            frame->rax = micant::abi::MICA_STATUS_USER_APC;
            HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
            return 0;
        }
        if (!allObAp) {
            // Milestone 150: Symmetric AP Ring-3 worker thread Mixed Wait (Ob + Process + Thread handles)!
            auto& mpAp = micant::km::ps_baremetal::BareMetalCr3ProcessManager::get();
            uint8_t  mKinds[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
            uint64_t mTargets[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
            uint64_t mObHandles[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
            uint32_t mObMapPos[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
            uint32_t mObCount = 0u;
            for (uint32_t i = 0u; i < count; ++i) {
                uint64_t h = handles[i];
                if (disp.isObHandle(h)) {
                    mKinds[i] = 0u;
                    mObHandles[mObCount] = h;
                    mObMapPos[mObCount]  = i;
                    mObCount++;
                } else if ((h & 0xFF000000ULL) == micant::km::smp_baremetal::SMP_THREAD_HANDLE_TAG) {
                    mKinds[i] = 2u; mTargets[i] = h;
                } else if ((h & 0xFF000000ULL) == 0x48000000ULL && mpAp.isProcessKnown(static_cast<uint32_t>(h & 0x00FFFFFFULL))) {
                    mKinds[i] = 1u; mTargets[i] = (h & 0x00FFFFFFULL);
                } else if (h >= 1000ULL && h <= 0x00FFFFFFULL && mpAp.isProcessKnown(static_cast<uint32_t>(h))) {
                    mKinds[i] = 1u; mTargets[i] = h;
                } else {
                    frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
                    return 0;
                }
            }
            uint32_t mObIdx[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
            if (mObCount > 0u) {
                uint32_t pSt = disp.resolveAndPinWaitObjects(apPid, mObHandles, mObCount, waitAll, mObIdx);
                if (pSt != 0u) { frame->rax = pSt; return 0; }
                for (uint32_t k = 0u; k < mObCount; ++k) mTargets[mObMapPos[k]] = mObIdx[k];
            }
            auto tryEvalMixedAp = [&](uint32_t& outSt) noexcept -> bool {
                if (!waitAll) {
                    for (uint32_t i = 0u; i < count; ++i) {
                        if (mKinds[i] == 0u) {
                            uint32_t oi = static_cast<uint32_t>(mTargets[i]);
                            uint32_t st = micant::abi::MICA_STATUS_TIMEOUT;
                            if (disp.trySatisfyWait(apPid, &oi, 1u, false, st, apTid)) {
                                outSt = (st == micant::abi::MICA_STATUS_ABANDONED_WAIT_0)
                                    ? (micant::abi::MICA_STATUS_ABANDONED_WAIT_0 + i)
                                    : (micant::abi::MICA_STATUS_WAIT_0 + i);
                                return true;
                            }
                        } else if (mKinds[i] == 1u) {
                            if (mpAp.isProcessExited(static_cast<uint32_t>(mTargets[i]))) {
                                outSt = micant::abi::MICA_STATUS_WAIT_0 + i;
                                return true;
                            }
                        } else if (mKinds[i] == 2u) {
                            if (hwSmp.isThreadHandleSignaled(mTargets[i])) {
                                outSt = micant::abi::MICA_STATUS_WAIT_0 + i;
                                return true;
                            }
                        }
                    }
                    return false;
                }
                for (uint32_t i = 0u; i < count; ++i) {
                    if (mKinds[i] == 1u && !mpAp.isProcessExited(static_cast<uint32_t>(mTargets[i]))) return false;
                    if (mKinds[i] == 2u && !hwSmp.isThreadHandleSignaled(mTargets[i])) return false;
                }
                if (mObCount == 0u) { outSt = micant::abi::MICA_STATUS_WAIT_0; return true; }
                return disp.trySatisfyWait(apPid, mObIdx, mObCount, true, outSt, apTid);
            };
            uint64_t startMs = HalpQueryMonotonicMs();
            uint64_t deadlineMs = (timeoutMs == 0xFFFFFFFFULL || timeoutMs == ~0ULL) ? ~0ULL : (startMs + timeoutMs);
            uint32_t waitSt = micant::abi::MICA_STATUS_TIMEOUT;
            bool satisfied = tryEvalMixedAp(waitSt);
            if (!satisfied && timeoutMs > 0ULL) {
                disp.noteWaitBlock();
                if (mObCount > 0u) disp.enterApWait(mObIdx, mObCount);
                bool aborted = false;
                while (true) {
                    if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) { aborted = true; break; }
                    if (alertable && HalpHasPendingApc(apTid)) {
                        disp.noteWaitWakeup();
                        waitSt = micant::abi::MICA_STATUS_USER_APC;
                        satisfied = true;
                        break;
                    }
                    uint64_t nowMs = HalpQueryMonotonicMs();
                    uint32_t fired[4]{};
                    disp.pollTimers(nowMs, fired, 4);
                    if (tryEvalMixedAp(waitSt)) { disp.noteWaitWakeup(); satisfied = true; break; }
                    if (deadlineMs != ~0ULL && nowMs >= deadlineMs) { disp.noteTimeout(); waitSt = micant::abi::MICA_STATUS_TIMEOUT; break; }
#if defined(__x86_64__)
                    __asm__ __volatile__("pause" ::: "memory");
#endif
                }
                if (mObCount > 0u) disp.leaveApWait(mObIdx, mObCount);
                if (aborted) {
                    if (mObCount > 0u) disp.unpinWaitObjects(mObIdx, mObCount);
                    hwSmp.completeApRing3Thread(kpcr, 0u);
                    return 1;
                }
            } else if (!satisfied) {
                disp.noteTimeout();
            }
            if (mObCount > 0u) disp.unpinWaitObjects(mObIdx, mObCount);
            frame->rax = waitSt;
            if (alertable && waitSt == micant::abi::MICA_STATUS_USER_APC) {
                HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
            }
            return 0;
        }
        uint32_t objIndices[micant::abi::MICA_MAX_WAIT_OBJECTS]{};
        uint32_t pinSt = disp.resolveAndPinWaitObjects(apPid, handles, count, waitAll, objIndices);
        if (pinSt != 0) {
            frame->rax = pinSt;
            return 0;
        }
        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t deadlineMs = (timeoutMs == 0xFFFFFFFFULL || timeoutMs == ~0ULL) ? ~0ULL : (startMs + timeoutMs);
        uint32_t waitSt = micant::abi::MICA_STATUS_TIMEOUT;
        bool satisfied = disp.trySatisfyWait(apPid, objIndices, count, waitAll, waitSt, apTid);
        if (!satisfied && timeoutMs > 0) {
            disp.noteWaitBlock();
            disp.enterApWait(objIndices, count);
            bool aborted = false;
            while (true) {
                if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
                    aborted = true;
                    break;
                }
                if (alertable && HalpHasPendingApc(apTid)) {
                    disp.noteWaitWakeup();
                    waitSt = micant::abi::MICA_STATUS_USER_APC;
                    satisfied = true;
                    break;
                }
                uint64_t nowMs = HalpQueryMonotonicMs();
                uint32_t fired[4]{};
                disp.pollTimers(nowMs, fired, 4);
                if (disp.trySatisfyWait(apPid, objIndices, count, waitAll, waitSt, apTid)) {
                    disp.noteWaitWakeup();
                    satisfied = true;
                    break;
                }
                if (deadlineMs != ~0ULL && nowMs >= deadlineMs) {
                    disp.noteTimeout();
                    waitSt = micant::abi::MICA_STATUS_TIMEOUT;
                    break;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
            disp.leaveApWait(objIndices, count);
            if (aborted) {
                disp.unpinWaitObjects(objIndices, count);
                hwSmp.completeApRing3Thread(kpcr, 0u);
                return 1;
            }
        } else if (!satisfied) {
            disp.noteTimeout();
            waitSt = micant::abi::MICA_STATUS_TIMEOUT;
        }
        disp.unpinWaitObjects(objIndices, count);
        frame->rax = waitSt;
        if (alertable && waitSt == micant::abi::MICA_STATUS_USER_APC) {
            HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
        }
        return 0;
    }
    if (ssn == 0xBC) { // NtQueryObFullTelemetry from AP Core
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaObFullTelemetry tel{};
        micant::km::ob_sync::BareMetalDispatcherManager::get().queryFullTelemetry(tel);
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &tel, sizeof(tel)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xC0) { // NtPulseEvent from AP Core
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        int32_t prev = 0; uint32_t objIdx = ~0u; bool manualReset = false;
        uint32_t st = disp.pulseEventBegin(apPid, arg1, prev, objIdx, manualReset);
        if (st == 0) {
            micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
            uint64_t tStart = HalpQueryMonotonicMs();
            while (true) {
                int32_t curSig = 0; uint32_t apWaiters = 0;
                disp.getPulseWaitState(objIdx, curSig, apWaiters);
                if (apWaiters == 0u) break;
                if (!manualReset && curSig == 0) break;
                if (HalpQueryMonotonicMs() - tStart >= 5ULL) break;
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
            disp.pulseEventFinishReset(objIdx);
            if (arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &prev, sizeof(prev))) st = 0xC0000005u;
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0xC1) { // NtSignalObjectAndWait from AP Core
        micant::abi::MicaSignalAndWaitReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        bool becameSig = false;
        uint32_t sigSt = disp.signalObjectForSignalAndWait(apPid, apTid, req.signalHandle, req.waitHandle, becameSig);
        if (sigSt != 0) { frame->rax = sigSt; return 0; }
        if (becameSig) {
            micant::km::ps_baremetal::BareMetalCr3ProcessManager::get().wakeWaitersForDispatcherObjects(HalpQueryMonotonicMs());
        }
        uint64_t hWait = req.waitHandle;
        uint32_t objIdx = 0;
        uint32_t pinSt = disp.resolveAndPinWaitObjects(apPid, &hWait, 1u, false, &objIdx);
        if (pinSt != 0) { frame->rax = pinSt; return 0; }
        bool alertable = (req.alertable != 0u);
        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t deadlineMs = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs == ~0ULL) ? ~0ULL : (startMs + req.timeoutMs);
        uint32_t waitSt = micant::abi::MICA_STATUS_TIMEOUT;
        bool satisfied = disp.trySatisfyWait(apPid, &objIdx, 1u, false, waitSt, apTid);
        if (!satisfied && req.timeoutMs > 0) {
            disp.noteWaitBlock();
            disp.enterApWait(&objIdx, 1u);
            bool aborted = false;
            while (true) {
                if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
                    aborted = true;
                    break;
                }
                if (alertable && HalpHasPendingApc(apTid)) {
                    disp.noteWaitWakeup();
                    waitSt = micant::abi::MICA_STATUS_USER_APC;
                    satisfied = true;
                    break;
                }
                uint64_t nowMs = HalpQueryMonotonicMs();
                uint32_t fired[4]{};
                disp.pollTimers(nowMs, fired, 4);
                if (disp.trySatisfyWait(apPid, &objIdx, 1u, false, waitSt, apTid)) {
                    disp.noteWaitWakeup();
                    satisfied = true;
                    break;
                }
                if (deadlineMs != ~0ULL && nowMs >= deadlineMs) {
                    disp.noteTimeout();
                    waitSt = micant::abi::MICA_STATUS_TIMEOUT;
                    break;
                }
#if defined(__x86_64__)
                __asm__ __volatile__("pause" ::: "memory");
#endif
            }
            disp.leaveApWait(&objIdx, 1u);
            if (aborted) {
                disp.unpinWaitObjects(&objIdx, 1u);
                hwSmp.completeApRing3Thread(kpcr, 0u);
                return 1;
            }
        } else if (!satisfied) {
            disp.noteTimeout();
            waitSt = micant::abi::MICA_STATUS_TIMEOUT;
        }
        disp.unpinWaitObjects(&objIdx, 1u);
        frame->rax = waitSt;
        if (alertable && waitSt == micant::abi::MICA_STATUS_USER_APC) {
            HalpTryDeliverUserApcAp(frame, th, ownerProc, apTid);
        }
        return 0;
    }
    if (ssn == 0xC2) { // NtWaitOnAddress from AP Core (True Multi-Core SMP Futex!)
        micant::abi::MicaWaitAddressReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        if (req.addressVa < micant::km::mm_baremetal::USER_SPACE_MIN ||
            (req.valueSize != 1u && req.valueSize != 2u && req.valueSize != 4u && req.valueSize != 8u)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        int slot = disp.registerAddressWaiter(apPid, apTid, req.addressVa);
        if (slot < 0) { frame->rax = micant::abi::MICA_STATUS_INSUFFICIENT_RESOURCES; return 0; }

        uint64_t curVal = 0ULL;
        if (!ApCopyFromUser(th, ownerProc, &curVal, req.addressVa, req.valueSize)) {
            disp.unregisterAddressWaiter(slot);
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        uint64_t mask = (req.valueSize == 8u) ? ~0ULL : ((1ULL << (req.valueSize * 8u)) - 1ULL);
        if ((curVal & mask) != (req.compareValue & mask)) {
            disp.unregisterAddressWaiter(slot);
            frame->rax = micant::abi::MICA_STATUS_SUCCESS;
            return 0;
        }
        if (req.timeoutMs == 0ULL) {
            disp.unregisterAddressWaiter(slot);
            disp.noteTimeout();
            frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
            return 0;
        }

        uint64_t startMs = HalpQueryMonotonicMs();
        uint64_t deadlineMs = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs == ~0ULL)
            ? ~0ULL : (startMs + req.timeoutMs);
        disp.noteWaitBlock();
        uint32_t res = micant::abi::MICA_STATUS_SUCCESS;
        while (!disp.isAddressWaiterWoken(slot)) {
            if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
                disp.unregisterAddressWaiter(slot);
                hwSmp.completeApRing3Thread(kpcr, 0u);
                return 1;
            }
            if (deadlineMs != ~0ULL && HalpQueryMonotonicMs() >= deadlineMs) {
                disp.noteTimeout();
                res = micant::abi::MICA_STATUS_TIMEOUT;
                break;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        if (res == micant::abi::MICA_STATUS_SUCCESS) disp.noteWaitWakeup();
        disp.unregisterAddressWaiter(slot);
        frame->rax = res;
        return 0;
    }
    if (ssn == 0xC3) { // NtWakeByAddress from AP Core
        if (arg1 < micant::km::mm_baremetal::USER_SPACE_MIN) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        bool wakeAll = (arg2 == micant::abi::MICA_WAKE_ADDR_ALL);
        (void)micant::km::ob_sync::BareMetalDispatcherManager::get().wakeByAddress(apPid, arg1, wakeAll);
        frame->rax = micant::abi::MICA_STATUS_SUCCESS;
        return 0;
    }
    if (ssn == 0x0E) { // NtSetEvent from AP Core
        int32_t prev = 0; uint32_t objIdx = ~0u;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().setEvent(apPid, arg1, prev, objIdx);
        if (st == 0 && arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &prev, sizeof(prev))) st = 0xC0000005u;
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x49) { // NtResetEvent from AP Core
        int32_t prev = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().resetEvent(apPid, arg1, prev);
        if (st == 0 && arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &prev, sizeof(prev))) st = 0xC0000005u;
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x4D) { // NtReleaseMutant from AP Core (strict TID ownership check!)
        int32_t prev = 0; bool sig = false; uint32_t objIdx = ~0u;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().releaseMutant(apPid, arg1, prev, sig, objIdx, apTid);
        if (st == 0 && arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &prev, sizeof(prev))) st = 0xC0000005u;
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x51) { // NtReleaseSemaphore from AP Core
        int32_t prev = 0; uint32_t objIdx = ~0u;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().releaseSemaphore(
            apPid, arg1, static_cast<int32_t>(arg2), prev, objIdx);
        if (st == 0 && arg3 != 0 && !ApCopyToUser(th, ownerProc, arg3, &prev, sizeof(prev))) st = 0xC0000005u;
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x48) { // NtCreateEvent from AP Core
        micant::abi::MicaCreateEventReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1] = '\0';
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createEvent(
            apPid, req.name, req.desiredAccess, req.eventType, req.initialState, req.handleAttributes, outH);
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(apPid, outH);
                st = 0xC0000005u;
            }
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x4B) { // NtCreateMutant from AP Core (Symmetric SMP Sync!)
        micant::abi::MicaCreateMutantReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1] = '\0';
        uint32_t callerSid = ownerProc ? ownerProc->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createMutant(
            apPid, req.name, req.desiredAccess, req.initialOwner, req.handleAttributes, outH, apTid, callerSid);
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(apPid, outH);
                st = 0xC0000005u;
            }
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x4E) { // NtCreateSemaphore from AP Core (Symmetric SMP Sync!)
        micant::abi::MicaCreateSemaphoreReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1] = '\0';
        uint32_t callerSid = ownerProc ? ownerProc->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createSemaphore(
            apPid, req.name, req.desiredAccess, req.initialCount, req.maximumCount, req.handleAttributes, outH, callerSid);
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(apPid, outH);
                st = 0xC0000005u;
            }
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x40 || ssn == 0x4C || ssn == 0x4F) { // NtOpenEvent / NtOpenMutant / NtOpenSemaphore from AP Core
        micant::abi::MicaOpenSyncObjReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1] = '\0';
        uint32_t callerSid = ownerProc ? ownerProc->sessionId : 0u;
        uint32_t expectedKind = (ssn == 0x40) ? 1u : ((ssn == 0x4C) ? 2u : 3u);
        if (req.expectedKind != 0) expectedKind = req.expectedKind;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().openNamedObject(
            apPid, req.name, req.desiredAccess, expectedKind, req.handleAttributes, outH, callerSid);
        if (st == 0) {
            req.outHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(apPid, outH);
                st = 0xC0000005u;
            }
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x53) { // Milestone 149: NtCreateTimer from AP Core (Go Runtime minit CreateWaitableTimerExW!)
        micant::abi::MicaCreateTimerReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.name[sizeof(req.name) - 1] = '\0';
        uint32_t callerSid = ownerProc ? ownerProc->sessionId : 0u;
        uint64_t outH = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().createTimer(
            apPid, req.name, req.desiredAccess, req.timerType, req.handleAttributes, outH, callerSid
        );
        if (st == 0 || st == micant::abi::MICA_STATUS_OBJECT_NAME_EXISTS) {
            req.outHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) {
                micant::km::ob_sync::BareMetalDispatcherManager::get().closeHandle(apPid, outH);
                st = 0xC0000005u;
            }
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x54) { // Milestone 149: NtSetTimer from AP Core
        micant::abi::MicaSetTimerReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint32_t prevState = 0;
        bool firedNow = false;
        uint32_t objIdx = ~0u;
        uint64_t nowMs = HalpQueryMonotonicMs();
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().setTimer(
            apPid, req.handle, nowMs, req.dueTimeMs, req.periodMs, prevState, firedNow, objIdx
        );
        if (st == 0) {
            req.outPreviousState = prevState;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) st = 0xC0000005u;
            if (firedNow) mp.wakeWaitersForDispatcherObjects(nowMs);
        }
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x56) { // Milestone 149: NtCancelTimer from AP Core
        uint32_t curState = 0;
        uint32_t st = micant::km::ob_sync::BareMetalDispatcherManager::get().cancelTimer(apPid, arg1, curState);
        if (st == 0 && arg2 != 0 && !ApCopyToUser(th, ownerProc, arg2, &curState, sizeof(curState))) st = 0xC0000005u;
        frame->rax = st;
        return 0;
    }
    if (ssn == 0x3C) { // Milestone 149: NtDuplicateObject from AP Core (Go Runtime minit DuplicateHandle!)
        micant::abi::MicaDuplicateObjectReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        uint32_t srcPid = (req.sourceProcessHandle == ~0ULL || req.sourceProcessHandle == 0 || req.sourceProcessHandle == 0xFFFFFFFFULL)
            ? apPid : static_cast<uint32_t>(req.sourceProcessHandle & 0x00FFFFFFULL);
        uint32_t dstPid = (req.targetProcessHandle == ~0ULL || req.targetProcessHandle == 0 || req.targetProcessHandle == 0xFFFFFFFFULL)
            ? apPid : static_cast<uint32_t>(req.targetProcessHandle & 0x00FFFFFFULL);
        uint64_t outH = 0;
        uint32_t st = 0;
        if (req.sourceHandle == ~1ULL || req.sourceHandle == 0xFFFFFFFEULL ||
            req.sourceHandle == ~0ULL || req.sourceHandle == 0xFFFFFFFFULL) {
            bool isThread = (req.sourceHandle == ~1ULL || req.sourceHandle == 0xFFFFFFFEULL);
            uint32_t acc = req.desiredAccess ? req.desiredAccess : 0x001FFFFFu;
            st = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().openProcessOrThreadHandle(
                dstPid, isThread, srcPid, apTid, acc, outH
            );
        } else if ((req.sourceHandle & 0xFF000000ULL) == micant::abi::MICA_THREAD_HANDLE_TAG ||
                   (req.sourceHandle & 0xFF000000ULL) == micant::abi::MICA_PROC_HANDLE_TAG) {
            st = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().duplicateProcessOrThreadHandle(
                srcPid, req.sourceHandle, dstPid, req.desiredAccess, req.options, outH
            );
        } else if (req.sourceHandle == 0x10ULL || req.sourceHandle == 0x14ULL ||
                   req.sourceHandle == 0x18ULL || req.sourceHandle == 0x1CULL) {
            outH = req.sourceHandle;
            st = 0;
        } else if (req.sourceHandle >= 0x100ULL &&
                   req.sourceHandle < 0x100ULL + static_cast<uint64_t>(MAX_KERNEL_FILE_HANDLES * 4)) {
            st = duplicateKernelFileHandle(req.sourceHandle, dstPid, req.options, outH);
        } else if (micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(req.sourceHandle)) {
            st = micant::km::ipc_baremetal::BareMetalPipeManager::get().duplicateHandle(
                srcPid, req.sourceHandle, dstPid, req.handleAttributes, req.options, outH
            );
        } else {
            st = micant::km::ob_sync::BareMetalDispatcherManager::get().duplicateObject(
                apPid, srcPid, req.sourceHandle, dstPid, req.desiredAccess, req.handleAttributes, req.options, outH
            );
        }
        if (st == 0) {
            req.outTargetHandle = outH;
            if (!ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req))) st = 0xC0000005u;
        }
        frame->rax = st;
        return 0;
    }
    // --- Milestone 146: Symmetric All-Core File I/O & Filesystem Syscalls on Physical AP Cores 1..3! ---
    //     Unlocks genuine multi-threaded retail Win64 apps (e.g. 7-Zip LZMA2 workers reading/writing NVMe NTFS!)
    auto apReadWidePathToAscii = [&](uint64_t userWPathVa, char* outAscii, size_t cap) noexcept -> bool {
        if (userWPathVa == 0 || cap == 0) return false;
        size_t pos = 0u;
        while (pos + 1u < cap) {
            uint16_t wc = 0u;
            if (!ApCopyFromUser(th, ownerProc, &wc, userWPathVa + pos * 2ULL, sizeof(uint16_t))) return false;
            if (wc == 0u) break;
            outAscii[pos++] = (wc < 128u) ? static_cast<char>(wc) : '?';
        }
        outAscii[pos] = '\0';
        return true;
    };
    if (ssn == 0x52) { // NtCreateFile from AP Core (NVMe NTFS 3.1 / Ext4 / NPFS Named Pipe)
        char asciiPath[128]{};
        if (!apReadWidePathToAscii(arg1, asciiPath, sizeof(asciiPath))) { frame->rax = 0ULL; return 0; }
        __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
        if (micant::km::ipc_baremetal::BareMetalPipeManager::isNamedPipePath(asciiPath)) {
            uint64_t pipeH = 0;
            micant::km::ipc_baremetal::BareMetalPipeManager::PendingConnectCompletion pendingConn{};
            uint32_t pst = micant::km::ipc_baremetal::BareMetalPipeManager::get().openNamedPipeClient(
                apPid, asciiPath, pipeH, &pendingConn
            );
            if (pst == 0 && pipeH != 0) {
                if (pendingConn.valid) {
                    HalpWriteOverlappedCompletion(
                        pendingConn.ownerCr3, pendingConn.overlappedVa, 0u, 0u, nullptr, 0ULL, 0u
                    );
                    micant::km::io_baremetal::BareMetalIoCompletionManager::get().completeImmediateOverlapped(
                        pendingConn.ownerPid, pendingConn.pipeHandle, pendingConn.overlappedVa,
                        pendingConn.hEvent, 0u, 0u
                    );
                    HalpSignalOverlappedEvent(pendingConn.ownerPid, pendingConn.hEvent);
                }
                mp.wakeWaitersForIpc();
                frame->rax = pipeH;
                return 0;
            }
            frame->rax = 0ULL;
            return 0;
        }
        char resolvedMountBuf[128]{};
        const char* effectivePath = asciiPath;
        {
            uint32_t mVolIdx = 0u;
            char mRel[96]{};
            if (micant::km::storage_stack::BareMetalStorageStack::get().resolveMountPath(
                    asciiPath, mVolIdx, mRel, sizeof(mRel))) {
                if (mVolIdx == 1u) copyStr(resolvedMountBuf, "C:", sizeof(resolvedMountBuf));
                else if (mVolIdx == 2u) copyStr(resolvedMountBuf, "E:", sizeof(resolvedMountBuf));
                if (resolvedMountBuf[0] != '\0') {
                    if (mRel[0] != '\\' && mRel[0] != '/') concatStr(resolvedMountBuf, "\\", sizeof(resolvedMountBuf));
                    concatStr(resolvedMountBuf, mRel, sizeof(resolvedMountBuf));
                    effectivePath = resolvedMountBuf;
                }
            }
        }
        uint32_t openDisp  = static_cast<uint32_t>(arg3 & 0xFFFFFFFFULL);
        uint32_t openFlags = static_cast<uint32_t>(arg3 >> 32);
        char normCreatePath[128]{};
        if (!(effectivePath[0] == '\\' && effectivePath[1] == 'D' && effectivePath[2] == 'e')) {
            micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(effectivePath, normCreatePath, sizeof(normCreatePath));
            if (normCreatePath[0] != '\0') effectivePath = normCreatePath;
        }
        ScopedFsIrqLock fsGuard;
        auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
        bool openReparse = (openFlags & 0x00200000u) != 0u;
        char symTargetTmp[128]{};
        bool symIsDirTmp = false;
        if (openReparse && fsNotify.findSymlinkExact(effectivePath, symTargetTmp, sizeof(symTargetTmp), symIsDirTmp)) {
            uint64_t symH = openSymlinkKernelHandle(effectivePath, symIsDirTmp);
            if (symH != 0) { frame->rax = symH; return 0; }
        }
        char symResolved[128]{};
        if (!openReparse && fsNotify.resolveSymlinkPath(effectivePath, symResolved, sizeof(symResolved))) {
            copyStr(normCreatePath, symResolved, sizeof(normCreatePath));
            effectivePath = normCreatePath;
        }
        char hardResolved[128]{};
        if (fsNotify.resolveHardLink(effectivePath, hardResolved, sizeof(hardResolved))) {
            copyStr(normCreatePath, hardResolved, sizeof(normCreatePath));
            effectivePath = normCreatePath;
        }
        char ext4Rel[64]{};
        bool isExt4Drive = extractExt4RelativePath(effectivePath, ext4Rel, sizeof(ext4Rel));
        if (!openReparse && !isExt4Drive) {
            char diskReparseTarget[128]{};
            if (micant::km::ntfs_baremetal::BareMetalNtfsVolume::get().resolveOnDiskReparsePath(
                    effectivePath, diskReparseTarget, sizeof(diskReparseTarget))) {
                copyStr(normCreatePath, diskReparseTarget, sizeof(normCreatePath));
                effectivePath = normCreatePath;
                isExt4Drive = extractExt4RelativePath(effectivePath, ext4Rel, sizeof(ext4Rel));
            }
        }
        uint64_t h = isExt4Drive
            ? openExt4KernelHandle(ext4Rel, static_cast<uint32_t>(arg2), openDisp ? openDisp : 3u, openFlags, apPid)
            : openNtfsKernelHandle(effectivePath, static_cast<uint32_t>(arg2), openDisp ? openDisp : 3u, openFlags, apPid);
        frame->rax = h;
        return 0;
    }
    if (ssn == 0x24) { // NtReadFile from AP Core (Symmetric Disk File + NPFS Pipe Read!)
        if (micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(arg1)) {
            uint32_t reqLen = static_cast<uint32_t>(arg3);
            if (reqLen > 4096u) reqLen = 4096u;
            uint8_t kBuf[512]{};
            uint32_t gotTotal = 0u;
            auto& pipeMgr = micant::km::ipc_baremetal::BareMetalPipeManager::get();
            while (gotTotal < reqLen) {
                uint32_t chunk = reqLen - gotTotal;
                if (chunk > sizeof(kBuf)) chunk = static_cast<uint32_t>(sizeof(kBuf));
                uint32_t st = 0u;
                uint64_t nr = pipeMgr.readPipe(apPid, arg1, kBuf, chunk, st);
                if (nr == micant::abi::MICA_IPC_WOULD_BLOCK) {
                    frame->rax = (gotTotal > 0u) ? gotTotal : micant::abi::MICA_IPC_WOULD_BLOCK;
                    return 0;
                }
                if (st != 0u && st != micant::abi::MICA_STATUS_MORE_DATA) {
                    frame->rax = (gotTotal > 0u) ? gotTotal : (0xFFFFFFFF00000000ULL | static_cast<uint64_t>(st));
                    return 0;
                }
                if (nr > 0ULL && !ApCopyToUser(th, ownerProc, arg2 + gotTotal, kBuf, static_cast<size_t>(nr))) {
                    frame->rax = 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
                    return 0;
                }
                gotTotal += static_cast<uint32_t>(nr);
                if (nr < chunk || st == 0u) break;
            }
            mp.wakeWaitersForIpc();
            frame->rax = gotTotal;
            return 0;
        }
        if (arg1 >= 0x100ULL && arg1 < 0x100ULL + static_cast<uint64_t>(MAX_KERNEL_FILE_HANDLES * 4)) {
            __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
            ScopedFsIrqLock fsGuard;
            auto* he = lookupKernelFileHandle(arg1);
            if (!he || he->isDirectory) { frame->rax = static_cast<uint64_t>(-1); return 0; }
            if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                he->fileSize = micant::km::cc_baremetal::BareMetalCacheManager::get().getCoherentFileSize(he->ccMapIdx, he->fileSize);
            }
            if (he->cursor >= he->fileSize) { frame->rax = 0ULL; return 0; }
            uint64_t avail64 = he->fileSize - he->cursor;
            size_t reqLen = static_cast<size_t>(arg3 ? arg3 : avail64);
            size_t toRead = (avail64 < reqLen) ? static_cast<size_t>(avail64) : reqLen;
            if (toRead > sizeof(s_ntfsSyscallReadBuf)) toRead = sizeof(s_ntfsSyscallReadBuf);
            if (toRead == 0u) { frame->rax = 0ULL; return 0; }
            size_t actualRead = 0u;
            constexpr uint64_t kCcMaxCachedBytes =
                static_cast<uint64_t>(micant::km::cc_baremetal::MAX_VACB_PAGES) * 4096ULL;
            if (!he->isExt4 && he->adsStream[0] != '\0') {
                if (!micant::km::ntfs_baremetal::BareMetalNtfsVolume::get().readNamedDataStream(
                        he->mftRecordNumber, he->adsStream, he->cursor, s_ntfsSyscallReadBuf, toRead, actualRead)) {
                    frame->rax = static_cast<uint64_t>(-1); return 0;
                }
            } else if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX &&
                       he->cursor + toRead <= kCcMaxCachedBytes) {
                if (!micant::km::cc_baremetal::BareMetalCacheManager::get().copyRead(
                        he->ccMapIdx, he->cursor, s_ntfsSyscallReadBuf, toRead, he->noBuffering, actualRead)) {
                    frame->rax = static_cast<uint64_t>(-1); return 0;
                }
            } else if (he->isExt4) {
                micant::abi::MicaExt4ReadRangeReq rr{};
                rr.inodeNum     = he->ext4Inode;
                rr.byteOffset   = static_cast<uint32_t>(he->cursor);
                rr.length       = static_cast<uint32_t>(toRead);
                rr.dstKernelPtr = reinterpret_cast<uint64_t>(s_ntfsSyscallReadBuf);
                uint64_t rrInfo = 0;
                if (dispatchExt4VfsIoctlLocked(micant::abi::MICA_IOCTL_EXT4_READ_RANGE, &rr, sizeof(rr), rrInfo) != 0) {
                    frame->rax = static_cast<uint64_t>(-1); return 0;
                }
                actualRead = rr.outBytesRead;
            } else {
                if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                    (void)micant::km::cc_baremetal::BareMetalCacheManager::get().flushMap(he->ccMapIdx, false, false, false, nullptr);
                }
                if (!micant::km::ntfs_baremetal::BareMetalNtfsVolume::get().readFileRange(
                        he->mftRecordNumber, he->cursor, s_ntfsSyscallReadBuf, toRead, actualRead)) {
                    frame->rax = static_cast<uint64_t>(-1); return 0;
                }
            }
            if (actualRead > 0u && !ApCopyToUser(th, ownerProc, arg2, s_ntfsSyscallReadBuf, actualRead)) {
                frame->rax = static_cast<uint64_t>(-1); return 0;
            }
            he->cursor += actualRead;
            frame->rax = static_cast<uint64_t>(actualRead);
            return 0;
        }
        if (isCr3Proc) return bounceCr3ProcToBsp();
        frame->rax = static_cast<uint64_t>(-1);
        return 0;
    }
    if (ssn == 0xD9) { // NtFlushBuffersFile from AP Core
        __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
        ScopedFsIrqLock fsGuard;
        auto* he = lookupKernelFileHandle(arg1);
        if (!he || he->isDirectory) { frame->rax = 0xC0000008ULL; return 0; }
        if (he->ccMapIdx == micant::km::cc_baremetal::INVALID_MAP_IDX) { frame->rax = 0ULL; return 0; }
        frame->rax = micant::km::cc_baremetal::BareMetalCacheManager::get().flushMap(he->ccMapIdx, false, false, false, nullptr)
            ? 0ULL : 0xC0000001ULL;
        return 0;
    }
    if (ssn == 0xDB) { // NtSetFilePointerMica from AP Core
        if (arg1 == 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
        micant::abi::MicaSetFilePointerReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
        {
            ScopedFsIrqLock fsGuard;
            auto* he = lookupKernelFileHandle(req.fileHandle);
            if (!he || he->isDirectory) { frame->rax = 0xC0000008ULL; return 0; }
            if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                he->fileSize = micant::km::cc_baremetal::BareMetalCacheManager::get().getCoherentFileSize(he->ccMapIdx, he->fileSize);
            }
            int64_t basePos = 0;
            if (req.moveMethod == micant::abi::MICA_FILE_BEGIN)        basePos = 0;
            else if (req.moveMethod == micant::abi::MICA_FILE_CURRENT) basePos = static_cast<int64_t>(he->cursor);
            else if (req.moveMethod == micant::abi::MICA_FILE_END)     basePos = static_cast<int64_t>(he->fileSize);
            else { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
            int64_t newPos = basePos + req.distanceToMove;
            if (newPos < 0) { frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0; }
            he->cursor = static_cast<uint64_t>(newPos);
            req.outNewPosition = he->cursor;
        }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0xFA) { // NtFsMetaControl from AP Core (GetFileAttributes, GetFileInfo, SetEndOfFile, SetFileTime!)
        if (arg1 == 0 || arg2 < sizeof(micant::abi::MicaFsMetaReq)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        micant::abi::MicaFsMetaReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        req.path[sizeof(req.path) - 1] = '\0';
        req.targetPath[sizeof(req.targetPath) - 1] = '\0';
        __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
        uint64_t rc = 0ULL;
        {
            ScopedFsIrqLock fsGuard;
            rc = HalpExecuteFsMetaControlLocked(req);
        }
        if (rc != 0ULL) { frame->rax = rc; return 0; }
        frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
        return 0;
    }
    if (ssn == 0x36) { // NtDeleteFile / RemoveDirectory from AP Core
        char asciiPath[128]{};
        if (!apReadWidePathToAscii(arg1, asciiPath, sizeof(asciiPath))) { frame->rax = 0xC0000005ULL; return 0; }
        __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
        bool isDirRemove = (arg2 != 0);
        ScopedFsIrqLock fsGuard;
        char normDel[128]{};
        micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(asciiPath, normDel, sizeof(normDel));
        if (normDel[0]) copyStr(asciiPath, normDel, sizeof(asciiPath));
        auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
        if (fsNotify.deleteSymlink(asciiPath)) { fsNotify.clearOverride(asciiPath); frame->rax = 0ULL; return 0; }
        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        if (!isDirRemove) {
            micant::km::cc_baremetal::BareMetalCacheManager::get().purgeByPathOnDelete(micant::km::cc_baremetal::CC_VOL_NTFS, asciiPath);
        }
        bool ok = ntfs.isMounted() && (isDirRemove ? ntfs.removeDirectory(asciiPath) : ntfs.deleteFile(asciiPath));
        if (ok) {
            fsNotify.clearOverride(asciiPath);
            fsNotify.publishEvent(micant::abi::MICA_FILE_ACTION_REMOVED, asciiPath);
            frame->rax = 0ULL;
            return 0;
        }
        frame->rax = isDirRemove ? 0xC0000101ULL : 0xC0000034ULL;
        return 0;
    }
    if (ssn == 0x37) { // NtRenameFile from AP Core
        char srcAscii[128]{}, dstAscii[128]{};
        if (!apReadWidePathToAscii(arg1, srcAscii, sizeof(srcAscii)) ||
            !apReadWidePathToAscii(arg2, dstAscii, sizeof(dstAscii))) {
            frame->rax = 0xC0000005ULL; return 0;
        }
        __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
        ScopedFsIrqLock fsGuard;
        char nSrc[128]{}, nDst[128]{};
        micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(srcAscii, nSrc, sizeof(nSrc));
        micant::km::fs_notify::BareMetalFsNotifyEngine::normalizePath(dstAscii, nDst, sizeof(nDst));
        if (nSrc[0]) copyStr(srcAscii, nSrc, sizeof(srcAscii));
        if (nDst[0]) copyStr(dstAscii, nDst, sizeof(dstAscii));
        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
        micant::km::cc_baremetal::BareMetalCacheManager::get().purgeByPathOnDelete(micant::km::cc_baremetal::CC_VOL_NTFS, srcAscii);
        micant::km::cc_baremetal::BareMetalCacheManager::get().purgeByPathOnDelete(micant::km::cc_baremetal::CC_VOL_NTFS, dstAscii);
        if (ntfs.isMounted() && ntfs.renamePath(srcAscii, dstAscii)) {
            auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
            fsNotify.publishEvent(micant::abi::MICA_FILE_ACTION_RENAMED_OLD_NAME, srcAscii);
            fsNotify.publishEvent(micant::abi::MICA_FILE_ACTION_RENAMED_NEW_NAME, dstAscii);
            frame->rax = 0ULL;
            return 0;
        }
        frame->rax = 0xC0000034ULL;
        return 0;
    }
    if (ssn == 0xA5) { // NtAsyncIoFile (OVERLAPPED Disk File Read/Write from AP Core!)
        micant::abi::MicaAsyncIoReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        micant::abi::MicaOverlapped ov{};
        if (req.overlappedVa == 0 || !ApCopyFromUser(th, ownerProc, &ov, req.overlappedVa, sizeof(ov))) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER; return 0;
        }
        if (req.fileHandle >= 0x100ULL && req.fileHandle < 0x100ULL + static_cast<uint64_t>(MAX_KERNEL_FILE_HANDLES * 4)) {
            __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
            ScopedFsIrqLock fsGuard;
            auto* he = lookupKernelFileHandle(req.fileHandle);
            if (!he || he->isDirectory) { frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE; return 0; }
            uint64_t byteOff = static_cast<uint64_t>(ov.offset) | (static_cast<uint64_t>(ov.offsetHigh) << 32);
            auto& cc = micant::km::cc_baremetal::BareMetalCacheManager::get();
            if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                he->fileSize = cc.getCoherentFileSize(he->ccMapIdx, he->fileSize);
            }
            uint32_t actual = 0u, st = 0u;
            if (req.isWrite) {
                if (byteOff + req.length <= sizeof(s_ntfsSyscallWriteBuf)) {
                    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX && byteOff + req.length <= 65536ULL) {
                        if (req.length > 0u && !ApCopyFromUser(th, ownerProc, s_ntfsSyscallWriteBuf, req.bufferVa, req.length)) {
                            frame->rax = 0xC0000005ULL; return 0;
                        }
                        size_t ccWr = 0u; uint64_t newSz = he->fileSize;
                        if (cc.copyWrite(he->ccMapIdx, byteOff, s_ntfsSyscallWriteBuf, req.length, he->writeThrough, he->noBuffering, ccWr, newSz)) {
                            actual = static_cast<uint32_t>(ccWr); he->fileSize = newSz; he->cursor = byteOff + actual;
                        } else { st = 0xC0000001u; }
                    } else if (!he->isExt4) {
                        if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                            (void)cc.flushMap(he->ccMapIdx, true, false, false, nullptr);
                            cc.detachFileHandle(he->ccMapIdx);
                            he->ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
                        }
                        auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
                        size_t existingLen = 0u;
                        if (he->fileSize > 0ULL) (void)ntfs.readFile(he->path, s_ntfsSyscallWriteBuf, sizeof(s_ntfsSyscallWriteBuf), existingLen);
                        if (byteOff > existingLen) std::memset(s_ntfsSyscallWriteBuf + existingLen, 0, static_cast<size_t>(byteOff - existingLen));
                        if (req.length > 0u && !ApCopyFromUser(th, ownerProc, s_ntfsSyscallWriteBuf + byteOff, req.bufferVa, req.length)) {
                            frame->rax = 0xC0000005ULL; return 0;
                        }
                        size_t newTotal = static_cast<size_t>(byteOff) + req.length;
                        if (existingLen > newTotal) newTotal = existingLen;
                        if (ntfs.writeFile(he->path, s_ntfsSyscallWriteBuf, newTotal)) {
                            actual = req.length; he->fileSize = newTotal; he->cursor = byteOff + actual;
                        } else { st = 0xC0000001u; }
                    } else { st = micant::abi::MICA_STATUS_INVALID_PARAMETER; }
                } else { st = micant::abi::MICA_STATUS_INVALID_PARAMETER; }
            } else {
                uint32_t toRead = (req.length <= sizeof(s_ntfsSyscallReadBuf)) ? req.length : static_cast<uint32_t>(sizeof(s_ntfsSyscallReadBuf));
                if (byteOff >= he->fileSize) {
                    st = 0xC0000011u; // STATUS_END_OF_FILE
                } else {
                    if (byteOff + toRead > he->fileSize) toRead = static_cast<uint32_t>(he->fileSize - byteOff);
                    size_t got = 0u;
                    bool rok = false;
                    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX && byteOff + toRead <= 65536ULL) {
                        rok = cc.copyRead(he->ccMapIdx, byteOff, s_ntfsSyscallReadBuf, toRead, he->noBuffering, got);
                    } else if (!he->isExt4) {
                        if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                            (void)cc.flushMap(he->ccMapIdx, false, false, false, nullptr);
                        }
                        rok = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get().readFileRange(
                            he->mftRecordNumber, byteOff, s_ntfsSyscallReadBuf, toRead, got);
                    }
                    if (!rok) st = 0xC0000001u;
                    else {
                        if (got > 0u && !ApCopyToUser(th, ownerProc, req.bufferVa, s_ntfsSyscallReadBuf, got)) {
                            frame->rax = 0xC0000005ULL; return 0;
                        }
                        actual = static_cast<uint32_t>(got);
                        he->cursor = byteOff + actual;
                    }
                }
            }
            ov.internal = st; ov.internalHigh = actual;
            (void)ApCopyToUser(th, ownerProc, req.overlappedVa, &ov, sizeof(ov));
            req.outBytesTransferred = actual; req.outStatus = st;
            (void)ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req));
            frame->rax = st;
            return 0;
        }
        if (isCr3Proc) return bounceCr3ProcToBsp();
        frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
        return 0;
    }
    // --- Milestone 39: Multi-Core IOCP Worker Thread Pool Syscalls Directly on Physical AP Cores 1..3! ---
    if (ssn == 0x7F) { // NtSetIoCompletion from AP Core
        micant::abi::MicaSetIocpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        frame->rax = micant::km::io_baremetal::BareMetalIoCompletionManager::get().postCompletion(
            apPid, req.iocpHandle, req.completionKey, req.overlappedVa, req.status, req.bytesTransferred
        );
        return 0;
    }
    if (ssn == 0xA4) { // NtRemoveIoCompletion (GetQueuedCompletionStatus) from Physical AP Core!
        micant::abi::MicaRemoveIocpReq req{};
        if (!ApCopyFromUser(th, ownerProc, &req, arg1, sizeof(req))) { frame->rax = 0xC0000005ULL; return 0; }
        auto& iocp = micant::km::io_baremetal::BareMetalIoCompletionManager::get();
        micant::abi::MicaIoCompletionPacket pkt{};
        uint64_t startMs = HalpQueryMonotonicMs();
        bool infinite = (req.timeoutMs == 0xFFFFFFFFULL || req.timeoutMs == ~0ULL);
        uint64_t deadlineMs = infinite ? ~0ULL : (startMs + req.timeoutMs);
        while (true) {
            if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
                hwSmp.completeApRing3Thread(kpcr, 0u);
                return 1;
            }
            uint32_t st = iocp.tryRemoveCompletion(apPid, req.iocpHandle, pkt);
            if (st == 0u) {
                req.outCompletionKey    = pkt.completionKey;
                req.outOverlappedVa     = pkt.overlappedVa;
                req.outStatus           = pkt.status;
                req.outBytesTransferred = pkt.bytesTransferred;
                frame->rax = ApCopyToUser(th, ownerProc, arg1, &req, sizeof(req)) ? 0ULL : 0xC0000005ULL;
                return 0;
            }
            if (st != micant::abi::MICA_STATUS_PENDING) {
                frame->rax = st;
                return 0;
            }
            if (!infinite && HalpQueryMonotonicMs() >= deadlineMs) {
                frame->rax = micant::abi::MICA_STATUS_TIMEOUT;
                return 0;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
    }
    if (ssn == 0x0F) { // NtClose from AP Core
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        auto& iocp = micant::km::io_baremetal::BareMetalIoCompletionManager::get();
        if (!isCr3Proc && (arg1 & 0xFF000000ULL) == micant::km::smp_baremetal::SMP_THREAD_HANDLE_TAG) {
            frame->rax = hwSmp.closeThreadHandle(arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if (iocp.isIocpHandle(arg1)) { frame->rax = iocp.closeIocpHandle(apPid, arg1); return 0; }
        if (disp.isObHandle(arg1))   { frame->rax = disp.closeHandle(apPid, arg1); return 0; }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_PROC_HANDLE_TAG ||
            (arg1 & 0xFF000000ULL) == micant::abi::MICA_THREAD_HANDLE_TAG) {
            frame->rax = micant::km::dbg_etw_baremetal::BareMetalDbgEtwEngine::get().closeProcessOrThreadHandle(apPid, arg1);
            return 0;
        }
        if (micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(arg1)) {
            uint32_t pst = micant::km::ipc_baremetal::BareMetalPipeManager::get().closeHandle(apPid, arg1);
            if (pst == 0u) {
                PumpPendingAsyncPipeIrps();
                mp.wakeWaitersForIpc();
            }
            frame->rax = pst;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_ALPC_HANDLE_TAG) {
            uint32_t st = micant::km::ipc_baremetal::BareMetalAlpcManager::get().closeHandle(apPid, arg1);
            if (st == 0u) mp.wakeWaitersForIpc();
            frame->rax = st;
            return 0;
        }
        if (micant::km::evtlog_baremetal::BareMetalEventLogEngine::isEventLogHandle(arg1)) {
            frame->rax = micant::km::evtlog_baremetal::BareMetalEventLogEngine::get().closeHandleDirect(apPid, arg1);
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_WLAN_HANDLE_TAG) {
            frame->rax = micant::km::net_wlan_bth88_baremetal::BareMetalM88Engine::get().wlanClose(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_BTH_HANDLE_TAG) {
            frame->rax = micant::km::net_wlan_bth88_baremetal::BareMetalM88Engine::get().bthCloseHandle(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DHCP_HANDLE_TAG) {
            frame->rax = micant::km::net_wlan_bth88_baremetal::BareMetalM88Engine::get().dhcpCloseHandle(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_HTTPAPI_HANDLE_TAG) {
            frame->rax = micant::km::http_url_cred_scard89_baremetal::BareMetalM89Engine::get().httpCloseHandle(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_SCARD_CTX_HANDLE_TAG) {
            frame->rax = micant::km::http_url_cred_scard89_baremetal::BareMetalM89Engine::get().scardRelease(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_SCARD_CARD_HANDLE_TAG) {
            frame->rax = micant::km::http_url_cred_scard89_baremetal::BareMetalM89Engine::get().scardDisconnect(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_RAS_HANDLE_TAG) {
            frame->rax = micant::km::ras_norm_cms_vhd90_baremetal::BareMetalM90Engine::get().rasHangUp(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_CMS_HANDLE_TAG) {
            frame->rax = micant::km::ras_norm_cms_vhd90_baremetal::BareMetalM90Engine::get().cmsCloseHandle(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_VHD_HANDLE_TAG) {
            frame->rax = micant::km::ras_norm_cms_vhd90_baremetal::BareMetalM90Engine::get().vhdClose(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_WGL_HANDLE_TAG) {
            frame->rax = micant::km::gl_d3d9_di_img91_baremetal::BareMetalM91Engine::get().wglDeleteContext(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_D3D9_HANDLE_TAG) {
            frame->rax = micant::km::gl_d3d9_di_img91_baremetal::BareMetalM91Engine::get().d3d9ReleaseDevice(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DINPUT_HANDLE_TAG) {
            frame->rax = micant::km::gl_d3d9_di_img91_baremetal::BareMetalM91Engine::get().diReleaseDevice(apPid, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_MF_HANDLE_TAG) {
            frame->rax = micant::km::mf_msi_tapi_snmp92_baremetal::BareMetalM92Engine::get().mfShutdown(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_MSI_HANDLE_TAG) {
            frame->rax = micant::km::mf_msi_tapi_snmp92_baremetal::BareMetalM92Engine::get().msiCloseHandle(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_TAPI_HANDLE_TAG) {
            frame->rax = micant::km::mf_msi_tapi_snmp92_baremetal::BareMetalM92Engine::get().tapiCloseHandle(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_FLTLIB_HANDLE_TAG) {
            frame->rax = micant::km::d3dc_xml_flt_wfp93_baremetal::BareMetalM93Engine::get().fltCloseHandle(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_WFP_HANDLE_TAG) {
            frame->rax = micant::km::d3dc_xml_flt_wfp93_baremetal::BareMetalM93Engine::get().wfpCloseEngine(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_D3DC_HANDLE_TAG) {
            frame->rax = micant::km::d3dc_xml_flt_wfp93_baremetal::BareMetalM93Engine::get().d3dcFreeCtx(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_XAUDIO2_HANDLE_TAG) {
            frame->rax = micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get().xa2CloseEngine(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_LDAP_HANDLE_TAG) {
            frame->rax = micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get().ldapUnbind(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_ODBC_HANDLE_TAG) {
            frame->rax = micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get().odbcFree(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_WINUSB_HANDLE_TAG) {
            frame->rax = micant::km::xa2_ldap_odbc_wusb94_baremetal::BareMetalM94Engine::get().winUsbFree(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_ACM_HANDLE_TAG) {
            frame->rax = micant::km::acm_glu_d3d10_clfs95_baremetal::BareMetalM95Engine::get().acmClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_D3D10_HANDLE_TAG) {
            frame->rax = micant::km::acm_glu_d3d10_clfs95_baremetal::BareMetalM95Engine::get().d3d10CloseDev(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_CLFS_HANDLE_TAG) {
            frame->rax = micant::km::acm_glu_d3d10_clfs95_baremetal::BareMetalM95Engine::get().clfsClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_VFW_HANDLE_TAG) {
            frame->rax = micant::km::usp_vfw_ntds_lz96_baremetal::BareMetalM96Engine::get().vfwClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_NTDS_HANDLE_TAG) {
            frame->rax = micant::km::usp_vfw_ntds_lz96_baremetal::BareMetalM96Engine::get().ntdsUnbind(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_LZ32_HANDLE_TAG) {
            frame->rax = micant::km::usp_vfw_ntds_lz96_baremetal::BareMetalM96Engine::get().lz32Close(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_RM_HANDLE_TAG) {
            frame->rax = micant::km::rm_slc_sfc_sens97_baremetal::BareMetalM97Engine::get().rmEnd(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_SLC_HANDLE_TAG) {
            frame->rax = micant::km::rm_slc_sfc_sens97_baremetal::BareMetalM97Engine::get().slcClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_SENS_HANDLE_TAG) {
            frame->rax = micant::km::rm_slc_sfc_sens97_baremetal::BareMetalM97Engine::get().sensClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_ESENT_HANDLE_TAG) {
            frame->rax = micant::km::ese_tdh_dxva_wic98_baremetal::BareMetalM98Engine::get().eseTerm(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DXVA2_HANDLE_TAG) {
            frame->rax = micant::km::ese_tdh_dxva_wic98_baremetal::BareMetalM98Engine::get().dxvaClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_WIC_HANDLE_TAG) {
            frame->rax = micant::km::ese_tdh_dxva_wic98_baremetal::BareMetalM98Engine::get().wicClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_GDIP_HANDLE_TAG) {
            frame->rax = micant::km::gdip_cui_t2e_frep99_baremetal::BareMetalM99Engine::get().gdipShutdown(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_T2E_HANDLE_TAG) {
            frame->rax = micant::km::gdip_cui_t2e_frep99_baremetal::BareMetalM99Engine::get().t2eDelete(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_FREP_HANDLE_TAG) {
            frame->rax = micant::km::gdip_cui_t2e_frep99_baremetal::BareMetalM99Engine::get().frepClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_RTUTILS_HANDLE_TAG) {
            frame->rax = micant::km::oledlg_rt_mgmt_sr100_baremetal::BareMetalM100Engine::get().rtClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_MGMTAPI_HANDLE_TAG) {
            frame->rax = micant::km::oledlg_rt_mgmt_sr100_baremetal::BareMetalM100Engine::get().mgmtClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_SRCLIENT_HANDLE_TAG) {
            frame->rax = micant::km::oledlg_rt_mgmt_sr100_baremetal::BareMetalM100Engine::get().srCloseSnapshot(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_TBS_HANDLE_TAG) {
            frame->rax = micant::km::tbs_wsc_dav_csc101_baremetal::BareMetalM101Engine::get().tbsClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_WSC_HANDLE_TAG) {
            frame->rax = micant::km::tbs_wsc_dav_csc101_baremetal::BareMetalM101Engine::get().wscUnreg(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DAV_HANDLE_TAG) {
            frame->rax = micant::km::tbs_wsc_dav_csc101_baremetal::BareMetalM101Engine::get().davUnreg(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_NEWDEV_HANDLE_TAG) {
            frame->rax = micant::km::ndev_lperf_odbcc_pt102_baremetal::BareMetalM102Engine::get().newDevClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_LOADPERF_HANDLE_TAG) {
            frame->rax = micant::km::ndev_lperf_odbcc_pt102_baremetal::BareMetalM102Engine::get().loadPerfRelease(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_PRNTVPT_HANDLE_TAG) {
            frame->rax = micant::km::ndev_lperf_odbcc_pt102_baremetal::BareMetalM102Engine::get().ptClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DDRAW_HANDLE_TAG) {
            frame->rax = micant::km::dmo_dd_dc_dci103_baremetal::BareMetalM103Engine::get().ddrawClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DCOMP_HANDLE_TAG) {
            frame->rax = micant::km::dmo_dd_dc_dci103_baremetal::BareMetalM103Engine::get().dcompClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_DCI_HANDLE_TAG) {
            frame->rax = micant::km::dmo_dd_dc_dci103_baremetal::BareMetalM103Engine::get().dciClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_HLINK_HANDLE_TAG) {
            frame->rax = micant::km::hlink_icm_txf_gp104_baremetal::BareMetalM104Engine::get().hlinkClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_ICM32_HANDLE_TAG) {
            frame->rax = micant::km::hlink_icm_txf_gp104_baremetal::BareMetalM104Engine::get().icmClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_TXFW32_HANDLE_TAG) {
            frame->rax = micant::km::hlink_icm_txf_gp104_baremetal::BareMetalM104Engine::get().txfClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if ((arg1 & 0xFF000000ULL) == micant::abi::MICA_EXT_HANDLE_TAG_PREFIX) {
            uint64_t subTag = arg1 & 0xFFFF0000ULL;
            if (subTag == micant::abi::MICA_AVICAP_HANDLE_TAG) {
                frame->rax = micant::km::avicap_shf_url_ras105_baremetal::BareMetalM105Engine::get().avicapClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_URL_HANDLE_TAG) {
                frame->rax = micant::km::avicap_shf_url_ras105_baremetal::BareMetalM105Engine::get().urlClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_RASDLG_HANDLE_TAG) {
                frame->rax = micant::km::avicap_shf_url_ras105_baremetal::BareMetalM105Engine::get().rasdlgClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MQRT_HANDLE_TAG) {
                frame->rax = micant::km::scard_mq_qos_ndf106_baremetal::BareMetalM106Engine::get().mqClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_QOS_HANDLE_TAG) {
                frame->rax = micant::km::scard_mq_qos_ndf106_baremetal::BareMetalM106Engine::get().qosClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_NDF_HANDLE_TAG) {
                frame->rax = micant::km::scard_mq_qos_ndf106_baremetal::BareMetalM106Engine::get().ndfClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_ACLUI_HANDLE_TAG) {
                frame->rax = micant::km::acl_ads_clus_tc107_baremetal::BareMetalM107Engine::get().aclClosePage(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_CLUS_HANDLE_TAG) {
                frame->rax = micant::km::acl_ads_clus_tc107_baremetal::BareMetalM107Engine::get().clusClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_TC_HANDLE_TAG) {
                frame->rax = micant::km::acl_ads_clus_tc107_baremetal::BareMetalM107Engine::get().tcClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_WSAPI_HANDLE_TAG) {
                frame->rax = micant::km::ws_cps_wsk_mfrw108_baremetal::BareMetalM108Engine::get().wsClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_WSOCK_HANDLE_TAG) {
                frame->rax = micant::km::ws_cps_wsk_mfrw108_baremetal::BareMetalM108Engine::get().wskClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MFRW_HANDLE_TAG) {
                frame->rax = micant::km::ws_cps_wsk_mfrw108_baremetal::BareMetalM108Engine::get().mfrwClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_WDS_HANDLE_TAG) {
                frame->rax = micant::km::wds_evr_p2p_sch109_baremetal::BareMetalM109Engine::get().wdsClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_EVR_HANDLE_TAG) {
                frame->rax = micant::km::wds_evr_p2p_sch109_baremetal::BareMetalM109Engine::get().evrClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_P2P_HANDLE_TAG) {
                frame->rax = micant::km::wds_evr_p2p_sch109_baremetal::BareMetalM109Engine::get().p2pClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MFSESS_HANDLE_TAG) {
                frame->rax = micant::km::mf_lan_sti_sam110_baremetal::BareMetalM110Engine::get().mfClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_LANMAN_HANDLE_TAG) {
                frame->rax = micant::km::mf_lan_sti_sam110_baremetal::BareMetalM110Engine::get().lanClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_SAMLIB_HANDLE_TAG) {
                frame->rax = micant::km::mf_lan_sti_sam110_baremetal::BareMetalM110Engine::get().samClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_P2PGRAPH_HANDLE_TAG) {
                frame->rax = micant::km::p2pg_mpr_dp_dh6_111_baremetal::BareMetalM111Engine::get().p2pgClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MPRADM_HANDLE_TAG) {
                frame->rax = micant::km::p2pg_mpr_dp_dh6_111_baremetal::BareMetalM111Engine::get().mpraClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MPRCFG_HANDLE_TAG) {
                frame->rax = micant::km::p2pg_mpr_dp_dh6_111_baremetal::BareMetalM111Engine::get().mprcClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_KSUSER_HANDLE_TAG) {
                frame->rax = micant::km::ks_dbg_avi_rns112_baremetal::BareMetalM112Engine::get().ksClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_DBGENG_HANDLE_TAG) {
                frame->rax = micant::km::ks_dbg_avi_rns112_baremetal::BareMetalM112Engine::get().dbgClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_RPCNS_HANDLE_TAG) {
                frame->rax = micant::km::ks_dbg_avi_rns112_baremetal::BareMetalM112Engine::get().rnsClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_RTM_HANDLE_TAG) {
                frame->rax = micant::km::rtm_pat_mapi_xi9_113_baremetal::BareMetalM113Engine::get().rtmClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MAPI_HANDLE_TAG) {
                frame->rax = micant::km::rtm_pat_mapi_xi9_113_baremetal::BareMetalM113Engine::get().mapiClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_RTMENUM_HANDLE_TAG) {
                frame->rax = micant::km::rtm_pat_mapi_xi9_113_baremetal::BareMetalM113Engine::get().rtmeClose(apPid, true, arg1) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_XA28_HANDLE_TAG ||
                subTag == micant::abi::MICA_SSPICRED_HANDLE_TAG ||
                subTag == micant::abi::MICA_SSPICTX_HANDLE_TAG) {
                frame->rax = micant::km::m114_baremetal::BareMetalM114Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_MIAPP_HANDLE_TAG ||
                subTag == micant::abi::MICA_UIA_HANDLE_TAG ||
                subTag == micant::abi::MICA_DINPUT7_HANDLE_TAG) {
                frame->rax = micant::km::m115_baremetal::BareMetalM115Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DXOF_HANDLE_TAG ||
                subTag == micant::abi::MICA_CRYPTSP_HANDLE_TAG ||
                subTag == micant::abi::MICA_CRYPTHASH_HANDLE_TAG) {
                frame->rax = micant::km::m116_baremetal::BareMetalM116Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_CATADM_HANDLE_TAG ||
                subTag == micant::abi::MICA_CATINF_HANDLE_TAG ||
                subTag == micant::abi::MICA_CATCDF_HANDLE_TAG) {
                frame->rax = micant::km::m117_baremetal::BareMetalM117Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_DPNET_HANDLE_TAG ||
                subTag == micant::abi::MICA_NTDSBK_HANDLE_TAG ||
                subTag == micant::abi::MICA_WMITRACE_HANDLE_TAG) {
                frame->rax = micant::km::m118_baremetal::BareMetalM118Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_DSUI_HANDLE_TAG ||
                subTag == micant::abi::MICA_RICHED_HANDLE_TAG ||
                subTag == micant::abi::MICA_BCP_HANDLE_TAG) {
                frame->rax = micant::km::m119_baremetal::BareMetalM119Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_ICMP_HANDLE_TAG ||
                subTag == micant::abi::MICA_VSS_HANDLE_TAG ||
                subTag == micant::abi::MICA_IPROP_HANDLE_TAG) {
                frame->rax = micant::km::m120_baremetal::BareMetalM120Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DX9_HANDLE_TAG ||
                subTag == micant::abi::MICA_PSTORE_HANDLE_TAG ||
                subTag == micant::abi::MICA_MSFTED_HANDLE_TAG) {
                frame->rax = micant::km::m121_baremetal::BareMetalM121Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DX942_HANDLE_TAG ||
                subTag == micant::abi::MICA_HCS_HANDLE_TAG ||
                subTag == micant::abi::MICA_HCN_HANDLE_TAG) {
                frame->rax = micant::km::m122_baremetal::BareMetalM122Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DX941_HANDLE_TAG ||
                subTag == micant::abi::MICA_WHP_HANDLE_TAG ||
                subTag == micant::abi::MICA_WEBAUTHN_HANDLE_TAG) {
                frame->rax = micant::km::m123_baremetal::BareMetalM123Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_WHVE_HANDLE_TAG ||
                subTag == micant::abi::MICA_MSDRM_HANDLE_TAG ||
                subTag == micant::abi::MICA_DISM_HANDLE_TAG) {
                frame->rax = micant::km::m124_baremetal::BareMetalM124Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DX939_HANDLE_TAG ||
                subTag == micant::abi::MICA_WSL_HANDLE_TAG ||
                subTag == micant::abi::MICA_XAPOFX_HANDLE_TAG) {
                frame->rax = micant::km::m125_baremetal::BareMetalM125Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DX938_HANDLE_TAG ||
                subTag == micant::abi::MICA_MFPLAY_HANDLE_TAG ||
                subTag == micant::abi::MICA_BCPRIM_HANDLE_TAG) {
                frame->rax = micant::km::m126_baremetal::BareMetalM126Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            if (subTag == micant::abi::MICA_D3DX1143_HANDLE_TAG ||
                subTag == micant::abi::MICA_DIRECTML_HANDLE_TAG ||
                subTag == micant::abi::MICA_D3DX1043_HANDLE_TAG) {
                frame->rax = micant::km::m127_baremetal::BareMetalM127Engine::get().closeTaggedHandle(arg1, apPid, true) ? 0ULL : micant::abi::MICA_STATUS_INVALID_HANDLE;
                return 0;
            }
            frame->rax = micant::abi::MICA_STATUS_INVALID_HANDLE;
            return 0;
        }
        if (micant::km::net_stack::BareMetalNdisAfdEngine::isAfdHandle(arg1)) {
            micant::abi::MicaAfdOpReq creq{};
            creq.op           = micant::abi::MICA_AFD_OP_CLOSE;
            creq.socketHandle = arg1;
            auto& afd = micant::km::net_stack::BareMetalNdisAfdEngine::get();
            afd.noteApNetSyscall();
            frame->rax = afd.socketOp(apPid, creq, nullptr, 0u);
            return 0;
        }
        if (arg1 >= 0x100ULL && arg1 < 0x100ULL + static_cast<uint64_t>(MAX_KERNEL_FILE_HANDLES * 4)) {
            ScopedFsIrqLock fsCloseGuard;
            if (auto* he = lookupKernelFileHandle(arg1)) {
                __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
                iocp.detachHandleAssociation(apPid, arg1);
                uint32_t ccIdx = he->ccMapIdx;
                bool doDel = he->deleteOnClose;
                bool delIsDir = he->isDirectory;
                bool delIsExt4 = he->isExt4;
                bool delIsSym = he->isSymlinkHandle;
                char delPath[128]{};
                if (doDel) copyStr(delPath, he->path, sizeof(delPath));
                he->ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
                releaseDirSnap(he->dirSnapIdx);
                he->deleteOnClose = false;
                he->isSymlinkHandle = false;
                he->inUse = false;
                if (ccIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                    micant::km::cc_baremetal::BareMetalCacheManager::get().detachFileHandle(ccIdx);
                }
                if (doDel && delPath[0]) {
                    auto& fsNotify = micant::km::fs_notify::BareMetalFsNotifyEngine::get();
                    if (delIsSym) {
                        (void)fsNotify.deleteSymlink(delPath);
                    } else if (!delIsExt4) {
                        auto& ntfsD = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
                        if (!delIsDir) micant::km::cc_baremetal::BareMetalCacheManager::get().purgeByPathOnDelete(micant::km::cc_baremetal::CC_VOL_NTFS, delPath);
                        bool dok = ntfsD.isMounted() && (delIsDir ? ntfsD.removeDirectory(delPath) : ntfsD.deleteFile(delPath));
                        if (dok) {
                            fsNotify.clearOverride(delPath);
                            fsNotify.publishEvent(micant::abi::MICA_FILE_ACTION_REMOVED, delPath);
                        }
                    }
                    fsNotify.noteDeleteOnClose();
                }
                frame->rax = 0ULL;
                return 0;
            }
        }
        if (isCr3Proc) {
            // File, Section, Job, Token, or Pipe handle -> bounce cleanly to BSP!
            return bounceCr3ProcToBsp();
        }
        frame->rax = 0ULL;
        return 0;
    }
    if (ssn == 0x10) { // NtQueryObject from AP Core
        auto& disp = micant::km::ob_sync::BareMetalDispatcherManager::get();
        if (arg2 == micant::abi::MICA_OBJECT_BASIC_INFO_CLASS) {
            micant::abi::MicaObjectBasicInfo info{};
            uint32_t st = disp.queryObjectBasicInfo(apPid, arg1, info);
            if (st == 0 && !ApCopyToUser(th, ownerProc, arg3, &info, sizeof(info))) st = 0xC0000005u;
            frame->rax = st;
            return 0;
        }
        frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
        return 0;
    }
    if (ssn == 0x25) { // NtWriteFile (Symmetric Disk File + NPFS pipe + local UART stdout on AP Cores 1..3!)
        if (arg3 >= 0x100ULL && arg3 < 0x100ULL + static_cast<uint64_t>(MAX_KERNEL_FILE_HANDLES * 4)) {
            ScopedFsIrqLock fsWriteGuard;
            if (auto* he = lookupKernelFileHandle(arg3)) {
                __atomic_fetch_add(&s_apFileSyscalls, 1u, __ATOMIC_RELAXED);
                if (he->isDirectory || arg1 == 0) { frame->rax = static_cast<uint64_t>(-1); return 0; }
                size_t writeLen = static_cast<size_t>(arg2);
                if (he->cursor >= sizeof(s_ntfsSyscallWriteBuf)) { frame->rax = static_cast<uint64_t>(-1); return 0; }
                if (he->cursor + writeLen > sizeof(s_ntfsSyscallWriteBuf)) {
                    writeLen = sizeof(s_ntfsSyscallWriteBuf) - static_cast<size_t>(he->cursor);
                }
                constexpr uint64_t kCcMaxWriteBytes =
                    static_cast<uint64_t>(micant::km::cc_baremetal::MAX_VACB_PAGES) * 4096ULL;
                if (!he->isExt4 && he->adsStream[0] != '\0') {
                    auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
                    size_t existingLen = 0u;
                    if (he->cursor > 0 && he->fileSize > 0) {
                        (void)ntfs.readNamedDataStream(he->mftRecordNumber, he->adsStream, 0, s_ntfsSyscallWriteBuf, sizeof(s_ntfsSyscallWriteBuf), existingLen);
                    }
                    if (writeLen > 0 && !ApCopyFromUser(th, ownerProc, s_ntfsSyscallWriteBuf + he->cursor, arg1, writeLen)) {
                        frame->rax = static_cast<uint64_t>(-1); return 0;
                    }
                    size_t newTotal = static_cast<size_t>(he->cursor) + writeLen;
                    if (existingLen > newTotal) newTotal = existingLen;
                    if (!ntfs.writeNamedDataStream(he->path, he->adsStream, s_ntfsSyscallWriteBuf, newTotal)) {
                        frame->rax = static_cast<uint64_t>(-1); return 0;
                    }
                    he->cursor += writeLen; he->fileSize = newTotal;
                    frame->rax = static_cast<uint64_t>(writeLen);
                    return 0;
                }
                if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX &&
                    he->cursor + writeLen <= kCcMaxWriteBytes) {
                    if (writeLen > 0 && !ApCopyFromUser(th, ownerProc, s_ntfsSyscallWriteBuf, arg1, writeLen)) {
                        frame->rax = static_cast<uint64_t>(-1); return 0;
                    }
                    size_t ccWritten = 0u; uint64_t newFileSz = he->fileSize;
                    if (!micant::km::cc_baremetal::BareMetalCacheManager::get().copyWrite(
                            he->ccMapIdx, he->cursor, s_ntfsSyscallWriteBuf, writeLen,
                            he->writeThrough, he->noBuffering, ccWritten, newFileSz)) {
                        frame->rax = static_cast<uint64_t>(-1); return 0;
                    }
                    he->cursor += ccWritten; he->fileSize = newFileSz;
                    if (ccWritten > 0) {
                        micant::km::fs_notify::BareMetalFsNotifyEngine::get().publishEvent(
                            micant::abi::MICA_FILE_ACTION_MODIFIED, he->origPath[0] ? he->origPath : he->path);
                    }
                    frame->rax = static_cast<uint64_t>(ccWritten);
                    return 0;
                }
                if (!he->isExt4) {
                    auto& ntfs = micant::km::ntfs_baremetal::BareMetalNtfsVolume::get();
                    if (he->ccMapIdx != micant::km::cc_baremetal::INVALID_MAP_IDX) {
                        auto& cc = micant::km::cc_baremetal::BareMetalCacheManager::get();
                        (void)cc.flushMap(he->ccMapIdx, true, false, false, nullptr);
                        cc.detachFileHandle(he->ccMapIdx);
                        he->ccMapIdx = micant::km::cc_baremetal::INVALID_MAP_IDX;
                    }
                    size_t existingLen = 0u;
                    if (he->cursor > 0 && he->fileSize > 0) {
                        (void)ntfs.readFile(he->path, s_ntfsSyscallWriteBuf, sizeof(s_ntfsSyscallWriteBuf), existingLen);
                    }
                    if (he->cursor > existingLen) {
                        std::memset(s_ntfsSyscallWriteBuf + existingLen, 0, static_cast<size_t>(he->cursor - existingLen));
                    }
                    if (writeLen > 0 && !ApCopyFromUser(th, ownerProc, s_ntfsSyscallWriteBuf + he->cursor, arg1, writeLen)) {
                        frame->rax = static_cast<uint64_t>(-1); return 0;
                    }
                    size_t newTotal = static_cast<size_t>(he->cursor) + writeLen;
                    if (existingLen > newTotal) newTotal = existingLen;
                    if (!ntfs.writeFile(he->path, s_ntfsSyscallWriteBuf, newTotal)) {
                        frame->rax = static_cast<uint64_t>(-1); return 0;
                    }
                    he->cursor += writeLen; he->fileSize = newTotal;
                    micant::km::fs_notify::BareMetalFsNotifyEngine::get().publishEvent(
                        micant::abi::MICA_FILE_ACTION_MODIFIED, he->origPath[0] ? he->origPath : he->path);
                    frame->rax = static_cast<uint64_t>(writeLen);
                    return 0;
                }
            }
        }
        if (isCr3Proc && arg3 != 0ULL && arg3 != 0x14ULL && arg3 != 0x18ULL) {
            return bounceCr3ProcToBsp();
        }
        if (!isCr3Proc && micant::km::ipc_baremetal::BareMetalPipeManager::isPipeHandle(arg3)) {
            uint32_t totalLen = static_cast<uint32_t>(arg2);
            if (totalLen > 4096u) totalLen = 4096u;
            if (arg1 == 0 && totalLen > 0u) {
                frame->rax = 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
                return 0;
            }
            uint64_t totalWritten = 0;
            uint8_t kBuf[512];
            auto& pipeMgr = micant::km::ipc_baremetal::BareMetalPipeManager::get();
            while (totalWritten < totalLen) {
                uint32_t chunk = totalLen - static_cast<uint32_t>(totalWritten);
                if (chunk > sizeof(kBuf)) chunk = static_cast<uint32_t>(sizeof(kBuf));
                if (!ApCopyFromUser(th, ownerProc, kBuf, arg1 + totalWritten, chunk)) {
                    frame->rax = 0xFFFFFFFF00000000ULL | 0xC0000005ULL;
                    return 0;
                }
                uint32_t st = 0;
                uint64_t nw = pipeMgr.writePipe(apPid, arg3, kBuf, chunk, st);
                if (nw == micant::abi::MICA_IPC_WOULD_BLOCK) {
                    frame->rax = (totalWritten > 0) ? totalWritten : micant::abi::MICA_IPC_WOULD_BLOCK;
                    return 0;
                }
                if (st != 0) {
                    frame->rax = (totalWritten > 0) ? totalWritten : (0xFFFFFFFF00000000ULL | static_cast<uint64_t>(st));
                    return 0;
                }
                totalWritten += nw;
                if (nw < chunk) break;
            }
            __atomic_fetch_add(&s_apPipeWrites, 1u, __ATOMIC_RELAXED);
            mp.wakeWaitersForIpc();
            frame->rax = totalWritten;
            return 0;
        }
        size_t len = (arg2 < 512) ? static_cast<size_t>(arg2) : 512;
        char localCopy[512];
        if (arg1 != 0 && len > 0 && ApCopyFromUser(th, ownerProc, localCopy, arg1, len)) {
            s_apUartLock.lock();
            UartSerial::print("[AP Core ");
            UartSerial::printDec(kpcr->hardwareApicId);
            UartSerial::print(" R3] ");
            for (size_t i = 0; i < len; ++i) {
                char c = localCopy[i];
                if (c >= 0x20 && c <= 0x7E) UartSerial::putChar(c);
            }
            UartSerial::print("\r\n");
            s_apUartLock.unlock();
            frame->rax = len;
        } else {
            frame->rax = 0xC0000005ULL; // STATUS_ACCESS_VIOLATION on kernel/invalid pointer!
        }
        return 0;
    }
    if (ssn == 0x63 && isCr3Proc && arg1 == static_cast<uint64_t>(-2LL) &&
        arg2 == micant::abi::MICA_THREAD_INFO_AFFINITY) {
        // Milestone 42: Live Cross-Core Process Migration directly from Physical AP Core via SetThreadAffinityMask!
        uint64_t reqMask = 0;
        if (!ApCopyFromUser(th, ownerProc, &reqMask, arg3, sizeof(reqMask))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        if (reqMask == 0) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        uint32_t onlineCores = hwSmp.getOnlineCoreCount();
        uint64_t onlineMask = (onlineCores >= 64u) ? ~0ULL : ((1ULL << onlineCores) - 1ULL);
        uint64_t prevMask = 0;
        bool mustMigrate = false;
        if (!mp.setCurrentProcessAffinityForCore(
                kpcr->logicalCoreIdx, static_cast<size_t>(procSlotIdx), reqMask, onlineMask, prevMask, mustMigrate)) {
            frame->rax = micant::abi::MICA_STATUS_INVALID_PARAMETER;
            return 0;
        }
        if (!ApCopyToUser(th, ownerProc, arg3, &prevMask, sizeof(prevMask))) {
            frame->rax = 0xC0000005ULL;
            return 0;
        }
        frame->rax = 0ULL;
        if (mustMigrate) {
            __atomic_fetch_add(&kpcr->prcb.crossCoreMigrations, 1ULL, __ATOMIC_RELAXED);
            size_t newSlot = 0;
            uint32_t newPid = 0, newTid = 0;
            uint64_t newCr3 = 0, newTeb = 0;
            auto outcome = mp.onApClockOrYield(
                kpcr->logicalCoreIdx, static_cast<size_t>(procSlotIdx), frame, fxBuf,
                /*isPreemptTick=*/false, /*forceSwitch=*/false, /*forceRelease=*/true,
                newSlot, newPid, newTid, newCr3, newTeb
            );
            KiDispatchReadyProcessesToIdleAps();
            if (outcome == micant::km::ps_baremetal::ApSwitchOutcome::SwitchedCr3) {
                __atomic_store_n(&kpcr->prcb.activeProcessSlot, static_cast<uint64_t>(newSlot), __ATOMIC_RELEASE);
                __atomic_store_n(&kpcr->prcb.currentPid, newPid, __ATOMIC_RELEASE);
                __atomic_store_n(&kpcr->prcb.currentTid, newTid, __ATOMIC_RELEASE);
                __atomic_fetch_add(&kpcr->prcb.cr3Switches, 1ULL, __ATOMIC_RELAXED);
                micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, newTeb);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(newCr3) : "memory");
#endif
                return 0ULL;
            }
            __atomic_store_n(&kpcr->prcb.activeProcessSlot, micant::km::smp_baremetal::INVALID_PROC_SLOT, __ATOMIC_RELEASE);
            __atomic_store_n(&kpcr->prcb.currentPid, 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&kpcr->prcb.currentTid, 0u, __ATOMIC_RELEASE);
            uint64_t kCr3 = mp.getKernelCr3Phys();
            micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0ULL);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (kCr3 != 0) __asm__ __volatile__("mov %0, %%cr3" : : "r"(kCr3) : "memory");
#else
            (void)kCr3;
#endif
            return 1ULL;
        }
        return 0;
    }
    if (ssn == 0x46) { // NtYieldExecution (AP CR3 switch OR intra-process AP SuspendThread pause!)
        if (isCr3Proc) {
            frame->rax = 0ULL;
            size_t newSlot = 0;
            uint32_t newPid = 0, newTid = 0;
            uint64_t newCr3 = 0, newTeb = 0;
            auto outcome = mp.onApClockOrYield(
                kpcr->logicalCoreIdx, static_cast<size_t>(procSlotIdx), frame, fxBuf,
                /*isPreemptTick=*/false, /*forceSwitch=*/true, /*forceRelease=*/false,
                newSlot, newPid, newTid, newCr3, newTeb
            );
            if (outcome == micant::km::ps_baremetal::ApSwitchOutcome::SwitchedCr3) {
                __atomic_store_n(&kpcr->prcb.activeProcessSlot, static_cast<uint64_t>(newSlot), __ATOMIC_RELEASE);
                __atomic_store_n(&kpcr->prcb.currentPid, newPid, __ATOMIC_RELEASE);
                __atomic_store_n(&kpcr->prcb.currentTid, newTid, __ATOMIC_RELEASE);
                __atomic_fetch_add(&kpcr->prcb.cr3Switches, 1ULL, __ATOMIC_RELAXED);
                micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, newTeb);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                __asm__ __volatile__("mov %0, %%cr3" : : "r"(newCr3) : "memory");
#endif
                return 0ULL;
            }
            if (outcome == micant::km::ps_baremetal::ApSwitchOutcome::ReleaseToIdle) {
                __atomic_store_n(&kpcr->prcb.activeProcessSlot, micant::km::smp_baremetal::INVALID_PROC_SLOT, __ATOMIC_RELEASE);
                __atomic_store_n(&kpcr->prcb.currentPid, 0u, __ATOMIC_RELEASE);
                __atomic_store_n(&kpcr->prcb.currentTid, 0u, __ATOMIC_RELEASE);
                uint64_t kCr3 = mp.getKernelCr3Phys();
                micant::cpu::cpuWrmsr(micant::cpu::MSR_KERNEL_GS_BASE, 0ULL);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                if (kCr3 != 0) __asm__ __volatile__("mov %0, %%cr3" : : "r"(kCr3) : "memory");
#else
                (void)kCr3;
#endif
                KiDispatchReadyProcessesToIdleAps();
                return 1ULL;
            }
            frame->rax = 0x40000024ULL; // STATUS_NO_YIELD_PERFORMED
            return 0ULL;
        }
        while (th && __atomic_load_n(&th->suspendCount, __ATOMIC_ACQUIRE) > 0) {
            if (__atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
                hwSmp.completeApRing3Thread(kpcr, 0u);
                return 1;
            }
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        if (th && __atomic_load_n(&th->forceTerminate, __ATOMIC_ACQUIRE) != 0u) {
            hwSmp.completeApRing3Thread(kpcr, 0u);
            return 1;
        }
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
        frame->rax = 0;
        return 0;
    }

    // Any other syscall from an isolated CR3 process on an AP core (NTFS/Ext4, Registry, Sections,
    // VirtualAlloc, NtCreateUserProcess, NtSetInformationProcess, NtTerminateProcess, etc.) bounces
    // transparently to BSP, executes once, and immediately bounces back to this AP core!
    if (isCr3Proc) {
        return bounceCr3ProcToBsp();
    }

    frame->rax = 0;
    return 0;
}

extern "C" __attribute__((used)) uint64_t KiApSyscallDispatch(
    micant::km::smp_baremetal::KpcrBareMetal64* kpcr,
    micant::km::ps_baremetal::TrapFrame64* frame,
    uint8_t* fxBuf
) {
    return KiApSyscallDispatchImpl(kpcr, frame, fxBuf);
}

extern "C" __attribute__((naked, section(".kvacode"))) void KiApSystemCall64Entry() {
#if defined(__x86_64__)
    __asm__ __volatile__(
        "swapgs\n\t"
        "movq %rsp, %gs:0x38\n\t"
        "movq %gs:0x08, %rsp\n\t"
        "pushq $0x002B\n\t"
        "pushq %gs:0x38\n\t"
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
        "movq %gs:0x00, %rcx\n\t"
        "movq %rbx, %rdx\n\t"
        "leaq 32(%rsp), %r8\n\t"
        "callq KiApSyscallDispatch\n\t"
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
        "swapgs\n\t"
        "iretq\n\t"
        "2:\n\t"
        "movw $0x0018, %ax\n\t"
        "movw %ax, %ds\n\t"
        "movw %ax, %es\n\t"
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


KernelTuSingletonAddrs KeApProbeTuSingletons74() noexcept {
    return HalpCaptureLocalSingletons74();
}

} // namespace micant::kernel
