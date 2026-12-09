// ============================================================================
// MicaNT: Freestanding Per-CPU Software IRQL (Hardware x86_64 CR8) & Kernel
//         Deferred Procedure Call (KDPC / KiRetireDpcList) Engine
// (include/micant/km/hal/irql_dpc_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 HAL/Ke subsystem implementing
//   authentic Dave Cutler Windows NT Interrupt Request Levels & DPC queuing:
//     - Hardware x86_64 CR8 (LAPIC Task Priority Register) backed IRQLs:
//         PASSIVE_LEVEL  (0): Normal Ring-3 / Ring-0 thread execution
//         APC_LEVEL      (1): Asynchronous Procedure Call delivery
//         DISPATCH_LEVEL (2): Scheduler / DPC execution (HW vectors 0x30+ still active!)
//         CLOCK_LEVEL   (13): Local APIC 100 Hz timer ISR
//         HIGH_LEVEL    (15): Masks all maskable interrupts in silicon
//     - Per-CPU lock-protected KDPC FIFO queue (`KeInsertQueueDpc`)
//     - Authentic `KeLowerIrql` transition: dropping from >= DISPATCH_LEVEL to
//       < DISPATCH_LEVEL automatically runs `KiRetireDpcList()` at DISPATCH_LEVEL
//       before lowering CR8 to the target IRQL!
//
// Clean-Room ISO C++23. Zero host STL, zero proprietary headers.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sched.hpp"

namespace micant::km::irql_dpc {

using PKDEFERRED_ROUTINE = void (*)(void* dpc, void* deferredContext, void* systemArg1, void* systemArg2) noexcept;

struct KdpcBareMetal {
    PKDEFERRED_ROUTINE routine{nullptr};
    void*              deferredContext{nullptr};
    void*              systemArg1{nullptr};
    void*              systemArg2{nullptr};
    volatile uint32_t  inserted{0};
    uint32_t           targetCore{0xFFFFFFFFu}; // 0xFFFFFFFF = caller's core; else KeSetTargetProcessorDpc target
    uint8_t            crossCore{0};
    uint8_t            pad[3]{};
};

class BareMetalIrqlDpcEngine {
public:
    static constexpr size_t MAX_CORES      = 16;
    static constexpr size_t DPC_QUEUE_CAP  = 32;
    using DpcIpiKickFn = void (*)(uint32_t targetCore) noexcept;

private:
    struct alignas(64) PerCpuIrqlState {
        volatile uint8_t  currentIrql{0};
        volatile uint8_t  retiringDpcs{0};
        volatile uint32_t dpcLock{0};
        uint32_t          head{0};
        uint32_t          tail{0};
        volatile uint32_t count{0};
        volatile uint64_t dpcsRetired{0};
        volatile uint64_t clockDpcs{0};
        volatile uint64_t crossCoreDpcsQueued{0};
        volatile uint64_t crossCoreDpcsRetired{0};
        KdpcBareMetal*    ring[DPC_QUEUE_CAP]{};
    };

    PerCpuIrqlState   m_cpus[MAX_CORES]{};
    DpcIpiKickFn      m_dpcIpiKickFn{nullptr};
    volatile uint64_t m_totalIrqlRaises{0};
    volatile uint64_t m_totalIrqlLowers{0};
    volatile uint64_t m_totalDpcsQueued{0};
    volatile uint64_t m_totalDpcsRetired{0};
    volatile uint64_t m_totalClockDpcs{0};
    volatile uint64_t m_totalApClockDpcs{0};
    volatile uint64_t m_totalCrossCoreDpcsQueued{0};
    volatile uint64_t m_totalCrossCoreDpcsRetired{0};
    volatile uint32_t m_hwCr8Verified{0};
    volatile uint32_t m_dpcSelfTestPassed{0};

    static inline void writeCr8(uint8_t irql) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t v = static_cast<uint64_t>(irql & 0x0Fu);
        __asm__ __volatile__("mov %0, %%cr8" : : "r"(v) : "memory");
#else
        (void)irql;
#endif
    }

    static inline uint8_t readCr8() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t v = 0;
        __asm__ __volatile__("mov %%cr8, %0" : "=r"(v));
        return static_cast<uint8_t>(v & 0x0Fu);
#else
        return 0;
#endif
    }

    static inline uint64_t lockQueueIrqSave(volatile uint32_t& lk) noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&lk, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    static inline void unlockQueueIrqRestore(volatile uint32_t& lk, uint64_t flags) noexcept {
        __atomic_store_n(&lk, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static inline size_t clampCore(uint32_t coreIdx) noexcept {
        return (coreIdx < MAX_CORES) ? static_cast<size_t>(coreIdx) : 0u;
    }

    static void selfTestDpcRoutine(void* /*dpc*/, void* ctx, void* arg1, void* arg2) noexcept {
        auto* out = static_cast<volatile uint32_t*>(ctx);
        uint32_t observedIrql = static_cast<uint32_t>(BareMetalIrqlDpcEngine::get().getCurrentIrql(0));
        uint64_t a1 = reinterpret_cast<uint64_t>(arg1);
        uint64_t a2 = reinterpret_cast<uint64_t>(arg2);
        // Authentic NT contract: DPCs MUST execute strictly at DISPATCH_LEVEL (2)!
        if (out && observedIrql == micant::abi::MICA_DISPATCH_LEVEL && (a1 ^ a2) == 0x3600D0C1ULL) {
            __atomic_store_n(out, 1u, __ATOMIC_RELEASE);
        }
    }

public:
    static BareMetalIrqlDpcEngine& get() noexcept {
        static BareMetalIrqlDpcEngine instance;
        return instance;
    }

    void initializeCore(uint32_t coreIdx) noexcept {
        size_t c = clampCore(coreIdx);
        m_cpus[c].currentIrql = micant::abi::MICA_PASSIVE_LEVEL;
        m_cpus[c].retiringDpcs = 0;
        m_cpus[c].head = 0u;
        m_cpus[c].tail = 0u;
        m_cpus[c].count = 0u;
        writeCr8(micant::abi::MICA_PASSIVE_LEVEL);
    }

    [[nodiscard]] uint8_t getCurrentIrql(uint32_t coreIdx = 0) const noexcept {
        return __atomic_load_n(&m_cpus[clampCore(coreIdx)].currentIrql, __ATOMIC_ACQUIRE);
    }

    /**
     * @brief Authentic KeRaiseIrql: monotonically raises IRQL & programs hardware x86_64 CR8.
     */
    uint8_t raiseIrql(uint8_t newIrql, uint32_t coreIdx = 0) noexcept {
        size_t c = clampCore(coreIdx);
        uint8_t clamped = (newIrql > micant::abi::MICA_HIGH_LEVEL) ? micant::abi::MICA_HIGH_LEVEL : newIrql;
        uint8_t oldIrql = __atomic_load_n(&m_cpus[c].currentIrql, __ATOMIC_ACQUIRE);
        if (clamped > oldIrql) {
            writeCr8(clamped);
            __atomic_store_n(&m_cpus[c].currentIrql, clamped, __ATOMIC_RELEASE);
            __atomic_fetch_add(&m_totalIrqlRaises, 1ULL, __ATOMIC_RELAXED);
        }
        return oldIrql;
    }

    void setDpcIpiKickCallback(DpcIpiKickFn fn) noexcept {
        __atomic_store_n(&m_dpcIpiKickFn, fn, __ATOMIC_RELEASE);
    }

    [[nodiscard]] static uint8_t readHardwareCr8() noexcept {
        return readCr8();
    }

    [[nodiscard]] bool hasPendingDpcs(uint32_t coreIdx) const noexcept {
        return __atomic_load_n(&m_cpus[clampCore(coreIdx)].count, __ATOMIC_ACQUIRE) > 0u;
    }

    /**
     * @brief Restores hardware CR8 and per-CPU IRQL without running DPC retirement
     *        (used inside Vector 0x3E IPI handlers before EOI; DPCs are retired after EOI).
     */
    void restoreIrqlNoDpc(uint8_t oldIrql, uint32_t coreIdx = 0) noexcept {
        size_t c = clampCore(coreIdx);
        uint8_t clamped = (oldIrql > micant::abi::MICA_HIGH_LEVEL) ? micant::abi::MICA_HIGH_LEVEL : oldIrql;
        writeCr8(clamped);
        __atomic_store_n(&m_cpus[c].currentIrql, clamped, __ATOMIC_RELEASE);
    }

    /**
     * @brief Authentic KeInsertQueueDpc: enqueues a KDPC onto targetCore's FIFO DPC queue.
     *        If targetCore != callerCore, fires a real hardware Vector 0x3E DPC-IPI to targetCore!
     */
    bool insertQueueDpc(
        KdpcBareMetal* dpc,
        void* sysArg1,
        void* sysArg2,
        uint32_t targetCore = 0,
        uint32_t callerCore = 0xFFFFFFFFu
    ) noexcept {
        if (!dpc || !dpc->routine) return false;
        uint32_t effTarget = (dpc->targetCore != 0xFFFFFFFFu) ? dpc->targetCore : targetCore;
        size_t c = clampCore(effTarget);
        bool isCross = (callerCore != 0xFFFFFFFFu && effTarget != callerCore);
        auto& cpu = m_cpus[c];
        uint64_t fl = lockQueueIrqSave(cpu.dpcLock);
        if (dpc->inserted != 0 || cpu.count >= DPC_QUEUE_CAP) {
            unlockQueueIrqRestore(cpu.dpcLock, fl);
            return false;
        }
        dpc->systemArg1 = sysArg1;
        dpc->systemArg2 = sysArg2;
        dpc->crossCore  = isCross ? 1u : 0u;
        dpc->inserted   = 1u;
        cpu.ring[cpu.tail] = dpc;
        cpu.tail = (cpu.tail + 1u) % DPC_QUEUE_CAP;
        __atomic_store_n(&cpu.count, cpu.count + 1u, __ATOMIC_RELEASE);
        __atomic_fetch_add(&m_totalDpcsQueued, 1ULL, __ATOMIC_RELAXED);
        if (isCross) {
            __atomic_fetch_add(&cpu.crossCoreDpcsQueued, 1ULL, __ATOMIC_RELAXED);
            __atomic_fetch_add(&m_totalCrossCoreDpcsQueued, 1ULL, __ATOMIC_RELAXED);
        }
        unlockQueueIrqRestore(cpu.dpcLock, fl);
        if (isCross) {
            DpcIpiKickFn kick = __atomic_load_n(&m_dpcIpiKickFn, __ATOMIC_ACQUIRE);
            if (kick) kick(static_cast<uint32_t>(c));
        }
        return true;
    }

    /**
     * @brief Authentic KiRetireDpcList: drains pending KDPCs strictly at DISPATCH_LEVEL (CR8=2).
     */
    size_t retireDpcList(uint32_t coreIdx = 0) noexcept {
        size_t c = clampCore(coreIdx);
        auto& cpu = m_cpus[c];
        if (__atomic_exchange_n(&cpu.retiringDpcs, 1u, __ATOMIC_ACQ_REL) != 0u) {
            return 0;
        }

        uint8_t savedIrql = __atomic_load_n(&cpu.currentIrql, __ATOMIC_ACQUIRE);
        writeCr8(micant::abi::MICA_DISPATCH_LEVEL);
        __atomic_store_n(&cpu.currentIrql, micant::abi::MICA_DISPATCH_LEVEL, __ATOMIC_RELEASE);

        size_t retired = 0;
        while (true) {
            uint64_t fl = lockQueueIrqSave(cpu.dpcLock);
            if (cpu.count == 0) {
                unlockQueueIrqRestore(cpu.dpcLock, fl);
                break;
            }
            KdpcBareMetal* dpc = cpu.ring[cpu.head];
            cpu.ring[cpu.head] = nullptr;
            cpu.head = (cpu.head + 1u) % DPC_QUEUE_CAP;
            __atomic_store_n(&cpu.count, cpu.count - 1u, __ATOMIC_RELEASE);
            PKDEFERRED_ROUTINE fn = dpc ? dpc->routine : nullptr;
            void* ctx = dpc ? dpc->deferredContext : nullptr;
            void* a1  = dpc ? dpc->systemArg1 : nullptr;
            void* a2  = dpc ? dpc->systemArg2 : nullptr;
            bool wasCross = (dpc && dpc->crossCore != 0u);
            if (dpc) {
                dpc->crossCore = 0u;
                dpc->inserted  = 0u;
            }
            unlockQueueIrqRestore(cpu.dpcLock, fl);

            if (fn) {
                fn(dpc, ctx, a1, a2);
                retired++;
                __atomic_fetch_add(&cpu.dpcsRetired, 1ULL, __ATOMIC_RELAXED);
                __atomic_fetch_add(&m_totalDpcsRetired, 1ULL, __ATOMIC_RELAXED);
                if (wasCross) {
                    __atomic_fetch_add(&cpu.crossCoreDpcsRetired, 1ULL, __ATOMIC_RELAXED);
                    __atomic_fetch_add(&m_totalCrossCoreDpcsRetired, 1ULL, __ATOMIC_RELAXED);
                }
            }
        }

        writeCr8(savedIrql);
        __atomic_store_n(&cpu.currentIrql, savedIrql, __ATOMIC_RELEASE);
        __atomic_store_n(&cpu.retiringDpcs, 0u, __ATOMIC_RELEASE);
        return retired;
    }

    /**
     * @brief Authentic KeLowerIrql: when dropping from >= DISPATCH_LEVEL to < DISPATCH_LEVEL,
     *        automatically drains any queued DPCs at DISPATCH_LEVEL before lowering CR8!
     */
    void lowerIrql(uint8_t oldIrql, uint32_t coreIdx = 0) noexcept {
        size_t c = clampCore(coreIdx);
        uint8_t clamped = (oldIrql > micant::abi::MICA_HIGH_LEVEL) ? micant::abi::MICA_HIGH_LEVEL : oldIrql;
        uint8_t curIrql = __atomic_load_n(&m_cpus[c].currentIrql, __ATOMIC_ACQUIRE);
        if (curIrql >= micant::abi::MICA_DISPATCH_LEVEL && clamped < micant::abi::MICA_DISPATCH_LEVEL) {
            if (__atomic_load_n(&m_cpus[c].count, __ATOMIC_ACQUIRE) > 0) {
                retireDpcList(coreIdx);
            }
        }
        writeCr8(clamped);
        __atomic_store_n(&m_cpus[c].currentIrql, clamped, __ATOMIC_RELEASE);
        if (clamped < curIrql) {
            __atomic_fetch_add(&m_totalIrqlLowers, 1ULL, __ATOMIC_RELAXED);
        }
    }

    void noteClockDpc(uint32_t coreIdx = 0) noexcept {
        size_t c = clampCore(coreIdx);
        __atomic_fetch_add(&m_cpus[c].clockDpcs, 1ULL, __ATOMIC_RELAXED);
        __atomic_fetch_add(&m_totalClockDpcs, 1ULL, __ATOMIC_RELAXED);
        if (c > 0) {
            __atomic_fetch_add(&m_totalApClockDpcs, 1ULL, __ATOMIC_RELAXED);
        }
    }

    [[nodiscard]] uint64_t getPerCpuDpcsRetired(uint32_t coreIdx) const noexcept {
        return __atomic_load_n(&m_cpus[clampCore(coreIdx)].dpcsRetired, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint64_t getPerCpuClockDpcs(uint32_t coreIdx) const noexcept {
        return __atomic_load_n(&m_cpus[clampCore(coreIdx)].clockDpcs, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint64_t getPerCpuCrossCoreDpcsRetired(uint32_t coreIdx) const noexcept {
        return __atomic_load_n(&m_cpus[clampCore(coreIdx)].crossCoreDpcsRetired, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint64_t getTotalCrossCoreDpcsQueued() const noexcept {
        return __atomic_load_n(&m_totalCrossCoreDpcsQueued, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint64_t getTotalCrossCoreDpcsRetired() const noexcept {
        return __atomic_load_n(&m_totalCrossCoreDpcsRetired, __ATOMIC_ACQUIRE);
    }
    [[nodiscard]] uint64_t getTotalApClockDpcs() const noexcept {
        return __atomic_load_n(&m_totalApClockDpcs, __ATOMIC_ACQUIRE);
    }

    /**
     * @brief Live Hardware CR8 IRQL + DPC Self-Verification (PASSIVE -> APC -> DISPATCH -> HIGH -> DPC Retire -> PASSIVE).
     */
    bool runHardwareIrqlDpcSelfTest(uint32_t coreIdx = 0) noexcept {
        uint8_t orig = getCurrentIrql(coreIdx);
        uint8_t prev0 = raiseIrql(micant::abi::MICA_APC_LEVEL, coreIdx);
        uint8_t r1 = readCr8();
        uint8_t prev1 = raiseIrql(micant::abi::MICA_DISPATCH_LEVEL, coreIdx);
        uint8_t r2 = readCr8();
        uint8_t prev2 = raiseIrql(micant::abi::MICA_HIGH_LEVEL, coreIdx);
        uint8_t r3 = readCr8();

        // Queue a KDPC at HIGH_LEVEL — it MUST NOT run yet until IRQL lowers below DISPATCH_LEVEL!
        volatile uint32_t dpcRanOk = 0;
        KdpcBareMetal testDpc{};
        testDpc.routine         = &selfTestDpcRoutine;
        testDpc.deferredContext = const_cast<uint32_t*>(&dpcRanOk);
        bool queued = insertQueueDpc(
            &testDpc,
            reinterpret_cast<void*>(0x36000001ULL),
            reinterpret_cast<void*>(0x0000D0C0ULL),
            coreIdx
        );

        // Lower HIGH_LEVEL -> DISPATCH_LEVEL: DPC MUST remain deferred (not executed yet!)
        lowerIrql(prev2, coreIdx);
        bool stillDeferredAtDispatch = (__atomic_load_n(&dpcRanOk, __ATOMIC_ACQUIRE) == 0u);

        // Lower DISPATCH_LEVEL -> APC_LEVEL: KeLowerIrql MUST retire DPC automatically at DISPATCH_LEVEL!
        lowerIrql(prev1, coreIdx);
        bool retiredOnDrop = (__atomic_load_n(&dpcRanOk, __ATOMIC_ACQUIRE) == 1u);

        // Restore original PASSIVE_LEVEL
        lowerIrql(prev0, coreIdx);
        uint8_t r0 = readCr8();
        (void)orig;

        bool cr8Ok = (r1 == micant::abi::MICA_APC_LEVEL &&
                      r2 == micant::abi::MICA_DISPATCH_LEVEL &&
                      r3 == micant::abi::MICA_HIGH_LEVEL &&
                      r0 == micant::abi::MICA_PASSIVE_LEVEL);
        bool dpcOk = queued && stillDeferredAtDispatch && retiredOnDrop;
        if (cr8Ok) __atomic_store_n(&m_hwCr8Verified, 1u, __ATOMIC_RELEASE);
        if (dpcOk) __atomic_store_n(&m_dpcSelfTestPassed, 1u, __ATOMIC_RELEASE);
        return cr8Ok && dpcOk;
    }

    void fillTelemetry(micant::abi::MicaSchedulerIrqlInfo& out, uint32_t coreIdx = 0) const noexcept {
        out.currentIrql       = getCurrentIrql(coreIdx);
        out.hwCr8Verified     = __atomic_load_n(&m_hwCr8Verified, __ATOMIC_ACQUIRE);
        out.dpcSelfTestPassed = __atomic_load_n(&m_dpcSelfTestPassed, __ATOMIC_ACQUIRE);
        out.totalIrqlRaises   = __atomic_load_n(&m_totalIrqlRaises, __ATOMIC_ACQUIRE);
        out.totalIrqlLowers   = __atomic_load_n(&m_totalIrqlLowers, __ATOMIC_ACQUIRE);
        out.totalDpcsQueued   = __atomic_load_n(&m_totalDpcsQueued, __ATOMIC_ACQUIRE);
        out.totalDpcsRetired  = __atomic_load_n(&m_totalDpcsRetired, __ATOMIC_ACQUIRE);
        out.totalClockDpcs    = __atomic_load_n(&m_totalClockDpcs, __ATOMIC_ACQUIRE);
    }
};

} // namespace micant::km::irql_dpc
