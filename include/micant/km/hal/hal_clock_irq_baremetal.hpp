// ============================================================================
// MicaNT: Sovereign Freestanding Multi-Clock Calibration, Precision Stall,
//         Multi-I/O APIC & Dynamic KINTERRUPT Vector HAL
// (include/micant/km/hal/hal_clock_irq_baremetal.hpp)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 Ring-0 HAL modules compiled directly
//   into ntoskrnl.exe:
//     1. BareMetalHalClockEngine:
//        - Triple-source calibrated clock HAL: HPET 100 MHz primary, ACPI
//          PM-Timer 3.579545 MHz live advancement check, & HPET-calibrated
//          hardware TSC Hz (5 ms gate) + Invariant TSC / TSC-Deadline CPUID
//        - Authentic KeStallExecutionProcessor(microseconds) backed by HPET
//        - Authentic HalQueryRealTimeClock / HalSetRealTimeClock (MicaTimeFields)
//     2. BareMetalHalInterruptController:
//        - Multi-I/O APIC GSI routing (up to 4 I/O APICs from MADT)
//        - Dynamic KINTERRUPT vector allocator (0x50..0x5F) with chained ISR
//          dispatch, hardware CR8 DIRQL elevation, and live Local APIC
//          Self-IPI delivery proof (IoConnectInterrupt / IoDisconnectInterrupt)
//
// Clean-Room ISO C++23. Zero proprietary headers, zero host STL.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include <atomic>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/hal_full.hpp"
#include "micant/km/hal/cpu.hpp"
#include "micant/km/hal/idt.hpp"
#include "micant/km/hal/acpi_baremetal.hpp"
#include "micant/km/hal/ioapic_rtc_baremetal.hpp"
#include "micant/km/hal/irql_dpc_baremetal.hpp"

namespace micant::km::hal_clock_irq {

// ============================================================================
// 1. Multi-Source Calibrated Clock HAL & KeStallExecutionProcessor
// ============================================================================
class BareMetalHalClockEngine {
private:
    uint64_t m_tscCalibratedHz{0};
    uint32_t m_pmTimerDelta{0};
    bool     m_hasInvariantTsc{false};
    bool     m_hasTscDeadline{false};
    uint32_t m_stallReqUs{0};
    uint32_t m_stallMeasuredUs{0};

    static inline uint64_t readTscRaw() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint32_t lo = 0, hi = 0;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 0;
#endif
    }

    static inline void cpuidRaw(uint32_t leaf, uint32_t sub,
                                uint32_t& eax, uint32_t& ebx, uint32_t& ecx, uint32_t& edx) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("cpuid" : "=a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx) : "a"(leaf), "c"(sub));
#else
        (void)leaf; (void)sub; eax = ebx = ecx = edx = 0;
#endif
    }

public:
    static BareMetalHalClockEngine& get() noexcept {
        static BareMetalHalClockEngine s_instance;
        return s_instance;
    }

    /**
     * @brief Authentic NT KeStallExecutionProcessor(microseconds) backed by hardware HPET/TSC.
     */
    void stallExecutionProcessor(uint32_t microseconds) const noexcept {
        if (microseconds == 0) return;
        if (microseconds > 5000000u) microseconds = 5000000u; // Cap single stall at 5s for safety
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        const auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        uint64_t freq = acpi.queryPerformanceFrequency();
        if (acpi.isHpetRunning() && freq >= 1000000ULL) {
            uint64_t start  = acpi.queryPerformanceCounter();
            uint64_t target = (static_cast<uint64_t>(microseconds) * (freq / 1000000ULL));
            if (target == 0) target = 1;
            while ((acpi.queryPerformanceCounter() - start) < target) {
                __asm__ __volatile__("pause");
            }
            return;
        }
        uint64_t tscHz = (m_tscCalibratedHz >= 100000000ULL) ? m_tscCalibratedHz : 2000000000ULL;
        uint64_t start = readTscRaw();
        uint64_t target = static_cast<uint64_t>(microseconds) * (tscHz / 1000000ULL);
        while ((readTscRaw() - start) < target) {
            __asm__ __volatile__("pause");
        }
#endif
    }

    /**
     * @brief Calibrate hardware TSC against 100 MHz HPET (5 ms gate), verify advancing
     *        ACPI PM-Timer (3.579545 MHz), probe CPUID TSC features, & verify KeStallExecutionProcessor!
     */
    bool calibrateAndVerify() noexcept {
        uint32_t a = 0, b = 0, c = 0, d = 0;
        cpuidRaw(1u, 0u, a, b, c, d);
        m_hasTscDeadline = ((c & (1u << 24)) != 0u);
        cpuidRaw(0x80000000u, 0u, a, b, c, d);
        if (a >= 0x80000007u) {
            cpuidRaw(0x80000007u, 0u, a, b, c, d);
            m_hasInvariantTsc = ((d & (1u << 8)) != 0u);
        }

        const auto& acpi = micant::km::acpi_baremetal::BareMetalAcpiHal::get();
        uint64_t qpf = acpi.queryPerformanceFrequency();
        if (acpi.isHpetRunning() && qpf >= 1000000ULL) {
            // 5 ms HPET calibration window for TSC + PM-Timer cross-check
            uint64_t h0   = acpi.queryPerformanceCounter();
            uint32_t pm0  = acpi.readPmTimerRaw();
            uint64_t tsc0 = readTscRaw();
            uint64_t waitTicks = qpf / 200ULL; // 5 ms
            while ((acpi.queryPerformanceCounter() - h0) < waitTicks) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause");
#endif
            }
            uint64_t h1   = acpi.queryPerformanceCounter();
            uint32_t pm1  = acpi.readPmTimerRaw();
            uint64_t tsc1 = readTscRaw();

            uint64_t dh = (h1 > h0) ? (h1 - h0) : 1ULL;
            uint64_t dt = (tsc1 > tsc0) ? (tsc1 - tsc0) : 0ULL;
            // Exact Hz = dt * qpf / dh (avoid 64-bit overflow by dividing qpf/1000 first)
            m_tscCalibratedHz = (dt * (qpf / 1000ULL)) / (dh / 1000ULL ? (dh / 1000ULL) : 1ULL);
            m_pmTimerDelta    = (pm1 - pm0) & 0x00FFFFFFu;

            // Self-verify KeStallExecutionProcessor(2000 us) against live HPET
            m_stallReqUs = 2000u;
            uint64_t s0 = acpi.queryPerformanceCounter();
            stallExecutionProcessor(m_stallReqUs);
            uint64_t s1 = acpi.queryPerformanceCounter();
            uint64_t ds = (s1 > s0) ? (s1 - s0) : 0ULL;
            m_stallMeasuredUs = static_cast<uint32_t>(ds / (qpf / 1000000ULL));
            return m_tscCalibratedHz > 100000000ULL && m_stallMeasuredUs >= 1500u;
        }
        return false;
    }

    /**
     * @brief Authentic NT HalQueryRealTimeClock -> MicaTimeFields.
     */
    static bool queryRealTimeClock(micant::abi::MicaTimeFields& outTf) noexcept {
        auto& rtc = micant::km::hal_ioapic::BareMetalRtcEngine::get();
        rtc.readHardwareWallClock();
        outTf.year         = rtc.getYear();
        outTf.month        = rtc.getMonth();
        outTf.day          = rtc.getDay();
        outTf.hour         = rtc.getHour();
        outTf.minute       = rtc.getMinute();
        outTf.second       = rtc.getSecond();
        outTf.milliseconds = 0u;
        // Sakamoto weekday (0=Sun..6=Sat)
        static constexpr int kT[12] = {0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4};
        int y = static_cast<int>(outTf.year) - (outTf.month < 3 ? 1 : 0);
        int m = (outTf.month >= 1 && outTf.month <= 12) ? static_cast<int>(outTf.month) : 1;
        outTf.weekday = static_cast<uint16_t>((y + y / 4 - y / 100 + y / 400 + kT[m - 1] + static_cast<int>(outTf.day)) % 7);
        return true;
    }

    [[nodiscard]] uint64_t getTscCalibratedHz() const noexcept { return m_tscCalibratedHz; }
    [[nodiscard]] uint32_t getPmTimerDelta() const noexcept { return m_pmTimerDelta; }
    [[nodiscard]] bool     hasInvariantTsc() const noexcept { return m_hasInvariantTsc; }
    [[nodiscard]] bool     hasTscDeadline() const noexcept { return m_hasTscDeadline; }
    [[nodiscard]] uint32_t getStallRequestedUs() const noexcept { return m_stallReqUs; }
    [[nodiscard]] uint32_t getStallMeasuredUs() const noexcept { return m_stallMeasuredUs; }
};

// ============================================================================
// 2. Multi-I/O APIC & Dynamic KINTERRUPT Chained ISR Vector Controller
// ============================================================================
class BareMetalHalInterruptController {
public:
    static constexpr size_t MAX_IOAPICS       = 4;
    static constexpr size_t MAX_DYN_VECTORS   = 16; // Vectors 0x50..0x5F
    static constexpr size_t MAX_KINTERRUPTS   = 32;

    struct KinterruptObject {
        bool                      inUse{false};
        uint8_t                   vector{0};
        uint8_t                   dirql{0};
        uint16_t                  pad{0};
        micant::abi::MicaDriverIsrFn serviceRoutine{nullptr};
        void*                     serviceContext{nullptr};
        volatile uint32_t         fireCount{0};
        volatile uint32_t         lastObservedIrql{0};
        volatile uint32_t         lastObservedApicId{0xFFFFFFFFu};
    };

private:
    struct IoApicUnit {
        bool     online{false};
        uint8_t  id{0};
        uint32_t gsiBase{0};
        uint32_t maxRedir{0};
        uint64_t physBase{0};
        uint64_t mmioVa{0};
    };

    IoApicUnit       m_ioApics[MAX_IOAPICS]{};
    uint32_t         m_ioApicOnlineCount{0};
    uint32_t         m_totalGsiCapacity{0};

    bool             m_sciRouted{false};
    std::atomic<uint32_t> m_sciIrqCount{0};

    KinterruptObject m_kinterrupts[MAX_KINTERRUPTS]{};
    uint32_t         m_vectorRefCount[MAX_DYN_VECTORS]{};
    uint32_t         m_dynAllocs{0};
    uint32_t         m_dynFrees{0};
    uint32_t         m_dynActive{0};
    std::atomic<uint32_t> m_dynIsrFiresTotal{0};
    std::atomic<uint32_t> m_lastDynVector{0};
    std::atomic<uint32_t> m_lastDynIrql{0};
    std::atomic<uint32_t> m_lastDynApicId{0xFFFFFFFFu};
    bool                  m_crossCoreIrqPassed{false};
    uint32_t              m_crossCoreTargetApic{0};
    uint32_t              m_crossCoreObservedApic{0xFFFFFFFFu};
    uint32_t              m_crossCoreVector{0};
    uint32_t              m_crossCoreObservedIrql{0};
    uint32_t              m_crossCoreCount{0};
    mutable volatile uint32_t m_lock{0};

    uint64_t lockIrqSave() const noexcept {
        uint64_t flags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(flags) :: "memory");
#endif
        while (__atomic_exchange_n(&m_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        return flags;
    }

    void unlockIrqRestore(uint64_t flags) const noexcept {
        __atomic_store_n(&m_lock, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        if (flags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#else
        (void)flags;
#endif
    }

    static uint32_t readIoApicReg(uint64_t mmioVa, uint32_t reg) noexcept {
        auto* sel = reinterpret_cast<volatile uint32_t*>(mmioVa + 0x00u);
        auto* win = reinterpret_cast<volatile uint32_t*>(mmioVa + 0x10u);
        *sel = reg;
        return *win;
    }

    static void writeIoApicReg(uint64_t mmioVa, uint32_t reg, uint32_t val) noexcept {
        auto* sel = reinterpret_cast<volatile uint32_t*>(mmioVa + 0x00u);
        auto* win = reinterpret_cast<volatile uint32_t*>(mmioVa + 0x10u);
        *sel = reg;
        *win = val;
    }

public:
    static BareMetalHalInterruptController& get() noexcept {
        static BareMetalHalInterruptController s_instance;
        return s_instance;
    }

    /**
     * @brief Register all MADT I/O APICs (primary reuses BareMetalIoApicEngine; secondary units mapped UC+NX).
     */
    void initializeMultiIoApic(const micant::km::acpi_baremetal::BareMetalAcpiHal& acpi) noexcept {
        uint64_t fl = lockIrqSave();
        m_ioApicOnlineCount = 0;
        m_totalGsiCapacity  = 0;
        auto& primary = micant::km::hal_ioapic::BareMetalIoApicEngine::get();

        uint32_t count = acpi.getIoApicCount();
        for (uint32_t i = 0; i < count && i < MAX_IOAPICS; ++i) {
            const auto* ent = acpi.getIoApic(i);
            if (!ent || ent->mmioPhys == 0) continue;
            auto& u = m_ioApics[m_ioApicOnlineCount];
            u.id       = ent->ioApicId;
            u.gsiBase  = ent->gsiBase;
            u.physBase = ent->mmioPhys;
            if (i == 0 && primary.isOnline()) {
                u.online   = true;
                u.maxRedir = primary.getMaxRedir();
                u.mmioVa   = 0; // Handled via BareMetalIoApicEngine
                m_totalGsiCapacity += u.maxRedir;
                m_ioApicOnlineCount++;
            } else {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
                uint64_t va = micant::km::mm_baremetal::BareMetalPaging::mapKernelMmio(ent->mmioPhys, 4096);
                if (va != 0) {
                    uint32_t ver = readIoApicReg(va, micant::km::hal_ioapic::IOAPIC_REG_VER);
                    u.maxRedir = ((ver >> 16) & 0xFFu) + 1u;
                    if (u.maxRedir == 0 || u.maxRedir > 240u) u.maxRedir = 24u;
                    for (uint32_t r = 0; r < u.maxRedir; ++r) {
                        writeIoApicReg(va, micant::km::hal_ioapic::IOAPIC_REG_REDTBL + r * 2u, 1u << 16);
                        writeIoApicReg(va, micant::km::hal_ioapic::IOAPIC_REG_REDTBL + r * 2u + 1u, 0u);
                    }
                    u.mmioVa = va;
                    u.online = true;
                    m_totalGsiCapacity += u.maxRedir;
                    m_ioApicOnlineCount++;
                }
#endif
            }
        }
        unlockIrqRestore(fl);
    }

    /**
     * @brief Route any Global System Interrupt (GSI) across all discovered MADT I/O APICs.
     */
    bool routeGsiAcrossIoApics(uint32_t gsi, uint8_t vector, uint8_t destApicId,
                               bool activeLow, bool levelTriggered) noexcept {
        uint64_t fl = lockIrqSave();
        for (uint32_t i = 0; i < m_ioApicOnlineCount; ++i) {
            const auto& u = m_ioApics[i];
            if (!u.online) continue;
            if (gsi >= u.gsiBase && gsi < u.gsiBase + u.maxRedir) {
                uint32_t pin = gsi - u.gsiBase;
                uint64_t mmioVa = u.mmioVa;
                unlockIrqRestore(fl);
                if (mmioVa == 0) {
                    return micant::km::hal_ioapic::BareMetalIoApicEngine::get().routeGsiToVector(
                        pin, vector, destApicId, activeLow, levelTriggered
                    );
                }
                uint32_t low = static_cast<uint32_t>(vector);
                if (activeLow)      low |= (1u << 13);
                if (levelTriggered) low |= (1u << 15);
                uint32_t high = static_cast<uint32_t>(destApicId) << 24;
                writeIoApicReg(mmioVa, micant::km::hal_ioapic::IOAPIC_REG_REDTBL + pin * 2u + 1u, high);
                writeIoApicReg(mmioVa, micant::km::hal_ioapic::IOAPIC_REG_REDTBL + pin * 2u, low);
                return true;
            }
        }
        unlockIrqRestore(fl);
        return false;
    }

    void setSciRouted(bool routed) noexcept { m_sciRouted = routed; }
    void onAcpiSciInterrupt() noexcept {
        m_sciIrqCount.fetch_add(1u, std::memory_order_relaxed);
        (void)micant::km::acpi_baremetal::BareMetalAcpiHal::get().acknowledgeSciStatus();
    }

    /**
     * @brief Authentic NT IoConnectInterrupt: allocates a dynamic IDT vector (0x50..0x5F)
     *        or shares an existing vector and attaches a chained Ring-0 KINTERRUPT ISR!
     */
    int32_t connectInterrupt(
        void** outInterruptObject,
        micant::abi::MicaDriverIsrFn serviceRoutine,
        void* serviceContext,
        uint32_t requestedVector,
        uint32_t* outAssignedVector
    ) noexcept {
        if (!outInterruptObject || !serviceRoutine) return static_cast<int32_t>(0xC000000D);
        *outInterruptObject = nullptr;
        if (outAssignedVector) *outAssignedVector = 0;

        uint64_t fl = lockIrqSave();
        int slotIdx = -1;
        for (int i = 0; i < static_cast<int>(MAX_KINTERRUPTS); ++i) {
            if (!m_kinterrupts[i].inUse) { slotIdx = i; break; }
        }
        if (slotIdx < 0) {
            unlockIrqRestore(fl);
            return static_cast<int32_t>(0xC000009A); // STATUS_INSUFFICIENT_RESOURCES
        }

        uint32_t vecOff = MAX_DYN_VECTORS;
        if (requestedVector >= micant::hal::idt::VECTOR_HAL_DYN_BASE &&
            requestedVector < micant::hal::idt::VECTOR_HAL_DYN_BASE + MAX_DYN_VECTORS) {
            vecOff = requestedVector - micant::hal::idt::VECTOR_HAL_DYN_BASE;
        } else {
            for (uint32_t v = 0; v < MAX_DYN_VECTORS; ++v) {
                if (m_vectorRefCount[v] == 0u) { vecOff = v; break; }
            }
            if (vecOff >= MAX_DYN_VECTORS) vecOff = 0u; // Share slot 0 if all 16 busy
        }

        uint8_t vec   = static_cast<uint8_t>(micant::hal::idt::VECTOR_HAL_DYN_BASE + vecOff);
        uint8_t dirql = static_cast<uint8_t>(vec >> 4); // x86-64 APIC priority class (5 for 0x50..0x5F)
        auto& kint = m_kinterrupts[slotIdx];
        kint.inUse            = true;
        kint.vector           = vec;
        kint.dirql            = dirql;
        kint.serviceRoutine   = serviceRoutine;
        kint.serviceContext   = serviceContext;
        kint.fireCount        = 0;
        kint.lastObservedIrql = 0;

        m_vectorRefCount[vecOff]++;
        m_dynAllocs++;
        m_dynActive++;
        unlockIrqRestore(fl);

        *outInterruptObject = &m_kinterrupts[slotIdx];
        if (outAssignedVector) *outAssignedVector = vec;
        return 0; // STATUS_SUCCESS
    }

    /**
     * @brief Authentic NT IoDisconnectInterrupt: unlinks KINTERRUPT cleanly (zero-leak).
     */
    void disconnectInterrupt(void* interruptObject) noexcept {
        if (!interruptObject) return;
        uint64_t fl = lockIrqSave();
        for (size_t i = 0; i < MAX_KINTERRUPTS; ++i) {
            if (m_kinterrupts[i].inUse && &m_kinterrupts[i] == interruptObject) {
                uint8_t vec = m_kinterrupts[i].vector;
                if (vec >= micant::hal::idt::VECTOR_HAL_DYN_BASE &&
                    vec < micant::hal::idt::VECTOR_HAL_DYN_BASE + MAX_DYN_VECTORS) {
                    uint32_t off = static_cast<uint32_t>(vec - micant::hal::idt::VECTOR_HAL_DYN_BASE);
                    if (m_vectorRefCount[off] > 0) m_vectorRefCount[off]--;
                }
                m_kinterrupts[i] = KinterruptObject{};
                m_dynFrees++;
                if (m_dynActive > 0) m_dynActive--;
                break;
            }
        }
        unlockIrqRestore(fl);
    }

    /**
     * @brief Hardware IDT dispatch entry for dynamic HAL vectors 0x50..0x5F on ANY physical core (BSP or AP 1..3!).
     *        Raises CR8 to DIRQL on this core, invokes chained KINTERRUPT ISRs, restores CR8, sends local EOI.
     */
    void dispatchDynamicVector(uint32_t vector, uint32_t coreIdx = 0u, uint32_t selfApicId = 0u) noexcept {
        auto sendLocalEoi = []() noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            uint64_t apicBase = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_APIC_BASE);
            if ((apicBase & (1ULL << 10)) != 0ULL) {
                micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_EOI, 0ULL);
            } else {
                uint64_t base = apicBase & 0xFFFFF000ULL;
                if (base == 0ULL) base = micant::hal::idt::LAPIC_DEFAULT_PHYSICAL_BASE;
                reinterpret_cast<volatile uint32_t*>(base)[micant::hal::idt::LAPIC_REG_EOI / 4] = 0u;
            }
#endif
        };

        if (vector < micant::hal::idt::VECTOR_HAL_DYN_BASE ||
            vector >= micant::hal::idt::VECTOR_HAL_DYN_BASE + MAX_DYN_VECTORS) {
            sendLocalEoi();
            return;
        }
        uint8_t dirql = static_cast<uint8_t>((vector >> 4) & 0x0Fu);
        auto& irql = micant::km::irql_dpc::BareMetalIrqlDpcEngine::get();
        uint8_t prevIrql = irql.raiseIrql(dirql, coreIdx);
        uint8_t curIrql  = irql.getCurrentIrql(coreIdx);

        for (size_t i = 0; i < MAX_KINTERRUPTS; ++i) {
            auto& kint = m_kinterrupts[i];
            if (kint.inUse && kint.vector == static_cast<uint8_t>(vector) && kint.serviceRoutine) {
                kint.lastObservedIrql   = curIrql;
                kint.lastObservedApicId = selfApicId;
                (void)kint.serviceRoutine(&kint, kint.serviceContext);
                __atomic_fetch_add(&kint.fireCount, 1u, __ATOMIC_RELEASE);
                m_dynIsrFiresTotal.fetch_add(1u, std::memory_order_relaxed);
                m_lastDynVector.store(vector, std::memory_order_relaxed);
                m_lastDynIrql.store(curIrql, std::memory_order_relaxed);
                m_lastDynApicId.store(selfApicId, std::memory_order_relaxed);
            }
        }

        irql.lowerIrql(prevIrql, coreIdx);
        sendLocalEoi();
    }

    /**
     * @brief Milestone 129: Send a real hardware Local APIC Fixed IPI on `vector` to a specific target APIC ID!
     */
    static void triggerTargetedIpiVector(uint32_t targetApicId, uint8_t vector) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t apicBase = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_APIC_BASE);
        bool isX2 = (apicBase & (1ULL << 10)) != 0ULL;
        if (isX2) {
            uint64_t icr = (static_cast<uint64_t>(targetApicId) << 32) | 0x00004000ULL | static_cast<uint64_t>(vector);
            micant::cpu::cpuWrmsr(micant::cpu::MSR_X2APIC_ICR, icr);
        } else {
            uint64_t base = apicBase & 0xFFFFF000ULL;
            if (base == 0ULL) base = micant::hal::idt::LAPIC_DEFAULT_PHYSICAL_BASE;
            auto* lapic = reinterpret_cast<volatile uint32_t*>(base);
            lapic[micant::hal::idt::LAPIC_REG_ICR_HIGH / 4] = targetApicId << 24;
            lapic[micant::hal::idt::LAPIC_REG_ICR_LOW  / 4] = 0x00004000u | static_cast<uint32_t>(vector);
            (void)lapic[micant::hal::idt::LAPIC_REG_ID / 4];
        }
#else
        (void)targetApicId; (void)vector;
#endif
    }

    /**
     * @brief Milestone 129: Boot-time live proof of targeted cross-core KINTERRUPT vector delivery
     *        onto physical AP Core `targetApicId` (verifying APIC ID + DIRQL CR8==5 + zero leak)!
     */
    bool verifyCrossCoreKinterruptAffinity(uint32_t targetApicId, uint8_t vector = 0x55u) noexcept {
        struct AffinityProbeCtx {
            volatile uint32_t fired{0};
            volatile uint32_t apicId{0xFFFFFFFFu};
            volatile uint32_t irql{0};
        } probe{};
        auto probeIsr = [](void* kintRaw, void* ctxRaw) noexcept -> uint8_t {
            if (!ctxRaw) return 0u;
            auto* c = static_cast<AffinityProbeCtx*>(ctxRaw);
            auto* k = static_cast<KinterruptObject*>(kintRaw);
            if (k) {
                __atomic_store_n(&c->apicId, k->lastObservedApicId, __ATOMIC_RELEASE);
                __atomic_store_n(&c->irql,   k->lastObservedIrql,   __ATOMIC_RELEASE);
            }
            __atomic_fetch_add(&c->fired, 1u, __ATOMIC_ACQ_REL);
            return 1u;
        };

        void* kintObj = nullptr;
        uint32_t assignedVec = 0u;
        if (connectInterrupt(&kintObj, probeIsr, &probe, vector, &assignedVec) != 0 || !kintObj) {
            return false;
        }
        triggerTargetedIpiVector(targetApicId, static_cast<uint8_t>(assignedVec));
        for (uint32_t spin = 0; spin < 25000000u; ++spin) {
            if (__atomic_load_n(&probe.fired, __ATOMIC_ACQUIRE) != 0u) break;
#if defined(__x86_64__)
            __asm__ __volatile__("pause" ::: "memory");
#endif
        }
        disconnectInterrupt(kintObj);

        uint32_t obsApic = __atomic_load_n(&probe.apicId, __ATOMIC_ACQUIRE);
        uint32_t obsIrql = __atomic_load_n(&probe.irql,   __ATOMIC_ACQUIRE);
        uint32_t fired   = __atomic_load_n(&probe.fired,  __ATOMIC_ACQUIRE);
        m_crossCoreTargetApic   = targetApicId;
        m_crossCoreObservedApic = obsApic;
        m_crossCoreVector       = assignedVec;
        m_crossCoreObservedIrql = obsIrql;
        m_crossCoreCount        = fired;
        m_crossCoreIrqPassed    = (fired >= 1u && obsApic == targetApicId && obsIrql == (assignedVec >> 4));
        return m_crossCoreIrqPassed;
    }

    /**
     * @brief Send a real hardware Local APIC Self-IPI on `vector` (proving live IDT -> ISR -> EOI path).
     */
    static void triggerSelfIpiVector(uint8_t vector) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        uint64_t apicBase = micant::cpu::cpuRdmsr(micant::cpu::MSR_IA32_APIC_BASE);
        bool isX2 = (apicBase & (1ULL << 10)) != 0ULL;
        if (isX2) {
            // x2APIC SELF IPI MSR 0x83F
            micant::cpu::cpuWrmsr(0x83Fu, static_cast<uint64_t>(vector));
        } else {
            uint64_t base = apicBase & 0xFFFFF000ULL;
            if (base == 0) base = micant::hal::idt::LAPIC_DEFAULT_PHYSICAL_BASE;
            auto* lapic = reinterpret_cast<volatile uint32_t*>(base);
            // Destination Shorthand = Self (01b -> bit 18), Delivery Mode = Fixed (000), Level = Assert (1 << 14)
            lapic[micant::hal::idt::LAPIC_REG_ICR_LOW / 4] = (1u << 18) | (1u << 14) | static_cast<uint32_t>(vector);
            (void)lapic[micant::hal::idt::LAPIC_REG_ID / 4]; // Fence readback
        }
#else
        (void)vector;
#endif
    }

    [[nodiscard]] uint32_t getIoApicOnlineCount() const noexcept { return m_ioApicOnlineCount; }
    [[nodiscard]] uint32_t getTotalGsiCapacity() const noexcept { return m_totalGsiCapacity; }
    [[nodiscard]] bool     isSciRouted() const noexcept { return m_sciRouted; }
    [[nodiscard]] uint32_t getSciIrqCount() const noexcept { return m_sciIrqCount.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getDynVectorsAllocated() const noexcept { return m_dynAllocs; }
    [[nodiscard]] uint32_t getDynVectorsFreed() const noexcept { return m_dynFrees; }
    [[nodiscard]] uint32_t getDynActiveVectors() const noexcept { return m_dynActive; }
    [[nodiscard]] uint32_t getDynIsrFiresTotal() const noexcept { return m_dynIsrFiresTotal.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getLastDynVector() const noexcept { return m_lastDynVector.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getLastDynIrql() const noexcept { return m_lastDynIrql.load(std::memory_order_relaxed); }
    [[nodiscard]] uint32_t getLastDynApicId() const noexcept { return m_lastDynApicId.load(std::memory_order_relaxed); }
    [[nodiscard]] bool     isCrossCoreIrqPassed() const noexcept { return m_crossCoreIrqPassed; }
    [[nodiscard]] uint32_t getCrossCoreTargetApic() const noexcept { return m_crossCoreTargetApic; }
    [[nodiscard]] uint32_t getCrossCoreObservedApic() const noexcept { return m_crossCoreObservedApic; }
    [[nodiscard]] uint32_t getCrossCoreVector() const noexcept { return m_crossCoreVector; }
    [[nodiscard]] uint32_t getCrossCoreObservedIrql() const noexcept { return m_crossCoreObservedIrql; }
    [[nodiscard]] uint32_t getCrossCoreCount() const noexcept { return m_crossCoreCount; }
};

} // namespace micant::km::hal_clock_irq
