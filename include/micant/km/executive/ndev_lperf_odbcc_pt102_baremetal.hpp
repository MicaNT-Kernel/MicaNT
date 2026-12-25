#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Milestone 102 Executive — NewDev, LoadPerf (#120!),
// OdbcCP32 & PrntVpt (LANDMARK 122 Known DLLs, 137 API-Sets, 448 WDK!)
// (include/micant/km/executive/ndev_lperf_odbcc_pt102_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU, IRQ-safe TicketSpinLock across all 4 SMP cores,
// 4-point exit/crash automatic reclamation across 0xEE/0xF0/0xF2 handle tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::ndev_lperf_odbcc_pt102_baremetal {

class BareMetalM102Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;

    struct HandleSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t flags;
        char     label[48];
    };

private:
    struct IrqSpinLockGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqSpinLockGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqSpinLockGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    HandleSlot m_ndev[MAX_SLOTS]{};
    HandleSlot m_lperf[MAX_SLOTS]{};
    HandleSlot m_pt[MAX_SLOTS]{};

    uint32_t m_nextId{1u};
    uint32_t m_newDevOps{0u};
    uint32_t m_loadPerfOps{0u};
    uint32_t m_odbcCpOps{0u};
    uint32_t m_prntVptOps{0u};
    uint32_t m_totalDriversUpdated{0u};
    uint32_t m_reclaimedNewDev{0u};
    uint32_t m_reclaimedLoadPerf{0u};
    uint32_t m_reclaimedPrntVpt{0u};
    uint32_t m_apOpsTotal{0u};

    static void copyStrBounded(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0;
        if (src) { while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; ++i; } }
        dst[i] = '\0';
    }

    uint64_t allocSlot(HandleSlot* arr, uint64_t tag, uint32_t pid, uint32_t flags, const char* lbl) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!arr[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                arr[i] = HandleSlot{};
                arr[i].inUse    = true;
                arr[i].ownerPid = pid;
                arr[i].handleId = id;
                arr[i].flags    = flags;
                copyStrBounded(arr[i].label, sizeof(arr[i].label), lbl ? lbl : "");
                return tag | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool freeSlot(HandleSlot* arr, uint64_t tag, uint32_t pid, uint64_t h) noexcept {
        if ((h & 0xFF000000ULL) != tag) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (arr[i].inUse && arr[i].handleId == id && arr[i].ownerPid == pid) {
                arr[i] = HandleSlot{};
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM102Engine& get() noexcept {
        static BareMetalM102Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) { m_ndev[i] = HandleSlot{}; m_lperf[i] = HandleSlot{}; m_pt[i] = HandleSlot{}; }
        m_nextId = 1u; m_newDevOps = 0u; m_loadPerfOps = 0u; m_odbcCpOps = 0u; m_prntVptOps = 0u;
        m_totalDriversUpdated = 0u; m_reclaimedNewDev = 0u; m_reclaimedLoadPerf = 0u;
        m_reclaimedPrntVpt = 0u; m_apOpsTotal = 0u;
    }

    uint64_t newDevOpen(uint32_t pid, bool isAp, uint32_t flags, const char* hwid) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_ndev, micant::abi::MICA_NEWDEV_HANDLE_TAG, pid, flags, hwid);
        if (h) ++m_newDevOps;
        return h;
    }

    bool newDevClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_ndev, micant::abi::MICA_NEWDEV_HANDLE_TAG, pid, h);
        if (ok) ++m_newDevOps;
        return ok;
    }

    void newDevNoteUpdate(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_newDevOps;
        ++m_totalDriversUpdated;
    }

    uint64_t loadPerfAcquire(uint32_t pid, bool isAp, uint32_t flags) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_lperf, micant::abi::MICA_LOADPERF_HANDLE_TAG, pid, flags, "PerfMtx");
        if (h) ++m_loadPerfOps;
        return h;
    }

    bool loadPerfRelease(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_lperf, micant::abi::MICA_LOADPERF_HANDLE_TAG, pid, h);
        if (ok) ++m_loadPerfOps;
        return ok;
    }

    void loadPerfNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_loadPerfOps;
    }

    void odbcCpNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_odbcCpOps;
    }

    uint64_t ptOpen(uint32_t pid, bool isAp, uint32_t ver, const char* printer) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_pt, micant::abi::MICA_PRNTVPT_HANDLE_TAG, pid, ver, printer);
        if (h) ++m_prntVptOps;
        return h;
    }

    bool ptClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_pt, micant::abi::MICA_PRNTVPT_HANDLE_TAG, pid, h);
        if (ok) ++m_prntVptOps;
        return ok;
    }

    void ptNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_prntVptOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_ndev[i].inUse  && m_ndev[i].ownerPid  == pid) { m_ndev[i]  = HandleSlot{}; ++m_reclaimedNewDev; }
            if (m_lperf[i].inUse && m_lperf[i].ownerPid == pid) { m_lperf[i] = HandleSlot{}; ++m_reclaimedLoadPerf; }
            if (m_pt[i].inUse    && m_pt[i].ownerPid    == pid) { m_pt[i]    = HandleSlot{}; ++m_reclaimedPrntVpt; }
        }
    }

    void fillTelemetry(micant::abi::MicaM102Telemetry& tel, uint32_t wdkVerOemCalls) noexcept {
        IrqSpinLockGuard guard(m_lock);
        tel = micant::abi::MicaM102Telemetry{};
        tel.magic          = micant::abi::MICA_M102_MAGIC;
        tel.knownDllCount  = 122u;
        tel.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.wdkExportCount = 448u;
        uint32_t aN = 0u, aL = 0u, aP = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_ndev[i].inUse)  ++aN;
            if (m_lperf[i].inUse) ++aL;
            if (m_pt[i].inUse)    ++aP;
        }
        tel.newDevOps             = m_newDevOps;
        tel.loadPerfOps           = m_loadPerfOps;
        tel.odbcCpOps             = m_odbcCpOps;
        tel.prntVptOps            = m_prntVptOps;
        tel.newDevHandlesActive   = aN;
        tel.loadPerfHandlesActive = aL;
        tel.prntVptHandlesActive  = aP;
        tel.totalDriversUpdated   = m_totalDriversUpdated;
        tel.reclaimedNewDev       = m_reclaimedNewDev;
        tel.reclaimedLoadPerf     = m_reclaimedLoadPerf;
        tel.reclaimedPrntVpt      = m_reclaimedPrntVpt;
        tel.apOpsTotal            = m_apOpsTotal;
        tel.wdkVerOemCalls        = wdkVerOemCalls;
    }
};

} // namespace micant::km::ndev_lperf_odbcc_pt102_baremetal
