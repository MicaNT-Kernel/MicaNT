#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Milestone 100 CENTURY SEAL Executive — OleDlg,
// RtUtils, MgmtAPI & SRClient (114 Sovereign Known System32 DLLs, 129 API-Sets,
// LANDMARK 432-Export Unique WDK!)
// (include/micant/km/executive/oledlg_rt_mgmt_sr100_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU, IRQ-safe TicketSpinLock across all 4 SMP cores,
// 4-point exit/crash automatic reclamation across 0xE2/0xE4/0xE6 handle tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::oledlg_rt_mgmt_sr100_baremetal {

class BareMetalM100Engine {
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
    HandleSlot m_rt[MAX_SLOTS]{};
    HandleSlot m_mgmt[MAX_SLOTS]{};
    HandleSlot m_sr[MAX_SLOTS]{};

    uint32_t m_nextId{1u};
    uint32_t m_oleDlgOps{0u};
    uint32_t m_rtUtilsOps{0u};
    uint32_t m_mgmtApiOps{0u};
    uint32_t m_srClientOps{0u};
    uint32_t m_totalRestorePoints{0u};
    uint32_t m_reclaimedRt{0u};
    uint32_t m_reclaimedMgmt{0u};
    uint32_t m_reclaimedSr{0u};
    uint32_t m_apOpsTotal{0u};
    uint32_t m_srEnabled{1u};
    uint64_t m_lastSeqNumber{100ULL};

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
    static BareMetalM100Engine& get() noexcept {
        static BareMetalM100Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) { m_rt[i] = HandleSlot{}; m_mgmt[i] = HandleSlot{}; m_sr[i] = HandleSlot{}; }
        m_nextId = 1u; m_oleDlgOps = 0u; m_rtUtilsOps = 0u; m_mgmtApiOps = 0u; m_srClientOps = 0u;
        m_totalRestorePoints = 0u; m_reclaimedRt = 0u; m_reclaimedMgmt = 0u; m_reclaimedSr = 0u;
        m_apOpsTotal = 0u; m_srEnabled = 1u; m_lastSeqNumber = 100ULL;
    }

    void oleDlgNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_oleDlgOps;
    }

    uint64_t rtOpen(uint32_t pid, bool isAp, uint32_t flags, const char* name) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_rt, micant::abi::MICA_RTUTILS_HANDLE_TAG, pid, flags, name);
        if (h) ++m_rtUtilsOps;
        return h;
    }

    bool rtClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_rt, micant::abi::MICA_RTUTILS_HANDLE_TAG, pid, h);
        if (ok) ++m_rtUtilsOps;
        return ok;
    }

    void rtNoteEvent(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_rtUtilsOps;
    }

    uint64_t mgmtOpen(uint32_t pid, bool isAp, uint32_t timeoutMs, const char* agent) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_mgmt, micant::abi::MICA_MGMTAPI_HANDLE_TAG, pid, timeoutMs, agent);
        if (h) ++m_mgmtApiOps;
        return h;
    }

    bool mgmtClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_mgmt, micant::abi::MICA_MGMTAPI_HANDLE_TAG, pid, h);
        if (ok) ++m_mgmtApiOps;
        return ok;
    }

    void mgmtNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_mgmtApiOps;
    }

    uint64_t srSetRestorePoint(bool isAp, uint32_t eventType) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_srClientOps;
        if (eventType == 100u || eventType == 102u) {
            ++m_lastSeqNumber;
            ++m_totalRestorePoints;
        }
        return m_lastSeqNumber;
    }

    uint32_t srRemoveRestorePoint(bool isAp, uint32_t rpNum) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_srClientOps;
        if (rpNum == 0u || static_cast<uint64_t>(rpNum) > m_lastSeqNumber) return 87u; // ERROR_INVALID_PARAMETER
        return 0u; // ERROR_SUCCESS
    }

    void srSetEnabled(bool isAp, uint32_t enabled) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_srClientOps;
        m_srEnabled = (enabled != 0u) ? 1u : 0u;
    }

    uint64_t srOpenSnapshot(uint32_t pid, bool isAp, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_sr, micant::abi::MICA_SRCLIENT_HANDLE_TAG, pid, flags, lbl);
        if (h) ++m_srClientOps;
        return h;
    }

    bool srCloseSnapshot(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_sr, micant::abi::MICA_SRCLIENT_HANDLE_TAG, pid, h);
        if (ok) ++m_srClientOps;
        return ok;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_rt[i].inUse   && m_rt[i].ownerPid   == pid) { m_rt[i]   = HandleSlot{}; ++m_reclaimedRt; }
            if (m_mgmt[i].inUse && m_mgmt[i].ownerPid == pid) { m_mgmt[i] = HandleSlot{}; ++m_reclaimedMgmt; }
            if (m_sr[i].inUse   && m_sr[i].ownerPid   == pid) { m_sr[i]   = HandleSlot{}; ++m_reclaimedSr; }
        }
    }

    void fillTelemetry(micant::abi::MicaM100Telemetry& tel, uint32_t wdkCpNlsCalls) noexcept {
        IrqSpinLockGuard guard(m_lock);
        tel = micant::abi::MicaM100Telemetry{};
        tel.magic          = micant::abi::MICA_M100_MAGIC;
        tel.knownDllCount  = 114u;
        tel.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.wdkExportCount = 432u;
        uint32_t aR = 0u, aM = 0u, aS = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_rt[i].inUse)   ++aR;
            if (m_mgmt[i].inUse) ++aM;
            if (m_sr[i].inUse)   ++aS;
        }
        tel.oleDlgOps          = m_oleDlgOps;
        tel.rtUtilsOps         = m_rtUtilsOps;
        tel.mgmtApiOps         = m_mgmtApiOps;
        tel.srClientOps        = m_srClientOps;
        tel.rtHandlesActive    = aR;
        tel.mgmtHandlesActive  = aM;
        tel.srHandlesActive    = aS;
        tel.totalRestorePoints = m_totalRestorePoints;
        tel.reclaimedRt        = m_reclaimedRt;
        tel.reclaimedMgmt      = m_reclaimedMgmt;
        tel.reclaimedSr        = m_reclaimedSr;
        tel.apOpsTotal         = m_apOpsTotal;
        tel.wdkCpNlsCalls      = wdkCpNlsCalls;
        tel.srEnabled          = m_srEnabled;
        tel.lastSeqNumber      = m_lastSeqNumber;
    }
};

} // namespace micant::km::oledlg_rt_mgmt_sr100_baremetal
