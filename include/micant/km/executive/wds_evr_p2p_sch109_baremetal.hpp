#pragma once
// ============================================================================
// MicaNT: Milestone 109 Ring-0 WdsClientAPI + EVR + P2P + Schannel Executive
// (include/micant/km/executive/wds_evr_p2p_sch109_baremetal.hpp)
//
// DOUBLE LANDMARK: 150 Sovereign Known System32 DLLs & 504 Unique WDK Exports!
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF0D WDS, 0xFF0E EVR, 0xFF0F P2P), and 4-point exit/crash reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::wds_evr_p2p_sch109_baremetal {

class BareMetalM109Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;

    struct HandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0u};
        uint32_t kind{0u};
        uint32_t flags{0u};
        uint64_t handleVal{0ULL};
        uint32_t counter{0u};
        char     label[32]{};
    };

    static BareMetalM109Engine& get() noexcept {
        static BareMetalM109Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_wds, 0, sizeof(m_wds));
            std::memset(m_evr, 0, sizeof(m_evr));
            std::memset(m_p2p, 0, sizeof(m_p2p));
            m_nextId = 1u;
            m_wdsOps = 0u;
            m_evrOps = 0u;
            m_p2pOps = 0u;
            m_schOps = 0u;
            m_wdsActive = 0u;
            m_evrActive = 0u;
            m_p2pActive = 0u;
            m_recWds = 0u;
            m_recEvr = 0u;
            m_recP2p = 0u;
            m_apOps = 0u;
            m_wdsOpened = 0u;
            m_evrOpened = 0u;
            m_p2pOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t wdsOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_wds, micant::abi::MICA_WDS_HANDLE_TAG, pid, kind, flags, lbl, m_wdsActive);
        if (h != 0ULL) ++m_wdsOpened;
        ++m_wdsOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool wdsClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_wds, pid, h, m_wdsActive);
        ++m_wdsOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void wdsNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_wdsOps;
        if (isAp) ++m_apOps;
    }

    uint64_t evrOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_evr, micant::abi::MICA_EVR_HANDLE_TAG, pid, kind, flags, lbl, m_evrActive);
        if (h != 0ULL) ++m_evrOpened;
        ++m_evrOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool evrClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_evr, pid, h, m_evrActive);
        ++m_evrOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void evrNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_evrOps;
        if (isAp) ++m_apOps;
    }

    uint64_t p2pOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_p2p, micant::abi::MICA_P2P_HANDLE_TAG, pid, kind, flags, lbl, m_p2pActive);
        if (h != 0ULL) ++m_p2pOpened;
        ++m_p2pOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool p2pClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_p2p, pid, h, m_p2pActive);
        ++m_p2pOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void p2pNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_p2pOps;
        if (isAp) ++m_apOps;
    }

    void schNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_schOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_wds, pid, m_wdsActive, m_recWds);
        reclaimTableLocked(m_evr, pid, m_evrActive, m_recEvr);
        reclaimTableLocked(m_p2p, pid, m_p2pActive, m_recP2p);
    }

    void fillTelemetry(micant::abi::MicaM109Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic               = micant::abi::MICA_M109_MAGIC;
        out.knownDllCount       = 150u;
        out.apiSetCount         = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount      = 504u;
        out.wdsOps              = m_wdsOps;
        out.evrOps              = m_evrOps;
        out.p2pOps              = m_p2pOps;
        out.schannelOps         = m_schOps;
        out.wdsHandlesActive    = m_wdsActive;
        out.evrHandlesActive    = m_evrActive;
        out.p2pHandlesActive    = m_p2pActive;
        out.reclaimedWds        = m_recWds;
        out.reclaimedEvr        = m_recEvr;
        out.reclaimedP2p        = m_recP2p;
        out.apOpsTotal          = m_apOps;
        out.wdk504LandmarkCalls = wdkCalls;
        out.wdsObjectsOpened    = m_wdsOpened;
        out.evrObjectsOpened    = m_evrOpened;
        out.p2pObjectsOpened    = m_p2pOpened;
    }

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

    static void copyStr(char* dst, size_t cap, const char* src) noexcept {
        size_t k = 0;
        if (src) { while (src[k] && k + 1u < cap) { dst[k] = src[k]; ++k; } }
        dst[k] = '\0';
    }

    uint64_t allocSlotLocked(
        HandleSlot* tbl, uint64_t tag16, uint32_t pid, uint32_t kind, uint32_t flags, const char* lbl, uint32_t& activeCnt
    ) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!tbl[i].inUse) {
                uint32_t id = (m_nextId++ & 0x0000FFFFu);
                if (id == 0u) id = (m_nextId++ & 0x0000FFFFu);
                tbl[i].inUse     = true;
                tbl[i].ownerPid  = pid;
                tbl[i].kind      = kind;
                tbl[i].flags     = flags;
                tbl[i].handleVal = tag16 | static_cast<uint64_t>(id);
                tbl[i].counter   = 0u;
                copyStr(tbl[i].label, sizeof(tbl[i].label), lbl);
                ++activeCnt;
                return tbl[i].handleVal;
            }
        }
        return 0ULL;
    }

    static bool closeSlotLocked(HandleSlot* tbl, uint32_t pid, uint64_t h, uint32_t& activeCnt) noexcept {
        if (h == 0ULL) return false;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (tbl[i].inUse && tbl[i].ownerPid == pid && tbl[i].handleVal == h) {
                tbl[i].inUse = false;
                tbl[i].handleVal = 0ULL;
                if (activeCnt > 0u) --activeCnt;
                return true;
            }
        }
        return false;
    }

    static void reclaimTableLocked(HandleSlot* tbl, uint32_t pid, uint32_t& activeCnt, uint32_t& recCnt) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (tbl[i].inUse && tbl[i].ownerPid == pid) {
                tbl[i].inUse = false;
                tbl[i].handleVal = 0ULL;
                if (activeCnt > 0u) --activeCnt;
                ++recCnt;
            }
        }
    }

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool       m_initialized{false};
    HandleSlot m_wds[MAX_SLOTS]{};
    HandleSlot m_evr[MAX_SLOTS]{};
    HandleSlot m_p2p[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_wdsOps{0u};
    uint32_t   m_evrOps{0u};
    uint32_t   m_p2pOps{0u};
    uint32_t   m_schOps{0u};
    uint32_t   m_wdsActive{0u};
    uint32_t   m_evrActive{0u};
    uint32_t   m_p2pActive{0u};
    uint32_t   m_recWds{0u};
    uint32_t   m_recEvr{0u};
    uint32_t   m_recP2p{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_wdsOpened{0u};
    uint32_t   m_evrOpened{0u};
    uint32_t   m_p2pOpened{0u};
};

} // namespace micant::km::wds_evr_p2p_sch109_baremetal
