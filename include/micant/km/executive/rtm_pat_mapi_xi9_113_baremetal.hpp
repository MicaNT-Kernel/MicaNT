#pragma once
// ============================================================================
// MicaNT: Milestone 113 Ring-0 RTM + MsPatchA + MAPI32 + XInput9_1_0 Executive
// (include/micant/km/executive/rtm_pat_mapi_xi9_113_baremetal.hpp)
//
// 166 Known System32 DLLs & LANDMARK 536 WDK!
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF19 RTM, 0xFF1A MAPI, 0xFF1B RTMEnum), and 4-point exit/crash reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::rtm_pat_mapi_xi9_113_baremetal {

class BareMetalM113Engine {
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

    static BareMetalM113Engine& get() noexcept {
        static BareMetalM113Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_rtm,  0, sizeof(m_rtm));
            std::memset(m_mapi, 0, sizeof(m_mapi));
            std::memset(m_rtme, 0, sizeof(m_rtme));
            m_nextId = 1u;
            m_rtmOps = 0u;
            m_patchOps = 0u;
            m_mapiOps = 0u;
            m_xi9Ops = 0u;
            m_rtmActive = 0u;
            m_mapiActive = 0u;
            m_rtmeActive = 0u;
            m_recRtm = 0u;
            m_recMapi = 0u;
            m_recRtme = 0u;
            m_apOps = 0u;
            m_rtmOpened = 0u;
            m_mapiOpened = 0u;
            m_rtmeOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t rtmOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_rtm, micant::abi::MICA_RTM_HANDLE_TAG, pid, kind, flags, lbl, m_rtmActive);
        if (h != 0ULL) ++m_rtmOpened;
        ++m_rtmOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool rtmClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_rtm, pid, h, m_rtmActive);
        ++m_rtmOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    uint64_t rtmeOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_rtme, micant::abi::MICA_RTMENUM_HANDLE_TAG, pid, kind, flags, lbl, m_rtmeActive);
        if (h != 0ULL) ++m_rtmeOpened;
        ++m_rtmOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool rtmeClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_rtme, pid, h, m_rtmeActive);
        ++m_rtmOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void rtmNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_rtmOps;
        if (isAp) ++m_apOps;
    }

    void patchNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_patchOps;
        if (isAp) ++m_apOps;
    }

    uint64_t mapiOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_mapi, micant::abi::MICA_MAPI_HANDLE_TAG, pid, kind, flags, lbl, m_mapiActive);
        if (h != 0ULL) ++m_mapiOpened;
        ++m_mapiOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool mapiClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_mapi, pid, h, m_mapiActive);
        ++m_mapiOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void mapiNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_mapiOps;
        if (isAp) ++m_apOps;
    }

    void xi9Note(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_xi9Ops;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_rtm,  pid, m_rtmActive,  m_recRtm);
        reclaimTableLocked(m_mapi, pid, m_mapiActive, m_recMapi);
        reclaimTableLocked(m_rtme, pid, m_rtmeActive, m_recRtme);
    }

    void fillTelemetry(micant::abi::MicaM113Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic             = micant::abi::MICA_M113_MAGIC;
        out.knownDllCount     = 166u;
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 536u;
        out.rtmOps            = m_rtmOps;
        out.patchOps          = m_patchOps;
        out.mapiOps           = m_mapiOps;
        out.xi9Ops            = m_xi9Ops;
        out.rtmHandlesActive  = m_rtmActive;
        out.mapiHandlesActive = m_mapiActive;
        out.rtmeHandlesActive = m_rtmeActive;
        out.reclaimedRtm      = m_recRtm;
        out.reclaimedMapi     = m_recMapi;
        out.reclaimedRtme     = m_recRtme;
        out.apOpsTotal        = m_apOps;
        out.wdk536Calls       = wdkCalls;
        out.rtmOpened         = m_rtmOpened;
        out.mapiOpened        = m_mapiOpened;
        out.rtmeOpened        = m_rtmeOpened;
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
    HandleSlot m_rtm[MAX_SLOTS]{};
    HandleSlot m_mapi[MAX_SLOTS]{};
    HandleSlot m_rtme[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_rtmOps{0u};
    uint32_t   m_patchOps{0u};
    uint32_t   m_mapiOps{0u};
    uint32_t   m_xi9Ops{0u};
    uint32_t   m_rtmActive{0u};
    uint32_t   m_mapiActive{0u};
    uint32_t   m_rtmeActive{0u};
    uint32_t   m_recRtm{0u};
    uint32_t   m_recMapi{0u};
    uint32_t   m_recRtme{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_rtmOpened{0u};
    uint32_t   m_mapiOpened{0u};
    uint32_t   m_rtmeOpened{0u};
};

} // namespace micant::km::rtm_pat_mapi_xi9_113_baremetal
