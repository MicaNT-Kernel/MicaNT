#pragma once
// ============================================================================
// MicaNT: Milestone 108 Ring-0 WebServices + CompStUI + WSock32 + MFReadWrite
// (include/micant/km/executive/ws_cps_wsk_mfrw108_baremetal.hpp)
//
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF0A WSAPI, 0xFF0B WSOCK32, 0xFF0C MFReadWrite), and 4-point exit/crash
// auto-reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::ws_cps_wsk_mfrw108_baremetal {

class BareMetalM108Engine {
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

    static BareMetalM108Engine& get() noexcept {
        static BareMetalM108Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_ws,   0, sizeof(m_ws));
            std::memset(m_wsk,  0, sizeof(m_wsk));
            std::memset(m_mfrw, 0, sizeof(m_mfrw));
            m_nextId = 1u;
            m_wsOps = 0u;
            m_cpsOps = 0u;
            m_wskOps = 0u;
            m_mfrwOps = 0u;
            m_wsActive = 0u;
            m_wskActive = 0u;
            m_mfrwActive = 0u;
            m_recWs = 0u;
            m_recWsk = 0u;
            m_recMfrw = 0u;
            m_apOps = 0u;
            m_wsOpened = 0u;
            m_wskOpened = 0u;
            m_mfrwOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t wsOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_ws, micant::abi::MICA_WSAPI_HANDLE_TAG, pid, kind, flags, lbl, m_wsActive);
        if (h != 0ULL) ++m_wsOpened;
        ++m_wsOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool wsClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_ws, pid, h, m_wsActive);
        ++m_wsOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void wsNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_wsOps;
        if (isAp) ++m_apOps;
    }

    void cpsNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_cpsOps;
        if (isAp) ++m_apOps;
    }

    uint64_t wskOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_wsk, micant::abi::MICA_WSOCK_HANDLE_TAG, pid, kind, flags, lbl, m_wskActive);
        if (h != 0ULL) ++m_wskOpened;
        ++m_wskOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool wskClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_wsk, pid, h, m_wskActive);
        ++m_wskOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void wskNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_wskOps;
        if (isAp) ++m_apOps;
    }

    uint64_t mfrwOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_mfrw, micant::abi::MICA_MFRW_HANDLE_TAG, pid, kind, flags, lbl, m_mfrwActive);
        if (h != 0ULL) ++m_mfrwOpened;
        ++m_mfrwOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool mfrwClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_mfrw, pid, h, m_mfrwActive);
        ++m_mfrwOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void mfrwNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_mfrwOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_ws,   pid, m_wsActive,   m_recWs);
        reclaimTableLocked(m_wsk,  pid, m_wskActive,  m_recWsk);
        reclaimTableLocked(m_mfrw, pid, m_mfrwActive, m_recMfrw);
    }

    void fillTelemetry(micant::abi::MicaM108Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic              = micant::abi::MICA_M108_MAGIC;
        out.knownDllCount      = 146u;
        out.apiSetCount        = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount     = 496u;
        out.webservicesOps     = m_wsOps;
        out.compstuiOps        = m_cpsOps;
        out.wsock32Ops         = m_wskOps;
        out.mfreadwriteOps     = m_mfrwOps;
        out.wsHandlesActive    = m_wsActive;
        out.wskHandlesActive   = m_wskActive;
        out.mfrwHandlesActive  = m_mfrwActive;
        out.reclaimedWs        = m_recWs;
        out.reclaimedWsk       = m_recWsk;
        out.reclaimedMfrw      = m_recMfrw;
        out.apOpsTotal         = m_apOps;
        out.wdkSListAlignCalls = wdkCalls;
        out.wsObjectsOpened    = m_wsOpened;
        out.wskSocketsOpened   = m_wskOpened;
        out.mfrwObjectsOpened  = m_mfrwOpened;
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
    HandleSlot m_ws[MAX_SLOTS]{};
    HandleSlot m_wsk[MAX_SLOTS]{};
    HandleSlot m_mfrw[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_wsOps{0u};
    uint32_t   m_cpsOps{0u};
    uint32_t   m_wskOps{0u};
    uint32_t   m_mfrwOps{0u};
    uint32_t   m_wsActive{0u};
    uint32_t   m_wskActive{0u};
    uint32_t   m_mfrwActive{0u};
    uint32_t   m_recWs{0u};
    uint32_t   m_recWsk{0u};
    uint32_t   m_recMfrw{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_wsOpened{0u};
    uint32_t   m_wskOpened{0u};
    uint32_t   m_mfrwOpened{0u};
};

} // namespace micant::km::ws_cps_wsk_mfrw108_baremetal
