#pragma once
// ============================================================================
// MicaNT: Milestone 112 Ring-0 KsUser + DbgEng (#160!) + AviFil32 + RpcNs4
// (include/micant/km/executive/ks_dbg_avi_rns112_baremetal.hpp)
//
// LANDMARK 162 Known System32 DLLs (160+!) & LANDMARK 528 WDK!
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF16 KsUser, 0xFF17 DbgEng, 0xFF18 RpcNs4), and 4-point exit/crash reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::ks_dbg_avi_rns112_baremetal {

class BareMetalM112Engine {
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

    static BareMetalM112Engine& get() noexcept {
        static BareMetalM112Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_ks,  0, sizeof(m_ks));
            std::memset(m_dbg, 0, sizeof(m_dbg));
            std::memset(m_rns, 0, sizeof(m_rns));
            m_nextId = 1u;
            m_ksOps = 0u;
            m_dbgOps = 0u;
            m_aviOps = 0u;
            m_rnsOps = 0u;
            m_ksActive = 0u;
            m_dbgActive = 0u;
            m_rnsActive = 0u;
            m_recKs = 0u;
            m_recDbg = 0u;
            m_recRns = 0u;
            m_apOps = 0u;
            m_ksOpened = 0u;
            m_dbgOpened = 0u;
            m_rnsOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t ksOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_ks, micant::abi::MICA_KSUSER_HANDLE_TAG, pid, kind, flags, lbl, m_ksActive);
        if (h != 0ULL) ++m_ksOpened;
        ++m_ksOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool ksClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_ks, pid, h, m_ksActive);
        ++m_ksOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    uint64_t dbgOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_dbg, micant::abi::MICA_DBGENG_HANDLE_TAG, pid, kind, flags, lbl, m_dbgActive);
        if (h != 0ULL) ++m_dbgOpened;
        ++m_dbgOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool dbgClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_dbg, pid, h, m_dbgActive);
        ++m_dbgOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void dbgNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_dbgOps;
        if (isAp) ++m_apOps;
    }

    void aviNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_aviOps;
        if (isAp) ++m_apOps;
    }

    uint64_t rnsOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_rns, micant::abi::MICA_RPCNS_HANDLE_TAG, pid, kind, flags, lbl, m_rnsActive);
        if (h != 0ULL) ++m_rnsOpened;
        ++m_rnsOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool rnsClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_rns, pid, h, m_rnsActive);
        ++m_rnsOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void rnsNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_rnsOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_ks,  pid, m_ksActive,  m_recKs);
        reclaimTableLocked(m_dbg, pid, m_dbgActive, m_recDbg);
        reclaimTableLocked(m_rns, pid, m_rnsActive, m_recRns);
    }

    void fillTelemetry(micant::abi::MicaM112Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic            = micant::abi::MICA_M112_MAGIC;
        out.knownDllCount    = 162u;
        out.apiSetCount      = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount   = 528u;
        out.ksOps            = m_ksOps;
        out.dbgengOps        = m_dbgOps;
        out.aviOps           = m_aviOps;
        out.rpcnsOps         = m_rnsOps;
        out.ksHandlesActive  = m_ksActive;
        out.dbgHandlesActive = m_dbgActive;
        out.rnsHandlesActive = m_rnsActive;
        out.reclaimedKs      = m_recKs;
        out.reclaimedDbg     = m_recDbg;
        out.reclaimedRns     = m_recRns;
        out.apOpsTotal       = m_apOps;
        out.wdk528Calls      = wdkCalls;
        out.ksOpened         = m_ksOpened;
        out.dbgOpened        = m_dbgOpened;
        out.rnsOpened        = m_rnsOpened;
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
    HandleSlot m_ks[MAX_SLOTS]{};
    HandleSlot m_dbg[MAX_SLOTS]{};
    HandleSlot m_rns[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_ksOps{0u};
    uint32_t   m_dbgOps{0u};
    uint32_t   m_aviOps{0u};
    uint32_t   m_rnsOps{0u};
    uint32_t   m_ksActive{0u};
    uint32_t   m_dbgActive{0u};
    uint32_t   m_rnsActive{0u};
    uint32_t   m_recKs{0u};
    uint32_t   m_recDbg{0u};
    uint32_t   m_recRns{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_ksOpened{0u};
    uint32_t   m_dbgOpened{0u};
    uint32_t   m_rnsOpened{0u};
};

} // namespace micant::km::ks_dbg_avi_rns112_baremetal
