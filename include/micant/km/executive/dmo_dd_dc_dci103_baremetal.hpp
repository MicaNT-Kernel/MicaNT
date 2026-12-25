#pragma once
// ============================================================================
// MicaNT: Milestone 103 Ring-0 DirectX Media Objects + DirectDraw +
// DirectComposition + DCIMAN32 Executive Engine
// (include/micant/km/executive/dmo_dd_dc_dci103_baremetal.hpp)
//
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, 3 disjoint per-PID handle tables
// (0xF4 DDraw, 0xF6 DComp, 0xF8 DCI), 4-point exit/crash auto-reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::dmo_dd_dc_dci103_baremetal {

class BareMetalM103Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;

    struct HandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0u};
        uint32_t kind{0u};
        uint32_t flags{0u};
        uint64_t handleVal{0ULL};
        uint64_t commits{0ULL};
        char     label[32]{};
    };

    static BareMetalM103Engine& get() noexcept {
        static BareMetalM103Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_ddraw, 0, sizeof(m_ddraw));
            std::memset(m_dcomp, 0, sizeof(m_dcomp));
            std::memset(m_dci,   0, sizeof(m_dci));
            m_nextId = 1u;
            m_dmoOps = 0u;
            m_ddrawOps = 0u;
            m_dcompOps = 0u;
            m_dciOps = 0u;
            m_ddrawActive = 0u;
            m_dcompActive = 0u;
            m_dciActive = 0u;
            m_recDDraw = 0u;
            m_recDComp = 0u;
            m_recDci = 0u;
            m_apOps = 0u;
            m_dcompCommits = 0u;
            m_initialized = true;
        }
    }

    void dmoNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_dmoOps;
        if (isAp) ++m_apOps;
    }

    uint64_t ddrawOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_ddraw, micant::abi::MICA_DDRAW_HANDLE_TAG, pid, kind, flags, lbl, m_ddrawActive);
        ++m_ddrawOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool ddrawClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_ddraw, pid, h, m_ddrawActive);
        ++m_ddrawOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void ddrawNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_ddrawOps;
        if (isAp) ++m_apOps;
    }

    uint64_t dcompOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_dcomp, micant::abi::MICA_DCOMP_HANDLE_TAG, pid, kind, flags, lbl, m_dcompActive);
        ++m_dcompOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool dcompClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_dcomp, pid, h, m_dcompActive);
        ++m_dcompOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    uint64_t dcompCommit(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t res = 0ULL;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_dcomp[i].inUse && m_dcomp[i].ownerPid == pid && m_dcomp[i].handleVal == h) {
                ++m_dcomp[i].commits;
                res = m_dcomp[i].commits;
                break;
            }
        }
        ++m_dcompCommits;
        ++m_dcompOps;
        if (isAp) ++m_apOps;
        return res;
    }

    uint64_t dciOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_dci, micant::abi::MICA_DCI_HANDLE_TAG, pid, kind, flags, lbl, m_dciActive);
        ++m_dciOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool dciClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_dci, pid, h, m_dciActive);
        ++m_dciOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void dciNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_dciOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_ddraw, pid, m_ddrawActive, m_recDDraw);
        reclaimTableLocked(m_dcomp, pid, m_dcompActive, m_recDComp);
        reclaimTableLocked(m_dci,   pid, m_dciActive,   m_recDci);
    }

    void fillTelemetry(micant::abi::MicaM103Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic              = micant::abi::MICA_M103_MAGIC;
        out.knownDllCount      = 126u;
        out.apiSetCount        = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount     = 456u;
        out.dmoOps             = m_dmoOps;
        out.ddrawOps           = m_ddrawOps;
        out.dcompOps           = m_dcompOps;
        out.dciOps             = m_dciOps;
        out.ddrawHandlesActive = m_ddrawActive;
        out.dcompHandlesActive = m_dcompActive;
        out.dciHandlesActive   = m_dciActive;
        out.reclaimedDDraw     = m_recDDraw;
        out.reclaimedDComp     = m_recDComp;
        out.reclaimedDci       = m_recDci;
        out.apOpsTotal         = m_apOps;
        out.wdkRunOnceSdCalls  = wdkCalls;
        out.totalDCompCommits  = m_dcompCommits;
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

    uint64_t allocSlotLocked(
        HandleSlot* tbl, uint64_t tag, uint32_t pid, uint32_t kind, uint32_t flags, const char* lbl, uint32_t& activeCnt
    ) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!tbl[i].inUse) {
                uint32_t id = (m_nextId++ & 0x000FFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x000FFFFFu);
                tbl[i].inUse     = true;
                tbl[i].ownerPid  = pid;
                tbl[i].kind      = kind;
                tbl[i].flags     = flags;
                tbl[i].handleVal = tag | static_cast<uint64_t>(id);
                tbl[i].commits   = 0ULL;
                std::memset(tbl[i].label, 0, sizeof(tbl[i].label));
                if (lbl) {
                    size_t k = 0;
                    while (k + 1u < sizeof(tbl[i].label) && lbl[k] != '\0') { tbl[i].label[k] = lbl[k]; ++k; }
                }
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
    HandleSlot m_ddraw[MAX_SLOTS]{};
    HandleSlot m_dcomp[MAX_SLOTS]{};
    HandleSlot m_dci[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_dmoOps{0u};
    uint32_t   m_ddrawOps{0u};
    uint32_t   m_dcompOps{0u};
    uint32_t   m_dciOps{0u};
    uint32_t   m_ddrawActive{0u};
    uint32_t   m_dcompActive{0u};
    uint32_t   m_dciActive{0u};
    uint32_t   m_recDDraw{0u};
    uint32_t   m_recDComp{0u};
    uint32_t   m_recDci{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_dcompCommits{0u};
};

} // namespace micant::km::dmo_dd_dc_dci103_baremetal
