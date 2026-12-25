#pragma once
// ============================================================================
// MicaNT: Milestone 107 Ring-0 AclUI + ActiveDS + ClusAPI + Traffic Executive
// (include/micant/km/executive/acl_ads_clus_tc107_baremetal.hpp)
//
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF07 ACLUI, 0xFF08 ClusAPI, 0xFF09 Traffic Control), and 4-point
// exit/crash auto-reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::acl_ads_clus_tc107_baremetal {

class BareMetalM107Engine {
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

    static BareMetalM107Engine& get() noexcept {
        static BareMetalM107Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_aclui, 0, sizeof(m_aclui));
            std::memset(m_clus,  0, sizeof(m_clus));
            std::memset(m_tc,    0, sizeof(m_tc));
            m_nextId = 1u;
            m_acluiOps = 0u;
            m_activedsOps = 0u;
            m_clusOps = 0u;
            m_tcOps = 0u;
            m_acluiActive = 0u;
            m_clusActive = 0u;
            m_tcActive = 0u;
            m_recAclui = 0u;
            m_recClus = 0u;
            m_recTc = 0u;
            m_apOps = 0u;
            m_aclPages = 0u;
            m_clusOpened = 0u;
            m_tcOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t aclCreatePage(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_aclui, micant::abi::MICA_ACLUI_HANDLE_TAG, pid, kind, flags, lbl, m_acluiActive);
        if (h != 0ULL) ++m_aclPages;
        ++m_acluiOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool aclClosePage(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_aclui, pid, h, m_acluiActive);
        ++m_acluiOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void aclEditNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_acluiOps;
        if (isAp) ++m_apOps;
    }

    void adsNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_activedsOps;
        if (isAp) ++m_apOps;
    }

    uint64_t clusOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_clus, micant::abi::MICA_CLUS_HANDLE_TAG, pid, kind, flags, lbl, m_clusActive);
        if (h != 0ULL) ++m_clusOpened;
        ++m_clusOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool clusClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_clus, pid, h, m_clusActive);
        ++m_clusOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void clusNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_clusOps;
        if (isAp) ++m_apOps;
    }

    uint64_t tcOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_tc, micant::abi::MICA_TC_HANDLE_TAG, pid, kind, flags, lbl, m_tcActive);
        if (h != 0ULL) ++m_tcOpened;
        ++m_tcOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool tcClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_tc, pid, h, m_tcActive);
        ++m_tcOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void tcNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_tcOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_aclui, pid, m_acluiActive, m_recAclui);
        reclaimTableLocked(m_clus,  pid, m_clusActive,  m_recClus);
        reclaimTableLocked(m_tc,    pid, m_tcActive,    m_recTc);
    }

    void fillTelemetry(micant::abi::MicaM107Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic               = micant::abi::MICA_M107_MAGIC;
        out.knownDllCount       = 142u;
        out.apiSetCount         = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount      = 488u;
        out.acluiOps            = m_acluiOps;
        out.activedsOps         = m_activedsOps;
        out.clusapiOps          = m_clusOps;
        out.trafficOps          = m_tcOps;
        out.acluiHandlesActive  = m_acluiActive;
        out.clusHandlesActive   = m_clusActive;
        out.tcHandlesActive     = m_tcActive;
        out.reclaimedAclui      = m_recAclui;
        out.reclaimedClus       = m_recClus;
        out.reclaimedTc         = m_recTc;
        out.apOpsTotal          = m_apOps;
        out.wdkMemRandTimeCalls = wdkCalls;
        out.aclPagesCreated     = m_aclPages;
        out.clusObjectsOpened   = m_clusOpened;
        out.tcObjectsOpened     = m_tcOpened;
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
    HandleSlot m_aclui[MAX_SLOTS]{};
    HandleSlot m_clus[MAX_SLOTS]{};
    HandleSlot m_tc[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_acluiOps{0u};
    uint32_t   m_activedsOps{0u};
    uint32_t   m_clusOps{0u};
    uint32_t   m_tcOps{0u};
    uint32_t   m_acluiActive{0u};
    uint32_t   m_clusActive{0u};
    uint32_t   m_tcActive{0u};
    uint32_t   m_recAclui{0u};
    uint32_t   m_recClus{0u};
    uint32_t   m_recTc{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_aclPages{0u};
    uint32_t   m_clusOpened{0u};
    uint32_t   m_tcOpened{0u};
};

} // namespace micant::km::acl_ads_clus_tc107_baremetal
