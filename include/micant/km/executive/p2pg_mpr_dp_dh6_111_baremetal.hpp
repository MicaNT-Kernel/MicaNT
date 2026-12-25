#pragma once
// ============================================================================
// MicaNT: Milestone 111 Ring-0 P2PGraph + MprApi + DpApi + Dhcpcsvc6 Executive
// (include/micant/km/executive/p2pg_mpr_dp_dh6_111_baremetal.hpp)
//
// 158 Known System32 DLLs & LANDMARK 520 WDK!
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF13 P2PGraph, 0xFF14 MprAdmin, 0xFF15 MprConfig), and 4-point reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::p2pg_mpr_dp_dh6_111_baremetal {

class BareMetalM111Engine {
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

    static BareMetalM111Engine& get() noexcept {
        static BareMetalM111Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_p2pg, 0, sizeof(m_p2pg));
            std::memset(m_mpra, 0, sizeof(m_mpra));
            std::memset(m_mprc, 0, sizeof(m_mprc));
            m_nextId = 1u;
            m_p2pgOps = 0u;
            m_mprOps = 0u;
            m_dpapiOps = 0u;
            m_dhcp6Ops = 0u;
            m_p2pgActive = 0u;
            m_mpraActive = 0u;
            m_mprcActive = 0u;
            m_recP2pg = 0u;
            m_recMpra = 0u;
            m_recMprc = 0u;
            m_apOps = 0u;
            m_p2pgOpened = 0u;
            m_mpraOpened = 0u;
            m_mprcOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t p2pgOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_p2pg, micant::abi::MICA_P2PGRAPH_HANDLE_TAG, pid, kind, flags, lbl, m_p2pgActive);
        if (h != 0ULL) ++m_p2pgOpened;
        ++m_p2pgOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool p2pgClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_p2pg, pid, h, m_p2pgActive);
        ++m_p2pgOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void p2pgNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_p2pgOps;
        if (isAp) ++m_apOps;
    }

    uint64_t mpraOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_mpra, micant::abi::MICA_MPRADM_HANDLE_TAG, pid, kind, flags, lbl, m_mpraActive);
        if (h != 0ULL) ++m_mpraOpened;
        ++m_mprOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool mpraClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_mpra, pid, h, m_mpraActive);
        ++m_mprOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    uint64_t mprcOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_mprc, micant::abi::MICA_MPRCFG_HANDLE_TAG, pid, kind, flags, lbl, m_mprcActive);
        if (h != 0ULL) ++m_mprcOpened;
        ++m_mprOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool mprcClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_mprc, pid, h, m_mprcActive);
        ++m_mprOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void mprNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_mprOps;
        if (isAp) ++m_apOps;
    }

    void dpapiNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_dpapiOps;
        if (isAp) ++m_apOps;
    }

    void dhcp6Note(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_dhcp6Ops;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_p2pg, pid, m_p2pgActive, m_recP2pg);
        reclaimTableLocked(m_mpra, pid, m_mpraActive, m_recMpra);
        reclaimTableLocked(m_mprc, pid, m_mprcActive, m_recMprc);
    }

    void fillTelemetry(micant::abi::MicaM111Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic             = micant::abi::MICA_M111_MAGIC;
        out.knownDllCount     = 158u;
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 520u;
        out.p2pgOps           = m_p2pgOps;
        out.mprapiOps         = m_mprOps;
        out.dpapiOps          = m_dpapiOps;
        out.dhcp6Ops          = m_dhcp6Ops;
        out.p2pgHandlesActive = m_p2pgActive;
        out.mpraHandlesActive = m_mpraActive;
        out.mprcHandlesActive = m_mprcActive;
        out.reclaimedP2pg     = m_recP2pg;
        out.reclaimedMpra     = m_recMpra;
        out.reclaimedMprc     = m_recMprc;
        out.apOpsTotal        = m_apOps;
        out.wdk520Calls       = wdkCalls;
        out.p2pgOpened        = m_p2pgOpened;
        out.mpraOpened        = m_mpraOpened;
        out.mprcOpened        = m_mprcOpened;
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
    HandleSlot m_p2pg[MAX_SLOTS]{};
    HandleSlot m_mpra[MAX_SLOTS]{};
    HandleSlot m_mprc[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_p2pgOps{0u};
    uint32_t   m_mprOps{0u};
    uint32_t   m_dpapiOps{0u};
    uint32_t   m_dhcp6Ops{0u};
    uint32_t   m_p2pgActive{0u};
    uint32_t   m_mpraActive{0u};
    uint32_t   m_mprcActive{0u};
    uint32_t   m_recP2pg{0u};
    uint32_t   m_recMpra{0u};
    uint32_t   m_recMprc{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_p2pgOpened{0u};
    uint32_t   m_mpraOpened{0u};
    uint32_t   m_mprcOpened{0u};
};

} // namespace micant::km::p2pg_mpr_dp_dh6_111_baremetal
