#pragma once
// ============================================================================
// MicaNT: Milestone 105 Ring-0 AviCap32 + ShFolder + Url + RasDlg Executive
// (include/micant/km/executive/avicap_shf_url_ras105_baremetal.hpp)
//
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, first user of the extended 16-bit
// handle-tag subspace (0xFF01 AviCap32, 0xFF02 Url, 0xFF03 RasDlg), and
// 4-point exit/crash auto-reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::avicap_shf_url_ras105_baremetal {

class BareMetalM105Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;

    struct HandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0u};
        uint32_t kind{0u};
        uint32_t flags{0u};
        uint64_t handleVal{0ULL};
        char     label[32]{};
    };

    static BareMetalM105Engine& get() noexcept {
        static BareMetalM105Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_avicap, 0, sizeof(m_avicap));
            std::memset(m_url,    0, sizeof(m_url));
            std::memset(m_rasdlg, 0, sizeof(m_rasdlg));
            m_nextId = 1u;
            m_avicapOps = 0u;
            m_shfolderOps = 0u;
            m_urlOps = 0u;
            m_rasdlgOps = 0u;
            m_avicapActive = 0u;
            m_urlActive = 0u;
            m_rasdlgActive = 0u;
            m_recAvicap = 0u;
            m_recUrl = 0u;
            m_recRasdlg = 0u;
            m_apOps = 0u;
            m_initialized = true;
        }
    }

    uint64_t avicapOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_avicap, micant::abi::MICA_AVICAP_HANDLE_TAG, pid, kind, flags, lbl, m_avicapActive);
        ++m_avicapOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool avicapClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_avicap, pid, h, m_avicapActive);
        ++m_avicapOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void avicapNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_avicapOps;
        if (isAp) ++m_apOps;
    }

    void shfolderNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_shfolderOps;
        if (isAp) ++m_apOps;
    }

    uint64_t urlOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_url, micant::abi::MICA_URL_HANDLE_TAG, pid, kind, flags, lbl, m_urlActive);
        ++m_urlOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool urlClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_url, pid, h, m_urlActive);
        ++m_urlOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void urlNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_urlOps;
        if (isAp) ++m_apOps;
    }

    uint64_t rasdlgOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_rasdlg, micant::abi::MICA_RASDLG_HANDLE_TAG, pid, kind, flags, lbl, m_rasdlgActive);
        ++m_rasdlgOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool rasdlgClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_rasdlg, pid, h, m_rasdlgActive);
        ++m_rasdlgOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void rasdlgNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_rasdlgOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_avicap, pid, m_avicapActive, m_recAvicap);
        reclaimTableLocked(m_url,    pid, m_urlActive,    m_recUrl);
        reclaimTableLocked(m_rasdlg, pid, m_rasdlgActive, m_recRasdlg);
    }

    void fillTelemetry(micant::abi::MicaM105Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic               = micant::abi::MICA_M105_MAGIC;
        out.knownDllCount       = 134u;
        out.apiSetCount         = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount      = 472u;
        out.avicapOps           = m_avicapOps;
        out.shfolderOps         = m_shfolderOps;
        out.urlOps              = m_urlOps;
        out.rasdlgOps           = m_rasdlgOps;
        out.avicapHandlesActive = m_avicapActive;
        out.urlHandlesActive    = m_urlActive;
        out.rasdlgHandlesActive = m_rasdlgActive;
        out.reclaimedAvicap     = m_recAvicap;
        out.reclaimedUrl        = m_recUrl;
        out.reclaimedRasdlg     = m_recRasdlg;
        out.apOpsTotal          = m_apOps;
        out.wdkFragAclMathCalls = wdkCalls;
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
    HandleSlot m_avicap[MAX_SLOTS]{};
    HandleSlot m_url[MAX_SLOTS]{};
    HandleSlot m_rasdlg[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_avicapOps{0u};
    uint32_t   m_shfolderOps{0u};
    uint32_t   m_urlOps{0u};
    uint32_t   m_rasdlgOps{0u};
    uint32_t   m_avicapActive{0u};
    uint32_t   m_urlActive{0u};
    uint32_t   m_rasdlgActive{0u};
    uint32_t   m_recAvicap{0u};
    uint32_t   m_recUrl{0u};
    uint32_t   m_recRasdlg{0u};
    uint32_t   m_apOps{0u};
};

} // namespace micant::km::avicap_shf_url_ras105_baremetal
