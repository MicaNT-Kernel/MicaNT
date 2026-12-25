#pragma once
// ============================================================================
// MicaNT: Milestone 104 Ring-0 Hlink + ICM32 + TxFW32 + GPEdit Executive Engine
// (include/micant/km/executive/hlink_icm_txf_gp104_baremetal.hpp)
//
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, 3 disjoint per-PID handle tables
// (0xFA Hlink, 0xFC ICM32, 0xFE TxFW32), GPO link table & special references,
// and 4-point exit/crash auto-reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::hlink_icm_txf_gp104_baremetal {

class BareMetalM104Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;
    static constexpr size_t MAX_GPO_LINKS = 16u;

    struct HandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0u};
        uint32_t kind{0u};
        uint32_t flags{0u};
        uint64_t handleVal{0ULL};
        uint32_t readCount{0u};
        char     label[32]{};
    };

    struct GpoLinkEntry {
        bool inUse{false};
        char gpo[64]{};
        char container[64]{};
    };

    static BareMetalM104Engine& get() noexcept {
        static BareMetalM104Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_hlink, 0, sizeof(m_hlink));
            std::memset(m_icm32, 0, sizeof(m_icm32));
            std::memset(m_txf,   0, sizeof(m_txf));
            std::memset(m_gpoLinks, 0, sizeof(m_gpoLinks));
            std::memset(m_specialRefs, 0, sizeof(m_specialRefs));
            m_nextId = 1u;
            m_hlinkOps = 0u;
            m_icm32Ops = 0u;
            m_txfw32Ops = 0u;
            m_gpeditOps = 0u;
            m_hlinkActive = 0u;
            m_icm32Active = 0u;
            m_txfActive = 0u;
            m_recHlink = 0u;
            m_recIcm32 = 0u;
            m_recTxf = 0u;
            m_apOps = 0u;
            m_gpoCreated = 0u;
            m_gpoActive = 0u;
            m_initialized = true;
        }
    }

    uint64_t hlinkOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_hlink, micant::abi::MICA_HLINK_HANDLE_TAG, pid, kind, flags, lbl, m_hlinkActive);
        ++m_hlinkOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool hlinkClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_hlink, pid, h, m_hlinkActive);
        ++m_hlinkOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void hlinkSetRef(bool isAp, uint32_t idx, const char* val) noexcept {
        IrqSpinLockGuard g(m_lock);
        if (idx < 4u) {
            std::memset(m_specialRefs[idx], 0, sizeof(m_specialRefs[idx]));
            if (val) {
                size_t k = 0;
                while (val[k] && k + 1u < sizeof(m_specialRefs[idx])) { m_specialRefs[idx][k] = val[k]; ++k; }
            }
        }
        ++m_hlinkOps;
        if (isAp) ++m_apOps;
    }

    bool hlinkGetRef(bool isAp, uint32_t idx, char* out, size_t cap) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_hlinkOps;
        if (isAp) ++m_apOps;
        if (idx >= 4u || !out || cap == 0u || m_specialRefs[idx][0] == '\0') return false;
        size_t k = 0;
        while (m_specialRefs[idx][k] && k + 1u < cap) { out[k] = m_specialRefs[idx][k]; ++k; }
        out[k] = '\0';
        return true;
    }

    void hlinkNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_hlinkOps;
        if (isAp) ++m_apOps;
    }

    uint64_t icmOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_icm32, micant::abi::MICA_ICM32_HANDLE_TAG, pid, kind, flags, lbl, m_icm32Active);
        ++m_icm32Ops;
        if (isAp) ++m_apOps;
        return h;
    }

    bool icmClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_icm32, pid, h, m_icm32Active);
        ++m_icm32Ops;
        if (isAp) ++m_apOps;
        return ok;
    }

    void icmNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_icm32Ops;
        if (isAp) ++m_apOps;
    }

    uint64_t txfOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_txf, micant::abi::MICA_TXFW32_HANDLE_TAG, pid, kind, flags, lbl, m_txfActive);
        ++m_txfw32Ops;
        if (isAp) ++m_apOps;
        return h;
    }

    bool txfClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_txf, pid, h, m_txfActive);
        ++m_txfw32Ops;
        if (isAp) ++m_apOps;
        return ok;
    }

    uint32_t txfRead(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint32_t out = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_txf[i].inUse && m_txf[i].ownerPid == pid && m_txf[i].handleVal == h) {
                ++m_txf[i].readCount;
                out = m_txf[i].readCount;
                break;
            }
        }
        ++m_txfw32Ops;
        if (isAp) ++m_apOps;
        return out;
    }

    bool gpoAddLink(bool isAp, const char* gpo, const char* container) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_gpeditOps;
        if (isAp) ++m_apOps;
        for (size_t i = 0; i < MAX_GPO_LINKS; ++i) {
            if (!m_gpoLinks[i].inUse) {
                m_gpoLinks[i].inUse = true;
                copyStr(m_gpoLinks[i].gpo, sizeof(m_gpoLinks[i].gpo), gpo);
                copyStr(m_gpoLinks[i].container, sizeof(m_gpoLinks[i].container), container);
                ++m_gpoCreated;
                ++m_gpoActive;
                return true;
            }
        }
        return false;
    }

    bool gpoDelLink(bool isAp, const char* gpo, const char* container) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_gpeditOps;
        if (isAp) ++m_apOps;
        for (size_t i = 0; i < MAX_GPO_LINKS; ++i) {
            if (m_gpoLinks[i].inUse && strEq(m_gpoLinks[i].gpo, gpo) && strEq(m_gpoLinks[i].container, container)) {
                m_gpoLinks[i].inUse = false;
                if (m_gpoActive > 0u) --m_gpoActive;
                return true;
            }
        }
        return false;
    }

    uint32_t gpoDelAllLinks(bool isAp, const char* container) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_gpeditOps;
        if (isAp) ++m_apOps;
        uint32_t removed = 0u;
        for (size_t i = 0; i < MAX_GPO_LINKS; ++i) {
            if (m_gpoLinks[i].inUse && strEq(m_gpoLinks[i].container, container)) {
                m_gpoLinks[i].inUse = false;
                if (m_gpoActive > 0u) --m_gpoActive;
                ++removed;
            }
        }
        return removed;
    }

    void gpoNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_gpeditOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_hlink, pid, m_hlinkActive, m_recHlink);
        reclaimTableLocked(m_icm32, pid, m_icm32Active, m_recIcm32);
        reclaimTableLocked(m_txf,   pid, m_txfActive,   m_recTxf);
    }

    void fillTelemetry(micant::abi::MicaM104Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic               = micant::abi::MICA_M104_MAGIC;
        out.knownDllCount       = 130u;
        out.apiSetCount         = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount      = 464u;
        out.hlinkOps            = m_hlinkOps;
        out.icm32Ops            = m_icm32Ops;
        out.txfw32Ops           = m_txfw32Ops;
        out.gpeditOps           = m_gpeditOps;
        out.hlinkHandlesActive  = m_hlinkActive;
        out.icm32HandlesActive  = m_icm32Active;
        out.txfw32HandlesActive = m_txfActive;
        out.reclaimedHlink      = m_recHlink;
        out.reclaimedIcm32      = m_recIcm32;
        out.reclaimedTxfw32     = m_recTxf;
        out.apOpsTotal          = m_apOps;
        out.wdkTimeAclSaclCalls = wdkCalls;
        out.gpoLinksCreated     = m_gpoCreated;
        out.gpoLinksActive      = m_gpoActive;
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

    static bool strEq(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        size_t i = 0;
        while (a[i] && b[i] && a[i] == b[i]) ++i;
        return a[i] == b[i];
    }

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
                tbl[i].readCount = 0u;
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
    bool         m_initialized{false};
    HandleSlot   m_hlink[MAX_SLOTS]{};
    HandleSlot   m_icm32[MAX_SLOTS]{};
    HandleSlot   m_txf[MAX_SLOTS]{};
    GpoLinkEntry m_gpoLinks[MAX_GPO_LINKS]{};
    char         m_specialRefs[4][96]{};
    uint32_t     m_nextId{1u};
    uint32_t     m_hlinkOps{0u};
    uint32_t     m_icm32Ops{0u};
    uint32_t     m_txfw32Ops{0u};
    uint32_t     m_gpeditOps{0u};
    uint32_t     m_hlinkActive{0u};
    uint32_t     m_icm32Active{0u};
    uint32_t     m_txfActive{0u};
    uint32_t     m_recHlink{0u};
    uint32_t     m_recIcm32{0u};
    uint32_t     m_recTxf{0u};
    uint32_t     m_apOps{0u};
    uint32_t     m_gpoCreated{0u};
    uint32_t     m_gpoActive{0u};
};

} // namespace micant::km::hlink_icm_txf_gp104_baremetal
