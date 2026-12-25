#pragma once
// ============================================================================
// MicaNT: Milestone 106 Ring-0 SCardDlg + MQRT + qWAVE + NDF Executive Engine
// (include/micant/km/executive/scard_mq_qos_ndf106_baremetal.hpp)
//
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF04 MQRT, 0xFF05 qWAVE QoS, 0xFF06 NDF Incident), and 4-point exit/crash
// auto-reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::scard_mq_qos_ndf106_baremetal {

class BareMetalM106Engine {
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

    static BareMetalM106Engine& get() noexcept {
        static BareMetalM106Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_mqrt, 0, sizeof(m_mqrt));
            std::memset(m_qos,  0, sizeof(m_qos));
            std::memset(m_ndf,  0, sizeof(m_ndf));
            m_nextId = 1u;
            m_nextFlowId = 100u;
            m_scardOps = 0u;
            m_mqrtOps = 0u;
            m_qosOps = 0u;
            m_ndfOps = 0u;
            m_mqrtActive = 0u;
            m_qosActive = 0u;
            m_ndfActive = 0u;
            m_recMqrt = 0u;
            m_recQos = 0u;
            m_recNdf = 0u;
            m_apOps = 0u;
            m_mqMsgs = 0u;
            m_qosFlows = 0u;
            m_ndfDiags = 0u;
            m_initialized = true;
        }
    }

    void scardNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_scardOps;
        if (isAp) ++m_apOps;
    }

    uint64_t mqOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_mqrt, micant::abi::MICA_MQRT_HANDLE_TAG, pid, kind, flags, lbl, m_mqrtActive);
        ++m_mqrtOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool mqClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_mqrt, pid, h, m_mqrtActive);
        ++m_mqrtOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    bool mqSend(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = false;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_mqrt[i].inUse && m_mqrt[i].ownerPid == pid && m_mqrt[i].handleVal == h) {
                ++m_mqrt[i].counter;
                ++m_mqMsgs;
                ok = true;
                break;
            }
        }
        ++m_mqrtOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    bool mqRecv(uint32_t pid, bool isAp, uint64_t h, uint32_t& outRem) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = false;
        outRem = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_mqrt[i].inUse && m_mqrt[i].ownerPid == pid && m_mqrt[i].handleVal == h) {
                if (m_mqrt[i].counter > 0u) --m_mqrt[i].counter;
                outRem = m_mqrt[i].counter;
                ok = true;
                break;
            }
        }
        ++m_mqrtOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void mqNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_mqrtOps;
        if (isAp) ++m_apOps;
    }

    uint64_t qosOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_qos, micant::abi::MICA_QOS_HANDLE_TAG, pid, kind, flags, lbl, m_qosActive);
        ++m_qosOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool qosClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_qos, pid, h, m_qosActive);
        ++m_qosOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    uint32_t qosAddFlow(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint32_t fid = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_qos[i].inUse && m_qos[i].ownerPid == pid && m_qos[i].handleVal == h) {
                fid = ++m_nextFlowId;
                ++m_qos[i].counter;
                ++m_qosFlows;
                break;
            }
        }
        ++m_qosOps;
        if (isAp) ++m_apOps;
        return fid;
    }

    void qosNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_qosOps;
        if (isAp) ++m_apOps;
    }

    uint64_t ndfOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_ndf, micant::abi::MICA_NDF_HANDLE_TAG, pid, kind, flags, lbl, m_ndfActive);
        ++m_ndfOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool ndfClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_ndf, pid, h, m_ndfActive);
        ++m_ndfOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    bool ndfDiag(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = false;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_ndf[i].inUse && m_ndf[i].ownerPid == pid && m_ndf[i].handleVal == h) {
                ++m_ndf[i].counter;
                ++m_ndfDiags;
                ok = true;
                break;
            }
        }
        ++m_ndfOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_mqrt, pid, m_mqrtActive, m_recMqrt);
        reclaimTableLocked(m_qos,  pid, m_qosActive,  m_recQos);
        reclaimTableLocked(m_ndf,  pid, m_ndfActive,  m_recNdf);
    }

    void fillTelemetry(micant::abi::MicaM106Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic             = micant::abi::MICA_M106_MAGIC;
        out.knownDllCount     = 138u;
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 480u;
        out.scardDlgOps       = m_scardOps;
        out.mqrtOps           = m_mqrtOps;
        out.qwaveOps          = m_qosOps;
        out.ndfOps            = m_ndfOps;
        out.mqrtHandlesActive = m_mqrtActive;
        out.qosHandlesActive  = m_qosActive;
        out.ndfHandlesActive  = m_ndfActive;
        out.reclaimedMqrt     = m_recMqrt;
        out.reclaimedQos      = m_recQos;
        out.reclaimedNdf      = m_recNdf;
        out.apOpsTotal        = m_apOps;
        out.wdkLargeIntCalls  = wdkCalls;
        out.mqMessagesSent    = m_mqMsgs;
        out.qosFlowsAdded     = m_qosFlows;
        out.ndfDiagnosesRun   = m_ndfDiags;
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
    HandleSlot m_mqrt[MAX_SLOTS]{};
    HandleSlot m_qos[MAX_SLOTS]{};
    HandleSlot m_ndf[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_nextFlowId{100u};
    uint32_t   m_scardOps{0u};
    uint32_t   m_mqrtOps{0u};
    uint32_t   m_qosOps{0u};
    uint32_t   m_ndfOps{0u};
    uint32_t   m_mqrtActive{0u};
    uint32_t   m_qosActive{0u};
    uint32_t   m_ndfActive{0u};
    uint32_t   m_recMqrt{0u};
    uint32_t   m_recQos{0u};
    uint32_t   m_recNdf{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_mqMsgs{0u};
    uint32_t   m_qosFlows{0u};
    uint32_t   m_ndfDiags{0u};
};

} // namespace micant::km::scard_mq_qos_ndf106_baremetal
