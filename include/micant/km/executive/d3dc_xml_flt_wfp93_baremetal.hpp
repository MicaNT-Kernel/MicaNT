#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Direct3D Shader Compiler + XmlLite + Filter Manager
// User Port + WFP Firewall Engine Executive (Milestone 93)
// (include/micant/km/executive/d3dc_xml_flt_wfp93_baremetal.hpp)
//
// Zero host STL, pure integer arithmetic (zero Ring-0 FPU/XMM), IRQ-safe
// SMP TicketSpinLock, disjoint per-PID handle tables (0xB6/0xB8/0xBA) with
// 4-point exit/crash automatic reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::d3dc_xml_flt_wfp93_baremetal {

class BareMetalM93Engine {
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

public:
    static constexpr size_t MAX_FLT_SLOTS    = 64u;
    static constexpr size_t MAX_WFP_ENGINES  = 64u;
    static constexpr size_t MAX_WFP_FILTERS  = 64u;
    static constexpr size_t MAX_D3DC_SLOTS   = 64u;

    struct FltSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t kind{0}; // 1=port, 2=find
        uint32_t msgCount{0};
    };

    struct WfpEngineSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        bool     inTx{false};
        uint32_t flags{0};
    };

    struct WfpFilterSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t engineHandle{0};
        uint64_t filterId{0};
        uint32_t action{0};
        bool     pendingTx{false};
    };

    struct D3dcSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t profileCode{0};
    };

    static BareMetalM93Engine& get() noexcept {
        static BareMetalM93Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_FLT_SLOTS; ++i)   m_flt[i] = FltSlot{};
        for (size_t i = 0; i < MAX_WFP_ENGINES; ++i) m_wfp[i] = WfpEngineSlot{};
        for (size_t i = 0; i < MAX_WFP_FILTERS; ++i) m_filters[i] = WfpFilterSlot{};
        for (size_t i = 0; i < MAX_D3DC_SLOTS; ++i)  m_d3dc[i] = D3dcSlot{};
        m_nextFltId = 1u; m_nextWfpId = 1u; m_nextD3dcId = 1u; m_nextFilterId = 0x930001ULL;
        m_d3dcCompiles = 0u; m_d3dcActive = 0u; m_xmlParses = 0u;
        m_fltActive = 0u; m_fltMsgs = 0u;
        m_wfpActive = 0u; m_filtersActive = 0u; m_filtersTotal = 0u; m_wfpTxCommitted = 0u;
        m_recFlt = 0u; m_recWfp = 0u; m_recD3dc = 0u; m_apOps = 0u;
    }

    void d3dcNoteCompile(bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_d3dcCompiles;
    }

    void xmlNoteParse(bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_xmlParses;
    }

    uint64_t d3dcAllocCtx(uint32_t pid, bool fromAp, uint32_t profile) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_D3DC_SLOTS; ++i) {
            if (!m_d3dc[i].inUse) {
                uint32_t id = (m_nextD3dcId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextD3dcId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_D3DC_HANDLE_TAG | static_cast<uint64_t>(id);
                m_d3dc[i] = D3dcSlot{ true, pid, h, profile };
                ++m_d3dcActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool d3dcFreeCtx(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_D3DC_SLOTS; ++i) {
            if (m_d3dc[i].inUse && m_d3dc[i].ownerPid == pid && m_d3dc[i].handle == h) {
                m_d3dc[i] = D3dcSlot{};
                if (m_d3dcActive > 0u) --m_d3dcActive;
                return true;
            }
        }
        return false;
    }

    uint64_t fltAllocHandle(uint32_t pid, bool fromAp, uint32_t kind) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_FLT_SLOTS; ++i) {
            if (!m_flt[i].inUse) {
                uint32_t id = (m_nextFltId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextFltId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_FLTLIB_HANDLE_TAG | static_cast<uint64_t>(id);
                m_flt[i] = FltSlot{ true, pid, h, kind, 0u };
                ++m_fltActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool fltSendMsg(uint32_t pid, bool fromAp, uint64_t h, uint32_t inTag, uint32_t& outReply) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_FLT_SLOTS; ++i) {
            if (m_flt[i].inUse && m_flt[i].ownerPid == pid && m_flt[i].handle == h && m_flt[i].kind == 1u) {
                ++m_flt[i].msgCount;
                ++m_fltMsgs;
                outReply = inTag ^ 0x93F17000u;
                return true;
            }
        }
        return false;
    }

    bool fltCloseHandle(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_FLT_SLOTS; ++i) {
            if (m_flt[i].inUse && m_flt[i].ownerPid == pid && m_flt[i].handle == h) {
                m_flt[i] = FltSlot{};
                if (m_fltActive > 0u) --m_fltActive;
                return true;
            }
        }
        return false;
    }

    uint64_t wfpOpenEngine(uint32_t pid, bool fromAp, uint32_t flags) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_WFP_ENGINES; ++i) {
            if (!m_wfp[i].inUse) {
                uint32_t id = (m_nextWfpId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextWfpId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_WFP_HANDLE_TAG | static_cast<uint64_t>(id);
                m_wfp[i] = WfpEngineSlot{ true, pid, h, false, flags };
                ++m_wfpActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool wfpCloseEngine(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_WFP_ENGINES; ++i) {
            if (m_wfp[i].inUse && m_wfp[i].ownerPid == pid && m_wfp[i].handle == h) {
                // Auto-purge any filters owned by this engine session
                for (size_t f = 0; f < MAX_WFP_FILTERS; ++f) {
                    if (m_filters[f].inUse && m_filters[f].engineHandle == h) {
                        m_filters[f] = WfpFilterSlot{};
                        if (m_filtersActive > 0u) --m_filtersActive;
                    }
                }
                m_wfp[i] = WfpEngineSlot{};
                if (m_wfpActive > 0u) --m_wfpActive;
                return true;
            }
        }
        return false;
    }

    bool wfpTxOp(uint32_t pid, bool fromAp, uint64_t h, uint32_t mode) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_WFP_ENGINES; ++i) {
            if (m_wfp[i].inUse && m_wfp[i].ownerPid == pid && m_wfp[i].handle == h) {
                if (mode == 1u) { // begin
                    if (m_wfp[i].inTx) return false;
                    m_wfp[i].inTx = true;
                    return true;
                } else if (mode == 2u) { // commit
                    if (!m_wfp[i].inTx) return false;
                    for (size_t f = 0; f < MAX_WFP_FILTERS; ++f) {
                        if (m_filters[f].inUse && m_filters[f].engineHandle == h) m_filters[f].pendingTx = false;
                    }
                    m_wfp[i].inTx = false;
                    ++m_wfpTxCommitted;
                    return true;
                } else { // abort
                    if (!m_wfp[i].inTx) return false;
                    for (size_t f = 0; f < MAX_WFP_FILTERS; ++f) {
                        if (m_filters[f].inUse && m_filters[f].engineHandle == h && m_filters[f].pendingTx) {
                            m_filters[f] = WfpFilterSlot{};
                            if (m_filtersActive > 0u) --m_filtersActive;
                        }
                    }
                    m_wfp[i].inTx = false;
                    return true;
                }
            }
        }
        return false;
    }

    bool wfpFilterAdd(uint32_t pid, bool fromAp, uint64_t h, uint32_t action, uint64_t& outId) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        bool inTx = false;
        bool engOk = false;
        for (size_t i = 0; i < MAX_WFP_ENGINES; ++i) {
            if (m_wfp[i].inUse && m_wfp[i].ownerPid == pid && m_wfp[i].handle == h) {
                engOk = true; inTx = m_wfp[i].inTx; break;
            }
        }
        if (!engOk) return false;
        for (size_t f = 0; f < MAX_WFP_FILTERS; ++f) {
            if (!m_filters[f].inUse) {
                uint64_t fid = m_nextFilterId++;
                m_filters[f] = WfpFilterSlot{ true, pid, h, fid, action, inTx };
                ++m_filtersActive;
                ++m_filtersTotal;
                outId = fid;
                return true;
            }
        }
        return false;
    }

    bool wfpFilterDelete(uint32_t pid, bool fromAp, uint64_t h, uint64_t filterId) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t f = 0; f < MAX_WFP_FILTERS; ++f) {
            if (m_filters[f].inUse && m_filters[f].ownerPid == pid &&
                m_filters[f].engineHandle == h && m_filters[f].filterId == filterId) {
                m_filters[f] = WfpFilterSlot{};
                if (m_filtersActive > 0u) --m_filtersActive;
                return true;
            }
        }
        return false;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_FLT_SLOTS; ++i) {
            if (m_flt[i].inUse && m_flt[i].ownerPid == pid) {
                m_flt[i] = FltSlot{};
                if (m_fltActive > 0u) --m_fltActive;
                ++m_recFlt;
            }
        }
        for (size_t f = 0; f < MAX_WFP_FILTERS; ++f) {
            if (m_filters[f].inUse && m_filters[f].ownerPid == pid) {
                m_filters[f] = WfpFilterSlot{};
                if (m_filtersActive > 0u) --m_filtersActive;
            }
        }
        for (size_t i = 0; i < MAX_WFP_ENGINES; ++i) {
            if (m_wfp[i].inUse && m_wfp[i].ownerPid == pid) {
                m_wfp[i] = WfpEngineSlot{};
                if (m_wfpActive > 0u) --m_wfpActive;
                ++m_recWfp;
            }
        }
        for (size_t i = 0; i < MAX_D3DC_SLOTS; ++i) {
            if (m_d3dc[i].inUse && m_d3dc[i].ownerPid == pid) {
                m_d3dc[i] = D3dcSlot{};
                if (m_d3dcActive > 0u) --m_d3dcActive;
                ++m_recD3dc;
            }
        }
    }

    void fillTelemetry(
        uint32_t apiSetCount,
        uint32_t wdkCalls,
        uint32_t knownDllCount,
        uint32_t wdkExportCount,
        micant::abi::MicaM93Telemetry& out
    ) noexcept {
        IrqTicketGuard g(m_lock);
        out = micant::abi::MicaM93Telemetry{};
        out.magic             = micant::abi::MICA_M93_MAGIC;
        out.knownDllCount     = knownDllCount;
        out.apiSetCount       = apiSetCount;
        out.wdkExportCount    = wdkExportCount;
        out.d3dcCompilesTotal = m_d3dcCompiles;
        out.d3dcCtxActive     = m_d3dcActive;
        out.xmlParsesTotal    = m_xmlParses;
        out.fltHandlesActive  = m_fltActive;
        out.fltMessagesTotal  = m_fltMsgs;
        out.wfpEnginesActive  = m_wfpActive;
        out.wfpFiltersActive  = m_filtersActive;
        out.wfpFiltersTotal   = m_filtersTotal;
        out.wfpTxCommitted    = m_wfpTxCommitted;
        out.reclaimedFlt      = m_recFlt;
        out.reclaimedWfp      = m_recWfp;
        out.reclaimedD3dc     = m_recD3dc;
        out.apOpsTotal        = m_apOps;
        out.wdkHashTableCalls = wdkCalls;
    }

private:
    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    FltSlot       m_flt[MAX_FLT_SLOTS]{};
    WfpEngineSlot m_wfp[MAX_WFP_ENGINES]{};
    WfpFilterSlot m_filters[MAX_WFP_FILTERS]{};
    D3dcSlot      m_d3dc[MAX_D3DC_SLOTS]{};
    uint32_t      m_nextFltId{1u};
    uint32_t      m_nextWfpId{1u};
    uint32_t      m_nextD3dcId{1u};
    uint64_t      m_nextFilterId{0x930001ULL};
    uint32_t      m_d3dcCompiles{0u};
    uint32_t      m_d3dcActive{0u};
    uint32_t      m_xmlParses{0u};
    uint32_t      m_fltActive{0u};
    uint32_t      m_fltMsgs{0u};
    uint32_t      m_wfpActive{0u};
    uint32_t      m_filtersActive{0u};
    uint32_t      m_filtersTotal{0u};
    uint32_t      m_wfpTxCommitted{0u};
    uint32_t      m_recFlt{0u};
    uint32_t      m_recWfp{0u};
    uint32_t      m_recD3dc{0u};
    uint32_t      m_apOps{0u};
};

} // namespace micant::km::d3dc_xml_flt_wfp93_baremetal
