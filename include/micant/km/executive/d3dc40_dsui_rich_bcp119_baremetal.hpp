#pragma once
// ============================================================================
// MicaNT: Milestone 119 LANDMARK Ring-0 Executive (#190 Known DLLs! & 584 WDK!)
//   d3dcompiler_40.dll (187th), dsuiext.dll (188th),
//   riched20.dll (189th), odbcbcp.dll (#190 LANDMARK!)
//   Disjoint Extended 16-Bit Tags: 0xFF2B (DSUI) / 0xFF2C (RICHED) / 0xFF2D (BCP)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m119_baremetal {

class BareMetalM119Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DSUI (0xFF2B), 2=RICHED (0xFF2C), 3=BCP (0xFF2D)
        uint16_t pad{0u};
        uint32_t ownerPid{0u};
        uint64_t handle{0ULL};
        uint64_t data0{0ULL};
    };

    struct IrqSpinLockGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqSpinLockGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqSpinLockGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    HandleSlot m_slots[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_d3dc40Ops{0u};
    uint32_t   m_dsuiOps{0u};
    uint32_t   m_richedOps{0u};
    uint32_t   m_bcpOps{0u};
    uint32_t   m_dsuiActive{0u};
    uint32_t   m_richedActive{0u};
    uint32_t   m_bcpActive{0u};
    uint32_t   m_reclaimedDsui{0u};
    uint32_t   m_reclaimedRiched{0u};
    uint32_t   m_reclaimedBcp{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dsuiOpened{0u};
    uint32_t   m_richedOpened{0u};
    uint32_t   m_bcpOpened{0u};

    uint64_t allocLocked(uint8_t kind, uint32_t pid, uint64_t tag, uint64_t d0) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_slots[i].inUse) {
                uint32_t id = m_nextId++;
                if ((id & 0xFFFFu) == 0u) id = m_nextId++;
                uint64_t h = tag | static_cast<uint64_t>(id & 0xFFFFu);
                m_slots[i].inUse    = true;
                m_slots[i].kind     = kind;
                m_slots[i].ownerPid = pid;
                m_slots[i].handle   = h;
                m_slots[i].data0    = d0;
                if (kind == 1u) { ++m_dsuiActive; ++m_dsuiOpened; }
                else if (kind == 2u) { ++m_richedActive; ++m_richedOpened; }
                else if (kind == 3u) { ++m_bcpActive; ++m_bcpOpened; }
                return h;
            }
        }
        return 0ULL;
    }

    bool closeLocked(uint64_t h, uint32_t pid, bool anyPid) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].handle == h &&
                (anyPid || m_slots[i].ownerPid == pid)) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u && m_dsuiActive > 0u) --m_dsuiActive;
                else if (k == 2u && m_richedActive > 0u) --m_richedActive;
                else if (k == 3u && m_bcpActive > 0u) --m_bcpActive;
                return true;
            }
        }
        return false;
    }

    bool closeBcpByKeyLocked(uint64_t key, uint32_t pid) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].kind == 3u &&
                m_slots[i].ownerPid == pid && m_slots[i].data0 == key) {
                m_slots[i] = HandleSlot{};
                if (m_bcpActive > 0u) --m_bcpActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM119Engine& get() noexcept {
        static BareMetalM119Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_d3dc40Ops = m_dsuiOps = m_richedOps = m_bcpOps = 0u;
        m_dsuiActive = m_richedActive = m_bcpActive = 0u;
        m_reclaimedDsui = m_reclaimedRiched = m_reclaimedBcp = 0u;
        m_apOpsTotal = m_dsuiOpened = m_richedOpened = m_bcpOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaD3dc40DsuiRichBcpOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M119_OP_D3DC40_NOTE:
                ++m_d3dc40Ops; req.result0 = m_d3dc40Ops; return 0ULL;
            case micant::abi::MICA_M119_OP_DSUI_OPEN: {
                ++m_dsuiOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_DSUI_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M119_OP_DSUI_CLOSE: {
                ++m_dsuiOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M119_OP_DSUI_NOTE:
                ++m_dsuiOps; req.result0 = m_dsuiOps; return 0ULL;
            case micant::abi::MICA_M119_OP_RICHED_OPEN: {
                ++m_richedOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_RICHED_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M119_OP_RICHED_CLOSE: {
                ++m_richedOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M119_OP_RICHED_NOTE:
                ++m_richedOps; req.result0 = m_richedOps; return 0ULL;
            case micant::abi::MICA_M119_OP_BCP_OPEN: {
                ++m_bcpOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_BCP_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M119_OP_BCP_CLOSE: {
                ++m_bcpOps;
                bool ok = (req.handle != 0ULL) ? closeLocked(req.handle, pid, false) : closeBcpByKeyLocked(req.val64, pid);
                if (!ok) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M119_OP_BCP_NOTE:
                ++m_bcpOps; req.result0 = m_bcpOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_DSUI_HANDLE_TAG) ++m_dsuiOps;
        else if (tag16 == micant::abi::MICA_RICHED_HANDLE_TAG) ++m_richedOps;
        else if (tag16 == micant::abi::MICA_BCP_HANDLE_TAG) ++m_bcpOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dsuiActive > 0u) --m_dsuiActive; ++m_reclaimedDsui; }
                else if (k == 2u) { if (m_richedActive > 0u) --m_richedActive; ++m_reclaimedRiched; }
                else if (k == 3u) { if (m_bcpActive > 0u) --m_bcpActive; ++m_reclaimedBcp; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM119Telemetry& out, uint32_t wdk584Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM119Telemetry{};
        out.magic           = micant::abi::MICA_M119_MAGIC;
        out.knownDllCount   = 190u; // LANDMARK #190 Sovereign Known System32 DLLs!
        out.apiSetCount     = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount  = 584u; // LANDMARK 584 Unique WDK Exports!
        out.d3dc40Ops       = m_d3dc40Ops;
        out.dsuiOps         = m_dsuiOps;
        out.richedOps       = m_richedOps;
        out.bcpOps          = m_bcpOps;
        out.dsuiActive      = m_dsuiActive;
        out.richedActive    = m_richedActive;
        out.bcpActive       = m_bcpActive;
        out.reclaimedDsui   = m_reclaimedDsui;
        out.reclaimedRiched = m_reclaimedRiched;
        out.reclaimedBcp    = m_reclaimedBcp;
        out.apOpsTotal      = m_apOpsTotal;
        out.wdk584Calls     = wdk584Calls;
        out.dsuiOpened      = m_dsuiOpened;
        out.richedOpened    = m_richedOpened;
        out.bcpOpened       = m_bcpOpened;
    }
};

} // namespace micant::km::m119_baremetal
