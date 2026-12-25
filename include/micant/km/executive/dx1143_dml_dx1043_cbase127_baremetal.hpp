#pragma once
// ============================================================================
// MicaNT: Milestone 127 LANDMARK Ring-0 Executive (#222 DLLs, 237 API-Sets, 648 WDK!)
//   d3dx11_43.dll (219th), directml.dll (#220 LANDMARK!),
//   d3dx10_43.dll (221st), cryptbase.dll (222nd)
//   Disjoint Extended 16-Bit Tags: 0xFF43 (DX1143) / 0xFF44 (DIRECTML) / 0xFF45 (DX1043)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m127_baremetal {

class BareMetalM127Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DX1143 (0xFF43), 2=DIRECTML (0xFF44), 3=DX1043 (0xFF45)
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
    uint32_t   m_dx1143Ops{0u};
    uint32_t   m_dmlOps{0u};
    uint32_t   m_dx1043Ops{0u};
    uint32_t   m_cbaseOps{0u};
    uint32_t   m_dx1143Active{0u};
    uint32_t   m_dmlActive{0u};
    uint32_t   m_dx1043Active{0u};
    uint32_t   m_reclaimedDx1143{0u};
    uint32_t   m_reclaimedDml{0u};
    uint32_t   m_reclaimedDx1043{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dx1143Opened{0u};
    uint32_t   m_dmlOpened{0u};
    uint32_t   m_dx1043Opened{0u};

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
                if (kind == 1u) { ++m_dx1143Active; ++m_dx1143Opened; }
                else if (kind == 2u) { ++m_dmlActive; ++m_dmlOpened; }
                else if (kind == 3u) { ++m_dx1043Active; ++m_dx1043Opened; }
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
                if (k == 1u && m_dx1143Active > 0u) --m_dx1143Active;
                else if (k == 2u && m_dmlActive > 0u) --m_dmlActive;
                else if (k == 3u && m_dx1043Active > 0u) --m_dx1043Active;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM127Engine& get() noexcept {
        static BareMetalM127Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_dx1143Ops = m_dmlOps = m_dx1043Ops = m_cbaseOps = 0u;
        m_dx1143Active = m_dmlActive = m_dx1043Active = 0u;
        m_reclaimedDx1143 = m_reclaimedDml = m_reclaimedDx1043 = 0u;
        m_apOpsTotal = m_dx1143Opened = m_dmlOpened = m_dx1043Opened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaDx1143DmlDx1043CbaseOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M127_OP_DX1143_OPEN: {
                ++m_dx1143Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DX1143_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M127_OP_DX1143_CLOSE: {
                ++m_dx1143Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M127_OP_DX1143_NOTE:
                ++m_dx1143Ops; req.result0 = m_dx1143Ops; return 0ULL;
            case micant::abi::MICA_M127_OP_DML_OPEN: {
                ++m_dmlOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_DIRECTML_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M127_OP_DML_CLOSE: {
                ++m_dmlOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M127_OP_DML_NOTE:
                ++m_dmlOps; req.result0 = m_dmlOps; return 0ULL;
            case micant::abi::MICA_M127_OP_DX1043_OPEN: {
                ++m_dx1043Ops;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_D3DX1043_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M127_OP_DX1043_CLOSE: {
                ++m_dx1043Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M127_OP_DX1043_NOTE:
                ++m_dx1043Ops; req.result0 = m_dx1043Ops; return 0ULL;
            case micant::abi::MICA_M127_OP_CBASE_NOTE:
                ++m_cbaseOps; req.result0 = m_cbaseOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DX1143_HANDLE_TAG) ++m_dx1143Ops;
        else if (tag16 == micant::abi::MICA_DIRECTML_HANDLE_TAG) ++m_dmlOps;
        else if (tag16 == micant::abi::MICA_D3DX1043_HANDLE_TAG) ++m_dx1043Ops;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dx1143Active > 0u) --m_dx1143Active; ++m_reclaimedDx1143; }
                else if (k == 2u) { if (m_dmlActive > 0u) --m_dmlActive; ++m_reclaimedDml; }
                else if (k == 3u) { if (m_dx1043Active > 0u) --m_dx1043Active; ++m_reclaimedDx1043; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM127Telemetry& out, uint32_t wdk648Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM127Telemetry{};
        out.magic           = micant::abi::MICA_M127_MAGIC;
        out.knownDllCount   = 222u; // LANDMARK #220+ -> 222 Sovereign Known System32 DLLs!
        out.apiSetCount     = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount  = 648u; // 648 Unique WDK Exports (644 micadiag.sys IAT!)
        out.dx1143Ops       = m_dx1143Ops;
        out.dmlOps          = m_dmlOps;
        out.dx1043Ops       = m_dx1043Ops;
        out.cbaseOps        = m_cbaseOps;
        out.dx1143Active    = m_dx1143Active;
        out.dmlActive       = m_dmlActive;
        out.dx1043Active    = m_dx1043Active;
        out.reclaimedDx1143 = m_reclaimedDx1143;
        out.reclaimedDml    = m_reclaimedDml;
        out.reclaimedDx1043 = m_reclaimedDx1043;
        out.apOpsTotal      = m_apOpsTotal;
        out.wdk648Calls     = wdk648Calls;
        out.dx1143Opened    = m_dx1143Opened;
        out.dmlOpened       = m_dmlOpened;
        out.dx1043Opened    = m_dx1043Opened;
    }
};

} // namespace micant::km::m127_baremetal
