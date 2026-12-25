#pragma once
// ============================================================================
// MicaNT: Milestone 125 Ring-0 Executive (214 DLLs, 229 API-Sets, 632 WDK!)
//   d3dx9_39.dll (211th), wslapi.dll (212th),
//   xapofx1_5.dll (213th), x3daudio1_7.dll (214th)
//   Disjoint Extended 16-Bit Tags: 0xFF3D (DX939) / 0xFF3E (WSL) / 0xFF3F (XAPOFX)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m125_baremetal {

class BareMetalM125Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DX939 (0xFF3D), 2=WSL (0xFF3E), 3=XAPOFX (0xFF3F)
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
    uint32_t   m_dx939Ops{0u};
    uint32_t   m_wslOps{0u};
    uint32_t   m_xapoOps{0u};
    uint32_t   m_x3dOps{0u};
    uint32_t   m_dx939Active{0u};
    uint32_t   m_wslActive{0u};
    uint32_t   m_xapoActive{0u};
    uint32_t   m_reclaimedDx939{0u};
    uint32_t   m_reclaimedWsl{0u};
    uint32_t   m_reclaimedXapo{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dx939Opened{0u};
    uint32_t   m_wslOpened{0u};
    uint32_t   m_xapoOpened{0u};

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
                if (kind == 1u) { ++m_dx939Active; ++m_dx939Opened; }
                else if (kind == 2u) { ++m_wslActive; ++m_wslOpened; }
                else if (kind == 3u) { ++m_xapoActive; ++m_xapoOpened; }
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
                if (k == 1u && m_dx939Active > 0u) --m_dx939Active;
                else if (k == 2u && m_wslActive > 0u) --m_wslActive;
                else if (k == 3u && m_xapoActive > 0u) --m_xapoActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM125Engine& get() noexcept {
        static BareMetalM125Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_dx939Ops = m_wslOps = m_xapoOps = m_x3dOps = 0u;
        m_dx939Active = m_wslActive = m_xapoActive = 0u;
        m_reclaimedDx939 = m_reclaimedWsl = m_reclaimedXapo = 0u;
        m_apOpsTotal = m_dx939Opened = m_wslOpened = m_xapoOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaDx939WslXapoX3dOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M125_OP_DX939_OPEN: {
                ++m_dx939Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DX939_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M125_OP_DX939_CLOSE: {
                ++m_dx939Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M125_OP_DX939_NOTE:
                ++m_dx939Ops; req.result0 = m_dx939Ops; return 0ULL;
            case micant::abi::MICA_M125_OP_WSL_OPEN: {
                ++m_wslOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_WSL_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M125_OP_WSL_CLOSE: {
                ++m_wslOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M125_OP_WSL_NOTE:
                ++m_wslOps; req.result0 = m_wslOps; return 0ULL;
            case micant::abi::MICA_M125_OP_XAPO_OPEN: {
                ++m_xapoOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_XAPOFX_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M125_OP_XAPO_CLOSE: {
                ++m_xapoOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M125_OP_XAPO_NOTE:
                ++m_xapoOps; req.result0 = m_xapoOps; return 0ULL;
            case micant::abi::MICA_M125_OP_X3D_NOTE:
                ++m_x3dOps; req.result0 = m_x3dOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DX939_HANDLE_TAG) ++m_dx939Ops;
        else if (tag16 == micant::abi::MICA_WSL_HANDLE_TAG) ++m_wslOps;
        else if (tag16 == micant::abi::MICA_XAPOFX_HANDLE_TAG) ++m_xapoOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dx939Active > 0u) --m_dx939Active; ++m_reclaimedDx939; }
                else if (k == 2u) { if (m_wslActive > 0u) --m_wslActive; ++m_reclaimedWsl; }
                else if (k == 3u) { if (m_xapoActive > 0u) --m_xapoActive; ++m_reclaimedXapo; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM125Telemetry& out, uint32_t wdk632Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM125Telemetry{};
        out.magic          = micant::abi::MICA_M125_MAGIC;
        out.knownDllCount  = 214u; // 214 Sovereign Known System32 DLLs!
        out.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount = 632u; // 632 Unique WDK Exports (628 micadiag.sys IAT!)
        out.dx939Ops       = m_dx939Ops;
        out.wslOps         = m_wslOps;
        out.xapoOps        = m_xapoOps;
        out.x3dOps         = m_x3dOps;
        out.dx939Active    = m_dx939Active;
        out.wslActive      = m_wslActive;
        out.xapoActive     = m_xapoActive;
        out.reclaimedDx939 = m_reclaimedDx939;
        out.reclaimedWsl   = m_reclaimedWsl;
        out.reclaimedXapo  = m_reclaimedXapo;
        out.apOpsTotal     = m_apOpsTotal;
        out.wdk632Calls    = wdk632Calls;
        out.dx939Opened    = m_dx939Opened;
        out.wslOpened      = m_wslOpened;
        out.xapoOpened     = m_xapoOpened;
    }
};

} // namespace micant::km::m125_baremetal
