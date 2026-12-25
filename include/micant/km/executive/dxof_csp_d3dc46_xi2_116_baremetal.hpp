#pragma once
// ============================================================================
// MicaNT: Milestone 116 Ring-0 Executive (178 Known DLLs & LANDMARK 560 WDK!)
//   d3dxof.dll (175th), cryptsp.dll (176th),
//   d3dcompiler_46.dll (177th), xinput1_2.dll (178th)
//   Disjoint Extended 16-Bit Tags: 0xFF22 (D3DXOF) / 0xFF23 (CRYPTSP) / 0xFF24 (CRYPTHASH)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m116_baremetal {

class BareMetalM116Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=D3DXOF (0xFF22), 2=CRYPTSP (0xFF23), 3=CRYPTHASH (0xFF24)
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
    uint32_t   m_dxofOps{0u};
    uint32_t   m_cspOps{0u};
    uint32_t   m_d3dc46Ops{0u};
    uint32_t   m_xi2Ops{0u};
    uint32_t   m_dxofActive{0u};
    uint32_t   m_cspActive{0u};
    uint32_t   m_hashActive{0u};
    uint32_t   m_reclaimedDxof{0u};
    uint32_t   m_reclaimedCsp{0u};
    uint32_t   m_reclaimedHash{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dxofOpened{0u};
    uint32_t   m_cspOpened{0u};
    uint32_t   m_hashOpened{0u};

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
                if (kind == 1u) { ++m_dxofActive; ++m_dxofOpened; }
                else if (kind == 2u) { ++m_cspActive; ++m_cspOpened; }
                else if (kind == 3u) { ++m_hashActive; ++m_hashOpened; }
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
                if (k == 1u && m_dxofActive > 0u) --m_dxofActive;
                else if (k == 2u && m_cspActive > 0u) --m_cspActive;
                else if (k == 3u && m_hashActive > 0u) --m_hashActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM116Engine& get() noexcept {
        static BareMetalM116Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_dxofOps = m_cspOps = m_d3dc46Ops = m_xi2Ops = 0u;
        m_dxofActive = m_cspActive = m_hashActive = 0u;
        m_reclaimedDxof = m_reclaimedCsp = m_reclaimedHash = 0u;
        m_apOpsTotal = m_dxofOpened = m_cspOpened = m_hashOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaDxofCspD3dc46Xi2OpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M116_OP_DXOF_OPEN: {
                ++m_dxofOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DXOF_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_DXOF_CLOSE: {
                ++m_dxofOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_DXOF_NOTE: {
                ++m_dxofOps;
                req.result0 = m_dxofOps;
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_CSP_OPEN: {
                ++m_cspOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_CRYPTSP_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_CSP_CLOSE: {
                ++m_cspOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_HASH_OPEN: {
                ++m_cspOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_CRYPTHASH_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_HASH_CLOSE: {
                ++m_cspOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_CSP_NOTE: {
                ++m_cspOps;
                req.result0 = m_cspOps;
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_D3DC46_NOTE: {
                ++m_d3dc46Ops;
                req.result0 = m_d3dc46Ops;
                return 0ULL;
            }
            case micant::abi::MICA_M116_OP_XI2_NOTE: {
                ++m_xi2Ops;
                req.result0 = m_xi2Ops;
                return 0ULL;
            }
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DXOF_HANDLE_TAG) ++m_dxofOps;
        else if (tag16 == micant::abi::MICA_CRYPTSP_HANDLE_TAG ||
                 tag16 == micant::abi::MICA_CRYPTHASH_HANDLE_TAG) ++m_cspOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dxofActive > 0u) --m_dxofActive; ++m_reclaimedDxof; }
                else if (k == 2u) { if (m_cspActive > 0u) --m_cspActive; ++m_reclaimedCsp; }
                else if (k == 3u) { if (m_hashActive > 0u) --m_hashActive; ++m_reclaimedHash; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM116Telemetry& out, uint32_t wdk560Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM116Telemetry{};
        out.magic             = micant::abi::MICA_M116_MAGIC;
        out.knownDllCount     = 178u;
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 560u; // LANDMARK 560 Unique WDK Exports!
        out.dxofOps           = m_dxofOps;
        out.cspOps            = m_cspOps;
        out.d3dc46Ops         = m_d3dc46Ops;
        out.xi2Ops            = m_xi2Ops;
        out.dxofHandlesActive = m_dxofActive;
        out.cspHandlesActive  = m_cspActive;
        out.hashHandlesActive = m_hashActive;
        out.reclaimedDxof     = m_reclaimedDxof;
        out.reclaimedCsp      = m_reclaimedCsp;
        out.reclaimedHash     = m_reclaimedHash;
        out.apOpsTotal        = m_apOpsTotal;
        out.wdk560Calls       = wdk560Calls;
        out.dxofOpened        = m_dxofOpened;
        out.cspOpened         = m_cspOpened;
        out.hashOpened        = m_hashOpened;
    }
};

} // namespace micant::km::m116_baremetal
