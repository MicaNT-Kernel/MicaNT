#pragma once
// ============================================================================
// MicaNT: Milestone 122 DOUBLE-CENTURY LANDMARK Ring-0 Executive (202 DLLs!!)
//   d3dcompiler_37.dll (199th), d3dx9_42.dll (#200 DOUBLE-CENTURY!),
//   computecore.dll (201st), computenetwork.dll (202nd)
//   Disjoint Extended 16-Bit Tags: 0xFF34 (DX942) / 0xFF35 (HCS) / 0xFF36 (HCN)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m122_baremetal {

class BareMetalM122Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DX942 (0xFF34), 2=HCS (0xFF35), 3=HCN (0xFF36)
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
    uint32_t   m_d3dc37Ops{0u};
    uint32_t   m_dx942Ops{0u};
    uint32_t   m_hcsOps{0u};
    uint32_t   m_hcnOps{0u};
    uint32_t   m_dx942Active{0u};
    uint32_t   m_hcsActive{0u};
    uint32_t   m_hcnActive{0u};
    uint32_t   m_reclaimedDx942{0u};
    uint32_t   m_reclaimedHcs{0u};
    uint32_t   m_reclaimedHcn{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dx942Opened{0u};
    uint32_t   m_hcsOpened{0u};
    uint32_t   m_hcnOpened{0u};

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
                if (kind == 1u) { ++m_dx942Active; ++m_dx942Opened; }
                else if (kind == 2u) { ++m_hcsActive; ++m_hcsOpened; }
                else if (kind == 3u) { ++m_hcnActive; ++m_hcnOpened; }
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
                if (k == 1u && m_dx942Active > 0u) --m_dx942Active;
                else if (k == 2u && m_hcsActive > 0u) --m_hcsActive;
                else if (k == 3u && m_hcnActive > 0u) --m_hcnActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM122Engine& get() noexcept {
        static BareMetalM122Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_d3dc37Ops = m_dx942Ops = m_hcsOps = m_hcnOps = 0u;
        m_dx942Active = m_hcsActive = m_hcnActive = 0u;
        m_reclaimedDx942 = m_reclaimedHcs = m_reclaimedHcn = 0u;
        m_apOpsTotal = m_dx942Opened = m_hcsOpened = m_hcnOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaD3dc37Dx942HcsHcnOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M122_OP_D3DC37_NOTE:
                ++m_d3dc37Ops; req.result0 = m_d3dc37Ops; return 0ULL;
            case micant::abi::MICA_M122_OP_DX942_OPEN: {
                ++m_dx942Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DX942_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M122_OP_DX942_CLOSE: {
                ++m_dx942Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M122_OP_DX942_NOTE:
                ++m_dx942Ops; req.result0 = m_dx942Ops; return 0ULL;
            case micant::abi::MICA_M122_OP_HCS_OPEN: {
                ++m_hcsOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_HCS_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M122_OP_HCS_CLOSE: {
                ++m_hcsOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M122_OP_HCS_NOTE:
                ++m_hcsOps; req.result0 = m_hcsOps; return 0ULL;
            case micant::abi::MICA_M122_OP_HCN_OPEN: {
                ++m_hcnOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_HCN_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M122_OP_HCN_CLOSE: {
                ++m_hcnOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M122_OP_HCN_NOTE:
                ++m_hcnOps; req.result0 = m_hcnOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DX942_HANDLE_TAG) ++m_dx942Ops;
        else if (tag16 == micant::abi::MICA_HCS_HANDLE_TAG) ++m_hcsOps;
        else if (tag16 == micant::abi::MICA_HCN_HANDLE_TAG) ++m_hcnOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dx942Active > 0u) --m_dx942Active; ++m_reclaimedDx942; }
                else if (k == 2u) { if (m_hcsActive > 0u) --m_hcsActive; ++m_reclaimedHcs; }
                else if (k == 3u) { if (m_hcnActive > 0u) --m_hcnActive; ++m_reclaimedHcn; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM122Telemetry& out, uint32_t wdk608Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM122Telemetry{};
        out.magic          = micant::abi::MICA_M122_MAGIC;
        out.knownDllCount  = 202u; // DOUBLE-CENTURY LANDMARK 202 Sovereign Known System32 DLLs!!
        out.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount = 608u; // 608 Unique WDK Exports (604 micadiag.sys IAT!)
        out.d3dc37Ops      = m_d3dc37Ops;
        out.dx942Ops       = m_dx942Ops;
        out.hcsOps         = m_hcsOps;
        out.hcnOps         = m_hcnOps;
        out.dx942Active    = m_dx942Active;
        out.hcsActive      = m_hcsActive;
        out.hcnActive      = m_hcnActive;
        out.reclaimedDx942 = m_reclaimedDx942;
        out.reclaimedHcs   = m_reclaimedHcs;
        out.reclaimedHcn   = m_reclaimedHcn;
        out.apOpsTotal     = m_apOpsTotal;
        out.wdk608Calls    = wdk608Calls;
        out.dx942Opened    = m_dx942Opened;
        out.hcsOpened      = m_hcsOpened;
        out.hcnOpened      = m_hcnOpened;
    }
};

} // namespace micant::km::m122_baremetal
