#pragma once
// ============================================================================
// MicaNT: Milestone 126 Ring-0 Executive (218 DLLs, 233 API-Sets, 640 WDK!)
//   d3dx9_38.dll (215th), mfplay.dll (216th),
//   bcryptprimitives.dll (217th), xinputuap.dll (218th)
//   Disjoint Extended 16-Bit Tags: 0xFF40 (DX938) / 0xFF41 (MFPLAY) / 0xFF42 (BCPRIM)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m126_baremetal {

class BareMetalM126Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DX938 (0xFF40), 2=MFPLAY (0xFF41), 3=BCPRIM (0xFF42)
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
    uint32_t   m_dx938Ops{0u};
    uint32_t   m_mfpOps{0u};
    uint32_t   m_bcprimOps{0u};
    uint32_t   m_xiuapOps{0u};
    uint32_t   m_dx938Active{0u};
    uint32_t   m_mfpActive{0u};
    uint32_t   m_bcprimActive{0u};
    uint32_t   m_reclaimedDx938{0u};
    uint32_t   m_reclaimedMfp{0u};
    uint32_t   m_reclaimedBcprim{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dx938Opened{0u};
    uint32_t   m_mfpOpened{0u};
    uint32_t   m_bcprimOpened{0u};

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
                if (kind == 1u) { ++m_dx938Active; ++m_dx938Opened; }
                else if (kind == 2u) { ++m_mfpActive; ++m_mfpOpened; }
                else if (kind == 3u) { ++m_bcprimActive; ++m_bcprimOpened; }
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
                if (k == 1u && m_dx938Active > 0u) --m_dx938Active;
                else if (k == 2u && m_mfpActive > 0u) --m_mfpActive;
                else if (k == 3u && m_bcprimActive > 0u) --m_bcprimActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM126Engine& get() noexcept {
        static BareMetalM126Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_dx938Ops = m_mfpOps = m_bcprimOps = m_xiuapOps = 0u;
        m_dx938Active = m_mfpActive = m_bcprimActive = 0u;
        m_reclaimedDx938 = m_reclaimedMfp = m_reclaimedBcprim = 0u;
        m_apOpsTotal = m_dx938Opened = m_mfpOpened = m_bcprimOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaDx938MfpBcprimXiuapOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M126_OP_DX938_OPEN: {
                ++m_dx938Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DX938_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M126_OP_DX938_CLOSE: {
                ++m_dx938Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M126_OP_DX938_NOTE:
                ++m_dx938Ops; req.result0 = m_dx938Ops; return 0ULL;
            case micant::abi::MICA_M126_OP_MFP_OPEN: {
                ++m_mfpOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_MFPLAY_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M126_OP_MFP_CLOSE: {
                ++m_mfpOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M126_OP_MFP_NOTE:
                ++m_mfpOps; req.result0 = m_mfpOps; return 0ULL;
            case micant::abi::MICA_M126_OP_BCPRIM_OPEN: {
                ++m_bcprimOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_BCPRIM_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M126_OP_BCPRIM_CLOSE: {
                ++m_bcprimOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M126_OP_BCPRIM_NOTE:
                ++m_bcprimOps; req.result0 = m_bcprimOps; return 0ULL;
            case micant::abi::MICA_M126_OP_XIUAP_NOTE:
                ++m_xiuapOps; req.result0 = m_xiuapOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DX938_HANDLE_TAG) ++m_dx938Ops;
        else if (tag16 == micant::abi::MICA_MFPLAY_HANDLE_TAG) ++m_mfpOps;
        else if (tag16 == micant::abi::MICA_BCPRIM_HANDLE_TAG) ++m_bcprimOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dx938Active > 0u) --m_dx938Active; ++m_reclaimedDx938; }
                else if (k == 2u) { if (m_mfpActive > 0u) --m_mfpActive; ++m_reclaimedMfp; }
                else if (k == 3u) { if (m_bcprimActive > 0u) --m_bcprimActive; ++m_reclaimedBcprim; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM126Telemetry& out, uint32_t wdk640Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM126Telemetry{};
        out.magic           = micant::abi::MICA_M126_MAGIC;
        out.knownDllCount   = 218u; // 218 Sovereign Known System32 DLLs!
        out.apiSetCount     = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount  = 640u; // 640 Unique WDK Exports (636 micadiag.sys IAT!)
        out.dx938Ops        = m_dx938Ops;
        out.mfpOps          = m_mfpOps;
        out.bcprimOps       = m_bcprimOps;
        out.xiuapOps        = m_xiuapOps;
        out.dx938Active     = m_dx938Active;
        out.mfpActive       = m_mfpActive;
        out.bcprimActive    = m_bcprimActive;
        out.reclaimedDx938  = m_reclaimedDx938;
        out.reclaimedMfp    = m_reclaimedMfp;
        out.reclaimedBcprim = m_reclaimedBcprim;
        out.apOpsTotal      = m_apOpsTotal;
        out.wdk640Calls     = wdk640Calls;
        out.dx938Opened     = m_dx938Opened;
        out.mfpOpened       = m_mfpOpened;
        out.bcprimOpened    = m_bcprimOpened;
    }
};

} // namespace micant::km::m126_baremetal
