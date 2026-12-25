#pragma once
// ============================================================================
// MicaNT: Milestone 114 LANDMARK 170 Known DLLs Ring-0 Executive
//   xaudio2_8.dll (167th), d3dcompiler_43.dll (168th),
//   xinput1_3.dll (169th), sspicli.dll (#170 LANDMARK!)
//   Disjoint Extended 16-Bit Tags: 0xFF1C (XA28) / 0xFF1D (SSPICRED) / 0xFF1E (SSPICTX)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m114_baremetal {

class BareMetalM114Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=XA28 (0xFF1C), 2=SSPICRED (0xFF1D), 3=SSPICTX (0xFF1E)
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
    uint32_t   m_xa28Ops{0u};
    uint32_t   m_d3dc43Ops{0u};
    uint32_t   m_xi3Ops{0u};
    uint32_t   m_sspiOps{0u};
    uint32_t   m_xa28Active{0u};
    uint32_t   m_credActive{0u};
    uint32_t   m_ctxActive{0u};
    uint32_t   m_reclaimedXa28{0u};
    uint32_t   m_reclaimedCred{0u};
    uint32_t   m_reclaimedCtx{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_xa28Opened{0u};
    uint32_t   m_credOpened{0u};
    uint32_t   m_ctxOpened{0u};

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
                if (kind == 1u) { ++m_xa28Active; ++m_xa28Opened; }
                else if (kind == 2u) { ++m_credActive; ++m_credOpened; }
                else if (kind == 3u) { ++m_ctxActive; ++m_ctxOpened; }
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
                if (k == 1u && m_xa28Active > 0u) --m_xa28Active;
                else if (k == 2u && m_credActive > 0u) --m_credActive;
                else if (k == 3u && m_ctxActive > 0u) --m_ctxActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM114Engine& get() noexcept {
        static BareMetalM114Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_xa28Ops = m_d3dc43Ops = m_xi3Ops = m_sspiOps = 0u;
        m_xa28Active = m_credActive = m_ctxActive = 0u;
        m_reclaimedXa28 = m_reclaimedCred = m_reclaimedCtx = 0u;
        m_apOpsTotal = m_xa28Opened = m_credOpened = m_ctxOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaXa8D3dc43Xi3SspiOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M114_OP_XA28_OPEN: {
                ++m_xa28Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_XA28_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_XA28_CLOSE: {
                ++m_xa28Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_XA28_NOTE: {
                ++m_xa28Ops;
                req.result0 = m_xa28Ops;
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_D3DC43_NOTE: {
                ++m_d3dc43Ops;
                req.result0 = m_d3dc43Ops;
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_XI3_NOTE: {
                ++m_xi3Ops;
                req.result0 = m_xi3Ops;
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_CRED_OPEN: {
                ++m_sspiOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_SSPICRED_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_CRED_CLOSE: {
                ++m_sspiOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_CTX_OPEN: {
                ++m_sspiOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_SSPICTX_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_CTX_CLOSE: {
                ++m_sspiOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M114_OP_SSPI_NOTE: {
                ++m_sspiOps;
                req.result0 = m_sspiOps;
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
        if (tag16 == micant::abi::MICA_XA28_HANDLE_TAG) ++m_xa28Ops;
        else if (tag16 == micant::abi::MICA_SSPICRED_HANDLE_TAG ||
                 tag16 == micant::abi::MICA_SSPICTX_HANDLE_TAG) ++m_sspiOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_xa28Active > 0u) --m_xa28Active; ++m_reclaimedXa28; }
                else if (k == 2u) { if (m_credActive > 0u) --m_credActive; ++m_reclaimedCred; }
                else if (k == 3u) { if (m_ctxActive > 0u) --m_ctxActive; ++m_reclaimedCtx; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM114Telemetry& out, uint32_t wdk544Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM114Telemetry{};
        out.magic             = micant::abi::MICA_M114_MAGIC;
        out.knownDllCount     = 170u; // LANDMARK 170 Known System32 DLLs!
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 544u; // LANDMARK 544 Unique WDK Exports!
        out.xa28Ops           = m_xa28Ops;
        out.d3dc43Ops         = m_d3dc43Ops;
        out.xi3Ops            = m_xi3Ops;
        out.sspiOps           = m_sspiOps;
        out.xa28HandlesActive = m_xa28Active;
        out.credHandlesActive = m_credActive;
        out.ctxHandlesActive  = m_ctxActive;
        out.reclaimedXa28     = m_reclaimedXa28;
        out.reclaimedCred     = m_reclaimedCred;
        out.reclaimedCtx      = m_reclaimedCtx;
        out.apOpsTotal        = m_apOpsTotal;
        out.wdk544Calls       = wdk544Calls;
        out.xa28Opened        = m_xa28Opened;
        out.credOpened        = m_credOpened;
        out.ctxOpened         = m_ctxOpened;
    }
};

} // namespace micant::km::m114_baremetal
