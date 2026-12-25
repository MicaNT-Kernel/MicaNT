#pragma once
// ============================================================================
// MicaNT: Milestone 123 Ring-0 Executive (206 DLLs, 221 API-Sets, 616 WDK!)
//   d3dx9_41.dll (203rd), computestorage.dll (204th),
//   winhvplatform.dll (205th), webauthn.dll (206th)
//   Disjoint Extended 16-Bit Tags: 0xFF37 (DX941) / 0xFF38 (WHP) / 0xFF39 (WEBAUTHN)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m123_baremetal {

class BareMetalM123Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DX941 (0xFF37), 2=WHP (0xFF38), 3=WEBAUTHN (0xFF39)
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
    uint32_t   m_dx941Ops{0u};
    uint32_t   m_hcsStOps{0u};
    uint32_t   m_whpOps{0u};
    uint32_t   m_webAuthnOps{0u};
    uint32_t   m_dx941Active{0u};
    uint32_t   m_whpActive{0u};
    uint32_t   m_webAuthnActive{0u};
    uint32_t   m_reclaimedDx941{0u};
    uint32_t   m_reclaimedWhp{0u};
    uint32_t   m_reclaimedWebAuthn{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dx941Opened{0u};
    uint32_t   m_whpOpened{0u};
    uint32_t   m_webAuthnOpened{0u};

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
                if (kind == 1u) { ++m_dx941Active; ++m_dx941Opened; }
                else if (kind == 2u) { ++m_whpActive; ++m_whpOpened; }
                else if (kind == 3u) { ++m_webAuthnActive; ++m_webAuthnOpened; }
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
                if (k == 1u && m_dx941Active > 0u) --m_dx941Active;
                else if (k == 2u && m_whpActive > 0u) --m_whpActive;
                else if (k == 3u && m_webAuthnActive > 0u) --m_webAuthnActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM123Engine& get() noexcept {
        static BareMetalM123Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_dx941Ops = m_hcsStOps = m_whpOps = m_webAuthnOps = 0u;
        m_dx941Active = m_whpActive = m_webAuthnActive = 0u;
        m_reclaimedDx941 = m_reclaimedWhp = m_reclaimedWebAuthn = 0u;
        m_apOpsTotal = m_dx941Opened = m_whpOpened = m_webAuthnOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M123_OP_DX941_OPEN: {
                ++m_dx941Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DX941_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M123_OP_DX941_CLOSE: {
                ++m_dx941Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M123_OP_DX941_NOTE:
                ++m_dx941Ops; req.result0 = m_dx941Ops; return 0ULL;
            case micant::abi::MICA_M123_OP_HCSST_NOTE:
                ++m_hcsStOps; req.result0 = m_hcsStOps; return 0ULL;
            case micant::abi::MICA_M123_OP_WHP_OPEN: {
                ++m_whpOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_WHP_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M123_OP_WHP_CLOSE: {
                ++m_whpOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M123_OP_WHP_NOTE:
                ++m_whpOps; req.result0 = m_whpOps; return 0ULL;
            case micant::abi::MICA_M123_OP_WEBAUTHN_OPEN: {
                ++m_webAuthnOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_WEBAUTHN_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M123_OP_WEBAUTHN_CLOSE: {
                ++m_webAuthnOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M123_OP_WEBAUTHN_NOTE:
                ++m_webAuthnOps; req.result0 = m_webAuthnOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DX941_HANDLE_TAG) ++m_dx941Ops;
        else if (tag16 == micant::abi::MICA_WHP_HANDLE_TAG) ++m_whpOps;
        else if (tag16 == micant::abi::MICA_WEBAUTHN_HANDLE_TAG) ++m_webAuthnOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dx941Active > 0u) --m_dx941Active; ++m_reclaimedDx941; }
                else if (k == 2u) { if (m_whpActive > 0u) --m_whpActive; ++m_reclaimedWhp; }
                else if (k == 3u) { if (m_webAuthnActive > 0u) --m_webAuthnActive; ++m_reclaimedWebAuthn; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM123Telemetry& out, uint32_t wdk616Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM123Telemetry{};
        out.magic             = micant::abi::MICA_M123_MAGIC;
        out.knownDllCount     = 206u; // 206 Sovereign Known System32 DLLs!
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 616u; // 616 Unique WDK Exports (612 micadiag.sys IAT!)
        out.dx941Ops          = m_dx941Ops;
        out.hcsStOps          = m_hcsStOps;
        out.whpOps            = m_whpOps;
        out.webAuthnOps       = m_webAuthnOps;
        out.dx941Active       = m_dx941Active;
        out.whpActive         = m_whpActive;
        out.webAuthnActive    = m_webAuthnActive;
        out.reclaimedDx941    = m_reclaimedDx941;
        out.reclaimedWhp      = m_reclaimedWhp;
        out.reclaimedWebAuthn = m_reclaimedWebAuthn;
        out.apOpsTotal        = m_apOpsTotal;
        out.wdk616Calls       = wdk616Calls;
        out.dx941Opened       = m_dx941Opened;
        out.whpOpened         = m_whpOpened;
        out.webAuthnOpened    = m_webAuthnOpened;
    }
};

} // namespace micant::km::m123_baremetal
