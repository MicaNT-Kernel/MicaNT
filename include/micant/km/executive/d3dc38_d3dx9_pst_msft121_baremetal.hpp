#pragma once
// ============================================================================
// MicaNT: Milestone 121 MEGA LANDMARK Ring-0 Executive (#600 WDK & 198 DLLs!)
//   d3dcompiler_38.dll (195th), d3dx9_43.dll (196th),
//   pstorec.dll (197th), msftedit.dll (198th)
//   Disjoint Extended 16-Bit Tags: 0xFF31 (D3DX9) / 0xFF32 (PSTORE) / 0xFF33 (MSFTED)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m121_baremetal {

class BareMetalM121Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=D3DX9 (0xFF31), 2=PSTORE (0xFF32), 3=MSFTED (0xFF33)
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
    uint32_t   m_d3dc38Ops{0u};
    uint32_t   m_d3dx9Ops{0u};
    uint32_t   m_pstoreOps{0u};
    uint32_t   m_msftedOps{0u};
    uint32_t   m_d3dx9Active{0u};
    uint32_t   m_pstoreActive{0u};
    uint32_t   m_msftedActive{0u};
    uint32_t   m_reclaimedD3dx9{0u};
    uint32_t   m_reclaimedPstore{0u};
    uint32_t   m_reclaimedMsfted{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_d3dx9Opened{0u};
    uint32_t   m_pstoreOpened{0u};
    uint32_t   m_msftedOpened{0u};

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
                if (kind == 1u) { ++m_d3dx9Active; ++m_d3dx9Opened; }
                else if (kind == 2u) { ++m_pstoreActive; ++m_pstoreOpened; }
                else if (kind == 3u) { ++m_msftedActive; ++m_msftedOpened; }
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
                if (k == 1u && m_d3dx9Active > 0u) --m_d3dx9Active;
                else if (k == 2u && m_pstoreActive > 0u) --m_pstoreActive;
                else if (k == 3u && m_msftedActive > 0u) --m_msftedActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM121Engine& get() noexcept {
        static BareMetalM121Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_d3dc38Ops = m_d3dx9Ops = m_pstoreOps = m_msftedOps = 0u;
        m_d3dx9Active = m_pstoreActive = m_msftedActive = 0u;
        m_reclaimedD3dx9 = m_reclaimedPstore = m_reclaimedMsfted = 0u;
        m_apOpsTotal = m_d3dx9Opened = m_pstoreOpened = m_msftedOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaD3dc38D3dx9PstMsftOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M121_OP_D3DC38_NOTE:
                ++m_d3dc38Ops; req.result0 = m_d3dc38Ops; return 0ULL;
            case micant::abi::MICA_M121_OP_D3DX9_OPEN: {
                ++m_d3dx9Ops;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_D3DX9_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M121_OP_D3DX9_CLOSE: {
                ++m_d3dx9Ops;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M121_OP_D3DX9_NOTE:
                ++m_d3dx9Ops; req.result0 = m_d3dx9Ops; return 0ULL;
            case micant::abi::MICA_M121_OP_PSTORE_OPEN: {
                ++m_pstoreOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_PSTORE_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M121_OP_PSTORE_CLOSE: {
                ++m_pstoreOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M121_OP_PSTORE_NOTE:
                ++m_pstoreOps; req.result0 = m_pstoreOps; return 0ULL;
            case micant::abi::MICA_M121_OP_MSFTED_OPEN: {
                ++m_msftedOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_MSFTED_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M121_OP_MSFTED_CLOSE: {
                ++m_msftedOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M121_OP_MSFTED_NOTE:
                ++m_msftedOps; req.result0 = m_msftedOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_D3DX9_HANDLE_TAG) ++m_d3dx9Ops;
        else if (tag16 == micant::abi::MICA_PSTORE_HANDLE_TAG) ++m_pstoreOps;
        else if (tag16 == micant::abi::MICA_MSFTED_HANDLE_TAG) ++m_msftedOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_d3dx9Active > 0u) --m_d3dx9Active; ++m_reclaimedD3dx9; }
                else if (k == 2u) { if (m_pstoreActive > 0u) --m_pstoreActive; ++m_reclaimedPstore; }
                else if (k == 3u) { if (m_msftedActive > 0u) --m_msftedActive; ++m_reclaimedMsfted; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM121Telemetry& out, uint32_t wdk600Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM121Telemetry{};
        out.magic           = micant::abi::MICA_M121_MAGIC;
        out.knownDllCount   = 198u; // 198 Sovereign Known System32 DLLs!
        out.apiSetCount     = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount  = 600u; // MEGA LANDMARK #600 UNIQUE WDK EXPORTS!!
        out.d3dc38Ops       = m_d3dc38Ops;
        out.d3dx9Ops        = m_d3dx9Ops;
        out.pstoreOps       = m_pstoreOps;
        out.msftedOps       = m_msftedOps;
        out.d3dx9Active     = m_d3dx9Active;
        out.pstoreActive    = m_pstoreActive;
        out.msftedActive    = m_msftedActive;
        out.reclaimedD3dx9  = m_reclaimedD3dx9;
        out.reclaimedPstore = m_reclaimedPstore;
        out.reclaimedMsfted = m_reclaimedMsfted;
        out.apOpsTotal      = m_apOpsTotal;
        out.wdk600Calls     = wdk600Calls;
        out.d3dx9Opened     = m_d3dx9Opened;
        out.pstoreOpened    = m_pstoreOpened;
        out.msftedOpened    = m_msftedOpened;
    }
};

} // namespace micant::km::m121_baremetal
