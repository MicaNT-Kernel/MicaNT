#pragma once
// ============================================================================
// MicaNT: Milestone 118 LANDMARK Ring-0 Executive (201 API-Sets & 186 DLLs!)
//   d3dcompiler_41.dll (183rd), dpnet.dll (184th),
//   ntdsbcli.dll (185th), wmi.dll (186th)
//   Disjoint Extended 16-Bit Tags: 0xFF28 (DPNET) / 0xFF29 (NTDSBK) / 0xFF2A (WMITRACE)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m118_baremetal {

class BareMetalM118Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=DPNET (0xFF28), 2=NTDSBK (0xFF29), 3=WMITRACE (0xFF2A)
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
    uint32_t   m_d3dc41Ops{0u};
    uint32_t   m_dpnetOps{0u};
    uint32_t   m_ntdsbkOps{0u};
    uint32_t   m_wmiOps{0u};
    uint32_t   m_dpnetActive{0u};
    uint32_t   m_ntdsbkActive{0u};
    uint32_t   m_wmiActive{0u};
    uint32_t   m_reclaimedDpnet{0u};
    uint32_t   m_reclaimedNtdsbk{0u};
    uint32_t   m_reclaimedWmi{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_dpnetOpened{0u};
    uint32_t   m_ntdsbkOpened{0u};
    uint32_t   m_wmiOpened{0u};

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
                if (kind == 1u) { ++m_dpnetActive; ++m_dpnetOpened; }
                else if (kind == 2u) { ++m_ntdsbkActive; ++m_ntdsbkOpened; }
                else if (kind == 3u) { ++m_wmiActive; ++m_wmiOpened; }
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
                if (k == 1u && m_dpnetActive > 0u) --m_dpnetActive;
                else if (k == 2u && m_ntdsbkActive > 0u) --m_ntdsbkActive;
                else if (k == 3u && m_wmiActive > 0u) --m_wmiActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM118Engine& get() noexcept {
        static BareMetalM118Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_d3dc41Ops = m_dpnetOps = m_ntdsbkOps = m_wmiOps = 0u;
        m_dpnetActive = m_ntdsbkActive = m_wmiActive = 0u;
        m_reclaimedDpnet = m_reclaimedNtdsbk = m_reclaimedWmi = 0u;
        m_apOpsTotal = m_dpnetOpened = m_ntdsbkOpened = m_wmiOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M118_OP_D3DC41_NOTE:
                ++m_d3dc41Ops; req.result0 = m_d3dc41Ops; return 0ULL;
            case micant::abi::MICA_M118_OP_DPNET_OPEN: {
                ++m_dpnetOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_DPNET_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M118_OP_DPNET_CLOSE: {
                ++m_dpnetOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M118_OP_DPNET_NOTE:
                ++m_dpnetOps; req.result0 = m_dpnetOps; return 0ULL;
            case micant::abi::MICA_M118_OP_NTDSBK_OPEN: {
                ++m_ntdsbkOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_NTDSBK_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M118_OP_NTDSBK_CLOSE: {
                ++m_ntdsbkOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M118_OP_NTDSBK_NOTE:
                ++m_ntdsbkOps; req.result0 = m_ntdsbkOps; return 0ULL;
            case micant::abi::MICA_M118_OP_WMITRACE_OPEN: {
                ++m_wmiOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_WMITRACE_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M118_OP_WMITRACE_CLOSE: {
                ++m_wmiOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M118_OP_WMITRACE_NOTE:
                ++m_wmiOps; req.result0 = m_wmiOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_DPNET_HANDLE_TAG) ++m_dpnetOps;
        else if (tag16 == micant::abi::MICA_NTDSBK_HANDLE_TAG) ++m_ntdsbkOps;
        else if (tag16 == micant::abi::MICA_WMITRACE_HANDLE_TAG) ++m_wmiOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_dpnetActive > 0u) --m_dpnetActive; ++m_reclaimedDpnet; }
                else if (k == 2u) { if (m_ntdsbkActive > 0u) --m_ntdsbkActive; ++m_reclaimedNtdsbk; }
                else if (k == 3u) { if (m_wmiActive > 0u) --m_wmiActive; ++m_reclaimedWmi; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM118Telemetry& out, uint32_t wdk576Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM118Telemetry{};
        out.magic           = micant::abi::MICA_M118_MAGIC;
        out.knownDllCount   = 186u; // 186 Known System32 DLLs!
        out.apiSetCount     = micant::abi::MICA_APISET_CONTRACT_COUNT; // LANDMARK 201 API-Sets (200+!)
        out.wdkExportCount  = 576u; // LANDMARK 576 Unique WDK Exports!
        out.d3dc41Ops       = m_d3dc41Ops;
        out.dpnetOps        = m_dpnetOps;
        out.ntdsbkOps       = m_ntdsbkOps;
        out.wmiOps          = m_wmiOps;
        out.dpnetActive     = m_dpnetActive;
        out.ntdsbkActive    = m_ntdsbkActive;
        out.wmiActive       = m_wmiActive;
        out.reclaimedDpnet  = m_reclaimedDpnet;
        out.reclaimedNtdsbk = m_reclaimedNtdsbk;
        out.reclaimedWmi    = m_reclaimedWmi;
        out.apOpsTotal      = m_apOpsTotal;
        out.wdk576Calls     = wdk576Calls;
        out.dpnetOpened     = m_dpnetOpened;
        out.ntdsbkOpened    = m_ntdsbkOpened;
        out.wmiOpened       = m_wmiOpened;
    }
};

} // namespace micant::km::m118_baremetal
