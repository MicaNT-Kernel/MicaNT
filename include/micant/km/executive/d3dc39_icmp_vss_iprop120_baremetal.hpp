#pragma once
// ============================================================================
// MicaNT: Milestone 120 Ring-0 Executive (194 DLLs | 209 API-Sets | 592 WDK!)
//   d3dcompiler_39.dll (191st), icmp.dll (192nd),
//   vssapi.dll (193rd), iprop.dll (194th)
//   Disjoint Extended 16-Bit Tags: 0xFF2E (ICMP) / 0xFF2F (VSS) / 0xFF30 (IPROP)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m120_baremetal {

class BareMetalM120Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=ICMP (0xFF2E), 2=VSS (0xFF2F), 3=IPROP (0xFF30)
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
    uint32_t   m_d3dc39Ops{0u};
    uint32_t   m_icmpOps{0u};
    uint32_t   m_vssOps{0u};
    uint32_t   m_ipropOps{0u};
    uint32_t   m_icmpActive{0u};
    uint32_t   m_vssActive{0u};
    uint32_t   m_ipropActive{0u};
    uint32_t   m_reclaimedIcmp{0u};
    uint32_t   m_reclaimedVss{0u};
    uint32_t   m_reclaimedIprop{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_icmpOpened{0u};
    uint32_t   m_vssOpened{0u};
    uint32_t   m_ipropOpened{0u};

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
                if (kind == 1u) { ++m_icmpActive; ++m_icmpOpened; }
                else if (kind == 2u) { ++m_vssActive; ++m_vssOpened; }
                else if (kind == 3u) { ++m_ipropActive; ++m_ipropOpened; }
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
                if (k == 1u && m_icmpActive > 0u) --m_icmpActive;
                else if (k == 2u && m_vssActive > 0u) --m_vssActive;
                else if (k == 3u && m_ipropActive > 0u) --m_ipropActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM120Engine& get() noexcept {
        static BareMetalM120Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_d3dc39Ops = m_icmpOps = m_vssOps = m_ipropOps = 0u;
        m_icmpActive = m_vssActive = m_ipropActive = 0u;
        m_reclaimedIcmp = m_reclaimedVss = m_reclaimedIprop = 0u;
        m_apOpsTotal = m_icmpOpened = m_vssOpened = m_ipropOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaD3dc39IcmpVssIpropOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M120_OP_D3DC39_NOTE:
                ++m_d3dc39Ops; req.result0 = m_d3dc39Ops; return 0ULL;
            case micant::abi::MICA_M120_OP_ICMP_OPEN: {
                ++m_icmpOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_ICMP_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M120_OP_ICMP_CLOSE: {
                ++m_icmpOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M120_OP_ICMP_NOTE:
                ++m_icmpOps; req.result0 = m_icmpOps; return 0ULL;
            case micant::abi::MICA_M120_OP_VSS_OPEN: {
                ++m_vssOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_VSS_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M120_OP_VSS_CLOSE: {
                ++m_vssOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M120_OP_VSS_NOTE:
                ++m_vssOps; req.result0 = m_vssOps; return 0ULL;
            case micant::abi::MICA_M120_OP_IPROP_OPEN: {
                ++m_ipropOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_IPROP_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M120_OP_IPROP_CLOSE: {
                ++m_ipropOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M120_OP_IPROP_NOTE:
                ++m_ipropOps; req.result0 = m_ipropOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_ICMP_HANDLE_TAG) ++m_icmpOps;
        else if (tag16 == micant::abi::MICA_VSS_HANDLE_TAG) ++m_vssOps;
        else if (tag16 == micant::abi::MICA_IPROP_HANDLE_TAG) ++m_ipropOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_icmpActive > 0u) --m_icmpActive; ++m_reclaimedIcmp; }
                else if (k == 2u) { if (m_vssActive > 0u) --m_vssActive; ++m_reclaimedVss; }
                else if (k == 3u) { if (m_ipropActive > 0u) --m_ipropActive; ++m_reclaimedIprop; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM120Telemetry& out, uint32_t wdk592Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM120Telemetry{};
        out.magic          = micant::abi::MICA_M120_MAGIC;
        out.knownDllCount  = 194u; // 194 Sovereign Known System32 DLLs!
        out.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount = 592u; // LANDMARK 592 Unique WDK Exports!
        out.d3dc39Ops      = m_d3dc39Ops;
        out.icmpOps        = m_icmpOps;
        out.vssOps         = m_vssOps;
        out.ipropOps       = m_ipropOps;
        out.icmpActive     = m_icmpActive;
        out.vssActive      = m_vssActive;
        out.ipropActive    = m_ipropActive;
        out.reclaimedIcmp  = m_reclaimedIcmp;
        out.reclaimedVss   = m_reclaimedVss;
        out.reclaimedIprop = m_reclaimedIprop;
        out.apOpsTotal     = m_apOpsTotal;
        out.wdk592Calls    = wdk592Calls;
        out.icmpOpened     = m_icmpOpened;
        out.vssOpened      = m_vssOpened;
        out.ipropOpened    = m_ipropOpened;
    }
};

} // namespace micant::km::m120_baremetal
