#pragma once
// ============================================================================
// MicaNT: Milestone 115 Ring-0 Executive (174 Known DLLs & LANDMARK 552 WDK!)
//   mi.dll (171st), uiautomationcore.dll (172nd),
//   dinput.dll (173rd), quartz.dll (174th)
//   Disjoint Extended 16-Bit Tags: 0xFF1F (MIAPP) / 0xFF20 (UIA) / 0xFF21 (DINPUT)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m115_baremetal {

class BareMetalM115Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=MIAPP (0xFF1F), 2=UIA (0xFF20), 3=DINPUT (0xFF21)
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
    uint32_t   m_miOps{0u};
    uint32_t   m_uiaOps{0u};
    uint32_t   m_diOps{0u};
    uint32_t   m_qtzOps{0u};
    uint32_t   m_miActive{0u};
    uint32_t   m_uiaActive{0u};
    uint32_t   m_diActive{0u};
    uint32_t   m_reclaimedMi{0u};
    uint32_t   m_reclaimedUia{0u};
    uint32_t   m_reclaimedDi{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_miOpened{0u};
    uint32_t   m_uiaOpened{0u};
    uint32_t   m_diOpened{0u};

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
                if (kind == 1u) { ++m_miActive; ++m_miOpened; }
                else if (kind == 2u) { ++m_uiaActive; ++m_uiaOpened; }
                else if (kind == 3u) { ++m_diActive; ++m_diOpened; }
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
                if (k == 1u && m_miActive > 0u) --m_miActive;
                else if (k == 2u && m_uiaActive > 0u) --m_uiaActive;
                else if (k == 3u && m_diActive > 0u) --m_diActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM115Engine& get() noexcept {
        static BareMetalM115Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_miOps = m_uiaOps = m_diOps = m_qtzOps = 0u;
        m_miActive = m_uiaActive = m_diActive = 0u;
        m_reclaimedMi = m_reclaimedUia = m_reclaimedDi = 0u;
        m_apOpsTotal = m_miOpened = m_uiaOpened = m_diOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaMiUiaDiQtzOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M115_OP_MI_OPEN: {
                ++m_miOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_MIAPP_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_MI_CLOSE: {
                ++m_miOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_MI_NOTE: {
                ++m_miOps;
                req.result0 = m_miOps;
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_UIA_OPEN: {
                ++m_uiaOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_UIA_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_UIA_CLOSE: {
                ++m_uiaOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_UIA_NOTE: {
                ++m_uiaOps;
                req.result0 = m_uiaOps;
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_DI_OPEN: {
                ++m_diOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_DINPUT7_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_DI_CLOSE: {
                ++m_diOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_DI_NOTE: {
                ++m_diOps;
                req.result0 = m_diOps;
                return 0ULL;
            }
            case micant::abi::MICA_M115_OP_QTZ_NOTE: {
                ++m_qtzOps;
                req.result0 = m_qtzOps;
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
        if (tag16 == micant::abi::MICA_MIAPP_HANDLE_TAG) ++m_miOps;
        else if (tag16 == micant::abi::MICA_UIA_HANDLE_TAG) ++m_uiaOps;
        else if (tag16 == micant::abi::MICA_DINPUT7_HANDLE_TAG) ++m_diOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_miActive > 0u) --m_miActive; ++m_reclaimedMi; }
                else if (k == 2u) { if (m_uiaActive > 0u) --m_uiaActive; ++m_reclaimedUia; }
                else if (k == 3u) { if (m_diActive > 0u) --m_diActive; ++m_reclaimedDi; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM115Telemetry& out, uint32_t wdk552Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM115Telemetry{};
        out.magic             = micant::abi::MICA_M115_MAGIC;
        out.knownDllCount     = 174u;
        out.apiSetCount       = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount    = 552u; // LANDMARK 552 Unique WDK Exports!
        out.miOps             = m_miOps;
        out.uiaOps            = m_uiaOps;
        out.diOps             = m_diOps;
        out.qtzOps            = m_qtzOps;
        out.miHandlesActive   = m_miActive;
        out.uiaHandlesActive  = m_uiaActive;
        out.diHandlesActive   = m_diActive;
        out.reclaimedMi       = m_reclaimedMi;
        out.reclaimedUia      = m_reclaimedUia;
        out.reclaimedDi       = m_reclaimedDi;
        out.apOpsTotal        = m_apOpsTotal;
        out.wdk552Calls       = wdk552Calls;
        out.miOpened          = m_miOpened;
        out.uiaOpened         = m_uiaOpened;
        out.diOpened          = m_diOpened;
    }
};

} // namespace micant::km::m115_baremetal
