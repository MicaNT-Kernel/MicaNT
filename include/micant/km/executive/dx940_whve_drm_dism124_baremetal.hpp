#pragma once
// ============================================================================
// MicaNT: Milestone 124 LANDMARK Ring-0 Executive (#210 DLLs, 225 API-Sets, 624 WDK!)
//   d3dx9_40.dll (207th), winhvemulation.dll (208th),
//   msdrm.dll (209th), dismapi.dll (#210 LANDMARK!)
//   Disjoint Extended 16-Bit Tags: 0xFF3A (WHVE) / 0xFF3B (MSDRM) / 0xFF3C (DISM)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m124_baremetal {

class BareMetalM124Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=WHVE (0xFF3A), 2=MSDRM (0xFF3B), 3=DISM (0xFF3C)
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
    uint32_t   m_dx940Ops{0u};
    uint32_t   m_whveOps{0u};
    uint32_t   m_drmOps{0u};
    uint32_t   m_dismOps{0u};
    uint32_t   m_whveActive{0u};
    uint32_t   m_drmActive{0u};
    uint32_t   m_dismActive{0u};
    uint32_t   m_reclaimedWhve{0u};
    uint32_t   m_reclaimedDrm{0u};
    uint32_t   m_reclaimedDism{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_whveOpened{0u};
    uint32_t   m_drmOpened{0u};
    uint32_t   m_dismOpened{0u};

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
                if (kind == 1u) { ++m_whveActive; ++m_whveOpened; }
                else if (kind == 2u) { ++m_drmActive; ++m_drmOpened; }
                else if (kind == 3u) { ++m_dismActive; ++m_dismOpened; }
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
                if (k == 1u && m_whveActive > 0u) --m_whveActive;
                else if (k == 2u && m_drmActive > 0u) --m_drmActive;
                else if (k == 3u && m_dismActive > 0u) --m_dismActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM124Engine& get() noexcept {
        static BareMetalM124Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_dx940Ops = m_whveOps = m_drmOps = m_dismOps = 0u;
        m_whveActive = m_drmActive = m_dismActive = 0u;
        m_reclaimedWhve = m_reclaimedDrm = m_reclaimedDism = 0u;
        m_apOpsTotal = m_whveOpened = m_drmOpened = m_dismOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaDx940WhveDrmDismOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M124_OP_DX940_NOTE:
                ++m_dx940Ops; req.result0 = m_dx940Ops; return 0ULL;
            case micant::abi::MICA_M124_OP_WHVE_OPEN: {
                ++m_whveOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_WHVE_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M124_OP_WHVE_CLOSE: {
                ++m_whveOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M124_OP_WHVE_NOTE:
                ++m_whveOps; req.result0 = m_whveOps; return 0ULL;
            case micant::abi::MICA_M124_OP_DRM_OPEN: {
                ++m_drmOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_MSDRM_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M124_OP_DRM_CLOSE: {
                ++m_drmOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M124_OP_DRM_NOTE:
                ++m_drmOps; req.result0 = m_drmOps; return 0ULL;
            case micant::abi::MICA_M124_OP_DISM_OPEN: {
                ++m_dismOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_DISM_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M124_OP_DISM_CLOSE: {
                ++m_dismOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M124_OP_DISM_NOTE:
                ++m_dismOps; req.result0 = m_dismOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_WHVE_HANDLE_TAG) ++m_whveOps;
        else if (tag16 == micant::abi::MICA_MSDRM_HANDLE_TAG) ++m_drmOps;
        else if (tag16 == micant::abi::MICA_DISM_HANDLE_TAG) ++m_dismOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_whveActive > 0u) --m_whveActive; ++m_reclaimedWhve; }
                else if (k == 2u) { if (m_drmActive > 0u) --m_drmActive; ++m_reclaimedDrm; }
                else if (k == 3u) { if (m_dismActive > 0u) --m_dismActive; ++m_reclaimedDism; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM124Telemetry& out, uint32_t wdk624Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM124Telemetry{};
        out.magic          = micant::abi::MICA_M124_MAGIC;
        out.knownDllCount  = 210u; // #210 LANDMARK Sovereign Known System32 DLLs!
        out.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount = 624u; // 624 Unique WDK Exports (620 micadiag.sys IAT!)
        out.dx940Ops       = m_dx940Ops;
        out.whveOps        = m_whveOps;
        out.drmOps         = m_drmOps;
        out.dismOps        = m_dismOps;
        out.whveActive     = m_whveActive;
        out.drmActive      = m_drmActive;
        out.dismActive     = m_dismActive;
        out.reclaimedWhve  = m_reclaimedWhve;
        out.reclaimedDrm   = m_reclaimedDrm;
        out.reclaimedDism  = m_reclaimedDism;
        out.apOpsTotal     = m_apOpsTotal;
        out.wdk624Calls    = wdk624Calls;
        out.whveOpened     = m_whveOpened;
        out.drmOpened      = m_drmOpened;
        out.dismOpened     = m_dismOpened;
    }
};

} // namespace micant::km::m124_baremetal
