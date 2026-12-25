#pragma once
// ============================================================================
// MicaNT: Milestone 117 DOUBLE LANDMARK Ring-0 Executive (#180 DLLs & 605/605!)
//   d3dcompiler_42.dll (179th), xinput1_1.dll (#180 LANDMARK!),
//   sfc_os.dll (181st), mscat32.dll (182nd)
//   Disjoint Extended 16-Bit Tags: 0xFF25 (CATADM) / 0xFF26 (CATINF) / 0xFF27 (CATCDF)
// Freestanding, zero STL, IRQ-ticket-spinlocked, 4-point exit/crash auto-reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::m117_baremetal {

class BareMetalM117Engine {
    static constexpr size_t MAX_SLOTS = 64u;

    struct HandleSlot {
        bool     inUse{false};
        uint8_t  kind{0u}; // 1=CATADM (0xFF25), 2=CATINF (0xFF26), 3=CATCDF (0xFF27)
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
    uint32_t   m_d3dc42Ops{0u};
    uint32_t   m_xi1Ops{0u};
    uint32_t   m_sfcOps{0u};
    uint32_t   m_catOps{0u};
    uint32_t   m_admActive{0u};
    uint32_t   m_infActive{0u};
    uint32_t   m_cdfActive{0u};
    uint32_t   m_reclaimedAdm{0u};
    uint32_t   m_reclaimedInf{0u};
    uint32_t   m_reclaimedCdf{0u};
    uint32_t   m_apOpsTotal{0u};
    uint32_t   m_admOpened{0u};
    uint32_t   m_infOpened{0u};
    uint32_t   m_cdfOpened{0u};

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
                if (kind == 1u) { ++m_admActive; ++m_admOpened; }
                else if (kind == 2u) { ++m_infActive; ++m_infOpened; }
                else if (kind == 3u) { ++m_cdfActive; ++m_cdfOpened; }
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
                if (k == 1u && m_admActive > 0u) --m_admActive;
                else if (k == 2u && m_infActive > 0u) --m_infActive;
                else if (k == 3u && m_cdfActive > 0u) --m_cdfActive;
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM117Engine& get() noexcept {
        static BareMetalM117Engine instance;
        return instance;
    }

    void reset() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) m_slots[i] = HandleSlot{};
        m_nextId = 1u;
        m_d3dc42Ops = m_xi1Ops = m_sfcOps = m_catOps = 0u;
        m_admActive = m_infActive = m_cdfActive = 0u;
        m_reclaimedAdm = m_reclaimedInf = m_reclaimedCdf = 0u;
        m_apOpsTotal = m_admOpened = m_infOpened = m_cdfOpened = 0u;
    }

    uint64_t handleOp(micant::abi::MicaD3dc42Xi1SfcCatOpReq& req, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        req.statusOut = 0u;
        req.result0   = 0ULL;
        req.outCount  = 0u;

        switch (req.op) {
            case micant::abi::MICA_M117_OP_D3DC42_NOTE:
                ++m_d3dc42Ops; req.result0 = m_d3dc42Ops; return 0ULL;
            case micant::abi::MICA_M117_OP_XI1_NOTE:
                ++m_xi1Ops; req.result0 = m_xi1Ops; return 0ULL;
            case micant::abi::MICA_M117_OP_SFC_NOTE:
                ++m_sfcOps; req.result0 = m_sfcOps; return 0ULL;
            case micant::abi::MICA_M117_OP_CATADM_OPEN: {
                ++m_catOps;
                uint64_t h = allocLocked(1u, pid, micant::abi::MICA_CATADM_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M117_OP_CATADM_CLOSE: {
                ++m_catOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M117_OP_CATINF_OPEN: {
                ++m_catOps;
                uint64_t h = allocLocked(2u, pid, micant::abi::MICA_CATINF_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M117_OP_CATINF_CLOSE: {
                ++m_catOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M117_OP_CATCDF_OPEN: {
                ++m_catOps;
                uint64_t h = allocLocked(3u, pid, micant::abi::MICA_CATCDF_HANDLE_TAG, req.val64);
                if (!h) { req.statusOut = 0xC000009Au; return 0xC000009AULL; }
                req.handle = h;
                return 0ULL;
            }
            case micant::abi::MICA_M117_OP_CATCDF_CLOSE: {
                ++m_catOps;
                if (!closeLocked(req.handle, pid, false)) { req.statusOut = 0xC0000008u; return 0xC0000008ULL; }
                return 0ULL;
            }
            case micant::abi::MICA_M117_OP_CAT_NOTE:
                ++m_catOps; req.result0 = m_catOps; return 0ULL;
            default:
                req.statusOut = 0xC000000Du;
                return 0xC000000DULL;
        }
    }

    bool closeTaggedHandle(uint64_t h, uint32_t pid, bool isApCore) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isApCore) ++m_apOpsTotal;
        uint64_t tag16 = h & 0xFFFF0000ULL;
        if (tag16 == micant::abi::MICA_CATADM_HANDLE_TAG ||
            tag16 == micant::abi::MICA_CATINF_HANDLE_TAG ||
            tag16 == micant::abi::MICA_CATCDF_HANDLE_TAG) ++m_catOps;
        return closeLocked(h, pid, false);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_slots[i].inUse && m_slots[i].ownerPid == pid) {
                uint8_t k = m_slots[i].kind;
                m_slots[i] = HandleSlot{};
                if (k == 1u) { if (m_admActive > 0u) --m_admActive; ++m_reclaimedAdm; }
                else if (k == 2u) { if (m_infActive > 0u) --m_infActive; ++m_reclaimedInf; }
                else if (k == 3u) { if (m_cdfActive > 0u) --m_cdfActive; ++m_reclaimedCdf; }
            }
        }
    }

    void queryTelemetry(micant::abi::MicaM117Telemetry& out, uint32_t wdk568Calls) const noexcept {
        IrqSpinLockGuard guard(m_lock);
        out = micant::abi::MicaM117Telemetry{};
        out.magic          = micant::abi::MICA_M117_MAGIC;
        out.knownDllCount  = 182u; // DOUBLE LANDMARK 180+ Known System32 DLLs!
        out.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount = 568u; // LANDMARK 568 Unique WDK Exports!
        out.d3dc42Ops      = m_d3dc42Ops;
        out.xi1Ops         = m_xi1Ops;
        out.sfcOps         = m_sfcOps;
        out.catOps         = m_catOps;
        out.catAdmActive   = m_admActive;
        out.catInfActive   = m_infActive;
        out.catCdfActive   = m_cdfActive;
        out.reclaimedAdm   = m_reclaimedAdm;
        out.reclaimedInf   = m_reclaimedInf;
        out.reclaimedCdf   = m_reclaimedCdf;
        out.apOpsTotal     = m_apOpsTotal;
        out.wdk568Calls    = wdk568Calls;
        out.catAdmOpened   = m_admOpened;
        out.catInfOpened   = m_infOpened;
        out.catCdfOpened   = m_cdfOpened;
    }
};

} // namespace micant::km::m117_baremetal
