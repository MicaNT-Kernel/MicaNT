#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Milestone 101 Executive — TBS (TPM 2.0), WSCAPI,
// DavClnt & CscApi (118 Sovereign Known System32 DLLs, 133 API-Sets, 440 WDK!)
// (include/micant/km/executive/tbs_wsc_dav_csc101_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU, IRQ-safe TicketSpinLock across all 4 SMP cores,
// 4-point exit/crash automatic reclamation across 0xE8/0xEA/0xEC handle tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::tbs_wsc_dav_csc101_baremetal {

class BareMetalM101Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;

    struct HandleSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t flags;
        char     label[48];
    };

private:
    struct IrqSpinLockGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqSpinLockGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqSpinLockGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    HandleSlot m_tbs[MAX_SLOTS]{};
    HandleSlot m_wsc[MAX_SLOTS]{};
    HandleSlot m_dav[MAX_SLOTS]{};

    uint32_t m_nextId{1u};
    uint32_t m_tbsOps{0u};
    uint32_t m_wscOps{0u};
    uint32_t m_davOps{0u};
    uint32_t m_cscOps{0u};
    uint32_t m_reclaimedTbs{0u};
    uint32_t m_reclaimedWsc{0u};
    uint32_t m_reclaimedDav{0u};
    uint32_t m_apOpsTotal{0u};
    uint32_t m_cscEnabled{1u};
    uint32_t m_tpmCommandsSubmitted{0u};

    static void copyStrBounded(char* dst, size_t cap, const char* src) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0;
        if (src) { while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; ++i; } }
        dst[i] = '\0';
    }

    uint64_t allocSlot(HandleSlot* arr, uint64_t tag, uint32_t pid, uint32_t flags, const char* lbl) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!arr[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                arr[i] = HandleSlot{};
                arr[i].inUse    = true;
                arr[i].ownerPid = pid;
                arr[i].handleId = id;
                arr[i].flags    = flags;
                copyStrBounded(arr[i].label, sizeof(arr[i].label), lbl ? lbl : "");
                return tag | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool freeSlot(HandleSlot* arr, uint64_t tag, uint32_t pid, uint64_t h) noexcept {
        if ((h & 0xFF000000ULL) != tag) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (arr[i].inUse && arr[i].handleId == id && arr[i].ownerPid == pid) {
                arr[i] = HandleSlot{};
                return true;
            }
        }
        return false;
    }

public:
    static BareMetalM101Engine& get() noexcept {
        static BareMetalM101Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) { m_tbs[i] = HandleSlot{}; m_wsc[i] = HandleSlot{}; m_dav[i] = HandleSlot{}; }
        m_nextId = 1u; m_tbsOps = 0u; m_wscOps = 0u; m_davOps = 0u; m_cscOps = 0u;
        m_reclaimedTbs = 0u; m_reclaimedWsc = 0u; m_reclaimedDav = 0u;
        m_apOpsTotal = 0u; m_cscEnabled = 1u; m_tpmCommandsSubmitted = 0u;
    }

    uint64_t tbsOpen(uint32_t pid, bool isAp, uint32_t ver) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_tbs, micant::abi::MICA_TBS_HANDLE_TAG, pid, ver, "TPM20");
        if (h) ++m_tbsOps;
        return h;
    }

    bool tbsClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_tbs, micant::abi::MICA_TBS_HANDLE_TAG, pid, h);
        if (ok) ++m_tbsOps;
        return ok;
    }

    void tbsNoteSubmit(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_tbsOps;
        ++m_tpmCommandsSubmitted;
    }

    void tbsNoteInfo(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_tbsOps;
    }

    uint64_t wscReg(uint32_t pid, bool isAp, uint32_t flags) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_wsc, micant::abi::MICA_WSC_HANDLE_TAG, pid, flags, "WscReg");
        if (h) ++m_wscOps;
        return h;
    }

    bool wscUnreg(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_wsc, micant::abi::MICA_WSC_HANDLE_TAG, pid, h);
        if (ok) ++m_wscOps;
        return ok;
    }

    void wscNoteHealth(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_wscOps;
    }

    uint64_t davReg(uint32_t pid, bool isAp, uint32_t ver) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_dav, micant::abi::MICA_DAV_HANDLE_TAG, pid, ver, "DavAuth");
        if (h) ++m_davOps;
        return h;
    }

    bool davUnreg(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_dav, micant::abi::MICA_DAV_HANDLE_TAG, pid, h);
        if (ok) ++m_davOps;
        return ok;
    }

    void davNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_davOps;
    }

    uint32_t cscSetEnabled(bool isAp, uint32_t enabled) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_cscOps;
        m_cscEnabled = (enabled != 0u) ? 1u : 0u;
        return m_cscEnabled;
    }

    uint32_t cscQuery(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_cscOps;
        return m_cscEnabled;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_tbs[i].inUse && m_tbs[i].ownerPid == pid) { m_tbs[i] = HandleSlot{}; ++m_reclaimedTbs; }
            if (m_wsc[i].inUse && m_wsc[i].ownerPid == pid) { m_wsc[i] = HandleSlot{}; ++m_reclaimedWsc; }
            if (m_dav[i].inUse && m_dav[i].ownerPid == pid) { m_dav[i] = HandleSlot{}; ++m_reclaimedDav; }
        }
    }

    void fillTelemetry(micant::abi::MicaM101Telemetry& tel, uint32_t wdkRegAltCalls) noexcept {
        IrqSpinLockGuard guard(m_lock);
        tel = micant::abi::MicaM101Telemetry{};
        tel.magic          = micant::abi::MICA_M101_MAGIC;
        tel.knownDllCount  = 118u;
        tel.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.wdkExportCount = 440u;
        uint32_t aT = 0u, aW = 0u, aD = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_tbs[i].inUse) ++aT;
            if (m_wsc[i].inUse) ++aW;
            if (m_dav[i].inUse) ++aD;
        }
        tel.tbsOps               = m_tbsOps;
        tel.wscOps               = m_wscOps;
        tel.davOps               = m_davOps;
        tel.cscOps               = m_cscOps;
        tel.tbsHandlesActive     = aT;
        tel.wscHandlesActive     = aW;
        tel.davHandlesActive     = aD;
        tel.cscEnabled           = m_cscEnabled;
        tel.reclaimedTbs         = m_reclaimedTbs;
        tel.reclaimedWsc         = m_reclaimedWsc;
        tel.reclaimedDav         = m_reclaimedDav;
        tel.apOpsTotal           = m_apOpsTotal;
        tel.wdkRegAltCalls       = wdkRegAltCalls;
        tel.tpmCommandsSubmitted = m_tpmCommandsSubmitted;
    }
};

} // namespace micant::km::tbs_wsc_dav_csc101_baremetal
