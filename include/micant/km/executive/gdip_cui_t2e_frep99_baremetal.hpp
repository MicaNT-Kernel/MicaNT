#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Milestone 99 Executive — GDI+, CryptUI, T2Embed,
// & FaultRep (110 Sovereign Known System32 DLLs, 125 API-Sets, 424 WDK!)
// (include/micant/km/executive/gdip_cui_t2e_frep99_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU, IRQ-safe TicketSpinLock across all 4 SMP cores,
// 4-point exit/crash automatic reclamation across 0xDC/0xDE/0xE0 handle tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::gdip_cui_t2e_frep99_baremetal {

class BareMetalM99Engine {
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
    HandleSlot m_gdip[MAX_SLOTS]{};
    HandleSlot m_t2e[MAX_SLOTS]{};
    HandleSlot m_frep[MAX_SLOTS]{};

    uint32_t m_nextId{1u};
    uint32_t m_gdipOpsTotal{0u};
    uint32_t m_cuiOpsTotal{0u};
    uint32_t m_t2eOpsTotal{0u};
    uint32_t m_frepOpsTotal{0u};
    uint32_t m_reclaimedGdip{0u};
    uint32_t m_reclaimedT2e{0u};
    uint32_t m_reclaimedFrep{0u};
    uint32_t m_apOpsTotal{0u};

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
    static BareMetalM99Engine& get() noexcept {
        static BareMetalM99Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) { m_gdip[i] = HandleSlot{}; m_t2e[i] = HandleSlot{}; m_frep[i] = HandleSlot{}; }
        m_nextId = 1u; m_gdipOpsTotal = 0u; m_cuiOpsTotal = 0u; m_t2eOpsTotal = 0u; m_frepOpsTotal = 0u;
        m_reclaimedGdip = 0u; m_reclaimedT2e = 0u; m_reclaimedFrep = 0u; m_apOpsTotal = 0u;
    }

    uint64_t gdipStartup(uint32_t pid, bool isAp, uint32_t ver) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_gdip, micant::abi::MICA_GDIP_HANDLE_TAG, pid, ver, "GdiPlus");
        if (h) ++m_gdipOpsTotal;
        return h;
    }

    bool gdipShutdown(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_gdip, micant::abi::MICA_GDIP_HANDLE_TAG, pid, h);
        if (ok) ++m_gdipOpsTotal;
        return ok;
    }

    void gdipNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_gdipOpsTotal;
    }

    void cuiNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_cuiOpsTotal;
    }

    uint64_t t2eLoad(uint32_t pid, bool isAp, uint32_t flags, const char* family) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_t2e, micant::abi::MICA_T2E_HANDLE_TAG, pid, flags, family);
        if (h) ++m_t2eOpsTotal;
        return h;
    }

    bool t2eDelete(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_t2e, micant::abi::MICA_T2E_HANDLE_TAG, pid, h);
        if (ok) ++m_t2eOpsTotal;
        return ok;
    }

    uint64_t frepOpen(uint32_t pid, bool isAp, const char* app) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        uint64_t h = allocSlot(m_frep, micant::abi::MICA_FREP_HANDLE_TAG, pid, 1u, app);
        if (h) ++m_frepOpsTotal;
        return h;
    }

    bool frepClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        bool ok = freeSlot(m_frep, micant::abi::MICA_FREP_HANDLE_TAG, pid, h);
        if (ok) ++m_frepOpsTotal;
        return ok;
    }

    void frepNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_frepOpsTotal;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_gdip[i].inUse && m_gdip[i].ownerPid == pid) { m_gdip[i] = HandleSlot{}; ++m_reclaimedGdip; }
            if (m_t2e[i].inUse  && m_t2e[i].ownerPid  == pid) { m_t2e[i]  = HandleSlot{}; ++m_reclaimedT2e; }
            if (m_frep[i].inUse && m_frep[i].ownerPid == pid) { m_frep[i] = HandleSlot{}; ++m_reclaimedFrep; }
        }
    }

    void fillTelemetry(micant::abi::MicaM99Telemetry& tel, uint32_t wdkPfxCalls) noexcept {
        IrqSpinLockGuard guard(m_lock);
        tel = micant::abi::MicaM99Telemetry{};
        tel.magic          = micant::abi::MICA_M99_MAGIC;
        tel.knownDllCount  = 110u;
        tel.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.wdkExportCount = 424u;
        uint32_t aG = 0u, aT = 0u, aF = 0u;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_gdip[i].inUse) ++aG;
            if (m_t2e[i].inUse)  ++aT;
            if (m_frep[i].inUse) ++aF;
        }
        tel.gdipTokensActive  = aG;
        tel.gdipOpsTotal      = m_gdipOpsTotal;
        tel.cuiOpsTotal       = m_cuiOpsTotal;
        tel.t2eFontsActive    = aT;
        tel.t2eOpsTotal       = m_t2eOpsTotal;
        tel.frepHandlesActive = aF;
        tel.frepOpsTotal      = m_frepOpsTotal;
        tel.reclaimedGdip     = m_reclaimedGdip;
        tel.reclaimedT2e      = m_reclaimedT2e;
        tel.reclaimedFrep     = m_reclaimedFrep;
        tel.apOpsTotal        = m_apOpsTotal;
        tel.wdkPfxCalls       = wdkPfxCalls;
    }
};

} // namespace micant::km::gdip_cui_t2e_frep99_baremetal
