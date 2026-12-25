#pragma once
// ============================================================================
// MicaNT: Milestone 110 Ring-0 MF + NtLanMan + STI + SamLib Executive
// (include/micant/km/executive/mf_lan_sti_sam110_baremetal.hpp)
//
// LANDMARK 512 WDK (2^9!) & 154 Known System32 DLLs!
// Zero Ring-0 FPU, IRQ-safe TicketSpinLock, extended 16-bit handle tags
// (0xFF10 MF, 0xFF11 NtLanMan, 0xFF12 SamLib), and 4-point exit/crash reclaim.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::mf_lan_sti_sam110_baremetal {

class BareMetalM110Engine {
public:
    static constexpr size_t MAX_SLOTS = 32u;

    struct HandleSlot {
        bool     inUse{false};
        uint32_t ownerPid{0u};
        uint32_t kind{0u};
        uint32_t flags{0u};
        uint64_t handleVal{0ULL};
        uint32_t counter{0u};
        char     label[32]{};
    };

    static BareMetalM110Engine& get() noexcept {
        static BareMetalM110Engine instance;
        return instance;
    }

    void initialize() noexcept {
        IrqSpinLockGuard g(m_lock);
        if (!m_initialized) {
            std::memset(m_mf,  0, sizeof(m_mf));
            std::memset(m_lan, 0, sizeof(m_lan));
            std::memset(m_sam, 0, sizeof(m_sam));
            m_nextId = 1u;
            m_mfOps = 0u;
            m_lanOps = 0u;
            m_stiOps = 0u;
            m_samOps = 0u;
            m_mfActive = 0u;
            m_lanActive = 0u;
            m_samActive = 0u;
            m_recMf = 0u;
            m_recLan = 0u;
            m_recSam = 0u;
            m_apOps = 0u;
            m_mfOpened = 0u;
            m_lanOpened = 0u;
            m_samOpened = 0u;
            m_initialized = true;
        }
    }

    uint64_t mfOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_mf, micant::abi::MICA_MFSESS_HANDLE_TAG, pid, kind, flags, lbl, m_mfActive);
        if (h != 0ULL) ++m_mfOpened;
        ++m_mfOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool mfClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_mf, pid, h, m_mfActive);
        ++m_mfOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void mfNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_mfOps;
        if (isAp) ++m_apOps;
    }

    uint64_t lanOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_lan, micant::abi::MICA_LANMAN_HANDLE_TAG, pid, kind, flags, lbl, m_lanActive);
        if (h != 0ULL) ++m_lanOpened;
        ++m_lanOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool lanClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_lan, pid, h, m_lanActive);
        ++m_lanOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void lanNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_lanOps;
        if (isAp) ++m_apOps;
    }

    void stiNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_stiOps;
        if (isAp) ++m_apOps;
    }

    uint64_t samOpen(uint32_t pid, bool isAp, uint32_t kind, uint32_t flags, const char* lbl) noexcept {
        IrqSpinLockGuard g(m_lock);
        uint64_t h = allocSlotLocked(m_sam, micant::abi::MICA_SAMLIB_HANDLE_TAG, pid, kind, flags, lbl, m_samActive);
        if (h != 0ULL) ++m_samOpened;
        ++m_samOps;
        if (isAp) ++m_apOps;
        return h;
    }

    bool samClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard g(m_lock);
        bool ok = closeSlotLocked(m_sam, pid, h, m_samActive);
        ++m_samOps;
        if (isAp) ++m_apOps;
        return ok;
    }

    void samNote(bool isAp) noexcept {
        IrqSpinLockGuard g(m_lock);
        ++m_samOps;
        if (isAp) ++m_apOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard g(m_lock);
        reclaimTableLocked(m_mf,  pid, m_mfActive,  m_recMf);
        reclaimTableLocked(m_lan, pid, m_lanActive, m_recLan);
        reclaimTableLocked(m_sam, pid, m_samActive, m_recSam);
    }

    void fillTelemetry(micant::abi::MicaM110Telemetry& out, uint32_t wdkCalls) const noexcept {
        std::memset(&out, 0, sizeof(out));
        IrqSpinLockGuard g(m_lock);
        out.magic               = micant::abi::MICA_M110_MAGIC;
        out.knownDllCount       = 154u;
        out.apiSetCount         = micant::abi::MICA_APISET_CONTRACT_COUNT;
        out.wdkExportCount      = 512u;
        out.mfOps               = m_mfOps;
        out.ntlanmanOps         = m_lanOps;
        out.stiOps              = m_stiOps;
        out.samlibOps           = m_samOps;
        out.mfHandlesActive     = m_mfActive;
        out.lanHandlesActive    = m_lanActive;
        out.samHandlesActive    = m_samActive;
        out.reclaimedMf         = m_recMf;
        out.reclaimedLan        = m_recLan;
        out.reclaimedSam        = m_recSam;
        out.apOpsTotal          = m_apOps;
        out.wdk512LandmarkCalls = wdkCalls;
        out.mfObjectsOpened     = m_mfOpened;
        out.lanEnumsOpened      = m_lanOpened;
        out.samHandlesOpened    = m_samOpened;
    }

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

    static void copyStr(char* dst, size_t cap, const char* src) noexcept {
        size_t k = 0;
        if (src) { while (src[k] && k + 1u < cap) { dst[k] = src[k]; ++k; } }
        dst[k] = '\0';
    }

    uint64_t allocSlotLocked(
        HandleSlot* tbl, uint64_t tag16, uint32_t pid, uint32_t kind, uint32_t flags, const char* lbl, uint32_t& activeCnt
    ) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!tbl[i].inUse) {
                uint32_t id = (m_nextId++ & 0x0000FFFFu);
                if (id == 0u) id = (m_nextId++ & 0x0000FFFFu);
                tbl[i].inUse     = true;
                tbl[i].ownerPid  = pid;
                tbl[i].kind      = kind;
                tbl[i].flags     = flags;
                tbl[i].handleVal = tag16 | static_cast<uint64_t>(id);
                tbl[i].counter   = 0u;
                copyStr(tbl[i].label, sizeof(tbl[i].label), lbl);
                ++activeCnt;
                return tbl[i].handleVal;
            }
        }
        return 0ULL;
    }

    static bool closeSlotLocked(HandleSlot* tbl, uint32_t pid, uint64_t h, uint32_t& activeCnt) noexcept {
        if (h == 0ULL) return false;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (tbl[i].inUse && tbl[i].ownerPid == pid && tbl[i].handleVal == h) {
                tbl[i].inUse = false;
                tbl[i].handleVal = 0ULL;
                if (activeCnt > 0u) --activeCnt;
                return true;
            }
        }
        return false;
    }

    static void reclaimTableLocked(HandleSlot* tbl, uint32_t pid, uint32_t& activeCnt, uint32_t& recCnt) noexcept {
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (tbl[i].inUse && tbl[i].ownerPid == pid) {
                tbl[i].inUse = false;
                tbl[i].handleVal = 0ULL;
                if (activeCnt > 0u) --activeCnt;
                ++recCnt;
            }
        }
    }

    mutable micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool       m_initialized{false};
    HandleSlot m_mf[MAX_SLOTS]{};
    HandleSlot m_lan[MAX_SLOTS]{};
    HandleSlot m_sam[MAX_SLOTS]{};
    uint32_t   m_nextId{1u};
    uint32_t   m_mfOps{0u};
    uint32_t   m_lanOps{0u};
    uint32_t   m_stiOps{0u};
    uint32_t   m_samOps{0u};
    uint32_t   m_mfActive{0u};
    uint32_t   m_lanActive{0u};
    uint32_t   m_samActive{0u};
    uint32_t   m_recMf{0u};
    uint32_t   m_recLan{0u};
    uint32_t   m_recSam{0u};
    uint32_t   m_apOps{0u};
    uint32_t   m_mfOpened{0u};
    uint32_t   m_lanOpened{0u};
    uint32_t   m_samOpened{0u};
};

} // namespace micant::km::mf_lan_sti_sam110_baremetal
