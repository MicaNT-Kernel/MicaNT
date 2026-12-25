#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal ACM + GLU + Direct3D 10 + CLFS Executive
// (Milestone 95 — 94 Sovereign Known System32 DLLs + 109 API-Sets + 392 WDK!)
// (include/micant/km/executive/acm_glu_d3d10_clfs95_baremetal.hpp)
//
// Zero host STL, pure integer arithmetic (zero Ring-0 FPU/XMM), IRQ-safe
// SMP TicketSpinLock, 3 disjoint per-PID handle tables (0xC4/0xC6/0xC8)
// with 4-point exit/crash automatic reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::acm_glu_d3d10_clfs95_baremetal {

class BareMetalM95Engine {
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t rflags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__)
            if (rflags & 0x200ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

public:
    static constexpr size_t MAX_SLOTS = 64u;

    struct AcmSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t converts{0};
    };

    struct D3d10Slot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t draws{0};
    };

    struct ClfsSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t kind{0}; // 1=log, 2=marshal
        uint32_t containers{0};
        uint64_t nextLsn{0x0000000100000010ULL};
    };

    static BareMetalM95Engine& get() noexcept {
        static BareMetalM95Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            m_acm[i]   = AcmSlot{};
            m_d3d10[i] = D3d10Slot{};
            m_clfs[i]  = ClfsSlot{};
        }
        m_nextAcmId = 1u; m_nextD3d10Id = 1u; m_nextClfsId = 1u;
        m_acmActive = 0u; m_acmConverts = 0u;
        m_gluProjects = 0u;
        m_d3d10Active = 0u; m_d3d10Draws = 0u;
        m_clfsActive = 0u; m_clfsAppends = 0u;
        m_recAcm = 0u; m_recD3d10 = 0u; m_recClfs = 0u;
        m_apOps = 0u;
    }

    uint64_t acmOpen(uint32_t pid, bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_acm[i].inUse) {
                uint32_t id = (m_nextAcmId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextAcmId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_ACM_HANDLE_TAG | static_cast<uint64_t>(id);
                m_acm[i] = AcmSlot{ true, pid, h, 0u };
                ++m_acmActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool acmClose(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_acm[i].inUse && m_acm[i].ownerPid == pid && m_acm[i].handle == h) {
                m_acm[i] = AcmSlot{};
                if (m_acmActive > 0u) --m_acmActive;
                return true;
            }
        }
        return false;
    }

    bool acmConvert(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_acm[i].inUse && m_acm[i].ownerPid == pid && m_acm[i].handle == h) {
                ++m_acm[i].converts;
                ++m_acmConverts;
                return true;
            }
        }
        return false;
    }

    void gluNoteProject(bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_gluProjects;
    }

    uint64_t d3d10CreateDev(uint32_t pid, bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_d3d10[i].inUse) {
                uint32_t id = (m_nextD3d10Id++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextD3d10Id++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_D3D10_HANDLE_TAG | static_cast<uint64_t>(id);
                m_d3d10[i] = D3d10Slot{ true, pid, h, 0u };
                ++m_d3d10Active;
                return h;
            }
        }
        return 0ULL;
    }

    bool d3d10CloseDev(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_d3d10[i].inUse && m_d3d10[i].ownerPid == pid && m_d3d10[i].handle == h) {
                m_d3d10[i] = D3d10Slot{};
                if (m_d3d10Active > 0u) --m_d3d10Active;
                return true;
            }
        }
        return false;
    }

    bool d3d10NoteDraw(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_d3d10[i].inUse && m_d3d10[i].ownerPid == pid && m_d3d10[i].handle == h) {
                ++m_d3d10[i].draws;
                ++m_d3d10Draws;
                return true;
            }
        }
        return false;
    }

    uint64_t clfsAlloc(uint32_t pid, bool fromAp, uint32_t kind) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_clfs[i].inUse) {
                uint32_t id = (m_nextClfsId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextClfsId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_CLFS_HANDLE_TAG | static_cast<uint64_t>(id);
                m_clfs[i] = ClfsSlot{ true, pid, h, kind, 0u, 0x0000000100000010ULL };
                ++m_clfsActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool clfsClose(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_clfs[i].inUse && m_clfs[i].ownerPid == pid && m_clfs[i].handle == h) {
                m_clfs[i] = ClfsSlot{};
                if (m_clfsActive > 0u) --m_clfsActive;
                return true;
            }
        }
        return false;
    }

    bool clfsAddContainer(uint32_t pid, bool fromAp, uint64_t h, uint32_t& outContainers) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_clfs[i].inUse && m_clfs[i].ownerPid == pid && m_clfs[i].handle == h && m_clfs[i].kind == 1u) {
                ++m_clfs[i].containers;
                outContainers = m_clfs[i].containers;
                return true;
            }
        }
        return false;
    }

    bool clfsAppendLog(uint32_t pid, bool fromAp, uint64_t h, uint32_t byteLen, uint64_t& outLsn) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_clfs[i].inUse && m_clfs[i].ownerPid == pid && m_clfs[i].handle == h && m_clfs[i].kind == 2u) {
                uint64_t lsn = m_clfs[i].nextLsn;
                uint64_t step = (byteLen < 16u) ? 16ULL : static_cast<uint64_t>((byteLen + 7u) & ~7u);
                m_clfs[i].nextLsn = lsn + step;
                ++m_clfsAppends;
                outLsn = lsn;
                return true;
            }
        }
        return false;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_acm[i].inUse && m_acm[i].ownerPid == pid) {
                m_acm[i] = AcmSlot{};
                if (m_acmActive > 0u) --m_acmActive;
                ++m_recAcm;
            }
            if (m_d3d10[i].inUse && m_d3d10[i].ownerPid == pid) {
                m_d3d10[i] = D3d10Slot{};
                if (m_d3d10Active > 0u) --m_d3d10Active;
                ++m_recD3d10;
            }
            if (m_clfs[i].inUse && m_clfs[i].ownerPid == pid) {
                m_clfs[i] = ClfsSlot{};
                if (m_clfsActive > 0u) --m_clfsActive;
                ++m_recClfs;
            }
        }
    }

    void fillTelemetry(
        uint32_t apiSetCount,
        uint32_t wdkCalls,
        uint32_t knownDllCount,
        uint32_t wdkExportCount,
        micant::abi::MicaM95Telemetry& out
    ) noexcept {
        IrqTicketGuard g(m_lock);
        out = micant::abi::MicaM95Telemetry{};
        out.magic              = micant::abi::MICA_M95_MAGIC;
        out.knownDllCount      = knownDllCount;
        out.apiSetCount        = apiSetCount;
        out.wdkExportCount     = wdkExportCount;
        out.acmStreamsActive   = m_acmActive;
        out.acmConvertsTotal   = m_acmConverts;
        out.gluProjectsTotal   = m_gluProjects;
        out.d3d10DevicesActive = m_d3d10Active;
        out.d3d10DrawsTotal    = m_d3d10Draws;
        out.clfsHandlesActive  = m_clfsActive;
        out.clfsAppendsTotal   = m_clfsAppends;
        out.reclaimedAcm       = m_recAcm;
        out.reclaimedD3d10     = m_recD3d10;
        out.reclaimedClfs      = m_recClfs;
        out.apOpsTotal         = m_apOps;
        out.wdkAtomTableCalls  = wdkCalls;
    }

private:
    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    AcmSlot   m_acm[MAX_SLOTS]{};
    D3d10Slot m_d3d10[MAX_SLOTS]{};
    ClfsSlot  m_clfs[MAX_SLOTS]{};
    uint32_t  m_nextAcmId{1u};
    uint32_t  m_nextD3d10Id{1u};
    uint32_t  m_nextClfsId{1u};
    uint32_t  m_acmActive{0u};
    uint32_t  m_acmConverts{0u};
    uint32_t  m_gluProjects{0u};
    uint32_t  m_d3d10Active{0u};
    uint32_t  m_d3d10Draws{0u};
    uint32_t  m_clfsActive{0u};
    uint32_t  m_clfsAppends{0u};
    uint32_t  m_recAcm{0u};
    uint32_t  m_recD3d10{0u};
    uint32_t  m_recClfs{0u};
    uint32_t  m_apOps{0u};
};

} // namespace micant::km::acm_glu_d3d10_clfs95_baremetal
