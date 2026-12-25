#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Uniscribe + VFW + NTDSAPI + LZ32 Executive
// (Milestone 96 — 98 Sovereign Known DLLs + 113 API-Sets + LANDMARK 400 WDK!)
// (include/micant/km/executive/usp_vfw_ntds_lz96_baremetal.hpp)
//
// Zero host STL, pure integer arithmetic (zero Ring-0 FPU/XMM), IRQ-safe
// SMP TicketSpinLock, 3 disjoint per-PID handle tables (0xCA/0xCC/0xCE)
// with 4-point exit/crash automatic reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::usp_vfw_ntds_lz96_baremetal {

class BareMetalM96Engine {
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

    struct VfwSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t kind{0}; // 1=DrawDib, 2=IC
    };

    struct NtdsSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t cracks{0};
    };

    struct Lz32Slot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t pos{0};
        uint32_t len{0};
        uint8_t  data[48]{};
    };

    static BareMetalM96Engine& get() noexcept {
        static BareMetalM96Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            m_vfw[i]  = VfwSlot{};
            m_ntds[i] = NtdsSlot{};
            m_lz32[i] = Lz32Slot{};
        }
        m_nextVfwId = 1u; m_nextNtdsId = 1u; m_nextLz32Id = 1u;
        m_uspShapes = 0u;
        m_vfwActive = 0u;
        m_ntdsActive = 0u; m_ntdsCracks = 0u;
        m_lz32Active = 0u; m_lz32Reads = 0u;
        m_recVfw = 0u; m_recNtds = 0u; m_recLz32 = 0u;
        m_apOps = 0u;
    }

    void uspNoteShape(bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_uspShapes;
    }

    uint64_t vfwOpen(uint32_t pid, bool fromAp, uint32_t kind) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_vfw[i].inUse) {
                uint32_t id = (m_nextVfwId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextVfwId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_VFW_HANDLE_TAG | static_cast<uint64_t>(id);
                m_vfw[i] = VfwSlot{ true, pid, h, kind };
                ++m_vfwActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool vfwClose(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_vfw[i].inUse && m_vfw[i].ownerPid == pid && m_vfw[i].handle == h) {
                m_vfw[i] = VfwSlot{};
                if (m_vfwActive > 0u) --m_vfwActive;
                return true;
            }
        }
        return false;
    }

    uint64_t ntdsBind(uint32_t pid, bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_ntds[i].inUse) {
                uint32_t id = (m_nextNtdsId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextNtdsId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_NTDS_HANDLE_TAG | static_cast<uint64_t>(id);
                m_ntds[i] = NtdsSlot{ true, pid, h, 0u };
                ++m_ntdsActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool ntdsUnbind(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_ntds[i].inUse && m_ntds[i].ownerPid == pid && m_ntds[i].handle == h) {
                m_ntds[i] = NtdsSlot{};
                if (m_ntdsActive > 0u) --m_ntdsActive;
                return true;
            }
        }
        return false;
    }

    bool ntdsCrack(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_ntds[i].inUse && m_ntds[i].ownerPid == pid && m_ntds[i].handle == h) {
                ++m_ntds[i].cracks;
                ++m_ntdsCracks;
                return true;
            }
        }
        return false;
    }

    uint64_t lz32Open(uint32_t pid, bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        static constexpr char kPayload[] = "MicaNT-M96-LZ32-400WDK-Expanded!";
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (!m_lz32[i].inUse) {
                uint32_t id = (m_nextLz32Id++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextLz32Id++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_LZ32_HANDLE_TAG | static_cast<uint64_t>(id);
                m_lz32[i] = Lz32Slot{};
                m_lz32[i].inUse    = true;
                m_lz32[i].ownerPid = pid;
                m_lz32[i].handle   = h;
                m_lz32[i].pos      = 0u;
                m_lz32[i].len      = 32u;
                for (uint32_t k = 0u; k < 32u; ++k) m_lz32[i].data[k] = static_cast<uint8_t>(kPayload[k]);
                ++m_lz32Active;
                return h;
            }
        }
        return 0ULL;
    }

    bool lz32Close(uint32_t pid, bool fromAp, uint64_t h) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_lz32[i].inUse && m_lz32[i].ownerPid == pid && m_lz32[i].handle == h) {
                m_lz32[i] = Lz32Slot{};
                if (m_lz32Active > 0u) --m_lz32Active;
                return true;
            }
        }
        return false;
    }

    bool lz32Read(uint32_t pid, bool fromAp, uint64_t h, uint32_t reqLen, uint8_t* outBuf, uint32_t& outRead) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_lz32[i].inUse && m_lz32[i].ownerPid == pid && m_lz32[i].handle == h) {
                uint32_t avail = (m_lz32[i].pos < m_lz32[i].len) ? (m_lz32[i].len - m_lz32[i].pos) : 0u;
                uint32_t n = (reqLen < avail) ? reqLen : avail;
                if (n > 96u) n = 96u;
                for (uint32_t k = 0u; k < n; ++k) outBuf[k] = m_lz32[i].data[m_lz32[i].pos + k];
                m_lz32[i].pos += n;
                ++m_lz32Reads;
                outRead = n;
                return true;
            }
        }
        return false;
    }

    bool lz32Seek(uint32_t pid, bool fromAp, uint64_t h, int32_t offset, uint32_t origin, uint32_t& outPos) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_lz32[i].inUse && m_lz32[i].ownerPid == pid && m_lz32[i].handle == h) {
                int64_t base = (origin == 0u) ? 0 : (origin == 1u ? static_cast<int64_t>(m_lz32[i].pos) : static_cast<int64_t>(m_lz32[i].len));
                int64_t np = base + static_cast<int64_t>(offset);
                if (np < 0) np = 0;
                if (np > static_cast<int64_t>(m_lz32[i].len)) np = static_cast<int64_t>(m_lz32[i].len);
                m_lz32[i].pos = static_cast<uint32_t>(np);
                outPos = m_lz32[i].pos;
                return true;
            }
        }
        return false;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_SLOTS; ++i) {
            if (m_vfw[i].inUse && m_vfw[i].ownerPid == pid) {
                m_vfw[i] = VfwSlot{};
                if (m_vfwActive > 0u) --m_vfwActive;
                ++m_recVfw;
            }
            if (m_ntds[i].inUse && m_ntds[i].ownerPid == pid) {
                m_ntds[i] = NtdsSlot{};
                if (m_ntdsActive > 0u) --m_ntdsActive;
                ++m_recNtds;
            }
            if (m_lz32[i].inUse && m_lz32[i].ownerPid == pid) {
                m_lz32[i] = Lz32Slot{};
                if (m_lz32Active > 0u) --m_lz32Active;
                ++m_recLz32;
            }
        }
    }

    void fillTelemetry(
        uint32_t apiSetCount,
        uint32_t wdkCalls,
        uint32_t knownDllCount,
        uint32_t wdkExportCount,
        micant::abi::MicaM96Telemetry& out
    ) noexcept {
        IrqTicketGuard g(m_lock);
        out = micant::abi::MicaM96Telemetry{};
        out.magic             = micant::abi::MICA_M96_MAGIC;
        out.knownDllCount     = knownDllCount;
        out.apiSetCount       = apiSetCount;
        out.wdkExportCount    = wdkExportCount;
        out.uspShapesTotal    = m_uspShapes;
        out.vfwHandlesActive  = m_vfwActive;
        out.ntdsHandlesActive = m_ntdsActive;
        out.ntdsCracksTotal   = m_ntdsCracks;
        out.lz32HandlesActive = m_lz32Active;
        out.lz32ReadsTotal    = m_lz32Reads;
        out.reclaimedVfw      = m_recVfw;
        out.reclaimedNtds     = m_recNtds;
        out.reclaimedLz32     = m_recLz32;
        out.apOpsTotal        = m_apOps;
        out.wdkNetAddrExCalls = wdkCalls;
    }

private:
    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    VfwSlot  m_vfw[MAX_SLOTS]{};
    NtdsSlot m_ntds[MAX_SLOTS]{};
    Lz32Slot m_lz32[MAX_SLOTS]{};
    uint32_t m_nextVfwId{1u};
    uint32_t m_nextNtdsId{1u};
    uint32_t m_nextLz32Id{1u};
    uint32_t m_uspShapes{0u};
    uint32_t m_vfwActive{0u};
    uint32_t m_ntdsActive{0u};
    uint32_t m_ntdsCracks{0u};
    uint32_t m_lz32Active{0u};
    uint32_t m_lz32Reads{0u};
    uint32_t m_recVfw{0u};
    uint32_t m_recNtds{0u};
    uint32_t m_recLz32{0u};
    uint32_t m_apOps{0u};
};

} // namespace micant::km::usp_vfw_ntds_lz96_baremetal
