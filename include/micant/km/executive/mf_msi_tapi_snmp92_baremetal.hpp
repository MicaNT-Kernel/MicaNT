#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Media Foundation + Windows Installer + TAPI 2.2 +
// SNMP Utility Executive (Milestone 92)
// (include/micant/km/executive/mf_msi_tapi_snmp92_baremetal.hpp)
//
// Zero host STL, pure integer arithmetic (zero Ring-0 FPU/XMM), IRQ-safe
// SMP TicketSpinLock, disjoint per-PID handle tables (0xB0/0xB2/0xB4) with
// 4-point exit/crash automatic reclamation.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_msi_tapi_snmp92.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::mf_msi_tapi_snmp92_baremetal {

class BareMetalM92Engine {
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
    static constexpr size_t MAX_MF_SLOTS   = 64u;
    static constexpr size_t MAX_MSI_SLOTS  = 128u;
    static constexpr size_t MAX_TAPI_SLOTS = 64u;

    struct MfSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t version{0};
        uint32_t sampleCount{0};
    };

    struct MsiSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t fieldCount{0};
    };

    struct TapiSlot {
        bool     inUse{false};
        uint32_t ownerPid{0};
        uint64_t handle{0};
        uint32_t kind{0}; // 1=lineApp, 2=line
        uint32_t devId{0};
    };

    static BareMetalM92Engine& get() noexcept {
        static BareMetalM92Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_MF_SLOTS; ++i)   m_mf[i]   = MfSlot{};
        for (size_t i = 0; i < MAX_MSI_SLOTS; ++i)  m_msi[i]  = MsiSlot{};
        for (size_t i = 0; i < MAX_TAPI_SLOTS; ++i) m_tapi[i] = TapiSlot{};
        m_nextMfId = 1u; m_nextMsiId = 1u; m_nextTapiId = 1u;
        m_mfActive = 0u; m_mfTotal = 0u; m_mfSamples = 0u;
        m_msiActive = 0u; m_msiTotal = 0u; m_msiFormats = 0u;
        m_tapiActive = 0u; m_tapiTotal = 0u; m_snmpOps = 0u;
        m_recMf = 0u; m_recMsi = 0u; m_recTapi = 0u; m_apOps = 0u;
    }

    uint64_t mfStartup(uint32_t pid, bool fromAp, uint32_t version) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_MF_SLOTS; ++i) {
            if (!m_mf[i].inUse) {
                uint32_t id = (m_nextMfId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextMfId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_MF_HANDLE_TAG | static_cast<uint64_t>(id);
                m_mf[i].inUse = true;
                m_mf[i].ownerPid = pid;
                m_mf[i].handle = h;
                m_mf[i].version = version;
                m_mf[i].sampleCount = 0u;
                ++m_mfActive;
                ++m_mfTotal;
                return h;
            }
        }
        return 0ULL;
    }

    bool mfShutdown(uint32_t pid, bool fromAp, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_MF_SLOTS; ++i) {
            if (m_mf[i].inUse && m_mf[i].ownerPid == pid &&
                (handle == 0ULL || m_mf[i].handle == handle)) {
                m_mf[i] = MfSlot{};
                if (m_mfActive > 0u) --m_mfActive;
                return true;
            }
        }
        return false;
    }

    void mfNoteSample(uint32_t pid, bool fromAp, uint64_t handle, uint32_t bytes) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_mfSamples;
        (void)bytes;
        for (size_t i = 0; i < MAX_MF_SLOTS; ++i) {
            if (m_mf[i].inUse && m_mf[i].ownerPid == pid &&
                (handle == 0ULL || m_mf[i].handle == handle)) {
                ++m_mf[i].sampleCount;
                break;
            }
        }
    }

    uint64_t msiCreateRecord(uint32_t pid, bool fromAp, uint32_t fieldCount) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_MSI_SLOTS; ++i) {
            if (!m_msi[i].inUse) {
                uint32_t id = (m_nextMsiId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextMsiId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_MSI_HANDLE_TAG | static_cast<uint64_t>(id);
                m_msi[i].inUse = true;
                m_msi[i].ownerPid = pid;
                m_msi[i].handle = h;
                m_msi[i].fieldCount = fieldCount;
                ++m_msiActive;
                ++m_msiTotal;
                return h;
            }
        }
        return 0ULL;
    }

    bool msiCloseHandle(uint32_t pid, bool fromAp, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_MSI_SLOTS; ++i) {
            if (m_msi[i].inUse && m_msi[i].ownerPid == pid && m_msi[i].handle == handle) {
                m_msi[i] = MsiSlot{};
                if (m_msiActive > 0u) --m_msiActive;
                return true;
            }
        }
        return false;
    }

    void msiNoteFormat(bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_msiFormats;
    }

    uint64_t tapiAllocHandle(uint32_t pid, bool fromAp, uint32_t kind, uint32_t devId) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_TAPI_SLOTS; ++i) {
            if (!m_tapi[i].inUse) {
                uint32_t id = (m_nextTapiId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextTapiId++ & 0x00FFFFFFu);
                uint64_t h = micant::abi::MICA_TAPI_HANDLE_TAG | static_cast<uint64_t>(id);
                m_tapi[i].inUse = true;
                m_tapi[i].ownerPid = pid;
                m_tapi[i].handle = h;
                m_tapi[i].kind = kind;
                m_tapi[i].devId = devId;
                ++m_tapiActive;
                ++m_tapiTotal;
                return h;
            }
        }
        return 0ULL;
    }

    bool tapiCloseHandle(uint32_t pid, bool fromAp, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        for (size_t i = 0; i < MAX_TAPI_SLOTS; ++i) {
            if (m_tapi[i].inUse && m_tapi[i].ownerPid == pid && m_tapi[i].handle == handle) {
                m_tapi[i] = TapiSlot{};
                if (m_tapiActive > 0u) --m_tapiActive;
                return true;
            }
        }
        return false;
    }

    void snmpNoteOp(bool fromAp) noexcept {
        IrqTicketGuard g(m_lock);
        if (fromAp) ++m_apOps;
        ++m_snmpOps;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0; i < MAX_MF_SLOTS; ++i) {
            if (m_mf[i].inUse && m_mf[i].ownerPid == pid) {
                m_mf[i] = MfSlot{};
                if (m_mfActive > 0u) --m_mfActive;
                ++m_recMf;
            }
        }
        for (size_t i = 0; i < MAX_MSI_SLOTS; ++i) {
            if (m_msi[i].inUse && m_msi[i].ownerPid == pid) {
                m_msi[i] = MsiSlot{};
                if (m_msiActive > 0u) --m_msiActive;
                ++m_recMsi;
            }
        }
        for (size_t i = 0; i < MAX_TAPI_SLOTS; ++i) {
            if (m_tapi[i].inUse && m_tapi[i].ownerPid == pid) {
                m_tapi[i] = TapiSlot{};
                if (m_tapiActive > 0u) --m_tapiActive;
                ++m_recTapi;
            }
        }
    }

    void fillTelemetry(
        uint32_t apiSetCount,
        uint32_t wdkCalls,
        uint32_t knownDllCount,
        uint32_t wdkExportCount,
        micant::abi::MicaM92Telemetry& out
    ) noexcept {
        IrqTicketGuard g(m_lock);
        out = micant::abi::MicaM92Telemetry{};
        out.magic               = micant::abi::MICA_M92_MAGIC;
        out.knownDllCount       = knownDllCount;
        out.apiSetCount         = apiSetCount;
        out.wdkExportCount      = wdkExportCount;
        out.mfSessionsActive    = m_mfActive;
        out.mfSessionsTotal     = m_mfTotal;
        out.mfSamplesNoted      = m_mfSamples;
        out.msiHandlesActive    = m_msiActive;
        out.msiHandlesTotal     = m_msiTotal;
        out.msiFormatsTotal     = m_msiFormats;
        out.tapiHandlesActive   = m_tapiActive;
        out.tapiHandlesTotal    = m_tapiTotal;
        out.snmpOpsTotal        = m_snmpOps;
        out.reclaimedMf         = m_recMf;
        out.reclaimedMsi        = m_recMsi;
        out.reclaimedTapi       = m_recTapi;
        out.apOpsTotal          = m_apOps;
        out.wdkStrMaskLuidCalls = wdkCalls;
    }

private:
    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    MfSlot   m_mf[MAX_MF_SLOTS]{};
    MsiSlot  m_msi[MAX_MSI_SLOTS]{};
    TapiSlot m_tapi[MAX_TAPI_SLOTS]{};
    uint32_t m_nextMfId{1u};
    uint32_t m_nextMsiId{1u};
    uint32_t m_nextTapiId{1u};
    uint32_t m_mfActive{0u};
    uint32_t m_mfTotal{0u};
    uint32_t m_mfSamples{0u};
    uint32_t m_msiActive{0u};
    uint32_t m_msiTotal{0u};
    uint32_t m_msiFormats{0u};
    uint32_t m_tapiActive{0u};
    uint32_t m_tapiTotal{0u};
    uint32_t m_snmpOps{0u};
    uint32_t m_recMf{0u};
    uint32_t m_recMsi{0u};
    uint32_t m_recTapi{0u};
    uint32_t m_apOps{0u};
};

} // namespace micant::km::mf_msi_tapi_snmp92_baremetal
