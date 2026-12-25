#pragma once
// ============================================================================
// MicaNT: Ring-0 Bare-Metal Milestone 98 Executive — ESENT (Jet Blue DB),
// TDH (ETW Trace Data Helper), DXVA2 (Video Acceleration / DDC-CI Monitor),
// & WindowsCodecs (WIC Imaging) — 106 Known DLLs, 121 API-Sets, 416 WDK!
// (include/micant/km/executive/ese_tdh_dxva_wic98_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU, IRQ-safe TicketSpinLock across all 4 SMP cores,
// 4-point exit/crash automatic reclamation across 0xD6/0xD8/0xDA handle tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"
#include "micant/shared/abi/apiset.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::ese_tdh_dxva_wic98_baremetal {

class BareMetalM98Engine {
public:
    static constexpr size_t MAX_ESE_INSTS   = 32u;
    static constexpr size_t MAX_DXVA_MONS   = 32u;
    static constexpr size_t MAX_WIC_CTXS    = 32u;

    struct EseInstSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t colId;
        uint32_t valLen;
        uint8_t  valBytes[96];
        char     instName[64];
    };

    struct DxvaMonSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t brightness; // 0..100
        uint32_t contrast;   // 0..100
    };

    struct WicCtxSlot {
        bool     inUse;
        uint32_t ownerPid;
        uint32_t handleId;
        uint32_t width;
        uint32_t height;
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
    EseInstSlot m_ese[MAX_ESE_INSTS]{};
    DxvaMonSlot m_dxva[MAX_DXVA_MONS]{};
    WicCtxSlot  m_wic[MAX_WIC_CTXS]{};

    uint32_t m_nextId{1u};
    uint32_t m_eseOpsTotal{0u};
    uint32_t m_tdhQueriesTotal{0u};
    uint32_t m_dxvaOpsTotal{0u};
    uint32_t m_wicOpsTotal{0u};
    uint32_t m_reclaimedEse{0u};
    uint32_t m_reclaimedDxva{0u};
    uint32_t m_reclaimedWic{0u};
    uint32_t m_apOpsTotal{0u};

    static void copyStrBounded(char* dst, size_t dstCap, const char* src) noexcept {
        if (!dst || dstCap == 0u) return;
        size_t i = 0;
        if (src) {
            while (i + 1u < dstCap && src[i] != '\0') { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

public:
    static BareMetalM98Engine& get() noexcept {
        static BareMetalM98Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) m_ese[i]  = EseInstSlot{};
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) m_dxva[i] = DxvaMonSlot{};
        for (size_t i = 0; i < MAX_WIC_CTXS; ++i)  m_wic[i]  = WicCtxSlot{};
        m_nextId          = 1u;
        m_eseOpsTotal     = 0u;
        m_tdhQueriesTotal = 0u;
        m_dxvaOpsTotal    = 0u;
        m_wicOpsTotal     = 0u;
        m_reclaimedEse    = 0u;
        m_reclaimedDxva   = 0u;
        m_reclaimedWic    = 0u;
        m_apOpsTotal      = 0u;
    }

    uint64_t eseCreate(uint32_t pid, bool isAp, const char* name) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) {
            if (!m_ese[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                m_ese[i] = EseInstSlot{};
                m_ese[i].inUse    = true;
                m_ese[i].ownerPid = pid;
                m_ese[i].handleId = id;
                copyStrBounded(m_ese[i].instName, sizeof(m_ese[i].instName), name ? name : "MicaEse");
                ++m_eseOpsTotal;
                return micant::abi::MICA_ESENT_HANDLE_TAG | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool esePutRow(uint32_t pid, bool isAp, uint64_t h, uint32_t colId, const uint8_t* data, uint32_t len) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_ESENT_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) {
            if (m_ese[i].inUse && m_ese[i].handleId == id && m_ese[i].ownerPid == pid) {
                uint32_t cpy = (len <= 96u) ? len : 96u;
                m_ese[i].colId  = colId;
                m_ese[i].valLen = cpy;
                for (uint32_t j = 0; j < cpy; ++j) m_ese[i].valBytes[j] = data[j];
                ++m_eseOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool eseGetRow(uint32_t pid, bool isAp, uint64_t h, uint8_t outBuf[96], uint32_t& outLen) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_ESENT_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) {
            if (m_ese[i].inUse && m_ese[i].handleId == id && m_ese[i].ownerPid == pid) {
                outLen = m_ese[i].valLen;
                for (uint32_t j = 0; j < outLen && j < 96u; ++j) outBuf[j] = m_ese[i].valBytes[j];
                ++m_eseOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool eseTerm(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_ESENT_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) {
            if (m_ese[i].inUse && m_ese[i].handleId == id && m_ese[i].ownerPid == pid) {
                m_ese[i] = EseInstSlot{};
                ++m_eseOpsTotal;
                return true;
            }
        }
        return false;
    }

    void tdhNoteEnum(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_tdhQueriesTotal;
    }

    uint64_t dxvaOpen(uint32_t pid, bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) {
            if (!m_dxva[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                m_dxva[i] = DxvaMonSlot{};
                m_dxva[i].inUse      = true;
                m_dxva[i].ownerPid   = pid;
                m_dxva[i].handleId   = id;
                m_dxva[i].brightness = 75u;
                m_dxva[i].contrast   = 60u;
                ++m_dxvaOpsTotal;
                return micant::abi::MICA_DXVA2_HANDLE_TAG | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool dxvaGetBrightOrContrast(uint32_t pid, bool isAp, uint64_t h, bool isContrast, uint32_t& outCur) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_DXVA2_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) {
            if (m_dxva[i].inUse && m_dxva[i].handleId == id && m_dxva[i].ownerPid == pid) {
                outCur = isContrast ? m_dxva[i].contrast : m_dxva[i].brightness;
                ++m_dxvaOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool dxvaSetBrightOrContrast(uint32_t pid, bool isAp, uint64_t h, bool isContrast, uint32_t val) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if (val > 100u || (h & 0xFF000000ULL) != micant::abi::MICA_DXVA2_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) {
            if (m_dxva[i].inUse && m_dxva[i].handleId == id && m_dxva[i].ownerPid == pid) {
                if (isContrast) m_dxva[i].contrast = val;
                else            m_dxva[i].brightness = val;
                ++m_dxvaOpsTotal;
                return true;
            }
        }
        return false;
    }

    bool dxvaClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_DXVA2_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) {
            if (m_dxva[i].inUse && m_dxva[i].handleId == id && m_dxva[i].ownerPid == pid) {
                m_dxva[i] = DxvaMonSlot{};
                ++m_dxvaOpsTotal;
                return true;
            }
        }
        return false;
    }

    uint64_t wicOpen(uint32_t pid, bool isAp, uint32_t w, uint32_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        for (size_t i = 0; i < MAX_WIC_CTXS; ++i) {
            if (!m_wic[i].inUse) {
                uint32_t id = (m_nextId++ & 0x00FFFFFFu);
                if (id == 0u) id = (m_nextId++ & 0x00FFFFFFu);
                m_wic[i] = WicCtxSlot{};
                m_wic[i].inUse    = true;
                m_wic[i].ownerPid = pid;
                m_wic[i].handleId = id;
                m_wic[i].width    = w;
                m_wic[i].height   = h;
                ++m_wicOpsTotal;
                return micant::abi::MICA_WIC_HANDLE_TAG | static_cast<uint64_t>(id);
            }
        }
        return 0ULL;
    }

    bool wicClose(uint32_t pid, bool isAp, uint64_t h) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        if ((h & 0xFF000000ULL) != micant::abi::MICA_WIC_HANDLE_TAG) return false;
        uint32_t id = static_cast<uint32_t>(h & 0x00FFFFFFULL);
        for (size_t i = 0; i < MAX_WIC_CTXS; ++i) {
            if (m_wic[i].inUse && m_wic[i].handleId == id && m_wic[i].ownerPid == pid) {
                m_wic[i] = WicCtxSlot{};
                ++m_wicOpsTotal;
                return true;
            }
        }
        return false;
    }

    void wicNoteOp(bool isAp) noexcept {
        IrqSpinLockGuard guard(m_lock);
        if (isAp) ++m_apOpsTotal;
        ++m_wicOpsTotal;
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqSpinLockGuard guard(m_lock);
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) {
            if (m_ese[i].inUse && m_ese[i].ownerPid == pid) { m_ese[i] = EseInstSlot{}; ++m_reclaimedEse; }
        }
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) {
            if (m_dxva[i].inUse && m_dxva[i].ownerPid == pid) { m_dxva[i] = DxvaMonSlot{}; ++m_reclaimedDxva; }
        }
        for (size_t i = 0; i < MAX_WIC_CTXS; ++i) {
            if (m_wic[i].inUse && m_wic[i].ownerPid == pid) { m_wic[i] = WicCtxSlot{}; ++m_reclaimedWic; }
        }
    }

    void fillTelemetry(micant::abi::MicaM98Telemetry& tel, uint32_t wdkPrefixCalls) noexcept {
        IrqSpinLockGuard guard(m_lock);
        tel = micant::abi::MicaM98Telemetry{};
        tel.magic          = micant::abi::MICA_M98_MAGIC;
        tel.knownDllCount  = 106u;
        tel.apiSetCount    = micant::abi::MICA_APISET_CONTRACT_COUNT;
        tel.wdkExportCount = 416u;
        uint32_t aE = 0u, aD = 0u, aW = 0u;
        for (size_t i = 0; i < MAX_ESE_INSTS; ++i) if (m_ese[i].inUse)  ++aE;
        for (size_t i = 0; i < MAX_DXVA_MONS; ++i) if (m_dxva[i].inUse) ++aD;
        for (size_t i = 0; i < MAX_WIC_CTXS; ++i)  if (m_wic[i].inUse)  ++aW;
        tel.eseInstsActive    = aE;
        tel.eseOpsTotal       = m_eseOpsTotal;
        tel.tdhQueriesTotal   = m_tdhQueriesTotal;
        tel.dxvaHandlesActive = aD;
        tel.dxvaOpsTotal      = m_dxvaOpsTotal;
        tel.wicHandlesActive  = aW;
        tel.wicOpsTotal       = m_wicOpsTotal;
        tel.reclaimedEse      = m_reclaimedEse;
        tel.reclaimedDxva     = m_reclaimedDxva;
        tel.reclaimedWic      = m_reclaimedWic;
        tel.apOpsTotal        = m_apOpsTotal;
        tel.wdkPrefixCalls    = wdkPrefixCalls;
    }
};

} // namespace micant::km::ese_tdh_dxva_wic98_baremetal
