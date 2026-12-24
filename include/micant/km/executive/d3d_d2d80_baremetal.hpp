#pragma once
/**
 * @file d3d_d2d80_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 WDDM/D3D11/D2D1 GPU Device &
 *        RenderTarget Executive (Milestone 80).
 *
 * Provides:
 *   - Per-PID D3D11 GPU Device table (disjoint handle tag MICA_D3D11_DEV_HANDLE_TAG 0x70)
 *     tracking feature level, resource allocations, Clear/Draw/Flush command submission,
 *     and live RGBA framebuffer IEEE CRC32 checksums with 4-point exit/crash auto-reclaim.
 *   - Per-PID D2D1 RenderTarget table (disjoint handle tag MICA_D2D1_RT_HANDLE_TAG 0x72)
 *     tracking HWND, pixel dimensions, DPI, Resize, BeginDraw/EndDraw batches, primitive
 *     counts, and live RGBA framebuffer IEEE CRC32 checksums with 4-point exit/crash auto-reclaim.
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/d3d_d2d80.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::d3d_d2d80_baremetal {

class BareMetalD3dD2d80Engine {
public:
    struct IrqTicketGuard {
        micant::km::smp_baremetal::TicketSpinLock& lock;
        uint64_t savedFlags{0};
        explicit IrqTicketGuard(micant::km::smp_baremetal::TicketSpinLock& l) noexcept : lock(l) {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(savedFlags) :: "memory");
#endif
            lock.lock();
        }
        ~IrqTicketGuard() noexcept {
            lock.unlock();
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if ((savedFlags & 0x200ULL) != 0ULL) __asm__ __volatile__("sti" ::: "memory");
#endif
        }
    };

    static constexpr size_t MAX_D3D_DEVS = 32u;
    static constexpr size_t MAX_D2D_RTS  = 32u;

    struct D3dDevSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t featureLevel;
        uint32_t creationFlags;
        uint32_t resAllocs;
        uint32_t resBytes;
        uint32_t clearCalls;
        uint32_t drawCalls;
        uint32_t verticesSubmitted;
        uint32_t flushCalls;
        uint32_t lastRtCrc32;
    };

    struct D2dRtSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint64_t hwnd;
        uint32_t width;
        uint32_t height;
        uint32_t dpiX100;
        uint32_t dpiY100;
        uint32_t endDrawCalls;
        uint32_t drawPrimitives;
        uint32_t lastRtCrc32;
    };

    static BareMetalD3dD2d80Engine& get() noexcept {
        static BareMetalD3dD2d80Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_devs, 0, sizeof(m_devs));
        std::memset(m_rts, 0, sizeof(m_rts));
        m_nextDevId          = 1u;
        m_nextRtId           = 1u;
        m_d3dDevsOpened      = 0u;
        m_d3dDevsActive      = 0u;
        m_d3dDevsReclaimed   = 0u;
        m_d3dResAllocsTotal  = 0u;
        m_d3dClearsTotal     = 0u;
        m_d3dDrawsTotal      = 0u;
        m_d3dFlushesTotal    = 0u;
        m_d2dRtsOpened       = 0u;
        m_d2dRtsActive       = 0u;
        m_d2dRtsReclaimed    = 0u;
        m_d2dEndDrawsTotal   = 0u;
        m_d2dPrimitivesTotal = 0u;
        m_apCalls            = 0u;
        m_lastD3dCrc32       = 0u;
        m_lastD2dCrc32       = 0u;
        m_initialized        = true;
    }

    void noteApCall() noexcept {
        __atomic_add_fetch(&m_apCalls, 1u, __ATOMIC_RELAXED);
    }

    uint64_t createD3dDevice(uint32_t ownerPid, uint32_t featureLevel, uint32_t creationFlags) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D_DEVS; ++i) {
            if (!m_devs[i].inUse) {
                uint32_t id = m_nextDevId++;
                if (id == 0u) id = m_nextDevId++;
                uint64_t h = micant::abi::MICA_D3D11_DEV_HANDLE_TAG | (static_cast<uint64_t>(id) & 0x00FFFFFFULL);
                m_devs[i]               = {};
                m_devs[i].inUse         = true;
                m_devs[i].handle        = h;
                m_devs[i].ownerPid      = ownerPid;
                m_devs[i].featureLevel  = (featureLevel != 0u) ? featureLevel : 0xB100u; // D3D_FEATURE_LEVEL_11_1
                m_devs[i].creationFlags = creationFlags;
                ++m_d3dDevsOpened;
                ++m_d3dDevsActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool destroyD3dDevice(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D3D11_DEV_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D_DEVS; ++i) {
            if (m_devs[i].inUse && m_devs[i].handle == handle &&
                (m_devs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_devs[i].inUse = false;
                if (m_d3dDevsActive > 0u) --m_d3dDevsActive;
                return true;
            }
        }
        return false;
    }

    bool recordD3dResAlloc(uint32_t ownerPid, uint64_t handle, uint32_t byteSize) noexcept {
        IrqTicketGuard g(m_lock);
        D3dDevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        ++s->resAllocs;
        s->resBytes += byteSize;
        ++m_d3dResAllocsTotal;
        return true;
    }

    bool recordD3dClear(uint32_t ownerPid, uint64_t handle, uint32_t crc32) noexcept {
        IrqTicketGuard g(m_lock);
        D3dDevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        ++s->clearCalls;
        if (crc32 != 0u) { s->lastRtCrc32 = crc32; m_lastD3dCrc32 = crc32; }
        ++m_d3dClearsTotal;
        return true;
    }

    bool recordD3dDraw(uint32_t ownerPid, uint64_t handle, uint32_t vertexCount, uint32_t crc32) noexcept {
        IrqTicketGuard g(m_lock);
        D3dDevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        ++s->drawCalls;
        s->verticesSubmitted += vertexCount;
        if (crc32 != 0u) { s->lastRtCrc32 = crc32; m_lastD3dCrc32 = crc32; }
        ++m_d3dDrawsTotal;
        return true;
    }

    bool recordD3dFlush(uint32_t ownerPid, uint64_t handle, uint32_t crc32) noexcept {
        IrqTicketGuard g(m_lock);
        D3dDevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        ++s->flushCalls;
        if (crc32 != 0u) { s->lastRtCrc32 = crc32; m_lastD3dCrc32 = crc32; }
        ++m_d3dFlushesTotal;
        return true;
    }

    bool queryD3dDevice(uint32_t ownerPid, uint64_t handle, micant::abi::MicaD3d11DevInfo& out) noexcept {
        IrqTicketGuard g(m_lock);
        D3dDevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        out                   = {};
        out.devHandle         = s->handle;
        out.featureLevel      = s->featureLevel;
        out.creationFlags     = s->creationFlags;
        out.resAllocs         = s->resAllocs;
        out.resBytes          = s->resBytes;
        out.clearCalls        = s->clearCalls;
        out.drawCalls         = s->drawCalls;
        out.verticesSubmitted = s->verticesSubmitted;
        out.flushCalls        = s->flushCalls;
        out.lastRtCrc32       = s->lastRtCrc32;
        return true;
    }

    uint64_t createD2dRenderTarget(uint32_t ownerPid, uint64_t hwnd, uint32_t width, uint32_t height, uint32_t dpiX100, uint32_t dpiY100) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D2D_RTS; ++i) {
            if (!m_rts[i].inUse) {
                uint32_t id = m_nextRtId++;
                if (id == 0u) id = m_nextRtId++;
                uint64_t h = micant::abi::MICA_D2D1_RT_HANDLE_TAG | (static_cast<uint64_t>(id) & 0x00FFFFFFULL);
                m_rts[i]         = {};
                m_rts[i].inUse   = true;
                m_rts[i].handle  = h;
                m_rts[i].ownerPid = ownerPid;
                m_rts[i].hwnd    = hwnd;
                m_rts[i].width   = (width != 0u) ? width : 64u;
                m_rts[i].height  = (height != 0u) ? height : 64u;
                m_rts[i].dpiX100 = (dpiX100 != 0u) ? dpiX100 : 9600u;
                m_rts[i].dpiY100 = (dpiY100 != 0u) ? dpiY100 : 9600u;
                ++m_d2dRtsOpened;
                ++m_d2dRtsActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool destroyD2dRenderTarget(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D2D1_RT_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D2D_RTS; ++i) {
            if (m_rts[i].inUse && m_rts[i].handle == handle &&
                (m_rts[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_rts[i].inUse = false;
                if (m_d2dRtsActive > 0u) --m_d2dRtsActive;
                return true;
            }
        }
        return false;
    }

    bool resizeD2dRenderTarget(uint32_t ownerPid, uint64_t handle, uint32_t width, uint32_t height) noexcept {
        IrqTicketGuard g(m_lock);
        D2dRtSlot* s = findRtLocked(ownerPid, handle);
        if (!s) return false;
        if (width != 0u) s->width = width;
        if (height != 0u) s->height = height;
        return true;
    }

    bool recordD2dEndDraw(uint32_t ownerPid, uint64_t handle, uint32_t primitives, uint32_t crc32) noexcept {
        IrqTicketGuard g(m_lock);
        D2dRtSlot* s = findRtLocked(ownerPid, handle);
        if (!s) return false;
        ++s->endDrawCalls;
        s->drawPrimitives += primitives;
        if (crc32 != 0u) { s->lastRtCrc32 = crc32; m_lastD2dCrc32 = crc32; }
        ++m_d2dEndDrawsTotal;
        m_d2dPrimitivesTotal += primitives;
        return true;
    }

    bool queryD2dRenderTarget(uint32_t ownerPid, uint64_t handle, micant::abi::MicaD2d1RtInfo& out) noexcept {
        IrqTicketGuard g(m_lock);
        D2dRtSlot* s = findRtLocked(ownerPid, handle);
        if (!s) return false;
        out                = {};
        out.rtHandle       = s->handle;
        out.hwnd           = s->hwnd;
        out.width          = s->width;
        out.height         = s->height;
        out.dpiX100        = s->dpiX100;
        out.dpiY100        = s->dpiY100;
        out.endDrawCalls   = s->endDrawCalls;
        out.drawPrimitives = s->drawPrimitives;
        out.lastRtCrc32    = s->lastRtCrc32;
        return true;
    }

    void cleanupProcess(uint32_t dyingPid) noexcept {
        if (dyingPid == 0u || dyingPid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D_DEVS; ++i) {
            if (m_devs[i].inUse && m_devs[i].ownerPid == dyingPid) {
                m_devs[i].inUse = false;
                if (m_d3dDevsActive > 0u) --m_d3dDevsActive;
                ++m_d3dDevsReclaimed;
            }
        }
        for (size_t i = 0u; i < MAX_D2D_RTS; ++i) {
            if (m_rts[i].inUse && m_rts[i].ownerPid == dyingPid) {
                m_rts[i].inUse = false;
                if (m_d2dRtsActive > 0u) --m_d2dRtsActive;
                ++m_d2dRtsReclaimed;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaD3dD2d80Telemetry& out, uint32_t wdkCalls, uint32_t apiSetCount) noexcept {
        IrqTicketGuard g(m_lock);
        out                      = {};
        out.magic                = micant::abi::MICA_D3D_D2D80_MAGIC;
        out.d3dDevsOpened        = m_d3dDevsOpened;
        out.d3dDevsActive        = m_d3dDevsActive;
        out.d3dDevsAutoReclaimed = m_d3dDevsReclaimed;
        out.d3dResAllocsTotal    = m_d3dResAllocsTotal;
        out.d3dClearsTotal       = m_d3dClearsTotal;
        out.d3dDrawsTotal        = m_d3dDrawsTotal;
        out.d3dFlushesTotal      = m_d3dFlushesTotal;
        out.d2dRtsOpened         = m_d2dRtsOpened;
        out.d2dRtsActive         = m_d2dRtsActive;
        out.d2dRtsAutoReclaimed  = m_d2dRtsReclaimed;
        out.d2dEndDrawsTotal     = m_d2dEndDrawsTotal;
        out.d2dPrimitivesTotal   = m_d2dPrimitivesTotal;
        out.apD3dD2dCalls        = __atomic_load_n(&m_apCalls, __ATOMIC_ACQUIRE);
        out.wdkD3dD2dCalls       = wdkCalls;
        out.wdkExportCount       = 272u;
        out.knownDllCount        = 40u;
        out.apiSetContractCount  = apiSetCount;
        out.lastD3dCrc32         = m_lastD3dCrc32;
        out.lastD2dCrc32         = m_lastD2dCrc32;
    }

private:
    D3dDevSlot* findDevLocked(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D3D11_DEV_HANDLE_TAG) return nullptr;
        for (size_t i = 0u; i < MAX_D3D_DEVS; ++i) {
            if (m_devs[i].inUse && m_devs[i].handle == handle &&
                (m_devs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                return &m_devs[i];
            }
        }
        return nullptr;
    }

    D2dRtSlot* findRtLocked(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D2D1_RT_HANDLE_TAG) return nullptr;
        for (size_t i = 0u; i < MAX_D2D_RTS; ++i) {
            if (m_rts[i].inUse && m_rts[i].handle == handle &&
                (m_rts[i].ownerPid == ownerPid || ownerPid == 4u)) {
                return &m_rts[i];
            }
        }
        return nullptr;
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool       m_initialized{false};
    D3dDevSlot m_devs[MAX_D3D_DEVS]{};
    D2dRtSlot  m_rts[MAX_D2D_RTS]{};
    uint32_t   m_nextDevId{1u};
    uint32_t   m_nextRtId{1u};
    uint32_t   m_d3dDevsOpened{0u};
    uint32_t   m_d3dDevsActive{0u};
    uint32_t   m_d3dDevsReclaimed{0u};
    uint32_t   m_d3dResAllocsTotal{0u};
    uint32_t   m_d3dClearsTotal{0u};
    uint32_t   m_d3dDrawsTotal{0u};
    uint32_t   m_d3dFlushesTotal{0u};
    uint32_t   m_d2dRtsOpened{0u};
    uint32_t   m_d2dRtsActive{0u};
    uint32_t   m_d2dRtsReclaimed{0u};
    uint32_t   m_d2dEndDrawsTotal{0u};
    uint32_t   m_d2dPrimitivesTotal{0u};
    volatile uint32_t m_apCalls{0u};
    uint32_t   m_lastD3dCrc32{0u};
    uint32_t   m_lastD2dCrc32{0u};
};

} // namespace micant::km::d3d_d2d80_baremetal
