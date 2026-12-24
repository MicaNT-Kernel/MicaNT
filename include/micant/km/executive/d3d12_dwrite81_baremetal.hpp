#pragma once
/**
 * @file d3d12_dwrite81_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 Direct3D 12 Explicit Command-Queue/Fence &
 *        DirectWrite Typography Executive (Milestone 81).
 *
 * Provides:
 *   - Per-PID D3D12 GPU Device table (disjoint handle tag MICA_D3D12_DEV_HANDLE_TAG 0x74)
 *     with deterministic 64 KiB-aligned GPU virtual address allocation, command-list
 *     execution/draw/clear/barrier accounting, and RGBA framebuffer IEEE CRC32 tracking
 *   - Per-PID D3D12 Explicit GPU Fence table (disjoint handle tag MICA_D3D12_FENCE_HANDLE_TAG 0x76)
 *     with atomic monotonic 64-bit signal/query values and 4-point exit/crash auto-reclaim
 *   - DirectWrite typography layout & glyph telemetry counters
 *
 * IRQ-ticket-spinlocked across BSP & AP Cores 1..3. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/d3d12_dwrite81.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::d3d12_dwrite81_baremetal {

class BareMetalD3d12DWrite81Engine {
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

    static constexpr size_t MAX_D3D12_DEVS   = 32u;
    static constexpr size_t MAX_D3D12_FENCES = 32u;

    struct DevSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint32_t featureLevel;
        uint64_t nextGpuVa;
        uint32_t cmdListsExecuted;
        uint32_t drawCalls;
        uint32_t clearCalls;
        uint32_t barriersSubmitted;
        uint32_t gpuResAllocs;
        uint32_t gpuResBytes;
        uint32_t lastRtCrc32;
    };

    struct FenceSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint64_t completedValue;
    };

    static BareMetalD3d12DWrite81Engine& get() noexcept {
        static BareMetalD3d12DWrite81Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard g(m_lock);
        if (m_initialized) return;
        std::memset(m_devs, 0, sizeof(m_devs));
        std::memset(m_fences, 0, sizeof(m_fences));
        m_nextDevId           = 1u;
        m_nextFenceId         = 1u;
        m_devsOpened          = 0u;
        m_devsActive          = 0u;
        m_devsReclaimed       = 0u;
        m_fencesOpened        = 0u;
        m_fencesActive        = 0u;
        m_fencesReclaimed     = 0u;
        m_cmdListsExecTotal   = 0u;
        m_fenceSignalsTotal   = 0u;
        m_drawsTotal          = 0u;
        m_dwriteLayoutsTotal  = 0u;
        m_dwriteGlyphsTotal   = 0u;
        m_apCalls             = 0u;
        m_lastD3d12Crc32      = 0u;
        m_initialized         = true;
    }

    void noteApCall() noexcept {
        __atomic_add_fetch(&m_apCalls, 1u, __ATOMIC_RELAXED);
    }

    uint64_t createDevice(uint32_t ownerPid, uint32_t featureLevel) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D12_DEVS; ++i) {
            if (!m_devs[i].inUse) {
                uint32_t id = m_nextDevId++;
                if (id == 0u) id = m_nextDevId++;
                uint64_t h = micant::abi::MICA_D3D12_DEV_HANDLE_TAG | (static_cast<uint64_t>(id) & 0x00FFFFFFULL);
                m_devs[i]              = {};
                m_devs[i].inUse        = true;
                m_devs[i].handle       = h;
                m_devs[i].ownerPid     = ownerPid;
                m_devs[i].featureLevel = (featureLevel != 0u) ? featureLevel : 0xC100u; // D3D_FEATURE_LEVEL_12_1
                m_devs[i].nextGpuVa    = 0x000100000000ULL + (static_cast<uint64_t>(id) << 28);
                ++m_devsOpened;
                ++m_devsActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool destroyDevice(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D3D12_DEV_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D12_DEVS; ++i) {
            if (m_devs[i].inUse && m_devs[i].handle == handle &&
                (m_devs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_devs[i].inUse = false;
                if (m_devsActive > 0u) --m_devsActive;
                return true;
            }
        }
        return false;
    }

    bool allocGpuVa(uint32_t ownerPid, uint64_t handle, uint32_t bytes, uint64_t& outGpuVa) noexcept {
        IrqTicketGuard g(m_lock);
        DevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        uint64_t aligned = (static_cast<uint64_t>(bytes) + 0xFFFFULL) & ~0xFFFFULL;
        if (aligned == 0ULL) aligned = 0x10000ULL;
        outGpuVa = s->nextGpuVa;
        s->nextGpuVa += aligned;
        ++s->gpuResAllocs;
        s->gpuResBytes += bytes;
        return true;
    }

    bool recordExecCmdLists(
        uint32_t ownerPid, uint64_t handle,
        uint32_t numLists, uint32_t draws, uint32_t clears, uint32_t barriers, uint32_t crc32
    ) noexcept {
        IrqTicketGuard g(m_lock);
        DevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        s->cmdListsExecuted  += numLists;
        s->drawCalls         += draws;
        s->clearCalls        += clears;
        s->barriersSubmitted += barriers;
        if (crc32 != 0u) { s->lastRtCrc32 = crc32; m_lastD3d12Crc32 = crc32; }
        m_cmdListsExecTotal += numLists;
        m_drawsTotal        += draws;
        return true;
    }

    bool queryDevice(uint32_t ownerPid, uint64_t handle, micant::abi::MicaD3d12DevInfo& out) noexcept {
        IrqTicketGuard g(m_lock);
        DevSlot* s = findDevLocked(ownerPid, handle);
        if (!s) return false;
        out                   = {};
        out.devHandle         = s->handle;
        out.featureLevel      = s->featureLevel;
        out.cmdListsExecuted  = s->cmdListsExecuted;
        out.drawCalls         = s->drawCalls;
        out.clearCalls        = s->clearCalls;
        out.barriersSubmitted = s->barriersSubmitted;
        out.gpuResAllocs      = s->gpuResAllocs;
        out.gpuResBytes       = s->gpuResBytes;
        out.lastRtCrc32       = s->lastRtCrc32;
        return true;
    }

    uint64_t createFence(uint32_t ownerPid, uint64_t initialValue) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D12_FENCES; ++i) {
            if (!m_fences[i].inUse) {
                uint32_t id = m_nextFenceId++;
                if (id == 0u) id = m_nextFenceId++;
                uint64_t h = micant::abi::MICA_D3D12_FENCE_HANDLE_TAG | (static_cast<uint64_t>(id) & 0x00FFFFFFULL);
                m_fences[i]                = {};
                m_fences[i].inUse          = true;
                m_fences[i].handle         = h;
                m_fences[i].ownerPid       = ownerPid;
                m_fences[i].completedValue = initialValue;
                ++m_fencesOpened;
                ++m_fencesActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool destroyFence(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D3D12_FENCE_HANDLE_TAG) return false;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D12_FENCES; ++i) {
            if (m_fences[i].inUse && m_fences[i].handle == handle &&
                (m_fences[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_fences[i].inUse = false;
                if (m_fencesActive > 0u) --m_fencesActive;
                return true;
            }
        }
        return false;
    }

    bool signalFence(uint32_t ownerPid, uint64_t handle, uint64_t newValue, uint64_t& outCurVal) noexcept {
        IrqTicketGuard g(m_lock);
        FenceSlot* f = findFenceLocked(ownerPid, handle);
        if (!f) return false;
        if (newValue > f->completedValue) f->completedValue = newValue;
        outCurVal = f->completedValue;
        ++m_fenceSignalsTotal;
        return true;
    }

    bool queryFence(uint32_t ownerPid, uint64_t handle, uint64_t& outCurVal) noexcept {
        IrqTicketGuard g(m_lock);
        FenceSlot* f = findFenceLocked(ownerPid, handle);
        if (!f) return false;
        outCurVal = f->completedValue;
        return true;
    }

    void noteDWriteLayout(uint32_t glyphs) noexcept {
        IrqTicketGuard g(m_lock);
        ++m_dwriteLayoutsTotal;
        m_dwriteGlyphsTotal += glyphs;
    }

    void cleanupProcess(uint32_t dyingPid) noexcept {
        if (dyingPid == 0u || dyingPid == 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_D3D12_DEVS; ++i) {
            if (m_devs[i].inUse && m_devs[i].ownerPid == dyingPid) {
                m_devs[i].inUse = false;
                if (m_devsActive > 0u) --m_devsActive;
                ++m_devsReclaimed;
            }
        }
        for (size_t i = 0u; i < MAX_D3D12_FENCES; ++i) {
            if (m_fences[i].inUse && m_fences[i].ownerPid == dyingPid) {
                m_fences[i].inUse = false;
                if (m_fencesActive > 0u) --m_fencesActive;
                ++m_fencesReclaimed;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaD3d12DWrite81Telemetry& out, uint32_t wdkCalls, uint32_t apiSetCount) noexcept {
        IrqTicketGuard g(m_lock);
        out                         = {};
        out.magic                   = micant::abi::MICA_D3D12_DWRITE81_MAGIC;
        out.d3d12DevsOpened         = m_devsOpened;
        out.d3d12DevsActive         = m_devsActive;
        out.d3d12DevsAutoReclaimed  = m_devsReclaimed;
        out.d3d12FencesOpened       = m_fencesOpened;
        out.d3d12FencesActive       = m_fencesActive;
        out.d3d12FencesAutoReclaimed = m_fencesReclaimed;
        out.d3d12CmdListsExecTotal  = m_cmdListsExecTotal;
        out.d3d12FenceSignalsTotal  = m_fenceSignalsTotal;
        out.d3d12DrawsTotal         = m_drawsTotal;
        out.dwriteLayoutsTotal      = m_dwriteLayoutsTotal;
        out.dwriteGlyphsTotal       = m_dwriteGlyphsTotal;
        out.apD3d12DwCalls          = __atomic_load_n(&m_apCalls, __ATOMIC_ACQUIRE);
        out.wdkD3d12DwCalls         = wdkCalls;
        out.wdkExportCount          = 280u;
        out.knownDllCount           = 42u;
        out.apiSetContractCount     = apiSetCount;
        out.lastD3d12Crc32          = m_lastD3d12Crc32;
    }

private:
    DevSlot* findDevLocked(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D3D12_DEV_HANDLE_TAG) return nullptr;
        for (size_t i = 0u; i < MAX_D3D12_DEVS; ++i) {
            if (m_devs[i].inUse && m_devs[i].handle == handle &&
                (m_devs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                return &m_devs[i];
            }
        }
        return nullptr;
    }

    FenceSlot* findFenceLocked(uint32_t ownerPid, uint64_t handle) noexcept {
        if ((handle & 0xFF000000ULL) != micant::abi::MICA_D3D12_FENCE_HANDLE_TAG) return nullptr;
        for (size_t i = 0u; i < MAX_D3D12_FENCES; ++i) {
            if (m_fences[i].inUse && m_fences[i].handle == handle &&
                (m_fences[i].ownerPid == ownerPid || ownerPid == 4u)) {
                return &m_fences[i];
            }
        }
        return nullptr;
    }

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool      m_initialized{false};
    DevSlot   m_devs[MAX_D3D12_DEVS]{};
    FenceSlot m_fences[MAX_D3D12_FENCES]{};
    uint32_t  m_nextDevId{1u};
    uint32_t  m_nextFenceId{1u};
    uint32_t  m_devsOpened{0u};
    uint32_t  m_devsActive{0u};
    uint32_t  m_devsReclaimed{0u};
    uint32_t  m_fencesOpened{0u};
    uint32_t  m_fencesActive{0u};
    uint32_t  m_fencesReclaimed{0u};
    uint32_t  m_cmdListsExecTotal{0u};
    uint32_t  m_fenceSignalsTotal{0u};
    uint32_t  m_drawsTotal{0u};
    uint32_t  m_dwriteLayoutsTotal{0u};
    uint32_t  m_dwriteGlyphsTotal{0u};
    volatile uint32_t m_apCalls{0u};
    uint32_t  m_lastD3d12Crc32{0u};
};

} // namespace micant::km::d3d12_dwrite81_baremetal
