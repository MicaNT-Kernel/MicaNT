#pragma once
// ============================================================================
// MicaNT: Bare-Metal Ring-0 OpenGL/WGL + Direct3D 9 + DirectInput 8 +
//         ImageHlp PE CheckSum Executive Engine (Milestone 91)
// (include/micant/km/executive/gl_d3d9_di_img91_baremetal.hpp)
//
// Zero host STL, zero Ring-0 FPU/XMM, IRQ-ticket-spinlocked across 4 SMP cores,
// with 4-point exit/crash auto-reclamation across 0xAA / 0xAC / 0xAE tags.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::gl_d3d9_di_img91_baremetal {

class BareMetalM91Engine {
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

    static constexpr size_t MAX_WGL_CTXS = 32;
    static constexpr size_t MAX_D3D9_DEVS = 32;
    static constexpr size_t MAX_DI_DEVS   = 32;

    struct WglSlot {
        bool     active;
        uint32_t ownerPid;
        uint64_t handle;
        uint64_t hdc;
    };

    struct D3d9Slot {
        bool     active;
        uint32_t ownerPid;
        uint64_t handle;
        uint32_t width;
        uint32_t height;
    };

    struct DiSlot {
        bool     active;
        bool     acquired;
        uint32_t ownerPid;
        uint32_t devKind; // 1=Keyboard, 2=Mouse
        uint64_t handle;
    };

    static BareMetalM91Engine& get() noexcept {
        static BareMetalM91Engine inst;
        return inst;
    }

    void initialize() noexcept {
        IrqTicketGuard guard(m_lock);
        if (m_initialized) return;
        for (size_t i = 0; i < MAX_WGL_CTXS; ++i) m_wgl[i] = WglSlot{};
        for (size_t i = 0; i < MAX_D3D9_DEVS; ++i) m_d3d9[i] = D3d9Slot{};
        for (size_t i = 0; i < MAX_DI_DEVS; ++i) m_di[i] = DiSlot{};
        m_nextWglSeq = 1u;
        m_nextD3d9Seq = 1u;
        m_nextDiSeq = 1u;
        m_initialized = true;
    }

    // ---- WGL / OpenGL (0xAA) ----
    uint32_t wglCreateContext(uint32_t pid, uint64_t hdc, uint64_t& outH) noexcept {
        IrqTicketGuard guard(m_lock);
        outH = 0ULL;
        for (size_t i = 0; i < MAX_WGL_CTXS; ++i) {
            if (!m_wgl[i].active) {
                uint32_t seq = m_nextWglSeq++;
                uint64_t h = micant::abi::MICA_WGL_HANDLE_TAG |
                             ((static_cast<uint64_t>(seq & 0xFFFFu)) << 8) |
                             static_cast<uint64_t>(i & 0xFFu);
                m_wgl[i].active = true;
                m_wgl[i].ownerPid = pid;
                m_wgl[i].handle = h;
                m_wgl[i].hdc = hdc;
                ++m_wglContextsOpened;
                ++m_wglContextsActive;
                outH = h;
                return 0u;
            }
        }
        return 8u;
    }

    bool wglDeleteContext(uint32_t pid, uint64_t h) noexcept {
        IrqTicketGuard guard(m_lock);
        if ((h & 0xFF000000ULL) != micant::abi::MICA_WGL_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(h & 0xFFu);
        if (idx >= MAX_WGL_CTXS) return false;
        auto& s = m_wgl[idx];
        if (!s.active || s.handle != h || s.ownerPid != pid) return false;
        s.active = false;
        if (m_wglContextsActive > 0u) --m_wglContextsActive;
        return true;
    }

    uint32_t wglNoteDraw(uint32_t pid, uint64_t h, uint32_t vertices) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(h & 0xFFu);
        if ((h & 0xFF000000ULL) != micant::abi::MICA_WGL_HANDLE_TAG ||
            idx >= MAX_WGL_CTXS || !m_wgl[idx].active ||
            m_wgl[idx].handle != h || m_wgl[idx].ownerPid != pid) {
            return 6u;
        }
        ++m_glDrawsTotal;
        m_glVerticesTotal += vertices;
        return 0u;
    }

    // ---- Direct3D 9 (0xAC) ----
    uint32_t d3d9CreateDevice(uint32_t pid, uint32_t w, uint32_t h, uint64_t& outH) noexcept {
        IrqTicketGuard guard(m_lock);
        outH = 0ULL;
        for (size_t i = 0; i < MAX_D3D9_DEVS; ++i) {
            if (!m_d3d9[i].active) {
                uint32_t seq = m_nextD3d9Seq++;
                uint64_t hd = micant::abi::MICA_D3D9_HANDLE_TAG |
                              ((static_cast<uint64_t>(seq & 0xFFFFu)) << 8) |
                              static_cast<uint64_t>(i & 0xFFu);
                m_d3d9[i].active = true;
                m_d3d9[i].ownerPid = pid;
                m_d3d9[i].handle = hd;
                m_d3d9[i].width = w ? w : 1920u;
                m_d3d9[i].height = h ? h : 1080u;
                ++m_d3d9DevicesOpened;
                ++m_d3d9DevicesActive;
                outH = hd;
                return 0u;
            }
        }
        return 8u;
    }

    bool d3d9ReleaseDevice(uint32_t pid, uint64_t hd) noexcept {
        IrqTicketGuard guard(m_lock);
        if ((hd & 0xFF000000ULL) != micant::abi::MICA_D3D9_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(hd & 0xFFu);
        if (idx >= MAX_D3D9_DEVS) return false;
        auto& s = m_d3d9[idx];
        if (!s.active || s.handle != hd || s.ownerPid != pid) return false;
        s.active = false;
        if (m_d3d9DevicesActive > 0u) --m_d3d9DevicesActive;
        return true;
    }

    uint32_t d3d9NoteFrame(uint32_t pid, uint64_t hd, uint32_t prims, uint32_t presents) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(hd & 0xFFu);
        if ((hd & 0xFF000000ULL) != micant::abi::MICA_D3D9_HANDLE_TAG ||
            idx >= MAX_D3D9_DEVS || !m_d3d9[idx].active ||
            m_d3d9[idx].handle != hd || m_d3d9[idx].ownerPid != pid) {
            return 6u;
        }
        m_d3d9PrimitivesTotal += prims;
        m_d3d9PresentsTotal += presents;
        return 0u;
    }

    // ---- DirectInput 8 (0xAE) ----
    uint32_t diCreateDevice(uint32_t pid, uint32_t kind, uint64_t& outH) noexcept {
        IrqTicketGuard guard(m_lock);
        outH = 0ULL;
        for (size_t i = 0; i < MAX_DI_DEVS; ++i) {
            if (!m_di[i].active) {
                uint32_t seq = m_nextDiSeq++;
                uint64_t hd = micant::abi::MICA_DINPUT_HANDLE_TAG |
                              ((static_cast<uint64_t>(seq & 0xFFFFu)) << 8) |
                              static_cast<uint64_t>(i & 0xFFu);
                m_di[i].active = true;
                m_di[i].acquired = false;
                m_di[i].ownerPid = pid;
                m_di[i].devKind = kind ? kind : 1u;
                m_di[i].handle = hd;
                ++m_diDevicesOpened;
                ++m_diDevicesActive;
                outH = hd;
                return 0u;
            }
        }
        return 8u;
    }

    bool diReleaseDevice(uint32_t pid, uint64_t hd) noexcept {
        IrqTicketGuard guard(m_lock);
        if ((hd & 0xFF000000ULL) != micant::abi::MICA_DINPUT_HANDLE_TAG) return false;
        size_t idx = static_cast<size_t>(hd & 0xFFu);
        if (idx >= MAX_DI_DEVS) return false;
        auto& s = m_di[idx];
        if (!s.active || s.handle != hd || s.ownerPid != pid) return false;
        s.active = false;
        s.acquired = false;
        if (m_diDevicesActive > 0u) --m_diDevicesActive;
        return true;
    }

    uint32_t diSetAcquire(uint32_t pid, uint64_t hd, bool acq) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(hd & 0xFFu);
        if ((hd & 0xFF000000ULL) != micant::abi::MICA_DINPUT_HANDLE_TAG ||
            idx >= MAX_DI_DEVS || !m_di[idx].active ||
            m_di[idx].handle != hd || m_di[idx].ownerPid != pid) {
            return 6u;
        }
        m_di[idx].acquired = acq;
        return 0u;
    }

    uint32_t diNotePoll(uint32_t pid, uint64_t hd) noexcept {
        IrqTicketGuard guard(m_lock);
        size_t idx = static_cast<size_t>(hd & 0xFFu);
        if ((hd & 0xFF000000ULL) != micant::abi::MICA_DINPUT_HANDLE_TAG ||
            idx >= MAX_DI_DEVS || !m_di[idx].active ||
            m_di[idx].handle != hd || m_di[idx].ownerPid != pid) {
            return 6u;
        }
        ++m_diPollsTotal;
        return 0u;
    }

    // ---- ImageHlp ----
    void imgNoteChecksum(uint32_t csum) noexcept {
        IrqTicketGuard guard(m_lock);
        ++m_imgChecksumsTotal;
        m_imgLastChecksum = csum;
    }

    void noteApOp() noexcept {
        __atomic_add_fetch(&m_apOpsTotal, 1u, __ATOMIC_RELAXED);
    }

    void cleanupProcess(uint32_t pid) noexcept {
        if (pid == 0u) return;
        IrqTicketGuard guard(m_lock);
        for (size_t i = 0; i < MAX_WGL_CTXS; ++i) {
            if (m_wgl[i].active && m_wgl[i].ownerPid == pid) {
                m_wgl[i].active = false;
                if (m_wglContextsActive > 0u) --m_wglContextsActive;
                ++m_wglContextsReclaimed;
            }
        }
        for (size_t i = 0; i < MAX_D3D9_DEVS; ++i) {
            if (m_d3d9[i].active && m_d3d9[i].ownerPid == pid) {
                m_d3d9[i].active = false;
                if (m_d3d9DevicesActive > 0u) --m_d3d9DevicesActive;
                ++m_d3d9DevicesReclaimed;
            }
        }
        for (size_t i = 0; i < MAX_DI_DEVS; ++i) {
            if (m_di[i].active && m_di[i].ownerPid == pid) {
                m_di[i].active = false;
                m_di[i].acquired = false;
                if (m_diDevicesActive > 0u) --m_diDevicesActive;
                ++m_diDevicesReclaimed;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaM91Telemetry& tel, uint32_t wdkCalls, uint32_t apiSetCnt) noexcept {
        IrqTicketGuard guard(m_lock);
        tel = micant::abi::MicaM91Telemetry{};
        tel.magic                = micant::abi::MICA_M91_MAGIC;
        tel.wglContextsOpened    = m_wglContextsOpened;
        tel.wglContextsActive    = m_wglContextsActive;
        tel.wglContextsReclaimed = m_wglContextsReclaimed;
        tel.glDrawsTotal         = m_glDrawsTotal;
        tel.glVerticesTotal      = m_glVerticesTotal;
        tel.d3d9DevicesOpened    = m_d3d9DevicesOpened;
        tel.d3d9DevicesActive    = m_d3d9DevicesActive;
        tel.d3d9DevicesReclaimed = m_d3d9DevicesReclaimed;
        tel.d3d9PresentsTotal    = m_d3d9PresentsTotal;
        tel.d3d9PrimitivesTotal  = m_d3d9PrimitivesTotal;
        tel.diDevicesOpened      = m_diDevicesOpened;
        tel.diDevicesActive      = m_diDevicesActive;
        tel.diDevicesReclaimed   = m_diDevicesReclaimed;
        tel.diPollsTotal         = m_diPollsTotal;
        tel.imgChecksumsTotal    = m_imgChecksumsTotal;
        tel.imgLastChecksum      = m_imgLastChecksum;
        tel.apOpsTotal           = __atomic_load_n(&m_apOpsTotal, __ATOMIC_ACQUIRE);
        tel.wdkLuidRangeCalls    = wdkCalls;
        tel.wdkExportCount       = 360u;
        tel.knownDllCount        = 78u;
        tel.apiSetCount          = apiSetCnt;
    }

private:
    BareMetalM91Engine() = default;

    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    bool     m_initialized{false};
    WglSlot  m_wgl[MAX_WGL_CTXS]{};
    D3d9Slot m_d3d9[MAX_D3D9_DEVS]{};
    DiSlot   m_di[MAX_DI_DEVS]{};
    uint32_t m_nextWglSeq{1};
    uint32_t m_nextD3d9Seq{1};
    uint32_t m_nextDiSeq{1};
    uint32_t m_wglContextsOpened{0};
    uint32_t m_wglContextsActive{0};
    uint32_t m_wglContextsReclaimed{0};
    uint32_t m_glDrawsTotal{0};
    uint32_t m_glVerticesTotal{0};
    uint32_t m_d3d9DevicesOpened{0};
    uint32_t m_d3d9DevicesActive{0};
    uint32_t m_d3d9DevicesReclaimed{0};
    uint32_t m_d3d9PresentsTotal{0};
    uint32_t m_d3d9PrimitivesTotal{0};
    uint32_t m_diDevicesOpened{0};
    uint32_t m_diDevicesActive{0};
    uint32_t m_diDevicesReclaimed{0};
    uint32_t m_diPollsTotal{0};
    uint32_t m_imgChecksumsTotal{0};
    uint32_t m_imgLastChecksum{0};
    volatile uint32_t m_apOpsTotal{0};
};

} // namespace micant::km::gl_d3d9_di_img91_baremetal
