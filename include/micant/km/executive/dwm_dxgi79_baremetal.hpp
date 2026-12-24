#pragma once
/**
 * @file dwm_dxgi79_baremetal.hpp
 * @brief Freestanding Bare-Metal Ring-0 WDDM/DWM Composition & DXGI SwapChain
 *        Executive (Milestone 79).
 *
 * Provides:
 *   - Live per-HWND DWM window attribute store (Dark Mode, Mica/Acrylic Backdrop,
 *     Corner Preference, Border/Caption/Text colors, Extended Frame Margins, BlurBehind)
 *   - Per-PID DWM Thumbnail handle table (disjoint tag MICA_DWM_THUMB_HANDLE_TAG 0x6C)
 *     with 4-point exit/crash automatic reclamation
 *   - Live WDDM 3.2 GOP Display Adapter & Output descriptor (1920x1080@60Hz)
 *   - Per-PID DXGI SwapChain handle table (disjoint tag MICA_DXGI_SWAPCHAIN_HANDLE_TAG 0x6E)
 *     with real Present/ResizeBuffers/FrameStatistics tracking & 4-point exit/crash auto-reclaim
 *   - Synchronized VSync/VBlank tick counter across BSP & AP Cores 1..3
 *
 * IRQ-ticket-spinlocked across all 4 SMP cores. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/shared/abi/dwm_dxgi79.hpp"
#include "micant/km/hal/smp_baremetal.hpp"

namespace micant::km::dwm_dxgi79_baremetal {

class BareMetalDwmDxgi79Engine {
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

    static constexpr size_t MAX_DWM_WINDOWS = 32u;
    static constexpr size_t MAX_DWM_THUMBS  = 32u;
    static constexpr size_t MAX_DXGI_SCS    = 32u;

    struct DwmWindowSlot {
        bool     inUse;
        uint64_t hwnd;
        uint32_t ncRenderingPolicy;
        uint32_t darkMode;
        uint32_t cornerPref;
        uint32_t borderColor;
        uint32_t captionColor;
        uint32_t textColor;
        uint32_t backdropType;
        uint32_t blurEnabled;
        int32_t  mLeft, mRight, mTop, mBottom;
    };

    struct DwmThumbSlot {
        bool     inUse;
        uint64_t handle;
        uint32_t ownerPid;
        uint64_t hwndDest;
        uint64_t hwndSrc;
        uint32_t visible;
        uint32_t opacity;
        int32_t  dstLeft, dstTop, dstRight, dstBottom;
    };

    struct DxgiSwapChainSlot {
        bool                              inUse;
        uint32_t                          ownerPid;
        micant::abi::MicaDxgiSwapChainInfo info;
    };

private:
    micant::km::smp_baremetal::TicketSpinLock m_lock{};
    DwmWindowSlot     m_windows[MAX_DWM_WINDOWS]{};
    DwmThumbSlot      m_thumbs[MAX_DWM_THUMBS]{};
    DxgiSwapChainSlot m_swapChains[MAX_DXGI_SCS]{};

    uint32_t m_gopWidth{1920u};
    uint32_t m_gopHeight{1080u};
    uint32_t m_nextThumbSeq{1u};
    uint32_t m_nextScSeq{1u};
    uint64_t m_vsyncRefresh{1u};

    uint32_t m_dwmAttrSetsTotal{0u};
    uint32_t m_dwmFlushesTotal{0u};
    uint32_t m_dwmThumbsOpened{0u};
    uint32_t m_dwmThumbsActive{0u};
    uint32_t m_dwmThumbsAutoReclaimed{0u};
    uint32_t m_dxgiSwapChainsOpened{0u};
    uint32_t m_dxgiSwapChainsActive{0u};
    uint32_t m_dxgiSwapChainsAutoReclaimed{0u};
    uint32_t m_dxgiPresentsTotal{0u};
    uint32_t m_dxgiVBlanksTotal{0u};
    volatile uint32_t m_apCalls{0u};

    static uint64_t readTsc() noexcept {
#if defined(__x86_64__)
        uint32_t lo = 0u, hi = 0u;
        __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
        return (static_cast<uint64_t>(hi) << 32) | lo;
#else
        return 1000000ULL;
#endif
    }

    static void copyAscii(char* dst, const char* src, size_t cap) noexcept {
        if (!dst || cap == 0u) return;
        size_t i = 0u;
        if (src) {
            while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
        }
        dst[i] = '\0';
    }

    DwmWindowSlot* findOrAllocWindowLocked(uint64_t hwnd, bool alloc) noexcept {
        if (hwnd == 0ULL) return nullptr;
        for (size_t i = 0u; i < MAX_DWM_WINDOWS; ++i) {
            if (m_windows[i].inUse && m_windows[i].hwnd == hwnd) return &m_windows[i];
        }
        if (!alloc) return nullptr;
        for (size_t i = 0u; i < MAX_DWM_WINDOWS; ++i) {
            if (!m_windows[i].inUse) {
                m_windows[i] = DwmWindowSlot{};
                m_windows[i].inUse             = true;
                m_windows[i].hwnd              = hwnd;
                m_windows[i].ncRenderingPolicy = 2u; // DWMNCRP_ENABLED
                m_windows[i].borderColor       = 0xFFFFFFFFu;
                m_windows[i].captionColor      = 0xFFFFFFFFu;
                m_windows[i].textColor         = 0xFFFFFFFFu;
                return &m_windows[i];
            }
        }
        return nullptr;
    }

public:
    static BareMetalDwmDxgi79Engine& get() noexcept {
        static BareMetalDwmDxgi79Engine instance;
        return instance;
    }

    void initialize(uint32_t gopWidth = 1920u, uint32_t gopHeight = 1080u) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DWM_WINDOWS; ++i) m_windows[i]    = DwmWindowSlot{};
        for (size_t i = 0u; i < MAX_DWM_THUMBS;  ++i) m_thumbs[i]     = DwmThumbSlot{};
        for (size_t i = 0u; i < MAX_DXGI_SCS;    ++i) m_swapChains[i] = DxgiSwapChainSlot{};
        m_gopWidth  = gopWidth  ? gopWidth  : 1920u;
        m_gopHeight = gopHeight ? gopHeight : 1080u;
        m_nextThumbSeq = 1u;
        m_nextScSeq    = 1u;
        m_vsyncRefresh = 1u;
        m_dwmAttrSetsTotal = 0u;
        m_dwmFlushesTotal = 0u;
        m_dwmThumbsOpened = 0u;
        m_dwmThumbsActive = 0u;
        m_dwmThumbsAutoReclaimed = 0u;
        m_dxgiSwapChainsOpened = 0u;
        m_dxgiSwapChainsActive = 0u;
        m_dxgiSwapChainsAutoReclaimed = 0u;
        m_dxgiPresentsTotal = 0u;
        m_dxgiVBlanksTotal = 0u;
        __atomic_store_n(&m_apCalls, 0u, __ATOMIC_RELEASE);
    }

    void noteApCall() noexcept {
        __atomic_add_fetch(&m_apCalls, 1u, __ATOMIC_RELAXED);
    }

    // --- DWM Operations ---
    uint32_t dwmSetAttr(uint64_t hwnd, uint32_t attrId, uint32_t val32) noexcept {
        IrqTicketGuard g(m_lock);
        auto* w = findOrAllocWindowLocked(hwnd, true);
        if (!w) return 0x80070057u; // E_INVALIDARG
        switch (attrId) {
            case 2u:  w->ncRenderingPolicy = val32; break; // DWMWA_NCRENDERING_POLICY
            case 19u:
            case 20u: w->darkMode          = val32 ? 1u : 0u; break; // DWMWA_USE_IMMERSIVE_DARK_MODE
            case 33u: w->cornerPref        = val32; break; // DWMWA_WINDOW_CORNER_PREFERENCE
            case 34u: w->borderColor       = val32; break; // DWMWA_BORDER_COLOR
            case 35u: w->captionColor      = val32; break; // DWMWA_CAPTION_COLOR
            case 36u: w->textColor         = val32; break; // DWMWA_TEXT_COLOR
            case 38u: w->backdropType      = val32; break; // DWMWA_SYSTEMBACKDROP_TYPE
            default: break;
        }
        ++m_dwmAttrSetsTotal;
        return 0u;
    }

    uint32_t dwmGetAttr(uint64_t hwnd, uint32_t attrId, uint32_t& outVal32,
                        int32_t& outL, int32_t& outT, int32_t& outR, int32_t& outB) noexcept {
        IrqTicketGuard g(m_lock);
        auto* w = findOrAllocWindowLocked(hwnd, false);
        outVal32 = 0u;
        outL = 0; outT = 0; outR = static_cast<int32_t>(m_gopWidth); outB = static_cast<int32_t>(m_gopHeight);
        switch (attrId) {
            case 1u:  outVal32 = 1u; return 0u; // DWMWA_NCRENDERING_ENABLED = TRUE
            case 2u:  outVal32 = w ? w->ncRenderingPolicy : 2u; return 0u;
            case 9u:  // DWMWA_EXTENDED_FRAME_BOUNDS (RECT)
                outL = 80; outT = 60; outR = 880; outB = 660;
                return 0u;
            case 19u:
            case 20u: outVal32 = w ? w->darkMode : 0u; return 0u;
            case 33u: outVal32 = w ? w->cornerPref : 2u; return 0u;
            case 34u: outVal32 = w ? w->borderColor : 0xFFFFFFFFu; return 0u;
            case 35u: outVal32 = w ? w->captionColor : 0xFFFFFFFFu; return 0u;
            case 36u: outVal32 = w ? w->textColor : 0xFFFFFFFFu; return 0u;
            case 37u: outVal32 = 1u; return 0u; // DWMWA_VISIBLE_FRAME_BORDER_THICKNESS
            case 38u: outVal32 = w ? w->backdropType : 0u; return 0u;
            default:  return 0x80070057u;
        }
    }

    uint32_t dwmExtendFrame(uint64_t hwnd, int32_t l, int32_t r, int32_t t, int32_t b) noexcept {
        IrqTicketGuard g(m_lock);
        auto* w = findOrAllocWindowLocked(hwnd, true);
        if (!w) return 0x80070057u;
        w->mLeft = l; w->mRight = r; w->mTop = t; w->mBottom = b;
        ++m_dwmAttrSetsTotal;
        return 0u;
    }

    uint32_t dwmBlurBehind(uint64_t hwnd, uint32_t enable) noexcept {
        IrqTicketGuard g(m_lock);
        auto* w = findOrAllocWindowLocked(hwnd, true);
        if (!w) return 0x80070057u;
        w->blurEnabled = enable ? 1u : 0u;
        ++m_dwmAttrSetsTotal;
        return 0u;
    }

    void dwmTimingOrFlush(bool doFlush, micant::abi::MicaDwmTimingReply& out) noexcept {
        IrqTicketGuard g(m_lock);
        if (doFlush) {
            ++m_dwmFlushesTotal;
            ++m_vsyncRefresh;
        }
        out.cRefresh         = m_vsyncRefresh;
        out.qpcVBlank        = readTsc();
        out.qpcRefreshPeriod = 166667ULL; // 60 Hz in 10 MHz QPC ticks (~16.6667 ms)
        out.rateRefreshNum   = 60000u;
        out.rateRefreshDen   = 1000u;
        out.colorizationArgb = 0xD90078D4u; // Sovereign Mica Accent ARGB
        out.opaqueBlend      = 0u;
    }

    uint64_t registerThumbnail(uint32_t ownerPid, uint64_t hwndDest, uint64_t hwndSrc) noexcept {
        if (hwndDest == 0ULL || hwndSrc == 0ULL) return 0ULL;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DWM_THUMBS; ++i) {
            if (!m_thumbs[i].inUse) {
                uint64_t h = micant::abi::MICA_DWM_THUMB_HANDLE_TAG | (m_nextThumbSeq++ & 0x00FFFFFFu);
                m_thumbs[i] = DwmThumbSlot{};
                m_thumbs[i].inUse    = true;
                m_thumbs[i].handle   = h;
                m_thumbs[i].ownerPid = ownerPid;
                m_thumbs[i].hwndDest = hwndDest;
                m_thumbs[i].hwndSrc  = hwndSrc;
                m_thumbs[i].visible  = 1u;
                m_thumbs[i].opacity  = 255u;
                ++m_dwmThumbsOpened;
                ++m_dwmThumbsActive;
                return h;
            }
        }
        return 0ULL;
    }

    bool updateThumbnail(uint32_t ownerPid, uint64_t handle, uint32_t visible, uint32_t opacity,
                         int32_t l, int32_t t, int32_t r, int32_t b) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DWM_THUMBS; ++i) {
            if (m_thumbs[i].inUse && m_thumbs[i].handle == handle &&
                (m_thumbs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_thumbs[i].visible   = visible ? 1u : 0u;
                m_thumbs[i].opacity   = opacity & 0xFFu;
                m_thumbs[i].dstLeft   = l;
                m_thumbs[i].dstTop    = t;
                m_thumbs[i].dstRight  = r;
                m_thumbs[i].dstBottom = b;
                return true;
            }
        }
        return false;
    }

    bool queryThumbnailSourceSize(uint32_t ownerPid, uint64_t handle, uint32_t& outW, uint32_t& outH) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DWM_THUMBS; ++i) {
            if (m_thumbs[i].inUse && m_thumbs[i].handle == handle &&
                (m_thumbs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                outW = 800u;
                outH = 600u;
                return true;
            }
        }
        return false;
    }

    bool unregisterThumbnail(uint32_t ownerPid, uint64_t handle) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DWM_THUMBS; ++i) {
            if (m_thumbs[i].inUse && m_thumbs[i].handle == handle &&
                (m_thumbs[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_thumbs[i] = DwmThumbSlot{};
                if (m_dwmThumbsActive > 0u) --m_dwmThumbsActive;
                return true;
            }
        }
        return false;
    }

    // --- DXGI Operations ---
    void queryAdapter(micant::abi::MicaDxgiAdapterInfo& out) noexcept {
        IrqTicketGuard g(m_lock);
        std::memset(&out, 0, sizeof(out));
        copyAscii(out.description, "MicaNT PrismX WDDM 3.2 GOP Adapter", sizeof(out.description));
        out.vendorId              = 0x1234u; // QEMU / Sovereign GOP PCIe Adapter
        out.deviceId              = 0x1111u;
        out.subSysId              = 0x79001AF4u;
        out.revision              = 3u;
        out.dedicatedVideoMemory  = 256ULL * 1024ULL * 1024ULL;  // 256 MiB VRAM
        out.dedicatedSystemMemory = 0ULL;
        out.sharedSystemMemory    = 2048ULL * 1024ULL * 1024ULL; // 2 GiB shared
        out.luidLow               = 0x4D494341u; // 'MICA'
        out.luidHigh              = 1;
        out.flags                 = 0u; // Hardware-accelerated WDDM adapter
    }

    void queryOutput(micant::abi::MicaDxgiOutputInfo& out) noexcept {
        IrqTicketGuard g(m_lock);
        std::memset(&out, 0, sizeof(out));
        copyAscii(out.deviceName, "\\\\.\\DISPLAY1", sizeof(out.deviceName));
        out.left              = 0;
        out.top               = 0;
        out.right             = static_cast<int32_t>(m_gopWidth);
        out.bottom            = static_cast<int32_t>(m_gopHeight);
        out.attachedToDesktop = 1u;
        out.rotation          = 1u; // DXGI_MODE_ROTATION_IDENTITY
        out.refreshHz         = 60u;
        out.bpp               = 32u;
        out.vblankCount       = m_vsyncRefresh;
        out.lastVBlankQpc     = readTsc();
    }

    uint64_t waitForVBlank() noexcept {
        IrqTicketGuard g(m_lock);
        ++m_dxgiVBlanksTotal;
        ++m_vsyncRefresh;
        return m_vsyncRefresh;
    }

    uint64_t createSwapChain(
        uint32_t ownerPid, uint64_t hwnd, uint32_t w, uint32_t h,
        uint32_t fmt, uint32_t bufCnt, uint32_t windowed, uint32_t swapEffect, uint32_t flags
    ) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DXGI_SCS; ++i) {
            if (!m_swapChains[i].inUse) {
                uint64_t scH = micant::abi::MICA_DXGI_SWAPCHAIN_HANDLE_TAG | (m_nextScSeq++ & 0x00FFFFFFu);
                m_swapChains[i] = DxgiSwapChainSlot{};
                m_swapChains[i].inUse              = true;
                m_swapChains[i].ownerPid           = ownerPid;
                m_swapChains[i].info.scHandle      = scH;
                m_swapChains[i].info.hwnd          = hwnd;
                m_swapChains[i].info.width         = w ? w : m_gopWidth;
                m_swapChains[i].info.height        = h ? h : m_gopHeight;
                m_swapChains[i].info.format        = fmt ? fmt : 87u; // DXGI_FORMAT_B8G8R8A8_UNORM
                m_swapChains[i].info.bufferCount   = bufCnt ? bufCnt : 2u;
                m_swapChains[i].info.windowed      = windowed ? 1u : 0u;
                m_swapChains[i].info.swapEffect    = swapEffect;
                m_swapChains[i].info.flags         = flags;
                m_swapChains[i].info.presentCount  = 0u;
                m_swapChains[i].info.lastPresentQpc   = readTsc();
                m_swapChains[i].info.syncRefreshCount = static_cast<uint32_t>(m_vsyncRefresh);
                ++m_dxgiSwapChainsOpened;
                ++m_dxgiSwapChainsActive;
                return scH;
            }
        }
        return 0ULL;
    }

    bool presentSwapChain(uint32_t ownerPid, uint64_t scHandle, uint32_t syncInterval,
                          micant::abi::MicaDxgiSwapChainInfo& outInfo) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DXGI_SCS; ++i) {
            if (m_swapChains[i].inUse && m_swapChains[i].info.scHandle == scHandle &&
                (m_swapChains[i].ownerPid == ownerPid || ownerPid == 4u)) {
                if (syncInterval > 0u) m_vsyncRefresh += syncInterval;
                ++m_dxgiPresentsTotal;
                ++m_swapChains[i].info.presentCount;
                m_swapChains[i].info.lastPresentQpc   = readTsc();
                m_swapChains[i].info.syncRefreshCount = static_cast<uint32_t>(m_vsyncRefresh);
                outInfo = m_swapChains[i].info;
                return true;
            }
        }
        return false;
    }

    bool resizeSwapChain(uint32_t ownerPid, uint64_t scHandle, uint32_t bufCnt, uint32_t w, uint32_t h,
                         uint32_t fmt, uint32_t flags) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DXGI_SCS; ++i) {
            if (m_swapChains[i].inUse && m_swapChains[i].info.scHandle == scHandle &&
                (m_swapChains[i].ownerPid == ownerPid || ownerPid == 4u)) {
                if (bufCnt) m_swapChains[i].info.bufferCount = bufCnt;
                if (w)      m_swapChains[i].info.width       = w;
                if (h)      m_swapChains[i].info.height      = h;
                if (fmt)    m_swapChains[i].info.format      = fmt;
                m_swapChains[i].info.flags = flags;
                return true;
            }
        }
        return false;
    }

    bool querySwapChainStats(uint32_t ownerPid, uint64_t scHandle, micant::abi::MicaDxgiSwapChainInfo& outInfo) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DXGI_SCS; ++i) {
            if (m_swapChains[i].inUse && m_swapChains[i].info.scHandle == scHandle &&
                (m_swapChains[i].ownerPid == ownerPid || ownerPid == 4u)) {
                outInfo = m_swapChains[i].info;
                return true;
            }
        }
        return false;
    }

    bool destroySwapChain(uint32_t ownerPid, uint64_t scHandle) noexcept {
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DXGI_SCS; ++i) {
            if (m_swapChains[i].inUse && m_swapChains[i].info.scHandle == scHandle &&
                (m_swapChains[i].ownerPid == ownerPid || ownerPid == 4u)) {
                m_swapChains[i] = DxgiSwapChainSlot{};
                if (m_dxgiSwapChainsActive > 0u) --m_dxgiSwapChainsActive;
                return true;
            }
        }
        return false;
    }

    // 4-point exit/crash auto-reclamation for BOTH 0x6C DWM Thumbnails AND 0x6E DXGI SwapChains!
    void cleanupProcess(uint32_t pid) noexcept {
        if (pid <= 4u) return;
        IrqTicketGuard g(m_lock);
        for (size_t i = 0u; i < MAX_DWM_THUMBS; ++i) {
            if (m_thumbs[i].inUse && m_thumbs[i].ownerPid == pid) {
                m_thumbs[i] = DwmThumbSlot{};
                if (m_dwmThumbsActive > 0u) --m_dwmThumbsActive;
                ++m_dwmThumbsAutoReclaimed;
            }
        }
        for (size_t i = 0u; i < MAX_DXGI_SCS; ++i) {
            if (m_swapChains[i].inUse && m_swapChains[i].ownerPid == pid) {
                m_swapChains[i] = DxgiSwapChainSlot{};
                if (m_dxgiSwapChainsActive > 0u) --m_dxgiSwapChainsActive;
                ++m_dxgiSwapChainsAutoReclaimed;
            }
        }
    }

    void fillTelemetry(micant::abi::MicaDwmDxgi79Telemetry& tel, uint32_t wdkCalls, uint32_t apiSetCount) noexcept {
        IrqTicketGuard g(m_lock);
        std::memset(&tel, 0, sizeof(tel));
        tel.magic                       = micant::abi::MICA_DWM_DXGI79_MAGIC;
        tel.dwmAttrSetsTotal            = m_dwmAttrSetsTotal;
        tel.dwmFlushesTotal             = m_dwmFlushesTotal;
        tel.dwmThumbsOpened             = m_dwmThumbsOpened;
        tel.dwmThumbsActive             = m_dwmThumbsActive;
        tel.dwmThumbsAutoReclaimed      = m_dwmThumbsAutoReclaimed;
        tel.dxgiSwapChainsOpened        = m_dxgiSwapChainsOpened;
        tel.dxgiSwapChainsActive        = m_dxgiSwapChainsActive;
        tel.dxgiSwapChainsAutoReclaimed = m_dxgiSwapChainsAutoReclaimed;
        tel.dxgiPresentsTotal           = m_dxgiPresentsTotal;
        tel.dxgiVBlanksTotal            = m_dxgiVBlanksTotal;
        tel.apDwmDxgiCalls              = __atomic_load_n(&m_apCalls, __ATOMIC_ACQUIRE);
        tel.wdkDwmDxgiCalls             = wdkCalls;
        tel.wdkExportCount              = 264u;
        tel.knownDllCount               = 38u;
        tel.apiSetContractCount         = apiSetCount;
        tel.gopWidth                    = m_gopWidth;
        tel.gopHeight                   = m_gopHeight;
    }
};

} // namespace micant::km::dwm_dxgi79_baremetal
