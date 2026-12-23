// ============================================================================
// MicaNT: Sovereign Bare-Metal Win32k Window Manager, DWM Compositor,
//         i8042 Hardware PS/2 Input, Ring-0 Clipboard & WDDM/DXGKRNL Engine
//         (win32k_baremetal.hpp — Milestone 58)
//
// Description:
//   Pure -ffreestanding -nostdlib ISO C++23 bare-metal windowing & graphics
//   executive compiled directly into ntoskrnl.exe (Ring 0):
//     - SMP IRQ-safe IrqSpinLock protecting all 16 multi-process windows,
//       Z-order, focus, per-window queues, timers, clipboard, and WDDM state
//     - Disjoint Physical Arena [0x18000000, 0x1F000000) (zero collision with
//       Base PFN [0x08000000..0x18000000), AC'97 DMA [0x1A000000..0x1A400000),
//       or Extended PFN >= 0x20000000):
//         0x18000000..0x187FFFFF (8 MiB): 1920x1080x4 Tear-Free DWM Backbuffer
//         0x1B000000..0x1EFFFFFF (64 MiB): 16 x 4 MiB Per-Window Client Surfaces
//     - PrismX SSE2 Frosted Mica window chrome (DWMWA_SYSTEMBACKDROP_TYPE,
//       DWMWA_BORDER_COLOR, DWMWA_WINDOW_CORNER_PREFERENCE) + taskbar blur
//     - Hardware i8042 PS/2 Mouse + Keyboard + SendInput injection routed
//       through unified hit-testing, click-to-focus (WM_KILLFOCUS/WM_SETFOCUS),
//       title-bar live drag-move, and GetAsyncKeyState tracking
//     - Cross-CR3 PostMessage & Synchronous SendMessage rendezvous, FindWindow,
//       EnumWindows, SetWindowPos/MoveWindow, ShowWindow, Ring-0 Timers
//       (WM_TIMER), Ring-0 System Clipboard (4 KiB), & automatic per-PID
//       zero-leak reclamation on exit/crash
//     - 6 Authentic Ring-0 WDK Graphics / WDDM Exports (112 -> 118 WDK!):
//         DxgkRegisterDisplayAdapter, DxgkUnregisterDisplayAdapter,
//         DxgkCreateAllocation, DxgkDestroyAllocation,
//         DxgkPresentSurface, DxgkQueryDisplayMode
//
// Clean-Room ISO C++23. Zero proprietary headers or third-party code.
// ============================================================================

#pragma once

#include <cstdint>
#include <cstddef>
#include <cstring>
#include "micant/km/hal/bootvid.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/win32k_dwm.hpp"
#include "micant/shared/prismx_rt.hpp"

namespace micant::km::win32k_baremetal {

// ============================================================================
// 1. Canonical Win32 Message & Request Structures (Shared ABI with ntdll/user32)
// ============================================================================

inline constexpr uint32_t WM_CREATE      = 0x0001u;
inline constexpr uint32_t WM_DESTROY     = 0x0002u;
inline constexpr uint32_t WM_MOVE        = 0x0003u;
inline constexpr uint32_t WM_SIZE        = 0x0005u;
inline constexpr uint32_t WM_ACTIVATE    = 0x0006u;
inline constexpr uint32_t WM_SETFOCUS    = 0x0007u;
inline constexpr uint32_t WM_KILLFOCUS   = 0x0008u;
inline constexpr uint32_t WM_PAINT       = 0x000Fu;
inline constexpr uint32_t WM_CLOSE       = 0x0010u;
inline constexpr uint32_t WM_QUIT        = 0x0012u;
inline constexpr uint32_t WM_SHOWWINDOW  = 0x0018u;
inline constexpr uint32_t WM_KEYDOWN     = 0x0100u;
inline constexpr uint32_t WM_KEYUP       = 0x0101u;
inline constexpr uint32_t WM_CHAR        = 0x0102u;
inline constexpr uint32_t WM_TIMER       = 0x0113u;
inline constexpr uint32_t WM_MOUSEMOVE   = 0x0200u;
inline constexpr uint32_t WM_LBUTTONDOWN = 0x0201u;
inline constexpr uint32_t WM_LBUTTONUP   = 0x0202u;
inline constexpr uint32_t WM_RBUTTONDOWN = 0x0204u;
inline constexpr uint32_t WM_RBUTTONUP   = 0x0205u;

inline constexpr uint32_t VK_ESCAPE      = 0x1Bu;
inline constexpr uint32_t VK_F2          = 0x71u;
inline constexpr uint32_t VK_F10         = 0x79u;

inline constexpr uint64_t DWM_HWND_BASE  = 0x10001ULL;

#pragma pack(push, 1)
struct DwmPoint {
    int32_t x;
    int32_t y;
};

struct DwmMsg {
    uint64_t hwnd;
    uint32_t message;
    uint64_t wParam;
    int64_t  lParam;
    uint32_t time;
    DwmPoint pt;
    uint32_t lPrivate;
};

struct NtCreateWindowReq {
    int32_t  x;
    int32_t  y;
    int32_t  width;
    int32_t  height;
    uint32_t style;
    uint32_t reserved;
    char     title[64];
};
#pragma pack(pop)

// Dedicated Identity-Mapped Physical RAM Arena cleanly disjoint from Base PFN
// (0x08000000..0x17FFFFFF), AC'97 DMA (0x1A000000..0x1A3FFFFF), & Ext PFN (>= 0x20000000):
//   0x18000000 .. 0x187FFFFF (8 MiB):  1920x1080x4 Tear-Free DWM Shadow Backbuffer
//   0x1B000000 .. 0x1EFFFFFF (64 MiB): 16 x 4 MiB Per-Window Client Backing Surfaces
inline constexpr uint64_t DWM_SHADOW_PHYS_BASE  = 0x18000000ULL;
inline constexpr uint64_t DWM_SHADOW_ARENA_SIZE = 0x00800000ULL; // 8 MiB
inline constexpr uint64_t DWM_SURFACE_PHYS_BASE = 0x1B000000ULL;
inline constexpr uint64_t DWM_SURFACE_STRIDE    = 0x00400000ULL; // 4 MiB per window
inline constexpr size_t   DWM_MAX_WINDOWS       = 16;
inline constexpr size_t   DWM_MSG_QUEUE_CAP     = 32;
inline constexpr size_t   DWM_MAX_TIMERS        = 16;
inline constexpr size_t   DWM_MAX_SYNC_SENDS    = 16;
inline constexpr size_t   DXGK_MAX_ADAPTERS     = 8;
inline constexpr size_t   DXGK_MAX_SURFACES     = 32;
inline constexpr size_t   W32K_CLIPBOARD_CAP    = 4096;
inline constexpr int32_t  DWM_TITLEBAR_H        = 30;
inline constexpr int32_t  DWM_TASKBAR_H         = 44;

// Static BSS Ring-0 System Clipboard storage (zero dynamic heap fragmentation!)
alignas(64) inline uint8_t s_win32kClipboardBuf[W32K_CLIPBOARD_CAP];

struct DwmWindowSlot {
    bool      inUse;
    bool      visible;
    bool      hasSurface;
    bool      minimized;
    uint64_t  hwnd;
    uint32_t  ownerPid;
    uint32_t  sessionId;
    int32_t   x;
    int32_t   y;
    int32_t   clientW;
    int32_t   clientH;
    uint32_t  zOrder;
    uint32_t  backdropType;
    uint32_t  borderColor;
    uint32_t  cornerPref;
    uint32_t  darkMode;
    char      title[64];
    uint32_t* pixels; // Points to DWM_SURFACE_PHYS_BASE + slot * 4MB
    uint32_t  surfaceW;
    uint32_t  surfaceH;
    DwmMsg    queue[DWM_MSG_QUEUE_CAP];
    uint32_t  qHead;
    uint32_t  qTail;
    uint32_t  qCount;
};

struct Win32kTimerSlot {
    bool     inUse;
    uint64_t hwnd;
    uint32_t ownerPid;
    uint32_t timerId;
    uint32_t intervalMs;
    uint64_t nextFireMs;
};

struct Win32kSyncSendSlot {
    bool     inUse;
    bool     completed;
    uint32_t token;
    uint64_t targetHwnd;
    uint32_t senderPid;
    int64_t  result;
};

struct DxgkAdapterSlot {
    bool     inUse;
    uint32_t generation;
    uint32_t vendorId;
    uint32_t deviceId;
    uint32_t wddmMajor;
    uint32_t wddmMinor;
    uint32_t vramMb;
    uint32_t flags;
    char     name[24];
};

struct DxgkSurfaceSlot {
    bool     inUse;
    uint32_t generation;
    uint32_t adapterSlot;
    uint32_t width;
    uint32_t height;
    uint32_t format;
    uint64_t byteSize;
};

// ============================================================================
// 2. Freestanding Bare-Metal Win32k Compositor, Clipboard & WDDM/DXGKRNL Engine
// ============================================================================

class BareMetalWin32kCompositor {
private:
    struct IrqSpinLock {
        volatile uint32_t flag;

        uint64_t lockIrqSave() noexcept {
            uint64_t rflags = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            __asm__ __volatile__("pushfq; popq %0; cli" : "=r"(rflags) : : "memory");
#endif
            while (__atomic_exchange_n(&flag, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
                __asm__ __volatile__("pause" : : : "memory");
#endif
            }
            return rflags;
        }

        void unlockIrqRestore(uint64_t rflags) noexcept {
            __atomic_store_n(&flag, 0u, __ATOMIC_RELEASE);
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
            if (rflags & (1ULL << 9)) {
                __asm__ __volatile__("sti" : : : "memory");
            }
#else
            (void)rflags;
#endif
        }
    };

    struct ScopedLock {
        IrqSpinLock& lk;
        uint64_t     savedFlags;
        explicit ScopedLock(IrqSpinLock& l) noexcept : lk(l), savedFlags(l.lockIrqSave()) {}
        ~ScopedLock() noexcept { lk.unlockIrqRestore(savedFlags); }
        ScopedLock(const ScopedLock&) = delete;
        ScopedLock& operator=(const ScopedLock&) = delete;
    };

    IrqSpinLock m_lock;
    bool      m_initialized;
    bool      m_desktopActive;
    bool      m_dirty;
    bool      m_mouseReady;
    bool      m_shiftDown;
    bool      m_ctrlDown;
    bool      m_ps2Ext;

    uint32_t  m_screenW;
    uint32_t  m_screenH;
    uint32_t  m_screenPitch;
    uint32_t  m_pixelFormat;
    uint32_t* m_gopFb;
    uint32_t* m_backBuf;

    // Live hardware i8042 PS/2 Mouse & Keyboard state
    uint8_t   m_mousePkt[3];
    uint8_t   m_mousePktIdx;
    int32_t   m_mouseX;
    int32_t   m_mouseY;
    bool      m_leftDown;
    bool      m_rightDown;
    uint8_t   m_keyState[256];
    uint64_t  m_mousePacketCount;
    uint64_t  m_clickCount;
    uint64_t  m_dragMoveCount;
    uint64_t  m_compositeCount;
    uint64_t  m_tickCounter;

    // Window Z-order, focus, and live title-bar drag state
    DwmWindowSlot     m_windows[DWM_MAX_WINDOWS];
    Win32kTimerSlot   m_timers[DWM_MAX_TIMERS];
    Win32kSyncSendSlot m_syncSends[DWM_MAX_SYNC_SENDS];
    DxgkAdapterSlot   m_dxgAdapters[DXGK_MAX_ADAPTERS];
    DxgkSurfaceSlot   m_dxgSurfaces[DXGK_MAX_SURFACES];

    uint64_t  m_nextHwnd;
    uint32_t  m_nextZOrder;
    uint32_t  m_nextSyncToken;
    uint64_t  m_focusedHwnd;
    uint64_t  m_draggingHwnd;
    int32_t   m_dragOffX;
    int32_t   m_dragOffY;

    // Ring-0 System Clipboard state
    uint32_t  m_clipOpenPid;
    uint32_t  m_clipFormat;
    uint32_t  m_clipLen;
    uint32_t  m_clipSeq;

    // Telemetry counters
    uint64_t  m_totalWindowsCreated;
    uint64_t  m_totalWindowsDestroyed;
    uint64_t  m_totalAutoReclaimed;
    uint64_t  m_totalMessagesPosted;
    uint64_t  m_totalMessagesSent;
    uint64_t  m_totalVsyncTicks;
    uint64_t  m_totalDxgPresents;
    uint64_t  m_totalWdkGfxCalls;

    // Live tray status string updated by kernel
    char      m_trayText[96];

    // Optional UART callback for concise hardware telemetry
    using LogFn = void (*)(const char*);
    LogFn     m_logFn;

    static inline uint8_t inb(uint16_t port) noexcept {
        uint8_t ret = 0;
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("inb %1, %0" : "=a"(ret) : "Nd"(port));
#else
        (void)port;
#endif
        return ret;
    }

    static inline void outb(uint16_t port, uint8_t val) noexcept {
#if defined(__x86_64__) && (!defined(__STDC_HOSTED__) || __STDC_HOSTED__ == 0)
        __asm__ __volatile__("outb %0, %1" : : "a"(val), "Nd"(port));
#else
        (void)port; (void)val;
#endif
    }

    static bool waitKbcInputClear() noexcept {
        for (int i = 0; i < 100000; ++i) {
            if ((inb(0x64) & 0x02u) == 0) return true;
        }
        return false;
    }

    static bool waitKbcOutputFull() noexcept {
        for (int i = 0; i < 100000; ++i) {
            if ((inb(0x64) & 0x01u) != 0) return true;
        }
        return false;
    }

    static void mouseWrite(uint8_t cmd) noexcept {
        waitKbcInputClear();
        outb(0x64, 0xD4);
        waitKbcInputClear();
        outb(0x60, cmd);
    }

    static uint8_t mouseRead() noexcept {
        if (waitKbcOutputFull()) return inb(0x60);
        return 0;
    }

    static inline void* makeAdapterHandle(uint32_t slot, uint32_t gen) noexcept {
        uint64_t v = 0x0000004447000000ULL | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slot & 0xFFu);
        return reinterpret_cast<void*>(v);
    }

    static inline bool decodeAdapterHandle(void* h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        uint64_t v = reinterpret_cast<uint64_t>(h);
        if ((v & 0xFFFFFFFFFF000000ULL) != 0x0000004447000000ULL) return false;
        outSlot = static_cast<uint32_t>(v & 0xFFu);
        outGen  = static_cast<uint32_t>((v >> 8) & 0xFFFFu);
        return outSlot < DXGK_MAX_ADAPTERS;
    }

    static inline void* makeSurfaceHandle(uint32_t slot, uint32_t gen) noexcept {
        uint64_t v = 0x0000004453000000ULL | (static_cast<uint64_t>(gen & 0xFFFFu) << 8) | static_cast<uint64_t>(slot & 0xFFu);
        return reinterpret_cast<void*>(v);
    }

    static inline bool decodeSurfaceHandle(void* h, uint32_t& outSlot, uint32_t& outGen) noexcept {
        uint64_t v = reinterpret_cast<uint64_t>(h);
        if ((v & 0xFFFFFFFFFF000000ULL) != 0x0000004453000000ULL) return false;
        outSlot = static_cast<uint32_t>(v & 0xFFu);
        outGen  = static_cast<uint32_t>((v >> 8) & 0xFFFFu);
        return outSlot < DXGK_MAX_SURFACES;
    }

    static bool asciiEq(const char* a, const char* b) noexcept {
        if (!a || !b) return false;
        size_t i = 0;
        while (a[i] && b[i]) {
            if (a[i] != b[i]) return false;
            ++i;
        }
        return a[i] == b[i];
    }

    inline uint32_t packColor(uint8_t r, uint8_t g, uint8_t b) const noexcept {
        if (m_pixelFormat == 0) {
            return 0xFF000000u | (static_cast<uint32_t>(b) << 16) | (static_cast<uint32_t>(g) << 8) | r;
        }
        return 0xFF000000u | (static_cast<uint32_t>(r) << 16) | (static_cast<uint32_t>(g) << 8) | b;
    }

    inline uint32_t bgraToNative(uint32_t bgra) const noexcept {
        if (m_pixelFormat != 0) return bgra | 0xFF000000u;
        uint32_t r = (bgra >> 16) & 0xFFu;
        uint32_t g = (bgra >> 8) & 0xFFu;
        uint32_t b = bgra & 0xFFu;
        return 0xFF000000u | (b << 16) | (g << 8) | r;
    }

    void fillRectBack(int32_t x, int32_t y, int32_t w, int32_t h, uint32_t px) noexcept {
        if (!m_backBuf || w <= 0 || h <= 0) return;
        int32_t x0 = (x < 0) ? 0 : x;
        int32_t y0 = (y < 0) ? 0 : y;
        int32_t x1 = x + w;
        int32_t y1 = y + h;
        if (x1 > static_cast<int32_t>(m_screenW)) x1 = static_cast<int32_t>(m_screenW);
        if (y1 > static_cast<int32_t>(m_screenH)) y1 = static_cast<int32_t>(m_screenH);
        if (x0 >= x1 || y0 >= y1) return;
        for (int32_t cy = y0; cy < y1; ++cy) {
            uint32_t* row = m_backBuf + static_cast<size_t>(cy) * m_screenW;
            for (int32_t cx = x0; cx < x1; ++cx) row[cx] = px;
        }
    }

    void darkenRectBack(int32_t x, int32_t y, int32_t w, int32_t h) noexcept {
        if (!m_backBuf || w <= 0 || h <= 0) return;
        int32_t x0 = (x < 0) ? 0 : x;
        int32_t y0 = (y < 0) ? 0 : y;
        int32_t x1 = x + w;
        int32_t y1 = y + h;
        if (x1 > static_cast<int32_t>(m_screenW)) x1 = static_cast<int32_t>(m_screenW);
        if (y1 > static_cast<int32_t>(m_screenH)) y1 = static_cast<int32_t>(m_screenH);
        if (x0 >= x1 || y0 >= y1) return;
        for (int32_t cy = y0; cy < y1; ++cy) {
            uint32_t* row = m_backBuf + static_cast<size_t>(cy) * m_screenW;
            for (int32_t cx = x0; cx < x1; ++cx) {
                row[cx] = 0xFF000000u | ((row[cx] >> 1) & 0x007F7F7Fu);
            }
        }
    }

    void drawBorderBack(int32_t x, int32_t y, int32_t w, int32_t h, uint32_t px) noexcept {
        fillRectBack(x, y, w, 1, px);
        fillRectBack(x, y + h - 1, w, 1, px);
        fillRectBack(x, y, 1, h, px);
        fillRectBack(x + w - 1, y, 1, h, px);
    }

    void drawCharBack(int32_t x, int32_t y, char c, uint32_t fg) noexcept {
        if (!m_backBuf) return;
        if (c < 32 || c > 126) c = '?';
        const uint8_t* glyph = micant::bootvid::font::GLYPH_DATA[c - 32];
        for (int32_t r = 0; r < 8; ++r) {
            int32_t py = y + r;
            if (py < 0 || py >= static_cast<int32_t>(m_screenH)) continue;
            uint8_t bits = glyph[r];
            uint32_t* row = m_backBuf + static_cast<size_t>(py) * m_screenW;
            for (int32_t col = 0; col < 8; ++col) {
                if (bits & (0x80u >> col)) {
                    int32_t px = x + col;
                    if (px >= 0 && px < static_cast<int32_t>(m_screenW)) row[px] = fg;
                }
            }
        }
    }

    void drawStrBack(int32_t x, int32_t y, const char* s, uint32_t fg, int32_t maxChars = 128) noexcept {
        if (!s) return;
        for (int32_t i = 0; s[i] && i < maxChars; ++i) {
            drawCharBack(x + i * 8, y, s[i], fg);
        }
    }

    void drawCursorBack(int32_t mx, int32_t my) noexcept {
        static const char* const kArrow[20] = {
            "B.............",
            "BB............",
            "BWB...........",
            "BWWB..........",
            "BWWWB.........",
            "BWWWWB........",
            "BWWWWWB.......",
            "BWWWWWWB......",
            "BWWWWWWWB.....",
            "BWWWWWWWWB....",
            "BWWWWWWWWWB...",
            "BWWWWWWWWWWB..",
            "BWWWWWWBBBBBB.",
            "BWWWBWWB......",
            "BWWB.BWWB.....",
            "BWB..BWWB.....",
            "BB....BWWB....",
            "B.....BWWB....",
            ".......BB.....",
            ".............."
        };
        uint32_t cBlack = packColor(8, 12, 18);
        uint32_t cWhite = packColor(255, 255, 255);
        for (int32_t r = 0; r < 20; ++r) {
            int32_t py = my + r;
            if (py < 0 || py >= static_cast<int32_t>(m_screenH)) continue;
            uint32_t* row = m_backBuf + static_cast<size_t>(py) * m_screenW;
            const char* line = kArrow[r];
            for (int32_t c = 0; c < 14; ++c) {
                int32_t px = mx + c;
                if (px < 0 || px >= static_cast<int32_t>(m_screenW)) continue;
                if (line[c] == 'B') row[px] = cBlack;
                else if (line[c] == 'W') row[px] = cWhite;
            }
        }
    }

    DwmWindowSlot* findWindowLocked(uint64_t hwnd) noexcept {
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse && m_windows[i].hwnd == hwnd) return &m_windows[i];
        }
        return nullptr;
    }

    void pushMsgLocked(DwmWindowSlot& w, uint32_t message, uint64_t wParam, int64_t lParam, uint32_t lPrivate = 0u) noexcept {
        if (w.qCount >= DWM_MSG_QUEUE_CAP) {
            w.qHead = (w.qHead + 1) % DWM_MSG_QUEUE_CAP;
            w.qCount--;
        }
        DwmMsg& m = w.queue[w.qTail];
        m.hwnd = w.hwnd;
        m.message = message;
        m.wParam = wParam;
        m.lParam = lParam;
        m.time = static_cast<uint32_t>(++m_tickCounter);
        m.pt.x = m_mouseX;
        m.pt.y = m_mouseY;
        m.lPrivate = lPrivate;
        w.qTail = (w.qTail + 1) % DWM_MSG_QUEUE_CAP;
        w.qCount++;
    }

    void bringToFrontLocked(DwmWindowSlot& w) noexcept {
        w.zOrder = ++m_nextZOrder;
        if (m_focusedHwnd != w.hwnd) {
            uint64_t prevHwnd = m_focusedHwnd;
            if (prevHwnd != 0ULL) {
                if (auto* prev = findWindowLocked(prevHwnd)) {
                    pushMsgLocked(*prev, WM_KILLFOCUS, w.hwnd, 0);
                }
            }
            m_focusedHwnd = w.hwnd;
            pushMsgLocked(w, WM_SETFOCUS, prevHwnd, 0);
            pushMsgLocked(w, WM_PAINT, 0, 0);
        }
        m_dirty = true;
    }

    DwmWindowSlot* hitTestWindowLocked(int32_t px, int32_t py) noexcept {
        DwmWindowSlot* best = nullptr;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            auto& w = m_windows[i];
            if (!w.inUse || !w.visible || w.minimized) continue;
            int32_t totalH = DWM_TITLEBAR_H + w.clientH + 2;
            int32_t totalW = w.clientW + 2;
            if (px >= w.x && px < w.x + totalW && py >= w.y && py < w.y + totalH) {
                if (!best || w.zOrder > best->zOrder) best = &w;
            }
        }
        return best;
    }

    void processMouseStateLocked(bool left, bool right) noexcept {
        // Left button press transition (0 -> 1)
        if (left && !m_leftDown) {
            m_clickCount++;
            int32_t tbY = static_cast<int32_t>(m_screenH) - DWM_TASKBAR_H;
            if (m_mouseY >= tbY) {
                int32_t tabX = 148;
                for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
                    if (!m_windows[i].inUse || !m_windows[i].visible) continue;
                    if (m_mouseX >= tabX && m_mouseX < tabX + 210) {
                        m_windows[i].minimized = false;
                        bringToFrontLocked(m_windows[i]);
                        break;
                    }
                    tabX += 218;
                }
            } else if (auto* hit = hitTestWindowLocked(m_mouseX, m_mouseY)) {
                int32_t totalW = hit->clientW + 2;
                int32_t relX = m_mouseX - hit->x;
                int32_t relY = m_mouseY - hit->y;
                if (relY < DWM_TITLEBAR_H && relX >= totalW - 34) {
                    pushMsgLocked(*hit, WM_CLOSE, 0, 0);
                } else if (relY < DWM_TITLEBAR_H) {
                    bringToFrontLocked(*hit);
                    m_draggingHwnd = hit->hwnd;
                    m_dragOffX = m_mouseX - hit->x;
                    m_dragOffY = m_mouseY - hit->y;
                } else {
                    bringToFrontLocked(*hit);
                    int32_t cx = m_mouseX - (hit->x + 1);
                    int32_t cy = m_mouseY - (hit->y + DWM_TITLEBAR_H);
                    int64_t lp = (static_cast<int64_t>(cy & 0xFFFF) << 16) | (cx & 0xFFFF);
                    pushMsgLocked(*hit, WM_LBUTTONDOWN, 1, lp);
                }
            }
        }
        // Active title-bar drag while holding left button
        else if (left && m_draggingHwnd != 0) {
            if (auto* dw = findWindowLocked(m_draggingHwnd)) {
                int32_t nx = m_mouseX - m_dragOffX;
                int32_t ny = m_mouseY - m_dragOffY;
                if (nx < 0) nx = 0;
                if (ny < 0) ny = 0;
                if (nx > static_cast<int32_t>(m_screenW) - 160) nx = static_cast<int32_t>(m_screenW) - 160;
                if (ny > static_cast<int32_t>(m_screenH) - DWM_TASKBAR_H - 40) ny = static_cast<int32_t>(m_screenH) - DWM_TASKBAR_H - 40;
                if (nx != dw->x || ny != dw->y) {
                    dw->x = nx;
                    dw->y = ny;
                    m_dragMoveCount++;
                    int64_t lp = (static_cast<int64_t>(ny & 0xFFFF) << 16) | (nx & 0xFFFF);
                    pushMsgLocked(*dw, WM_MOVE, 0, lp);
                    m_dirty = true;
                }
            }
        }
        // Left button release transition (1 -> 0)
        else if (!left && m_leftDown) {
            if (m_draggingHwnd != 0) {
                m_draggingHwnd = 0;
                m_dirty = true;
            } else if (auto* hit = hitTestWindowLocked(m_mouseX, m_mouseY)) {
                int32_t cx = m_mouseX - (hit->x + 1);
                int32_t cy = m_mouseY - (hit->y + DWM_TITLEBAR_H);
                int64_t lp = (static_cast<int64_t>(cy & 0xFFFF) << 16) | (cx & 0xFFFF);
                pushMsgLocked(*hit, WM_LBUTTONUP, 0, lp);
            }
        }

        // Right button transitions
        if (right && !m_rightDown) {
            if (auto* hit = hitTestWindowLocked(m_mouseX, m_mouseY)) {
                bringToFrontLocked(*hit);
                int32_t cx = m_mouseX - (hit->x + 1);
                int32_t cy = m_mouseY - (hit->y + DWM_TITLEBAR_H);
                int64_t lp = (static_cast<int64_t>(cy & 0xFFFF) << 16) | (cx & 0xFFFF);
                pushMsgLocked(*hit, WM_RBUTTONDOWN, 2, lp);
            }
        } else if (!right && m_rightDown) {
            if (auto* hit = hitTestWindowLocked(m_mouseX, m_mouseY)) {
                int32_t cx = m_mouseX - (hit->x + 1);
                int32_t cy = m_mouseY - (hit->y + DWM_TITLEBAR_H);
                int64_t lp = (static_cast<int64_t>(cy & 0xFFFF) << 16) | (cx & 0xFFFF);
                pushMsgLocked(*hit, WM_RBUTTONUP, 0, lp);
            }
        }

        m_leftDown = left;
        m_rightDown = right;
    }

    void handleMousePacketLocked(uint8_t b0, uint8_t b1, uint8_t b2) noexcept {
        m_mousePacketCount++;
        bool left  = (b0 & 0x01u) != 0;
        bool right = (b0 & 0x02u) != 0;
        int32_t dx = static_cast<int32_t>(b1) - ((b0 & 0x10u) ? 256 : 0);
        int32_t dy = static_cast<int32_t>(b2) - ((b0 & 0x20u) ? 256 : 0);

        int32_t oldX = m_mouseX;
        int32_t oldY = m_mouseY;
        m_mouseX += dx;
        m_mouseY -= dy;
        if (m_mouseX < 0) m_mouseX = 0;
        if (m_mouseY < 0) m_mouseY = 0;
        if (m_mouseX >= static_cast<int32_t>(m_screenW)) m_mouseX = static_cast<int32_t>(m_screenW) - 1;
        if (m_mouseY >= static_cast<int32_t>(m_screenH)) m_mouseY = static_cast<int32_t>(m_screenH) - 1;
        if (m_mouseX != oldX || m_mouseY != oldY) m_dirty = true;

        processMouseStateLocked(left, right);
    }

    void handleKeyboardScancodeLocked(uint8_t sc) noexcept {
        if (sc == 0xE0u) { m_ps2Ext = true; return; }
        if (m_ps2Ext) { m_ps2Ext = false; return; }

        if (sc == 0x2Au || sc == 0x36u) { m_shiftDown = true;  return; }
        if (sc == 0xAAu || sc == 0xB6u) { m_shiftDown = false; return; }
        if (sc == 0x1Du) { m_ctrlDown = true;  return; }
        if (sc == 0x9Du) { m_ctrlDown = false; return; }
        if (sc & 0x80u) return;

        if (sc == 0x44u) {
            broadcastCloseAllLocked();
            return;
        }

        auto* target = findWindowLocked(m_focusedHwnd);
        if (!target) {
            for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
                if (m_windows[i].inUse && m_windows[i].visible) { target = &m_windows[i]; break; }
            }
        }
        if (!target) return;

        if (sc == 0x3Cu) { pushMsgLocked(*target, WM_KEYDOWN, VK_F2, 1); return; }
        if (sc == 0x01u) { pushMsgLocked(*target, WM_KEYDOWN, VK_ESCAPE, 1); return; }

        static const char unshifted[128] = {
            0, 27, '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', '-', '=', '\b',
            '\t', 'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o', 'p', '[', ']', '\r',
            0, 'a', 's', 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`',
            0, '\\', 'z', 'x', 'c', 'v', 'b', 'n', 'm', ',', '.', '/', 0, '*',
            0, ' '
        };
        static const char shifted[128] = {
            0, 27, '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_', '+', '\b',
            '\t', 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\r',
            0, 'A', 'S', 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"', '~',
            0, '|', 'Z', 'X', 'C', 'V', 'B', 'N', 'M', '<', '>', '?', 0, '*',
            0, ' '
        };
        if (sc < 128) {
            char ch = m_shiftDown ? shifted[sc] : unshifted[sc];
            if (m_ctrlDown && (ch == 's' || ch == 'S')) {
                pushMsgLocked(*target, WM_KEYDOWN, VK_F2, 1);
                return;
            }
            if (ch != 0) {
                pushMsgLocked(*target, WM_CHAR, static_cast<uint64_t>(static_cast<uint8_t>(ch)), 1);
            }
        }
    }

    void broadcastCloseAllLocked() noexcept {
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse) {
                pushMsgLocked(m_windows[i], WM_CLOSE, 0, 0);
            }
        }
    }

    void tickTimersLocked(uint64_t nowMs) noexcept {
        if (nowMs == 0ULL) return;
        for (size_t i = 0; i < DWM_MAX_TIMERS; ++i) {
            auto& t = m_timers[i];
            if (!t.inUse) continue;
            if (nowMs >= t.nextFireMs) {
                if (auto* w = findWindowLocked(t.hwnd)) {
                    pushMsgLocked(*w, WM_TIMER, t.timerId, 0);
                }
                uint32_t step = (t.intervalMs > 0u) ? t.intervalMs : 10u;
                t.nextFireMs = nowMs + step;
            }
        }
    }

    void cancelPendingSendsForHwndLocked(uint64_t hwnd) noexcept {
        for (size_t i = 0; i < DWM_MAX_SYNC_SENDS; ++i) {
            if (m_syncSends[i].inUse && m_syncSends[i].targetHwnd == hwnd) {
                m_syncSends[i].completed = true;
                m_syncSends[i].result    = 0;
            }
        }
    }

    void destroyTimersForHwndLocked(uint64_t hwnd) noexcept {
        for (size_t i = 0; i < DWM_MAX_TIMERS; ++i) {
            if (m_timers[i].inUse && m_timers[i].hwnd == hwnd) {
                m_timers[i].inUse = false;
            }
        }
    }

    bool destroyWindowLocked(uint64_t hwnd, uint32_t callerPid, bool isAutoReclaim) noexcept {
        auto* w = findWindowLocked(hwnd);
        if (!w) return false;
        if (callerPid != 0u && w->ownerPid != callerPid) return false;

        destroyTimersForHwndLocked(hwnd);
        cancelPendingSendsForHwndLocked(hwnd);

        uint32_t* surfPtr = w->pixels;
        std::memset(w, 0, sizeof(*w));
        w->pixels = surfPtr;
        ++m_totalWindowsDestroyed;
        if (isAutoReclaim) ++m_totalAutoReclaimed;

        DwmWindowSlot* top = nullptr;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse && m_windows[i].visible && !m_windows[i].minimized) {
                if (!top || m_windows[i].zOrder > top->zOrder) top = &m_windows[i];
            }
        }
        bool anyAlive = false;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse) { anyAlive = true; break; }
        }
        m_focusedHwnd = top ? top->hwnd : 0ULL;
        if (m_draggingHwnd == hwnd) m_draggingHwnd = 0ULL;
        m_desktopActive = anyAlive;
        m_dirty = true;
        if (m_desktopActive) compositeToGopLocked();
        return true;
    }

    static void appendDec(char* dst, size_t& pos, size_t cap, uint64_t v) noexcept {
        char tmp[24];
        size_t n = 0;
        if (v == 0) tmp[n++] = '0';
        else { while (v > 0 && n < 22) { tmp[n++] = static_cast<char>('0' + (v % 10)); v /= 10; } }
        while (n > 0 && pos + 1 < cap) dst[pos++] = tmp[--n];
        dst[pos] = '\0';
    }

    static void appendStr(char* dst, size_t& pos, size_t cap, const char* s) noexcept {
        while (s && *s && pos + 1 < cap) dst[pos++] = *s++;
        dst[pos] = '\0';
    }

    void compositeToGopLocked() noexcept {
        if (!m_initialized || !m_backBuf || !m_gopFb || !m_desktopActive) return;

        uint32_t deskH = (m_screenH > static_cast<uint32_t>(DWM_TASKBAR_H)) ? (m_screenH - DWM_TASKBAR_H) : m_screenH;
        for (uint32_t y = 0; y < deskH; ++y) {
            uint8_t r = static_cast<uint8_t>(10 + (y * 12) / deskH);
            uint8_t g = static_cast<uint8_t>(16 + (y * 22) / deskH);
            uint8_t b = static_cast<uint8_t>(30 + (y * 36) / deskH);
            uint32_t rowPx = packColor(r, g, b);
            uint32_t* dstRow = m_backBuf + static_cast<size_t>(y) * m_screenW;
            for (uint32_t x = 0; x < m_screenW; ++x) dstRow[x] = rowPx;
        }

        drawStrBack(22, 16, "MicaNT 10.0 Sovereign Bare-Metal Desktop  |  SMP Win32k/DWM Compositor + PrismX Mica + WDDM 3.2",
                    packColor(115, 168, 215));
        drawStrBack(22, 30, "WinSta0\\Default  |  Multi-CR3 Z-Order + SendInput + Ring-0 Clipboard + i8042 PS/2  |  F10 exits",
                    packColor(78, 118, 160));

        // Sort visible non-minimized windows back-to-front by Z-Order
        size_t order[DWM_MAX_WINDOWS];
        size_t count = 0;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse && m_windows[i].visible && !m_windows[i].minimized) {
                order[count++] = i;
            }
        }
        for (size_t a = 0; a < count; ++a) {
            for (size_t b = a + 1; b < count; ++b) {
                if (m_windows[order[b]].zOrder < m_windows[order[a]].zOrder) {
                    size_t tmp = order[a];
                    order[a] = order[b];
                    order[b] = tmp;
                }
            }
        }

        static uint32_t s_dwmBlurScratch[1920];
        prismx::rt::Surface32 dwmSurf{ m_backBuf, m_screenW, m_screenH, m_screenW };

        for (size_t k = 0; k < count; ++k) {
            const auto& w = m_windows[order[k]];
            bool isFocused = (w.hwnd == m_focusedHwnd);
            int32_t totalW = w.clientW + 2;
            int32_t totalH = DWM_TITLEBAR_H + w.clientH + 2;

            darkenRectBack(w.x + 8, w.y + 10, totalW, totalH);

            uint32_t borderCol = (w.borderColor != 0u)
                ? bgraToNative(w.borderColor)
                : (isFocused ? packColor(0, 229, 255) : packColor(52, 74, 108));
            uint32_t titleBg   = isFocused ? packColor(20, 38, 66)  : packColor(18, 25, 40);
            uint32_t titleFg   = isFocused ? packColor(238, 248, 255) : packColor(145, 168, 198);

            // PrismX SSE2 Frosted Mica / Acrylic Titlebar Chrome when requested!
            if (m_pixelFormat != 0 &&
                (w.backdropType == micant::abi::MICA_DWMSBT_MAINWINDOW ||
                 w.backdropType == micant::abi::MICA_DWMSBT_TRANSIENTWINDOW ||
                 w.backdropType == micant::abi::MICA_DWMSBT_TABBEDWINDOW)) {
                prismx::rt::MicaBackdropParams winMica{};
                winMica.blurRadius = (w.backdropType == micant::abi::MICA_DWMSBT_TRANSIENTWINDOW) ? 4u : 2u;
                winMica.blurPasses = 1u;
                winMica.tintBGRA = isFocused ? 0xCC142642u : 0xCC121928u;
                winMica.luminosityOpacity = 28u;
                prismx::rt::applyMicaBackdropBlur(
                    dwmSurf,
                    prismx::rt::RectI{ w.x, w.y, totalW, DWM_TITLEBAR_H },
                    winMica, s_dwmBlurScratch, 1920u
                );
            } else {
                fillRectBack(w.x, w.y, totalW, DWM_TITLEBAR_H, titleBg);
            }
            fillRectBack(w.x + 1, w.y + DWM_TITLEBAR_H - 1, totalW - 2, 1, borderCol);

            fillRectBack(w.x + 10, w.y + 9, 12, 12, isFocused ? packColor(0, 229, 255) : packColor(90, 120, 160));
            fillRectBack(w.x + 13, w.y + 12, 6, 6, titleBg);

            char caption[96];
            size_t cp = 0;
            appendStr(caption, cp, sizeof(caption), w.title);
            appendStr(caption, cp, sizeof(caption), "  [PID ");
            appendDec(caption, cp, sizeof(caption), w.ownerPid);
            appendStr(caption, cp, sizeof(caption), isFocused ? " | ACTIVE]" : "]");
            drawStrBack(w.x + 30, w.y + 11, caption, titleFg, (totalW - 120) / 8);

            int32_t bx = w.x + totalW - 96;
            fillRectBack(bx,      w.y + 5, 26, 20, packColor(30, 46, 74));
            fillRectBack(bx + 30, w.y + 5, 26, 20, packColor(30, 46, 74));
            fillRectBack(bx + 60, w.y + 5, 30, 20, isFocused ? packColor(196, 43, 60) : packColor(110, 42, 54));
            drawStrBack(bx + 9,  w.y + 11, "_", packColor(220, 235, 255));
            drawStrBack(bx + 39, w.y + 11, "O", packColor(220, 235, 255));
            drawStrBack(bx + 71, w.y + 11, "X", packColor(255, 245, 245));

            int32_t cx0 = w.x + 1;
            int32_t cy0 = w.y + DWM_TITLEBAR_H;
            if (w.hasSurface && w.pixels && w.surfaceW > 0 && w.surfaceH > 0) {
                uint32_t drawW = (w.surfaceW < static_cast<uint32_t>(w.clientW)) ? w.surfaceW : static_cast<uint32_t>(w.clientW);
                uint32_t drawH = (w.surfaceH < static_cast<uint32_t>(w.clientH)) ? w.surfaceH : static_cast<uint32_t>(w.clientH);
                for (uint32_t row = 0; row < drawH; ++row) {
                    int32_t dy = cy0 + static_cast<int32_t>(row);
                    if (dy < 0 || dy >= static_cast<int32_t>(deskH)) continue;
                    const uint32_t* srcRow = w.pixels + static_cast<size_t>(row) * w.surfaceW;
                    uint32_t* dstRow = m_backBuf + static_cast<size_t>(dy) * m_screenW;
                    int32_t xStart = (cx0 < 0) ? -cx0 : 0;
                    int32_t xEnd = static_cast<int32_t>(drawW);
                    if (cx0 + xEnd > static_cast<int32_t>(m_screenW)) xEnd = static_cast<int32_t>(m_screenW) - cx0;
                    if (m_pixelFormat != 0) {
                        if (xEnd > xStart) {
                            std::memcpy(dstRow + cx0 + xStart, srcRow + xStart, static_cast<size_t>(xEnd - xStart) * sizeof(uint32_t));
                        }
                    } else {
                        for (int32_t sx = xStart; sx < xEnd; ++sx) {
                            dstRow[cx0 + sx] = bgraToNative(srcRow[sx]);
                        }
                    }
                }
            } else {
                fillRectBack(cx0, cy0, w.clientW, w.clientH, packColor(15, 21, 34));
            }

            drawBorderBack(w.x, w.y, totalW, totalH, borderCol);
            if (isFocused) {
                drawBorderBack(w.x - 1, w.y - 1, totalW + 2, totalH + 2, packColor(0, 128, 192));
            }
        }

        // MicaNT Fluent Taskbar at Bottom (44px) via PrismX RT
        int32_t tbY = static_cast<int32_t>(m_screenH) - DWM_TASKBAR_H;
        if (m_pixelFormat != 0) {
            prismx::rt::MicaBackdropParams tbMica{};
            tbMica.blurRadius = 3u;
            tbMica.blurPasses = 1u;
            tbMica.tintBGRA = 0xCC0E1522u;
            tbMica.luminosityOpacity = 32u;
            prismx::rt::applyMicaBackdropBlur(
                dwmSurf,
                prismx::rt::RectI{ 0, tbY, static_cast<int32_t>(m_screenW), DWM_TASKBAR_H },
                tbMica, s_dwmBlurScratch, 1920u
            );
            fillRectBack(0, tbY, static_cast<int32_t>(m_screenW), 1, packColor(0, 185, 235));
            prismx::rt::drawRoundedRect(dwmSurf, 12, tbY + 7, 122, 30, 8.0f, 0xE6162A48u, 0xFF00E5FFu, 1.25f);
        } else {
            fillRectBack(0, tbY, static_cast<int32_t>(m_screenW), DWM_TASKBAR_H, packColor(14, 21, 34));
            fillRectBack(0, tbY, static_cast<int32_t>(m_screenW), 1, packColor(0, 185, 235));
            fillRectBack(12, tbY + 7, 122, 30, packColor(22, 42, 72));
            drawBorderBack(12, tbY + 7, 122, 30, packColor(0, 229, 255));
        }
        fillRectBack(22, tbY + 14, 7, 7, packColor(0, 229, 255));
        fillRectBack(31, tbY + 14, 7, 7, packColor(100, 240, 160));
        fillRectBack(22, tbY + 23, 7, 7, packColor(255, 215, 0));
        fillRectBack(31, tbY + 23, 7, 7, packColor(176, 96, 255));
        drawStrBack(46, tbY + 18, "MicaNT", packColor(238, 248, 255));

        int32_t tabX = 148;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            const auto& w = m_windows[i];
            if (!w.inUse || !w.visible) continue;
            if (tabX + 210 > static_cast<int32_t>(m_screenW) - 420) break;
            bool act = (w.hwnd == m_focusedHwnd);
            fillRectBack(tabX, tbY + 7, 210, 30, act ? packColor(26, 52, 88) : packColor(20, 30, 48));
            drawBorderBack(tabX, tbY + 7, 210, 30, act ? packColor(0, 229, 255) : packColor(45, 65, 98));
            if (act) fillRectBack(tabX + 20, tbY + 34, 170, 3, packColor(0, 229, 255));
            drawStrBack(tabX + 10, tbY + 18, w.title, act ? packColor(245, 250, 255) : packColor(155, 178, 208), 23);
            tabX += 218;
        }

        char trayBuf[128];
        size_t tp = 0;
        appendStr(trayBuf, tp, sizeof(trayBuf), m_trayText);
        appendStr(trayBuf, tp, sizeof(trayBuf), " | PS/2 (");
        appendDec(trayBuf, tp, sizeof(trayBuf), static_cast<uint64_t>(m_mouseX));
        appendStr(trayBuf, tp, sizeof(trayBuf), ",");
        appendDec(trayBuf, tp, sizeof(trayBuf), static_cast<uint64_t>(m_mouseY));
        appendStr(trayBuf, tp, sizeof(trayBuf), ")");
        int32_t trayW = static_cast<int32_t>(tp * 8 + 24);
        int32_t trayX = static_cast<int32_t>(m_screenW) - trayW - 12;
        fillRectBack(trayX, tbY + 7, trayW, 30, packColor(18, 30, 50));
        drawBorderBack(trayX, tbY + 7, trayW, 30, packColor(46, 76, 118));
        drawStrBack(trayX + 12, tbY + 18, trayBuf, packColor(110, 240, 175));

        drawCursorBack(m_mouseX, m_mouseY);

        if (m_screenPitch == m_screenW) {
            std::memcpy(m_gopFb, m_backBuf, static_cast<size_t>(m_screenW) * m_screenH * sizeof(uint32_t));
        } else {
            for (uint32_t y = 0; y < m_screenH; ++y) {
                std::memcpy(m_gopFb + static_cast<size_t>(y) * m_screenPitch,
                            m_backBuf + static_cast<size_t>(y) * m_screenW,
                            m_screenW * sizeof(uint32_t));
            }
        }

        m_dirty = false;
        m_compositeCount++;
        m_totalVsyncTicks++;
    }

public:
    static BareMetalWin32kCompositor& get() noexcept {
        static BareMetalWin32kCompositor instance;
        return instance;
    }

    void initialize(micant::bootvid::BootVideoDriver* video, LogFn logFn = nullptr) noexcept {
        std::memset(this, 0, sizeof(*this));
        m_logFn = logFn;
        if (!video || !video->isInitialized()) return;

        m_screenW = video->getWidth();
        m_screenH = video->getHeight();
        m_screenPitch = video->getPitch();
        m_pixelFormat = video->getPixelFormat();
        m_gopFb = video->getRawBuffer();
        if (m_screenW > 1920) m_screenW = 1920;
        if (m_screenW > 0 && static_cast<uint64_t>(m_screenW) * static_cast<uint64_t>(m_screenH) * 4ULL > DWM_SHADOW_ARENA_SIZE) {
            m_screenH = static_cast<uint32_t>(DWM_SHADOW_ARENA_SIZE / (static_cast<uint64_t>(m_screenW) * 4ULL));
        }
        m_backBuf = reinterpret_cast<uint32_t*>(DWM_SHADOW_PHYS_BASE);

        m_mouseX = static_cast<int32_t>(m_screenW / 2);
        m_mouseY = static_cast<int32_t>(m_screenH / 2);
        m_nextHwnd = DWM_HWND_BASE;
        m_nextZOrder = 1u;
        m_nextSyncToken = 1u;

        size_t tp = 0;
        appendStr(m_trayText, tp, sizeof(m_trayText), "e1000e 10.0.2.15 | 4C SMP | NTFS 3.1");

        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            m_windows[i].pixels = reinterpret_cast<uint32_t*>(DWM_SURFACE_PHYS_BASE + i * DWM_SURFACE_STRIDE);
        }

        initPs2Mouse();
        m_initialized = true;
    }

    void initPs2Mouse() noexcept {
        for (int i = 0; i < 32 && (inb(0x64) & 0x01u); ++i) (void)inb(0x60);
        waitKbcInputClear();
        outb(0x64, 0xA8);
        waitKbcInputClear();
        outb(0x64, 0x20);
        uint8_t status = waitKbcOutputFull() ? inb(0x60) : 0;
        status = static_cast<uint8_t>(status & ~0x22u);
        waitKbcInputClear();
        outb(0x64, 0x60);
        waitKbcInputClear();
        outb(0x60, status);
        mouseWrite(0xF6);
        (void)mouseRead();
        mouseWrite(0xF4);
        uint8_t ack = mouseRead();
        m_mouseReady = (ack == 0xFAu);
        for (int i = 0; i < 16 && (inb(0x64) & 0x01u); ++i) (void)inb(0x60);
    }

    void setTrayStatus(const char* text) noexcept {
        if (!text) return;
        ScopedLock g(m_lock);
        size_t p = 0;
        appendStr(m_trayText, p, sizeof(m_trayText), text);
        m_dirty = true;
    }

    [[nodiscard]] bool isInitialized() const noexcept { return m_initialized; }
    [[nodiscard]] bool isMouseReady() const noexcept { return m_mouseReady; }
    [[nodiscard]] bool isDesktopActive() const noexcept { return m_desktopActive; }
    [[nodiscard]] int32_t getMouseX() const noexcept { return m_mouseX; }
    [[nodiscard]] int32_t getMouseY() const noexcept { return m_mouseY; }
    [[nodiscard]] uint64_t getFocusedHwnd() const noexcept { return m_focusedHwnd; }
    [[nodiscard]] uint64_t getMousePacketCount() const noexcept { return m_mousePacketCount; }
    [[nodiscard]] uint64_t getClickCount() const noexcept { return m_clickCount; }
    [[nodiscard]] uint64_t getDragMoveCount() const noexcept { return m_dragMoveCount; }
    [[nodiscard]] uint64_t getCompositeCount() const noexcept { return m_compositeCount; }

    [[nodiscard]] uint32_t getActiveWindowCount() noexcept {
        ScopedLock g(m_lock);
        uint32_t c = 0;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse && m_windows[i].visible) c++;
        }
        return c;
    }

    uint64_t createWindow(uint32_t ownerPid, const NtCreateWindowReq& req, uint32_t sessionId = 1u) noexcept {
        ScopedLock g(m_lock);
        if (!m_initialized) return 0ULL;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (!m_windows[i].inUse) {
                auto& w = m_windows[i];
                uint32_t* surfPtr = w.pixels;
                std::memset(&w, 0, sizeof(w));
                w.pixels       = surfPtr;
                w.inUse        = true;
                w.visible      = true;
                w.hwnd         = m_nextHwnd++;
                w.ownerPid     = ownerPid;
                w.sessionId    = sessionId;
                w.x            = req.x;
                w.y            = req.y;
                w.clientW      = (req.width > 100 && req.width <= 1024) ? req.width : 640;
                w.clientH      = (req.height > 60 && req.height <= 900) ? req.height : 420;
                w.zOrder       = ++m_nextZOrder;
                w.backdropType = micant::abi::MICA_DWMSBT_AUTO;
                w.darkMode     = 1u;
                size_t tp = 0;
                appendStr(w.title, tp, sizeof(w.title), req.title[0] ? req.title : "MicaNT Window");

                uint64_t prevHwnd = m_focusedHwnd;
                if (prevHwnd != 0ULL) {
                    if (auto* prev = findWindowLocked(prevHwnd)) {
                        pushMsgLocked(*prev, WM_KILLFOCUS, w.hwnd, 0);
                    }
                }
                m_focusedHwnd = w.hwnd;
                m_desktopActive = true;
                m_dirty = true;
                ++m_totalWindowsCreated;
                pushMsgLocked(w, WM_PAINT, 0, 0);
                return w.hwnd;
            }
        }
        return 0ULL;
    }

    bool destroyWindow(uint64_t hwnd, uint32_t callerPid = 0) noexcept {
        ScopedLock g(m_lock);
        return destroyWindowLocked(hwnd, callerPid, false);
    }

    void destroyWindowsForPid(uint32_t pid) noexcept {
        ScopedLock g(m_lock);
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse && m_windows[i].ownerPid == pid) {
                (void)destroyWindowLocked(m_windows[i].hwnd, 0u, true);
            }
        }
        for (size_t i = 0; i < DWM_MAX_TIMERS; ++i) {
            if (m_timers[i].inUse && m_timers[i].ownerPid == pid) {
                m_timers[i].inUse = false;
            }
        }
        if (m_clipOpenPid == pid) {
            m_clipOpenPid = 0u;
        }
    }

    void broadcastCloseAll() noexcept {
        ScopedLock g(m_lock);
        broadcastCloseAllLocked();
    }

    bool updateWindowSurface(uint64_t hwnd, const uint32_t* userPixels, uint32_t w, uint32_t h, uint32_t srcPitch, uint32_t callerPid = 0) noexcept {
        ScopedLock g(m_lock);
        auto* win = findWindowLocked(hwnd);
        if (!win || !userPixels || !win->pixels || w == 0 || h == 0) return false;
        if (callerPid != 0 && win->ownerPid != callerPid) return false;
        uint32_t cw = (w <= 1024) ? w : 1024;
        uint32_t ch = (h <= 900)  ? h : 900;
        uint32_t sp = (srcPitch >= cw) ? srcPitch : cw;

        for (uint32_t row = 0; row < ch; ++row) {
            std::memcpy(win->pixels + static_cast<size_t>(row) * cw,
                        userPixels + static_cast<size_t>(row) * sp,
                        cw * sizeof(uint32_t));
        }
        win->surfaceW = cw;
        win->surfaceH = ch;
        win->clientW = static_cast<int32_t>(cw);
        win->clientH = static_cast<int32_t>(ch);
        win->hasSurface = true;
        m_dirty = true;
        compositeToGopLocked();
        return true;
    }

    void pumpHardwareInput(uint64_t nowMs = 0ULL) noexcept {
        ScopedLock g(m_lock);
        for (int iter = 0; iter < 64; ++iter) {
            uint8_t st = inb(0x64);
            if ((st & 0x01u) == 0) break;
            uint8_t data = inb(0x60);
            if ((st & 0x20u) != 0) {
                if (m_mousePktIdx == 0 && (data & 0x08u) == 0) continue;
                m_mousePkt[m_mousePktIdx++] = data;
                if (m_mousePktIdx >= 3) {
                    m_mousePktIdx = 0;
                    handleMousePacketLocked(m_mousePkt[0], m_mousePkt[1], m_mousePkt[2]);
                }
            } else {
                handleKeyboardScancodeLocked(data);
            }
        }
        tickTimersLocked(nowMs);
        if (m_desktopActive && m_dirty) {
            compositeToGopLocked();
        }
    }

    bool peekMessage(uint64_t hwnd, uint32_t ownerPid, DwmMsg& outMsg, bool removeMsg, uint64_t nowMs = 0ULL) noexcept {
        ScopedLock g(m_lock);
        for (int iter = 0; iter < 32; ++iter) {
            uint8_t st = inb(0x64);
            if ((st & 0x01u) == 0) break;
            uint8_t data = inb(0x60);
            if ((st & 0x20u) != 0) {
                if (m_mousePktIdx == 0 && (data & 0x08u) == 0) continue;
                m_mousePkt[m_mousePktIdx++] = data;
                if (m_mousePktIdx >= 3) {
                    m_mousePktIdx = 0;
                    handleMousePacketLocked(m_mousePkt[0], m_mousePkt[1], m_mousePkt[2]);
                }
            } else {
                handleKeyboardScancodeLocked(data);
            }
        }
        tickTimersLocked(nowMs);
        if (m_desktopActive && m_dirty) {
            compositeToGopLocked();
        }

        DwmWindowSlot* win = (hwnd != 0ULL) ? findWindowLocked(hwnd) : nullptr;
        if (win && ownerPid != 0u && win->ownerPid != ownerPid) return false;
        if (!win) {
            for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
                if (m_windows[i].inUse && m_windows[i].ownerPid == ownerPid && m_windows[i].qCount > 0u) {
                    win = &m_windows[i];
                    break;
                }
            }
        }
        if (!win || win->qCount == 0u) return false;

        outMsg = win->queue[win->qHead];
        if (removeMsg) {
            win->qHead = (win->qHead + 1) % DWM_MSG_QUEUE_CAP;
            win->qCount--;
        }
        return true;
    }

    void compositeToGop() noexcept {
        ScopedLock g(m_lock);
        compositeToGopLocked();
    }

    // ========================================================================
    // SSN 0xE5: Unified Win32k Window Manager Operations
    // ========================================================================
    uint32_t windowOp(
        uint32_t callerPid,
        uint64_t nowMs,
        micant::abi::MicaWin32kOpReq& req,
        void* kernelBuf,
        uint32_t kernelBufCap
    ) noexcept {
        ScopedLock g(m_lock);
        using namespace micant::abi;

        switch (req.op) {
            case MICA_W32K_OP_POST_MSG: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                pushMsgLocked(*w, req.msgOrAttr, req.wParam, req.lParam, 0u);
                ++m_totalMessagesPosted;
                return 0u;
            }

            case MICA_W32K_OP_SEND_MSG_BEGIN: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                for (size_t i = 0; i < DWM_MAX_SYNC_SENDS; ++i) {
                    if (!m_syncSends[i].inUse) {
                        uint32_t tok = 0x80000000u | ((m_nextSyncToken++ & 0x7FFFFFFEu) + 1u);
                        m_syncSends[i].inUse      = true;
                        m_syncSends[i].completed  = false;
                        m_syncSends[i].token      = tok;
                        m_syncSends[i].targetHwnd = req.hwnd;
                        m_syncSends[i].senderPid  = callerPid;
                        m_syncSends[i].result     = 0;
                        pushMsgLocked(*w, req.msgOrAttr, req.wParam, req.lParam, tok);
                        ++m_totalMessagesSent;
                        req.syncToken = tok;
                        req.outDone   = 0u;
                        return 0u;
                    }
                }
                return 0xC000009Au;
            }

            case MICA_W32K_OP_SEND_MSG_POLL: {
                uint32_t tok = static_cast<uint32_t>(req.syncToken);
                for (size_t i = 0; i < DWM_MAX_SYNC_SENDS; ++i) {
                    if (m_syncSends[i].inUse && m_syncSends[i].token == tok && m_syncSends[i].senderPid == callerPid) {
                        if (m_syncSends[i].completed) {
                            req.outDone   = 1u;
                            req.outResult = m_syncSends[i].result;
                            m_syncSends[i].inUse = false;
                        } else {
                            req.outDone = 0u;
                        }
                        return 0u;
                    }
                }
                req.outDone   = 1u;
                req.outResult = 0;
                return 0u;
            }

            case MICA_W32K_OP_SEND_MSG_REPLY: {
                uint32_t tok = static_cast<uint32_t>(req.syncToken);
                for (size_t i = 0; i < DWM_MAX_SYNC_SENDS; ++i) {
                    if (m_syncSends[i].inUse && m_syncSends[i].token == tok) {
                        m_syncSends[i].completed = true;
                        m_syncSends[i].result    = req.lParam;
                        return 0u;
                    }
                }
                return 0xC0000008u;
            }

            case MICA_W32K_OP_SET_WINDOW_POS: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (callerPid != 0u && w->ownerPid != callerPid) return 0xC0000022u;
                if ((req.flags & MICA_SWP_NOMOVE) == 0u) {
                    w->x = req.x;
                    w->y = req.y;
                }
                if ((req.flags & MICA_SWP_NOSIZE) == 0u && req.w > 100 && req.h > 60) {
                    w->clientW = (req.w <= 1024) ? req.w : 1024;
                    w->clientH = (req.h <= 900)  ? req.h : 900;
                }
                if ((req.flags & MICA_SWP_HIDEWINDOW) != 0u) w->visible = false;
                if ((req.flags & MICA_SWP_SHOWWINDOW) != 0u) w->visible = true;
                if ((req.flags & MICA_SWP_NOZORDER) == 0u && w->visible && !w->minimized) {
                    bringToFrontLocked(*w);
                }
                m_dirty = true;
                if (m_desktopActive) compositeToGopLocked();
                return 0u;
            }

            case MICA_W32K_OP_SHOW_WINDOW: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (callerPid != 0u && w->ownerPid != callerPid) return 0xC0000022u;
                int32_t cmd = static_cast<int32_t>(req.flags);
                if (cmd == MICA_SW_HIDE) {
                    w->visible = false;
                } else if (cmd == MICA_SW_MINIMIZE) {
                    w->minimized = true;
                } else {
                    w->visible   = true;
                    w->minimized = false;
                    bringToFrontLocked(*w);
                }
                m_dirty = true;
                if (m_desktopActive) compositeToGopLocked();
                return 0u;
            }

            case MICA_W32K_OP_SET_FOREGROUND: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w || !w->visible) return 0xC0000008u;
                w->minimized = false;
                bringToFrontLocked(*w);
                if (m_desktopActive) compositeToGopLocked();
                return 0u;
            }

            case MICA_W32K_OP_GET_FOREGROUND: {
                req.outHwnd = m_focusedHwnd;
                return 0u;
            }

            case MICA_W32K_OP_FIND_WINDOW: {
                const char* needle = static_cast<const char*>(kernelBuf);
                req.outHwnd = 0ULL;
                if (needle && needle[0]) {
                    for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
                        if (m_windows[i].inUse && asciiEq(m_windows[i].title, needle)) {
                            req.outHwnd = m_windows[i].hwnd;
                            return 0u;
                        }
                    }
                }
                return 0xC0000034u; // STATUS_OBJECT_NAME_NOT_FOUND
            }

            case MICA_W32K_OP_GET_WINDOW_RECT: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                req.x = w->x;
                req.y = w->y;
                req.w = w->clientW + 2;
                req.h = DWM_TITLEBAR_H + w->clientH + 2;
                return 0u;
            }

            case MICA_W32K_OP_SET_WINDOW_TEXT: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (callerPid != 0u && w->ownerPid != callerPid) return 0xC0000022u;
                const char* txt = static_cast<const char*>(kernelBuf);
                if (txt) {
                    size_t p = 0;
                    appendStr(w->title, p, sizeof(w->title), txt);
                    m_dirty = true;
                    if (m_desktopActive) compositeToGopLocked();
                }
                return 0u;
            }

            case MICA_W32K_OP_GET_WINDOW_TEXT: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (kernelBuf && kernelBufCap > 0u) {
                    char* dst = static_cast<char*>(kernelBuf);
                    size_t n = 0;
                    while (w->title[n] && n + 1 < kernelBufCap) { dst[n] = w->title[n]; ++n; }
                    dst[n] = '\0';
                    req.outLen = static_cast<uint32_t>(n);
                }
                return 0u;
            }

            case MICA_W32K_OP_WINDOW_FROM_POINT: {
                auto* hit = hitTestWindowLocked(req.x, req.y);
                req.outHwnd = hit ? hit->hwnd : 0ULL;
                return 0u;
            }

            case MICA_W32K_OP_GET_WINDOW_PID: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                req.outValue = w->ownerPid;
                return 0u;
            }

            case MICA_W32K_OP_IS_WINDOW: {
                auto* w = findWindowLocked(req.hwnd);
                req.outValue = w ? (1u | ((w->visible && !w->minimized) ? 2u : 0u)) : 0u;
                return 0u;
            }

            case MICA_W32K_OP_DWM_SET_ATTR: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (callerPid != 0u && w->ownerPid != callerPid) return 0xC0000022u;
                if (req.msgOrAttr == MICA_DWMWA_SYSTEMBACKDROP_TYPE) w->backdropType = req.flags;
                else if (req.msgOrAttr == MICA_DWMWA_BORDER_COLOR) w->borderColor = req.flags;
                else if (req.msgOrAttr == MICA_DWMWA_WINDOW_CORNER_PREF) w->cornerPref = req.flags;
                else if (req.msgOrAttr == MICA_DWMWA_USE_IMMERSIVE_DARK) w->darkMode = req.flags;
                else return 0xC000000Du;
                m_dirty = true;
                if (m_desktopActive) compositeToGopLocked();
                return 0u;
            }

            case MICA_W32K_OP_DWM_GET_ATTR: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (req.msgOrAttr == MICA_DWMWA_SYSTEMBACKDROP_TYPE) req.outValue = w->backdropType;
                else if (req.msgOrAttr == MICA_DWMWA_BORDER_COLOR) req.outValue = w->borderColor;
                else if (req.msgOrAttr == MICA_DWMWA_WINDOW_CORNER_PREF) req.outValue = w->cornerPref;
                else if (req.msgOrAttr == MICA_DWMWA_USE_IMMERSIVE_DARK) req.outValue = w->darkMode;
                else return 0xC000000Du;
                return 0u;
            }

            case MICA_W32K_OP_SET_TIMER: {
                auto* w = findWindowLocked(req.hwnd);
                if (!w) return 0xC0000008u;
                if (callerPid != 0u && w->ownerPid != callerPid) return 0xC0000022u;
                uint32_t id = req.msgOrAttr ? req.msgOrAttr : 1u;
                uint32_t ms = req.flags ? req.flags : 25u;
                for (size_t i = 0; i < DWM_MAX_TIMERS; ++i) {
                    if (m_timers[i].inUse && m_timers[i].hwnd == req.hwnd && m_timers[i].timerId == id) {
                        m_timers[i].intervalMs = ms;
                        m_timers[i].nextFireMs = nowMs + ms;
                        req.outValue = id;
                        return 0u;
                    }
                }
                for (size_t i = 0; i < DWM_MAX_TIMERS; ++i) {
                    if (!m_timers[i].inUse) {
                        m_timers[i].inUse      = true;
                        m_timers[i].hwnd       = req.hwnd;
                        m_timers[i].ownerPid   = callerPid;
                        m_timers[i].timerId    = id;
                        m_timers[i].intervalMs = ms;
                        m_timers[i].nextFireMs = nowMs + ms;
                        req.outValue = id;
                        return 0u;
                    }
                }
                return 0xC000009Au;
            }

            case MICA_W32K_OP_KILL_TIMER: {
                for (size_t i = 0; i < DWM_MAX_TIMERS; ++i) {
                    if (m_timers[i].inUse && m_timers[i].hwnd == req.hwnd && m_timers[i].timerId == req.msgOrAttr) {
                        if (callerPid != 0u && m_timers[i].ownerPid != callerPid) return 0xC0000022u;
                        m_timers[i].inUse = false;
                        req.outValue = 1u;
                        return 0u;
                    }
                }
                req.outValue = 0u;
                return 0xC0000008u;
            }

            case MICA_W32K_OP_ENUM_WINDOWS: {
                if (!kernelBuf || kernelBufCap < sizeof(MicaWin32kWindowInfo)) return 0xC0000023u;
                auto* out = static_cast<MicaWin32kWindowInfo*>(kernelBuf);
                uint32_t maxCnt = kernelBufCap / static_cast<uint32_t>(sizeof(MicaWin32kWindowInfo));
                uint32_t cnt = 0u;
                for (size_t i = 0; i < DWM_MAX_WINDOWS && cnt < maxCnt; ++i) {
                    const auto& w = m_windows[i];
                    if (!w.inUse) continue;
                    auto& dst = out[cnt++];
                    dst = MicaWin32kWindowInfo{};
                    dst.hwnd         = w.hwnd;
                    dst.ownerPid     = w.ownerPid;
                    dst.sessionId    = w.sessionId;
                    dst.x            = w.x;
                    dst.y            = w.y;
                    dst.clientW      = w.clientW;
                    dst.clientH      = w.clientH;
                    dst.zOrder       = w.zOrder;
                    dst.visible      = w.visible ? 1u : 0u;
                    dst.minimized    = w.minimized ? 1u : 0u;
                    dst.backdropType = w.backdropType;
                    dst.borderColor  = w.borderColor;
                    dst.cornerPref   = w.cornerPref;
                    size_t p = 0;
                    appendStr(dst.title, p, sizeof(dst.title), w.title);
                }
                req.outLen = cnt;
                return 0u;
            }

            case MICA_W32K_OP_READ_BACKBUF_PIXEL: {
                if (!m_initialized || !m_backBuf) return 0xC0000001u;
                if (req.x < 0 || req.y < 0 ||
                    static_cast<uint32_t>(req.x) >= m_screenW ||
                    static_cast<uint32_t>(req.y) >= m_screenH) {
                    return 0xC000000Du;
                }
                req.outValue = m_backBuf[static_cast<size_t>(req.y) * m_screenW + static_cast<size_t>(req.x)];
                return 0u;
            }

            default:
                return 0xC000000Du;
        }
    }

    // ========================================================================
    // SSN 0xE6: Hardware-Equivalent Win32k Input Engine (SendInput / Cursor / Keys)
    // ========================================================================
    uint32_t inputOp(uint64_t nowMs, micant::abi::MicaWin32kInputReq& req) noexcept {
        ScopedLock g(m_lock);
        using namespace micant::abi;

        switch (req.op) {
            case MICA_INPUT_OP_MOUSE: {
                if ((req.flags & MICA_MOUSEEVENTF_MOVE) != 0u) {
                    if ((req.flags & MICA_MOUSEEVENTF_ABSOLUTE) != 0u) {
                        m_mouseX = req.dx;
                        m_mouseY = req.dy;
                    } else {
                        m_mouseX += req.dx;
                        m_mouseY += req.dy;
                    }
                    if (m_mouseX < 0) m_mouseX = 0;
                    if (m_mouseY < 0) m_mouseY = 0;
                    if (m_mouseX >= static_cast<int32_t>(m_screenW)) m_mouseX = static_cast<int32_t>(m_screenW) - 1;
                    if (m_mouseY >= static_cast<int32_t>(m_screenH)) m_mouseY = static_cast<int32_t>(m_screenH) - 1;
                    m_dirty = true;
                }
                bool newLeft  = m_leftDown;
                bool newRight = m_rightDown;
                if ((req.flags & MICA_MOUSEEVENTF_LEFTDOWN) != 0u)  newLeft  = true;
                if ((req.flags & MICA_MOUSEEVENTF_LEFTUP) != 0u)    newLeft  = false;
                if ((req.flags & MICA_MOUSEEVENTF_RIGHTDOWN) != 0u) newRight = true;
                if ((req.flags & MICA_MOUSEEVENTF_RIGHTUP) != 0u)   newRight = false;
                ++m_mousePacketCount;
                processMouseStateLocked(newLeft, newRight);
                if (m_desktopActive && m_dirty) compositeToGopLocked();
                req.outX = m_mouseX;
                req.outY = m_mouseY;
                return 0u;
            }

            case MICA_INPUT_OP_KEY: {
                uint8_t vk = static_cast<uint8_t>(req.vkOrScan & 0xFFu);
                bool isUp = (req.flags & MICA_KEYEVENTF_KEYUP) != 0u;
                m_keyState[vk] = isUp ? 0u : 0x81u;
                auto* target = findWindowLocked(m_focusedHwnd);
                if (target) {
                    pushMsgLocked(*target, isUp ? WM_KEYUP : WM_KEYDOWN, vk, 1);
                    if (!isUp && req.ch != 0u) {
                        pushMsgLocked(*target, WM_CHAR, req.ch, 1);
                    }
                }
                return 0u;
            }

            case MICA_INPUT_OP_GET_CURSOR_POS: {
                req.outX = m_mouseX;
                req.outY = m_mouseY;
                return 0u;
            }

            case MICA_INPUT_OP_SET_CURSOR_POS: {
                m_mouseX = req.dx;
                m_mouseY = req.dy;
                if (m_mouseX < 0) m_mouseX = 0;
                if (m_mouseY < 0) m_mouseY = 0;
                if (m_mouseX >= static_cast<int32_t>(m_screenW)) m_mouseX = static_cast<int32_t>(m_screenW) - 1;
                if (m_mouseY >= static_cast<int32_t>(m_screenH)) m_mouseY = static_cast<int32_t>(m_screenH) - 1;
                m_dirty = true;
                if (m_desktopActive) compositeToGopLocked();
                req.outX = m_mouseX;
                req.outY = m_mouseY;
                return 0u;
            }

            case MICA_INPUT_OP_GET_ASYNC_KEY: {
                uint8_t vk = static_cast<uint8_t>(req.vkOrScan & 0xFFu);
                req.outKeyState = (m_keyState[vk] & 0x80u) ? static_cast<int32_t>(0x8001) : 0;
                return 0u;
            }

            case MICA_INPUT_OP_PUMP: {
                tickTimersLocked(nowMs);
                if (m_desktopActive && m_dirty) compositeToGopLocked();
                return 0u;
            }

            default:
                return 0xC000000Du;
        }
    }

    // ========================================================================
    // SSN 0xE7: Ring-0 System Clipboard Engine (Cross-CR3 Shared)
    // ========================================================================
    uint32_t clipboardOp(
        uint32_t callerPid,
        micant::abi::MicaWin32kClipboardReq& req,
        void* kernelBuf,
        uint32_t kernelBufCap
    ) noexcept {
        ScopedLock g(m_lock);
        using namespace micant::abi;
        req.outBool = 0u;
        req.outSeq  = m_clipSeq;

        switch (req.op) {
            case MICA_CLIP_OP_OPEN:
                if (m_clipOpenPid != 0u && m_clipOpenPid != callerPid) return 0xC0000022u;
                m_clipOpenPid = callerPid;
                req.outBool = 1u;
                return 0u;

            case MICA_CLIP_OP_CLOSE:
                if (m_clipOpenPid == callerPid) m_clipOpenPid = 0u;
                req.outBool = 1u;
                return 0u;

            case MICA_CLIP_OP_EMPTY:
                if (m_clipOpenPid != callerPid) return 0xC0000022u;
                m_clipFormat = 0u;
                m_clipLen    = 0u;
                ++m_clipSeq;
                req.outBool = 1u;
                req.outSeq  = m_clipSeq;
                return 0u;

            case MICA_CLIP_OP_SET_DATA: {
                if (m_clipOpenPid != callerPid) return 0xC0000022u;
                if (!kernelBuf || req.bufLen == 0u) return 0xC000000Du;
                uint32_t n = (req.bufLen < W32K_CLIPBOARD_CAP) ? req.bufLen : static_cast<uint32_t>(W32K_CLIPBOARD_CAP - 1u);
                if (n > kernelBufCap) n = kernelBufCap;
                std::memcpy(s_win32kClipboardBuf, kernelBuf, n);
                s_win32kClipboardBuf[n] = 0u;
                m_clipFormat = req.format ? req.format : MICA_CF_TEXT;
                m_clipLen    = n;
                ++m_clipSeq;
                req.outLen  = n;
                req.outBool = 1u;
                req.outSeq  = m_clipSeq;
                return 0u;
            }

            case MICA_CLIP_OP_GET_DATA: {
                if (m_clipLen == 0u || (req.format != 0u && req.format != m_clipFormat)) {
                    req.outLen  = 0u;
                    req.outBool = 0u;
                    return 0u;
                }
                if (kernelBuf && kernelBufCap > 0u) {
                    uint32_t n = (m_clipLen < kernelBufCap) ? m_clipLen : (kernelBufCap - 1u);
                    std::memcpy(kernelBuf, s_win32kClipboardBuf, n);
                    static_cast<uint8_t*>(kernelBuf)[n] = 0u;
                    req.outLen  = n;
                    req.outBool = 1u;
                }
                return 0u;
            }

            case MICA_CLIP_OP_IS_FMT_AVAIL:
                req.outBool = (m_clipLen > 0u && m_clipFormat == req.format) ? 1u : 0u;
                return 0u;

            case MICA_CLIP_OP_GET_SEQ:
                req.outSeq  = m_clipSeq;
                req.outBool = 1u;
                return 0u;

            default:
                return 0xC000000Du;
        }
    }

    // ========================================================================
    // SSN 0xE8: Milestone 58 Win32k / DWM / WDDM Telemetry
    // ========================================================================
    micant::abi::MicaWin32kTelemetry getTelemetry(uint32_t wdkExportsTotal) noexcept {
        ScopedLock g(m_lock);
        micant::abi::MicaWin32kTelemetry t{};
        t.magic             = micant::abi::MICA_WIN32K_58_MAGIC;
        t.wdkExportsTotal   = wdkExportsTotal;
        for (size_t i = 0; i < DWM_MAX_WINDOWS; ++i) {
            if (m_windows[i].inUse) {
                ++t.activeWindows;
                if (m_windows[i].visible && !m_windows[i].minimized) ++t.visibleWindows;
            }
        }
        for (size_t i = 0; i < DWM_MAX_TIMERS; ++i)    if (m_timers[i].inUse)      ++t.activeTimers;
        for (size_t i = 0; i < DXGK_MAX_ADAPTERS; ++i) if (m_dxgAdapters[i].inUse) ++t.registeredGfxAdapters;
        for (size_t i = 0; i < DXGK_MAX_SURFACES; ++i) if (m_dxgSurfaces[i].inUse) ++t.activeDxgSurfaces;
        t.clipboardSeq      = m_clipSeq;
        t.clipboardOwnerPid = m_clipOpenPid;
        t.screenWidth       = m_screenW;
        t.screenHeight      = m_screenH;
        t.desktopSessionId  = 1u;
        t.focusedHwnd       = m_focusedHwnd;
        t.mouseX            = m_mouseX;
        t.mouseY            = m_mouseY;
        t.totalWindowsCreated       = m_totalWindowsCreated;
        t.totalWindowsDestroyed     = m_totalWindowsDestroyed;
        t.totalAutoReclaimedWindows = m_totalAutoReclaimed;
        t.totalMessagesPosted       = m_totalMessagesPosted;
        t.totalMessagesSent         = m_totalMessagesSent;
        t.totalCompositeFrames      = m_compositeCount;
        t.totalVsyncTicks           = m_totalVsyncTicks;
        t.totalWdkGfxCalls          = m_totalWdkGfxCalls;
        return t;
    }

    // ========================================================================
    // Milestone 58: 6 Authentic Ring-0 WDK Graphics / WDDM (Dxgk*) Exports!
    // (112 -> 118 WDK Exports)
    // ========================================================================

    int32_t wdkRegisterDisplayAdapter(const micant::abi::MicaDxgAdapterDesc* desc, void** outAdapterHandle) noexcept {
        if (!desc || !outAdapterHandle) return static_cast<int32_t>(0xC000000Du);
        *outAdapterHandle = nullptr;
        ScopedLock g(m_lock);
        ++m_totalWdkGfxCalls;
        for (size_t i = 0; i < DXGK_MAX_ADAPTERS; ++i) {
            if (!m_dxgAdapters[i].inUse) {
                uint32_t nextGen = (m_dxgAdapters[i].generation + 1u) & 0xFFFFu;
                if (nextGen == 0u) nextGen = 1u;
                m_dxgAdapters[i] = DxgkAdapterSlot{};
                m_dxgAdapters[i].inUse      = true;
                m_dxgAdapters[i].generation = nextGen;
                m_dxgAdapters[i].vendorId   = desc->vendorId;
                m_dxgAdapters[i].deviceId   = desc->deviceId;
                m_dxgAdapters[i].wddmMajor  = desc->wddmMajor ? desc->wddmMajor : 3u;
                m_dxgAdapters[i].wddmMinor  = desc->wddmMinor;
                m_dxgAdapters[i].vramMb     = desc->vramMb;
                m_dxgAdapters[i].flags      = desc->flags;
                size_t p = 0;
                appendStr(m_dxgAdapters[i].name, p, sizeof(m_dxgAdapters[i].name), desc->adapterName);
                *outAdapterHandle = makeAdapterHandle(static_cast<uint32_t>(i), nextGen);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t wdkUnregisterDisplayAdapter(void* adapterHandle) noexcept {
        uint32_t slot = 0u, gen = 0u;
        if (!decodeAdapterHandle(adapterHandle, slot, gen)) return static_cast<int32_t>(0xC0000008u);
        ScopedLock g(m_lock);
        ++m_totalWdkGfxCalls;
        if (!m_dxgAdapters[slot].inUse || m_dxgAdapters[slot].generation != gen) return static_cast<int32_t>(0xC0000008u);
        for (size_t i = 0; i < DXGK_MAX_SURFACES; ++i) {
            if (m_dxgSurfaces[i].inUse && m_dxgSurfaces[i].adapterSlot == slot) {
                m_dxgSurfaces[i].inUse = false;
            }
        }
        m_dxgAdapters[slot].inUse = false;
        return 0;
    }

    int32_t wdkCreateAllocation(void* adapterHandle, const micant::abi::MicaDxgSurfaceDesc* desc, void** outAllocHandle) noexcept {
        if (!desc || !outAllocHandle || desc->width == 0u || desc->height == 0u) return static_cast<int32_t>(0xC000000Du);
        *outAllocHandle = nullptr;
        uint32_t aSlot = 0u, aGen = 0u;
        if (!decodeAdapterHandle(adapterHandle, aSlot, aGen)) return static_cast<int32_t>(0xC0000008u);
        ScopedLock g(m_lock);
        ++m_totalWdkGfxCalls;
        if (!m_dxgAdapters[aSlot].inUse || m_dxgAdapters[aSlot].generation != aGen) return static_cast<int32_t>(0xC0000008u);
        for (size_t i = 0; i < DXGK_MAX_SURFACES; ++i) {
            if (!m_dxgSurfaces[i].inUse) {
                uint32_t nextGen = (m_dxgSurfaces[i].generation + 1u) & 0xFFFFu;
                if (nextGen == 0u) nextGen = 1u;
                m_dxgSurfaces[i].inUse       = true;
                m_dxgSurfaces[i].generation  = nextGen;
                m_dxgSurfaces[i].adapterSlot = aSlot;
                m_dxgSurfaces[i].width       = desc->width;
                m_dxgSurfaces[i].height      = desc->height;
                m_dxgSurfaces[i].format      = desc->format;
                m_dxgSurfaces[i].byteSize    = desc->byteSize ? desc->byteSize : (static_cast<uint64_t>(desc->width) * desc->height * 4ULL);
                *outAllocHandle = makeSurfaceHandle(static_cast<uint32_t>(i), nextGen);
                return 0;
            }
        }
        return static_cast<int32_t>(0xC000009Au);
    }

    int32_t wdkDestroyAllocation(void* allocHandle) noexcept {
        uint32_t sSlot = 0u, sGen = 0u;
        if (!decodeSurfaceHandle(allocHandle, sSlot, sGen)) return static_cast<int32_t>(0xC0000008u);
        ScopedLock g(m_lock);
        ++m_totalWdkGfxCalls;
        if (!m_dxgSurfaces[sSlot].inUse || m_dxgSurfaces[sSlot].generation != sGen) return static_cast<int32_t>(0xC0000008u);
        m_dxgSurfaces[sSlot].inUse = false;
        return 0;
    }

    int32_t wdkPresentSurface(void* adapterHandle, void* allocHandle, uint32_t syncInterval) noexcept {
        uint32_t aSlot = 0u, aGen = 0u, sSlot = 0u, sGen = 0u;
        if (!decodeAdapterHandle(adapterHandle, aSlot, aGen) || !decodeSurfaceHandle(allocHandle, sSlot, sGen)) {
            return static_cast<int32_t>(0xC0000008u);
        }
        ScopedLock g(m_lock);
        ++m_totalWdkGfxCalls;
        if (!m_dxgAdapters[aSlot].inUse || m_dxgAdapters[aSlot].generation != aGen) return static_cast<int32_t>(0xC0000008u);
        if (!m_dxgSurfaces[sSlot].inUse || m_dxgSurfaces[sSlot].generation != sGen || m_dxgSurfaces[sSlot].adapterSlot != aSlot) {
            return static_cast<int32_t>(0xC0000008u);
        }
        ++m_totalDxgPresents;
        m_totalVsyncTicks += (syncInterval > 0u) ? syncInterval : 1u;
        return 0;
    }

    int32_t wdkQueryDisplayMode(micant::abi::MicaDxgDisplayMode* outMode) noexcept {
        if (!outMode) return static_cast<int32_t>(0xC000000Du);
        ScopedLock g(m_lock);
        ++m_totalWdkGfxCalls;
        outMode->width       = m_screenW ? m_screenW : 1920u;
        outMode->height      = m_screenH ? m_screenH : 1080u;
        outMode->pitchPixels = m_screenPitch ? m_screenPitch : outMode->width;
        outMode->bpp         = 32u;
        outMode->pixelFormat = m_pixelFormat;
        outMode->refreshHz   = 60u;
        outMode->vsyncCount  = m_totalVsyncTicks;
        return 0;
    }
};

} // namespace micant::km::win32k_baremetal
