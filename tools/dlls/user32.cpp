/**
 * @file user32.cpp
 * @brief Sovereign User Windowing Subsystem DLL (user32.dll) for MicaNT System32 (Milestone 58).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct syscall instructions: dynamically chains to ntdll.dll and gdi32.dll
 * via genuine PE32+ Import Address Tables (IAT)!
 *
 * Implements authentic Win32 GUI lifecycle & Desktop Window Manager APIs:
 *   RegisterClassExW, CreateWindowExW, DestroyWindow, ShowWindow, UpdateWindow,
 *   InvalidateRect, BeginPaint, EndPaint, FillRect, GetDC, ReleaseDC,
 *   GetMessageW, PeekMessageW, TranslateMessage, DispatchMessageW, DefWindowProcW,
 *   PostQuitMessage, PostMessageW, SendMessageW, FindWindowW, EnumWindows,
 *   SetWindowPos, MoveWindow, SetForegroundWindow, GetForegroundWindow,
 *   SetWindowTextW, GetWindowTextW, GetWindowRect, WindowFromPoint, IsWindow,
 *   IsWindowVisible, GetWindowThreadProcessId, SetTimer, KillTimer,
 *   OpenClipboard, CloseClipboard, EmptyClipboard, SetClipboardData, GetClipboardData,
 *   IsClipboardFormatAvailable, GetClipboardSequenceNumber,
 *   SendInput, GetCursorPos, SetCursorPos, GetAsyncKeyState, GetSystemMetrics,
 *   DwmSetWindowAttributeMica, DwmGetWindowAttributeMica,
 *   ReadDwmBackbufferPixelMica, QueryWin32kTelemetryMica.
 */

#include <cstdint>
#include <cstddef>
#include <cstdarg>
#include "micant/shared/abi/win32k_dwm.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtYieldExecution() noexcept;
__declspec(dllimport) uint64_t NtDelayExecution(uint32_t alertable, uint64_t delayMs) noexcept;
__declspec(dllimport) uint64_t NtGdiGetVideoInfo(void* videoInfo) noexcept;
__declspec(dllimport) uint64_t NtUserGetMessage(void* msgOut, void* hwnd, uint32_t filterMin, uint32_t filterMax) noexcept;
__declspec(dllimport) uint64_t NtUserCreateWindow(const void* createReq) noexcept;
__declspec(dllimport) uint64_t NtUserDestroyWindow(void* hwnd) noexcept;
__declspec(dllimport) uint64_t NtUserPeekMessage(void* msgOut, void* hwnd, uint32_t removeFlags) noexcept;
__declspec(dllimport) uint64_t NtUserWindowOpMica(micant::abi::MicaWin32kOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtUserInputOpMica(micant::abi::MicaWin32kInputReq* req) noexcept;
__declspec(dllimport) uint64_t NtUserClipboardOpMica(micant::abi::MicaWin32kClipboardReq* req) noexcept;
__declspec(dllimport) uint64_t NtWin32kQueryTelemetryMica(micant::abi::MicaWin32kTelemetry* outTel) noexcept;

__declspec(dllimport) void* GdiCreateSurfaceDC(int x, int y, int width, int height) noexcept;
__declspec(dllimport) bool  DeleteDC(void* hdc) noexcept;
__declspec(dllimport) bool  BitBlt(void* hdcDest, int xDest, int yDest, int w, int h, void* hdcSrc, int xSrc, int ySrc, uint32_t rop) noexcept;
__declspec(dllimport) bool  GdiPresentWindowSurface(void* hdcSrc, void* hwnd, int w, int h) noexcept;
__declspec(dllimport) bool  GdiFillSolidRect(void* hdc, int x, int y, int w, int h, uint32_t color) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

using WndProcFn  = int64_t (*)(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam);
using EnumWndFn  = int32_t (*)(void* hWnd, int64_t lParam);

#pragma pack(push, 1)
struct Point {
    int32_t x;
    int32_t y;
};

struct Rect {
    int32_t left;
    int32_t top;
    int32_t right;
    int32_t bottom;
};

struct Msg {
    void*    hwnd;
    uint32_t message;
    uint64_t wParam;
    int64_t  lParam;
    uint32_t time;
    Point    pt;
    uint32_t lPrivate;
};

struct UserVideoInfo64 {
    uint32_t width;
    uint32_t height;
    uint32_t pitch;
    uint32_t bpp;
    uint32_t pixelFormat;
    uint32_t reserved;
    uint64_t physicalBase;
};
#pragma pack(pop)

struct WndClassExW {
    uint32_t       cbSize;
    uint32_t       style;
    WndProcFn      lpfnWndProc;
    int32_t        cbClsExtra;
    int32_t        cbWndExtra;
    void*          hInstance;
    void*          hIcon;
    void*          hCursor;
    void*          hbrBackground;
    const wchar_t* lpszMenuName;
    const wchar_t* lpszClassName;
    void*          hIconSm;
};

struct PaintStruct {
    void*    hdc;
    int32_t  fErase;
    Rect     rcPaint;
    int32_t  fRestore;
    int32_t  fIncUpdate;
    uint8_t  rgbReserved[32];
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

struct WindowClassEntry {
    bool      inUse;
    wchar_t   name[48];
    WndProcFn wndProc;
};

struct WindowObjectEntry {
    bool      inUse;
    bool      isDwm;
    uint64_t  hwnd;
    int32_t   x;
    int32_t   y;
    int32_t   width;
    int32_t   height;
    WndProcFn wndProc;
    int64_t   userData;
    void*     surfaceDc;
    bool      visible;
    bool      needsPaint;
};

struct Win32Input {
    uint32_t type; // 0 = INPUT_MOUSE, 1 = INPUT_KEYBOARD
    uint32_t flags;
    int32_t  dx;
    int32_t  dy;
    uint32_t vkOrScan;
    uint32_t ch;
};

static constexpr size_t MAX_WND_CLASSES = 16;
static constexpr size_t MAX_WINDOWS     = 16;
static WindowClassEntry  s_classes[MAX_WND_CLASSES];
static WindowObjectEntry s_windows[MAX_WINDOWS];

static bool     s_quitPosted = false;
static int      s_quitExitCode = 0;
static uint64_t s_windowHandleCounter = 0x1000;
static char     s_clipReadBuf[1024];

static bool wideEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

static size_t wideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0) return 0;
    size_t n = 0;
    if (src) {
        while (src[n] && n + 1 < cap) {
            dst[n] = (src[n] < 128) ? static_cast<char>(src[n]) : '?';
            ++n;
        }
    }
    dst[n] = '\0';
    return n;
}

static WindowObjectEntry* lookupWindow(void* hWnd) noexcept {
    uint64_t h = reinterpret_cast<uint64_t>(hWnd);
    for (size_t i = 0; i < MAX_WINDOWS; ++i) {
        if (s_windows[i].inUse && s_windows[i].hwnd == h) return &s_windows[i];
    }
    return nullptr;
}

static WindowObjectEntry* findFirstWindow() noexcept {
    for (size_t i = 0; i < MAX_WINDOWS; ++i) {
        if (s_windows[i].inUse) return &s_windows[i];
    }
    return nullptr;
}

static WindowObjectEntry* findAnyNeedsPaint() noexcept {
    for (size_t i = 0; i < MAX_WINDOWS; ++i) {
        if (s_windows[i].inUse && s_windows[i].needsPaint) return &s_windows[i];
    }
    return nullptr;
}

__declspec(dllexport) int32_t GetSystemMetrics(int32_t nIndex) noexcept {
    alignas(8) UserVideoInfo64 info{1920u, 1080u, 1920u, 32u, 1u, 0u, 0ULL};
    NtGdiGetVideoInfo(&info);
    switch (nIndex) {
        case 0:  return static_cast<int32_t>(info.width ? info.width : 1920u);
        case 1:  return static_cast<int32_t>(info.height ? info.height : 1080u);
        case 4:  return 30; // SM_CYCAPTION
        case 80: return 1;  // SM_CMONITORS
        default: return 0;
    }
}

__declspec(dllexport) uint16_t RegisterClassExW(const WndClassExW* lpWndClass) noexcept {
    if (!lpWndClass || !lpWndClass->lpszClassName || !lpWndClass->lpfnWndProc) return 0;
    for (size_t i = 0; i < MAX_WND_CLASSES; ++i) {
        if (s_classes[i].inUse && wideEq(s_classes[i].name, lpWndClass->lpszClassName)) {
            s_classes[i].wndProc = lpWndClass->lpfnWndProc;
            return static_cast<uint16_t>(0xC000u + i);
        }
    }
    for (size_t i = 0; i < MAX_WND_CLASSES; ++i) {
        if (!s_classes[i].inUse) {
            s_classes[i].inUse = true;
            size_t n = 0;
            while (lpWndClass->lpszClassName[n] && n + 1 < 48) {
                s_classes[i].name[n] = lpWndClass->lpszClassName[n];
                ++n;
            }
            s_classes[i].name[n] = L'\0';
            s_classes[i].wndProc = lpWndClass->lpfnWndProc;
            return static_cast<uint16_t>(0xC000u + i);
        }
    }
    return 0;
}

__declspec(dllexport) void* CreateWindowExW(
    uint32_t dwExStyle,
    const wchar_t* lpClassName,
    const wchar_t* lpWindowName,
    uint32_t dwStyle,
    int X,
    int Y,
    int nWidth,
    int nHeight,
    void* /*hWndParent*/,
    void* /*hMenu*/,
    void* /*hInstance*/,
    void* /*lpParam*/
) noexcept {
    WndProcFn proc = nullptr;
    if (lpClassName) {
        for (size_t i = 0; i < MAX_WND_CLASSES; ++i) {
            if (s_classes[i].inUse && wideEq(s_classes[i].name, lpClassName)) {
                proc = s_classes[i].wndProc;
                break;
            }
        }
    }

    int effW = (nWidth > 0) ? nWidth : 640;
    int effH = (nHeight > 0) ? nHeight : 480;
    bool useDwm = (dwExStyle & 0x02000000u) != 0; // WS_EX_COMPOSITED -> Ring-0 Multi-Window DWM Compositor
    uint64_t newHwnd = 0;
    if (useDwm) {
        NtCreateWindowReq req{};
        req.x = X;
        req.y = Y;
        req.width = effW;
        req.height = effH;
        req.style = dwStyle;
        req.reserved = 0;
        wideToAscii(lpWindowName, req.title, sizeof(req.title));
        newHwnd = NtUserCreateWindow(&req);
    }
    if (newHwnd == 0) {
        useDwm = false;
        newHwnd = ++s_windowHandleCounter;
    }

    for (size_t i = 0; i < MAX_WINDOWS; ++i) {
        if (!s_windows[i].inUse) {
            s_windows[i].inUse = true;
            s_windows[i].isDwm = useDwm;
            s_windows[i].hwnd = newHwnd;
            s_windows[i].x = X;
            s_windows[i].y = Y;
            s_windows[i].width = effW;
            s_windows[i].height = effH;
            s_windows[i].wndProc = proc;
            s_windows[i].userData = 0;
            s_windows[i].surfaceDc = nullptr;
            s_windows[i].visible = useDwm;
            s_windows[i].needsPaint = true;
            if (proc) {
                proc(reinterpret_cast<void*>(newHwnd), 0x0001u /*WM_CREATE*/, 0, 0);
            }
            return reinterpret_cast<void*>(newHwnd);
        }
    }
    return reinterpret_cast<void*>(newHwnd);
}

__declspec(dllexport) bool DestroyWindow(void* hWnd) noexcept {
    if (auto* w = lookupWindow(hWnd)) {
        bool ok = true;
        if (w->isDwm) {
            ok = (NtUserDestroyWindow(hWnd) == 0ULL);
        }
        if (w->surfaceDc) {
            DeleteDC(w->surfaceDc);
            w->surfaceDc = nullptr;
        }
        w->inUse = false;
        w->isDwm = false;
        return ok;
    }
    // Cross-process attempt hits Ring-0 ownerPid isolation!
    return NtUserDestroyWindow(hWnd) == 0ULL;
}

__declspec(dllexport) bool ShowWindow(void* hWnd, int nCmdShow) noexcept {
    auto* w = lookupWindow(hWnd);
    if (w) {
        w->visible = (nCmdShow != 0);
        if (w->visible) w->needsPaint = true;
        if (w->isDwm) {
            micant::abi::MicaWin32kOpReq req{};
            req.op    = micant::abi::MICA_W32K_OP_SHOW_WINDOW;
            req.hwnd  = reinterpret_cast<uint64_t>(hWnd);
            req.flags = static_cast<uint32_t>(nCmdShow);
            return NtUserWindowOpMica(&req) == 0ULL;
        }
        return true;
    }
    micant::abi::MicaWin32kOpReq req{};
    req.op    = micant::abi::MICA_W32K_OP_SHOW_WINDOW;
    req.hwnd  = reinterpret_cast<uint64_t>(hWnd);
    req.flags = static_cast<uint32_t>(nCmdShow);
    return NtUserWindowOpMica(&req) == 0ULL;
}

__declspec(dllexport) bool UpdateWindow(void* hWnd) noexcept {
    if (auto* w = lookupWindow(hWnd)) {
        if (w->needsPaint && w->wndProc) {
            w->needsPaint = false;
            w->wndProc(hWnd, 0x000Fu /*WM_PAINT*/, 0, 0);
        }
    }
    return true;
}

__declspec(dllexport) bool InvalidateRect(void* hWnd, const Rect* /*lpRect*/, bool /*bErase*/) noexcept {
    if (auto* w = lookupWindow(hWnd)) {
        w->needsPaint = true;
        return true;
    }
    return false;
}

__declspec(dllexport) void* GetDC(void* hWnd) noexcept {
    if (auto* w = lookupWindow(hWnd)) {
        if (!w->surfaceDc) {
            w->surfaceDc = GdiCreateSurfaceDC(w->x, w->y, w->width, w->height);
        }
        return w->surfaceDc;
    }
    return reinterpret_cast<void*>(0x2001);
}

__declspec(dllexport) int ReleaseDC(void* /*hWnd*/, void* /*hDC*/) noexcept {
    return 1;
}

__declspec(dllexport) void* BeginPaint(void* hWnd, PaintStruct* lpPaint) noexcept {
    auto* w = lookupWindow(hWnd);
    if (!w) return nullptr;
    void* hdc = GetDC(hWnd);
    if (lpPaint) {
        lpPaint->hdc = hdc;
        lpPaint->fErase = 1;
        lpPaint->rcPaint.left = 0;
        lpPaint->rcPaint.top = 0;
        lpPaint->rcPaint.right = w->width;
        lpPaint->rcPaint.bottom = w->height;
        lpPaint->fRestore = 0;
        lpPaint->fIncUpdate = 0;
    }
    return hdc;
}

__declspec(dllexport) bool EndPaint(void* hWnd, const PaintStruct* lpPaint) noexcept {
    auto* w = lookupWindow(hWnd);
    if (!w || !w->surfaceDc) return false;
    (void)lpPaint;
    if (w->isDwm) {
        return GdiPresentWindowSurface(w->surfaceDc, hWnd, w->width, w->height);
    }
    return BitBlt(nullptr, w->x, w->y, w->width, w->height, w->surfaceDc, 0, 0, 0x00CC0020u /*SRCCOPY*/);
}

__declspec(dllexport) int FillRect(void* hdc, const Rect* lprc, void* hbr) noexcept {
    if (!hdc || !lprc) return 0;
    uint32_t col = static_cast<uint32_t>(reinterpret_cast<uint64_t>(hbr) & 0xFFFFFFFFULL);
    return GdiFillSolidRect(hdc, lprc->left, lprc->top, lprc->right - lprc->left, lprc->bottom - lprc->top, col) ? 1 : 0;
}

__declspec(dllexport) bool GetMessageW(
    Msg* lpMsg,
    void* hWnd,
    uint32_t wMsgFilterMin,
    uint32_t wMsgFilterMax
) noexcept {
    if (!lpMsg) return false;
    if (s_quitPosted) {
        lpMsg->hwnd = hWnd;
        lpMsg->message = 0x0012u;
        lpMsg->wParam = static_cast<uint64_t>(s_quitExitCode);
        lpMsg->lParam = 0;
        lpMsg->lPrivate = 0;
        return false;
    }

    WindowObjectEntry* target = hWnd ? lookupWindow(hWnd) : findFirstWindow();
    WindowObjectEntry* paintW = hWnd ? ((target && target->needsPaint) ? target : nullptr) : findAnyNeedsPaint();
    if (paintW) {
        paintW->needsPaint = false;
        lpMsg->hwnd = reinterpret_cast<void*>(paintW->hwnd);
        lpMsg->message = 0x000Fu;
        lpMsg->wParam = 0;
        lpMsg->lParam = 0;
        lpMsg->lPrivate = 0;
        return true;
    }

    if (target && target->isDwm) {
        while (!s_quitPosted) {
            WindowObjectEntry* pw = hWnd ? ((target->needsPaint) ? target : nullptr) : findAnyNeedsPaint();
            if (pw) {
                pw->needsPaint = false;
                lpMsg->hwnd = reinterpret_cast<void*>(pw->hwnd);
                lpMsg->message = 0x000Fu;
                lpMsg->wParam = 0;
                lpMsg->lParam = 0;
                lpMsg->lPrivate = 0;
                return true;
            }
            if (NtUserPeekMessage(lpMsg, hWnd, 1u) != 0) {
                if (lpMsg->message == 0x0012u) return false;
                if (!lpMsg->hwnd) lpMsg->hwnd = reinterpret_cast<void*>(target->hwnd);
                return true;
            }
            NtYieldExecution();
        }
        return false;
    }

    void* effectiveHwnd = target ? reinterpret_cast<void*>(target->hwnd) : hWnd;
    uint64_t got = NtUserGetMessage(lpMsg, effectiveHwnd, wMsgFilterMin, wMsgFilterMax);
    if (got == 0 || lpMsg->message == 0x0012u) {
        return false;
    }
    if (!lpMsg->hwnd) lpMsg->hwnd = effectiveHwnd;
    return true;
}

__declspec(dllexport) bool PeekMessageW(
    Msg* lpMsg,
    void* hWnd,
    uint32_t /*wMsgFilterMin*/,
    uint32_t /*wMsgFilterMax*/,
    uint32_t wRemoveMsg
) noexcept {
    if (!lpMsg) return false;
    if (s_quitPosted) {
        lpMsg->hwnd = hWnd;
        lpMsg->message = 0x0012u;
        lpMsg->wParam = static_cast<uint64_t>(s_quitExitCode);
        lpMsg->lParam = 0;
        lpMsg->lPrivate = 0;
        return true;
    }
    WindowObjectEntry* target = hWnd ? lookupWindow(hWnd) : findFirstWindow();
    WindowObjectEntry* paintW = hWnd ? ((target && target->needsPaint) ? target : nullptr) : findAnyNeedsPaint();
    if (paintW) {
        if (wRemoveMsg & 1u) paintW->needsPaint = false;
        lpMsg->hwnd = reinterpret_cast<void*>(paintW->hwnd);
        lpMsg->message = 0x000Fu;
        lpMsg->wParam = 0;
        lpMsg->lParam = 0;
        lpMsg->lPrivate = 0;
        return true;
    }
    if (target && target->isDwm) {
        if (NtUserPeekMessage(lpMsg, hWnd, wRemoveMsg) != 0) {
            if (!lpMsg->hwnd) lpMsg->hwnd = reinterpret_cast<void*>(target->hwnd);
            return true;
        }
    }
    return false;
}

__declspec(dllexport) bool TranslateMessage(const Msg* /*lpMsg*/) noexcept {
    return true;
}

__declspec(dllexport) int64_t DispatchMessageW(const Msg* lpMsg) noexcept {
    if (!lpMsg) return 0;
    auto* w = lookupWindow(lpMsg->hwnd);
    if (!w) w = findFirstWindow();
    int64_t res = 0;
    if (w && w->wndProc) {
        res = w->wndProc(reinterpret_cast<void*>(w->hwnd), lpMsg->message, lpMsg->wParam, lpMsg->lParam);
    }
    // Complete synchronous cross-CR3 SendMessageW rendezvous if flagged!
    if ((lpMsg->lPrivate & 0x80000000u) != 0u) {
        micant::abi::MicaWin32kOpReq rep{};
        rep.op        = micant::abi::MICA_W32K_OP_SEND_MSG_REPLY;
        rep.hwnd      = reinterpret_cast<uint64_t>(lpMsg->hwnd);
        rep.syncToken = lpMsg->lPrivate;
        rep.lParam    = res;
        (void)NtUserWindowOpMica(&rep);
    }
    return res;
}

__declspec(dllexport) int64_t DefWindowProcW(
    void* /*hWnd*/,
    uint32_t /*Msg*/,
    uint64_t /*wParam*/,
    int64_t /*lParam*/
) noexcept {
    return 0;
}

__declspec(dllexport) int64_t GetWindowLongPtrW(void* hWnd, int32_t nIndex) noexcept {
    auto* w = lookupWindow(hWnd);
    if (!w) return 0;
    if (nIndex == -4 /*GWLP_WNDPROC*/)  return reinterpret_cast<int64_t>(w->wndProc);
    if (nIndex == -21 /*GWLP_USERDATA*/) return w->userData;
    return 0;
}

__declspec(dllexport) int64_t SetWindowLongPtrW(void* hWnd, int32_t nIndex, int64_t dwNewLong) noexcept {
    auto* w = lookupWindow(hWnd);
    if (!w) return 0;
    if (nIndex == -4 /*GWLP_WNDPROC*/) {
        int64_t prev = reinterpret_cast<int64_t>(w->wndProc);
        w->wndProc = reinterpret_cast<WndProcFn>(dwNewLong);
        return prev;
    }
    if (nIndex == -21 /*GWLP_USERDATA*/) {
        int64_t prev = w->userData;
        w->userData = dwNewLong;
        return prev;
    }
    return 0;
}

__declspec(dllexport) int64_t CallWindowProcW(
    WndProcFn lpPrevWndFunc,
    void* hWnd,
    uint32_t msg,
    uint64_t wParam,
    int64_t lParam
) noexcept {
    if (!lpPrevWndFunc) return 0;
    return lpPrevWndFunc(hWnd, msg, wParam, lParam);
}

__declspec(dllexport) void PostQuitMessage(int nExitCode) noexcept {
    s_quitPosted = true;
    s_quitExitCode = nExitCode;
}

// ============================================================================
// Milestone 58: Full Multi-Window Messaging, Z-Order, Timers, Clipboard, Input & DWM!
// ============================================================================

__declspec(dllexport) bool PostMessageW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op        = micant::abi::MICA_W32K_OP_POST_MSG;
    req.hwnd      = reinterpret_cast<uint64_t>(hWnd);
    req.msgOrAttr = msg;
    req.wParam    = wParam;
    req.lParam    = lParam;
    return NtUserWindowOpMica(&req) == 0ULL;
}

__declspec(dllexport) int64_t SendMessageW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept {
    // Fast local same-process direct dispatch (exact Windows NT semantics)
    if (auto* w = lookupWindow(hWnd)) {
        if (w->wndProc) return w->wndProc(hWnd, msg, wParam, lParam);
        return 0;
    }
    // Cross-CR3 synchronous rendezvous through Ring-0 Win32k!
    micant::abi::MicaWin32kOpReq req{};
    req.op        = micant::abi::MICA_W32K_OP_SEND_MSG_BEGIN;
    req.hwnd      = reinterpret_cast<uint64_t>(hWnd);
    req.msgOrAttr = msg;
    req.wParam    = wParam;
    req.lParam    = lParam;
    if (NtUserWindowOpMica(&req) != 0ULL || req.syncToken == 0ULL) return 0;

    uint64_t tok = req.syncToken;
    for (uint32_t waited = 0; waited < 5000u; waited += 5u) {
        micant::abi::MicaWin32kOpReq poll{};
        poll.op        = micant::abi::MICA_W32K_OP_SEND_MSG_POLL;
        poll.hwnd      = reinterpret_cast<uint64_t>(hWnd);
        poll.syncToken = tok;
        if (NtUserWindowOpMica(&poll) == 0ULL && poll.outDone != 0u) {
            return poll.outResult;
        }
        NtDelayExecution(0u, 5u);
    }
    return 0;
}

__declspec(dllexport) void* FindWindowW(const wchar_t* /*lpClassName*/, const wchar_t* lpWindowName) noexcept {
    if (!lpWindowName) return nullptr;
    char titleA[128]{};
    size_t len = wideToAscii(lpWindowName, titleA, sizeof(titleA));
    micant::abi::MicaWin32kOpReq req{};
    req.op     = micant::abi::MICA_W32K_OP_FIND_WINDOW;
    req.bufVa  = reinterpret_cast<uint64_t>(titleA);
    req.bufLen = static_cast<uint32_t>(len + 1u);
    if (NtUserWindowOpMica(&req) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.outHwnd);
}

__declspec(dllexport) bool EnumWindows(EnumWndFn lpEnumFunc, int64_t lParam) noexcept {
    if (!lpEnumFunc) return false;
    micant::abi::MicaWin32kWindowInfo wins[16]{};
    micant::abi::MicaWin32kOpReq req{};
    req.op     = micant::abi::MICA_W32K_OP_ENUM_WINDOWS;
    req.bufVa  = reinterpret_cast<uint64_t>(wins);
    req.bufLen = sizeof(wins);
    if (NtUserWindowOpMica(&req) != 0ULL) return false;
    for (uint32_t i = 0; i < req.outLen && i < 16u; ++i) {
        if (lpEnumFunc(reinterpret_cast<void*>(wins[i].hwnd), lParam) == 0) break;
    }
    return true;
}

__declspec(dllexport) bool SetWindowPos(void* hWnd, void* /*hInsertAfter*/, int X, int Y, int cx, int cy, uint32_t uFlags) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op    = micant::abi::MICA_W32K_OP_SET_WINDOW_POS;
    req.hwnd  = reinterpret_cast<uint64_t>(hWnd);
    req.x     = X;
    req.y     = Y;
    req.w     = cx;
    req.h     = cy;
    req.flags = uFlags;
    if (NtUserWindowOpMica(&req) != 0ULL) return false;
    if (auto* w = lookupWindow(hWnd)) {
        if ((uFlags & micant::abi::MICA_SWP_NOMOVE) == 0u) { w->x = X; w->y = Y; }
        if ((uFlags & micant::abi::MICA_SWP_NOSIZE) == 0u && cx > 100 && cy > 60) { w->width = cx; w->height = cy; }
    }
    return true;
}

__declspec(dllexport) bool MoveWindow(void* hWnd, int X, int Y, int nWidth, int nHeight, bool /*bRepaint*/) noexcept {
    return SetWindowPos(hWnd, nullptr, X, Y, nWidth, nHeight, micant::abi::MICA_SWP_NOZORDER);
}

__declspec(dllexport) bool SetForegroundWindow(void* hWnd) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op   = micant::abi::MICA_W32K_OP_SET_FOREGROUND;
    req.hwnd = reinterpret_cast<uint64_t>(hWnd);
    return NtUserWindowOpMica(&req) == 0ULL;
}

__declspec(dllexport) void* GetForegroundWindow() noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op = micant::abi::MICA_W32K_OP_GET_FOREGROUND;
    if (NtUserWindowOpMica(&req) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.outHwnd);
}

__declspec(dllexport) bool GetWindowRect(void* hWnd, Rect* lpRect) noexcept {
    if (!lpRect) return false;
    micant::abi::MicaWin32kOpReq req{};
    req.op   = micant::abi::MICA_W32K_OP_GET_WINDOW_RECT;
    req.hwnd = reinterpret_cast<uint64_t>(hWnd);
    if (NtUserWindowOpMica(&req) != 0ULL) return false;
    lpRect->left   = req.x;
    lpRect->top    = req.y;
    lpRect->right  = req.x + req.w;
    lpRect->bottom = req.y + req.h;
    return true;
}

__declspec(dllexport) bool SetWindowTextW(void* hWnd, const wchar_t* lpString) noexcept {
    if (!lpString) return false;
    char titleA[128]{};
    size_t len = wideToAscii(lpString, titleA, sizeof(titleA));
    micant::abi::MicaWin32kOpReq req{};
    req.op     = micant::abi::MICA_W32K_OP_SET_WINDOW_TEXT;
    req.hwnd   = reinterpret_cast<uint64_t>(hWnd);
    req.bufVa  = reinterpret_cast<uint64_t>(titleA);
    req.bufLen = static_cast<uint32_t>(len + 1u);
    return NtUserWindowOpMica(&req) == 0ULL;
}

__declspec(dllexport) int32_t GetWindowTextW(void* hWnd, wchar_t* lpString, int32_t nMaxCount) noexcept {
    if (!lpString || nMaxCount <= 0) return 0;
    char titleA[128]{};
    micant::abi::MicaWin32kOpReq req{};
    req.op     = micant::abi::MICA_W32K_OP_GET_WINDOW_TEXT;
    req.hwnd   = reinterpret_cast<uint64_t>(hWnd);
    req.bufVa  = reinterpret_cast<uint64_t>(titleA);
    req.bufLen = sizeof(titleA);
    if (NtUserWindowOpMica(&req) != 0ULL) return 0;
    int32_t n = 0;
    while (titleA[n] && n + 1 < nMaxCount) {
        lpString[n] = static_cast<wchar_t>(static_cast<uint8_t>(titleA[n]));
        ++n;
    }
    lpString[n] = L'\0';
    return n;
}

__declspec(dllexport) void* WindowFromPoint(Point pt) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op = micant::abi::MICA_W32K_OP_WINDOW_FROM_POINT;
    req.x  = pt.x;
    req.y  = pt.y;
    if (NtUserWindowOpMica(&req) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.outHwnd);
}

__declspec(dllexport) uint32_t GetWindowThreadProcessId(void* hWnd, uint32_t* lpdwProcessId) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op   = micant::abi::MICA_W32K_OP_GET_WINDOW_PID;
    req.hwnd = reinterpret_cast<uint64_t>(hWnd);
    if (NtUserWindowOpMica(&req) != 0ULL) return 0u;
    if (lpdwProcessId) *lpdwProcessId = req.outValue;
    return req.outValue;
}

__declspec(dllexport) bool IsWindow(void* hWnd) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op   = micant::abi::MICA_W32K_OP_IS_WINDOW;
    req.hwnd = reinterpret_cast<uint64_t>(hWnd);
    return NtUserWindowOpMica(&req) == 0ULL && (req.outValue & 1u) != 0u;
}

__declspec(dllexport) bool IsWindowVisible(void* hWnd) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op   = micant::abi::MICA_W32K_OP_IS_WINDOW;
    req.hwnd = reinterpret_cast<uint64_t>(hWnd);
    return NtUserWindowOpMica(&req) == 0ULL && (req.outValue & 2u) != 0u;
}

__declspec(dllexport) uint64_t SetTimer(void* hWnd, uint64_t nIDEvent, uint32_t uElapse, void* /*lpTimerFunc*/) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op        = micant::abi::MICA_W32K_OP_SET_TIMER;
    req.hwnd      = reinterpret_cast<uint64_t>(hWnd);
    req.msgOrAttr = static_cast<uint32_t>(nIDEvent);
    req.flags     = uElapse;
    if (NtUserWindowOpMica(&req) != 0ULL) return 0ULL;
    return req.outValue;
}

__declspec(dllexport) bool KillTimer(void* hWnd, uint64_t uIDEvent) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op        = micant::abi::MICA_W32K_OP_KILL_TIMER;
    req.hwnd      = reinterpret_cast<uint64_t>(hWnd);
    req.msgOrAttr = static_cast<uint32_t>(uIDEvent);
    return NtUserWindowOpMica(&req) == 0ULL && req.outValue != 0u;
}

__declspec(dllexport) bool OpenClipboard(void* hWndNewOwner) noexcept {
    micant::abi::MicaWin32kClipboardReq req{};
    req.op   = micant::abi::MICA_CLIP_OP_OPEN;
    req.hwnd = reinterpret_cast<uint64_t>(hWndNewOwner);
    return NtUserClipboardOpMica(&req) == 0ULL && req.outBool != 0u;
}

__declspec(dllexport) bool CloseClipboard() noexcept {
    micant::abi::MicaWin32kClipboardReq req{};
    req.op = micant::abi::MICA_CLIP_OP_CLOSE;
    return NtUserClipboardOpMica(&req) == 0ULL && req.outBool != 0u;
}

__declspec(dllexport) bool EmptyClipboard() noexcept {
    micant::abi::MicaWin32kClipboardReq req{};
    req.op = micant::abi::MICA_CLIP_OP_EMPTY;
    return NtUserClipboardOpMica(&req) == 0ULL && req.outBool != 0u;
}

__declspec(dllexport) void* SetClipboardData(uint32_t uFormat, void* hMem) noexcept {
    if (!hMem) return nullptr;
    const char* txt = static_cast<const char*>(hMem);
    uint32_t len = 0u;
    while (txt[len] && len < 1020u) ++len;
    micant::abi::MicaWin32kClipboardReq req{};
    req.op     = micant::abi::MICA_CLIP_OP_SET_DATA;
    req.format = uFormat;
    req.bufVa  = reinterpret_cast<uint64_t>(txt);
    req.bufLen = len;
    if (NtUserClipboardOpMica(&req) != 0ULL || req.outBool == 0u) return nullptr;
    return hMem;
}

__declspec(dllexport) void* GetClipboardData(uint32_t uFormat) noexcept {
    micant::abi::MicaWin32kClipboardReq req{};
    req.op     = micant::abi::MICA_CLIP_OP_GET_DATA;
    req.format = uFormat;
    req.bufVa  = reinterpret_cast<uint64_t>(s_clipReadBuf);
    req.bufLen = sizeof(s_clipReadBuf);
    if (NtUserClipboardOpMica(&req) != 0ULL || req.outBool == 0u) return nullptr;
    return s_clipReadBuf;
}

__declspec(dllexport) bool IsClipboardFormatAvailable(uint32_t format) noexcept {
    micant::abi::MicaWin32kClipboardReq req{};
    req.op     = micant::abi::MICA_CLIP_OP_IS_FMT_AVAIL;
    req.format = format;
    return NtUserClipboardOpMica(&req) == 0ULL && req.outBool != 0u;
}

__declspec(dllexport) uint32_t GetClipboardSequenceNumber() noexcept {
    micant::abi::MicaWin32kClipboardReq req{};
    req.op = micant::abi::MICA_CLIP_OP_GET_SEQ;
    if (NtUserClipboardOpMica(&req) != 0ULL) return 0u;
    return req.outSeq;
}

__declspec(dllexport) uint32_t SendInput(uint32_t cInputs, const Win32Input* pInputs, int32_t cbSize) noexcept {
    if (!pInputs || cInputs == 0u || cbSize < static_cast<int32_t>(sizeof(Win32Input))) return 0u;
    uint32_t sent = 0u;
    for (uint32_t i = 0; i < cInputs; ++i) {
        micant::abi::MicaWin32kInputReq req{};
        req.op       = (pInputs[i].type == 0u) ? micant::abi::MICA_INPUT_OP_MOUSE : micant::abi::MICA_INPUT_OP_KEY;
        req.flags    = pInputs[i].flags;
        req.dx       = pInputs[i].dx;
        req.dy       = pInputs[i].dy;
        req.vkOrScan = pInputs[i].vkOrScan;
        req.ch       = pInputs[i].ch;
        if (NtUserInputOpMica(&req) == 0ULL) ++sent;
    }
    return sent;
}

__declspec(dllexport) bool GetCursorPos(Point* lpPoint) noexcept {
    if (!lpPoint) return false;
    micant::abi::MicaWin32kInputReq req{};
    req.op = micant::abi::MICA_INPUT_OP_GET_CURSOR_POS;
    if (NtUserInputOpMica(&req) != 0ULL) return false;
    lpPoint->x = req.outX;
    lpPoint->y = req.outY;
    return true;
}

__declspec(dllexport) bool SetCursorPos(int X, int Y) noexcept {
    micant::abi::MicaWin32kInputReq req{};
    req.op = micant::abi::MICA_INPUT_OP_SET_CURSOR_POS;
    req.dx = X;
    req.dy = Y;
    return NtUserInputOpMica(&req) == 0ULL;
}

__declspec(dllexport) int16_t GetAsyncKeyState(int vKey) noexcept {
    micant::abi::MicaWin32kInputReq req{};
    req.op       = micant::abi::MICA_INPUT_OP_GET_ASYNC_KEY;
    req.vkOrScan = static_cast<uint32_t>(vKey & 0xFF);
    if (NtUserInputOpMica(&req) != 0ULL) return 0;
    return static_cast<int16_t>(req.outKeyState);
}

__declspec(dllexport) int32_t DwmSetWindowAttributeMica(void* hWnd, uint32_t dwAttribute, uint32_t value) noexcept {
    micant::abi::MicaWin32kOpReq req{};
    req.op        = micant::abi::MICA_W32K_OP_DWM_SET_ATTR;
    req.hwnd      = reinterpret_cast<uint64_t>(hWnd);
    req.msgOrAttr = dwAttribute;
    req.flags     = value;
    return (NtUserWindowOpMica(&req) == 0ULL) ? 0 : -1;
}

__declspec(dllexport) int32_t DwmGetWindowAttributeMica(void* hWnd, uint32_t dwAttribute, uint32_t* outValue) noexcept {
    if (!outValue) return -1;
    micant::abi::MicaWin32kOpReq req{};
    req.op        = micant::abi::MICA_W32K_OP_DWM_GET_ATTR;
    req.hwnd      = reinterpret_cast<uint64_t>(hWnd);
    req.msgOrAttr = dwAttribute;
    if (NtUserWindowOpMica(&req) != 0ULL) return -1;
    *outValue = req.outValue;
    return 0;
}

__declspec(dllexport) bool ReadDwmBackbufferPixelMica(int32_t x, int32_t y, uint32_t* outBgra) noexcept {
    if (!outBgra) return false;
    micant::abi::MicaWin32kOpReq req{};
    req.op = micant::abi::MICA_W32K_OP_READ_BACKBUF_PIXEL;
    req.x  = x;
    req.y  = y;
    if (NtUserWindowOpMica(&req) != 0ULL) return false;
    *outBgra = req.outValue;
    return true;
}

__declspec(dllexport) int32_t QueryWin32kTelemetryMica(micant::abi::MicaWin32kTelemetry* outTel) noexcept {
    if (!outTel) return 0;
    return (NtWin32kQueryTelemetryMica(outTel) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int MessageBoxW(void*, const wchar_t*, const wchar_t*, uint32_t) noexcept { return 1; }
__declspec(dllexport) int MessageBoxA(void*, const char*, const char*, uint32_t) noexcept { return 1; }

// ============================================================================
// Milestone 146: Retail Win32 User Character Case & Multi-Byte Navigation APIs
// ============================================================================

static inline wchar_t UserToUpperCharW(wchar_t ch) noexcept {
    if (ch >= L'a' && ch <= L'z') return static_cast<wchar_t>(ch - (L'a' - L'A'));
    if ((ch >= 0x00E0u && ch <= 0x00F6u) || (ch >= 0x00F8u && ch <= 0x00FEu)) {
        return static_cast<wchar_t>(ch - 32u);
    }
    return ch;
}

__declspec(dllexport) wchar_t* CharUpperW(wchar_t* lpsz) noexcept {
    uintptr_t raw = reinterpret_cast<uintptr_t>(lpsz);
    // Win32 IS_INTRESOURCE convention: high bits zero -> single UTF-16 character value!
    if ((raw >> 16) == 0u) {
        wchar_t up = UserToUpperCharW(static_cast<wchar_t>(raw & 0xFFFFu));
        return reinterpret_cast<wchar_t*>(static_cast<uintptr_t>(static_cast<uint16_t>(up)));
    }
    for (wchar_t* p = lpsz; *p != L'\0'; ++p) {
        *p = UserToUpperCharW(*p);
    }
    return lpsz;
}

__declspec(dllexport) char* CharPrevExA(
    uint16_t CodePage,
    const char* lpStart,
    const char* lpCurrentChar,
    uint32_t /*dwFlags*/
) noexcept {
    if (!lpStart || !lpCurrentChar) return const_cast<char*>(lpCurrentChar);
    if (lpCurrentChar <= lpStart) return const_cast<char*>(lpStart);
    const char* p = lpCurrentChar - 1;
    if (CodePage == 65001u) {
        // Step back over UTF-8 continuation bytes (10xxxxxx)
        while (p > lpStart && (static_cast<uint8_t>(*p) & 0xC0u) == 0x80u) {
            --p;
        }
    }
    return const_cast<char*>(p);
}

__declspec(dllexport) int32_t LoadStringW(
    void* /*hInstance*/,
    uint32_t /*uID*/,
    wchar_t* lpBuffer,
    int32_t cchBufferMax
) noexcept {
    if (lpBuffer && cchBufferMax > 0) {
        lpBuffer[0] = L'\0';
    }
    return 0;
}

// ============================================================================
// Milestone 150: Authentic Win32 wsprintfA (Clean-Room, 0 Direct Syscalls!)
// ============================================================================

__declspec(dllexport) int wsprintfA(char* lpOut, const char* lpFmt, ...) noexcept {
    if (!lpOut || !lpFmt) return 0;
    constexpr size_t kMaxOut = 1024u;
    size_t outPos = 0u;
    auto emit = [&](char ch) noexcept {
        if (outPos + 1u < kMaxOut) lpOut[outPos++] = ch;
    };

    va_list ap;
    va_start(ap, lpFmt);
    const char* f = lpFmt;
    while (*f && outPos + 1u < kMaxOut) {
        if (*f != '%') { emit(*f++); continue; }
        ++f;
        if (*f == '%') { emit('%'); ++f; continue; }

        bool leftAlign = false, zeroPad = false, plusSign = false;
        while (*f == '-' || *f == '0' || *f == '+' || *f == ' ') {
            if (*f == '-') leftAlign = true;
            else if (*f == '0') zeroPad = true;
            else if (*f == '+') plusSign = true;
            ++f;
        }
        size_t width = 0u;
        while (*f >= '0' && *f <= '9') { width = width * 10u + static_cast<size_t>(*f - '0'); ++f; }
        bool hasPrec = false;
        size_t prec = 0u;
        if (*f == '.') {
            hasPrec = true; ++f;
            while (*f >= '0' && *f <= '9') { prec = prec * 10u + static_cast<size_t>(*f - '0'); ++f; }
        }
        int lenMod = 0;
        if (f[0] == 'l' && f[1] == 'l') { lenMod = 2; f += 2; }
        else if (f[0] == 'I' && f[1] == '6' && f[2] == '4') { lenMod = 2; f += 3; }
        else if (f[0] == 'l') { lenMod = 1; ++f; }
        else if (f[0] == 'h') { lenMod = -1; ++f; }

        char spec = *f++;
        if (spec == '\0') break;

        if (spec == 'c' || spec == 'C') {
            char ch = static_cast<char>(va_arg(ap, int));
            if (!leftAlign) { for (size_t i = 1u; i < width; ++i) emit(' '); }
            emit(ch);
            if (leftAlign) { for (size_t i = 1u; i < width; ++i) emit(' '); }
        } else if (spec == 's' || spec == 'S') {
            if ((spec == 'S' && lenMod != -1) || (spec == 's' && lenMod == 1)) {
                const wchar_t* ws = va_arg(ap, const wchar_t*);
                if (!ws) ws = L"(null)";
                size_t n = 0u;
                while (ws[n] && (!hasPrec || n < prec)) ++n;
                if (!leftAlign) { for (size_t i = n; i < width; ++i) emit(' '); }
                for (size_t i = 0u; i < n; ++i) emit(static_cast<char>(ws[i] & 0x7Fu));
                if (leftAlign) { for (size_t i = n; i < width; ++i) emit(' '); }
            } else {
                const char* s = va_arg(ap, const char*);
                if (!s) s = "(null)";
                size_t n = 0u;
                while (s[n] && (!hasPrec || n < prec)) ++n;
                if (!leftAlign) { for (size_t i = n; i < width; ++i) emit(' '); }
                for (size_t i = 0u; i < n; ++i) emit(s[i]);
                if (leftAlign) { for (size_t i = n; i < width; ++i) emit(' '); }
            }
        } else if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'x' || spec == 'X' || spec == 'p') {
            bool isSigned = (spec == 'd' || spec == 'i');
            uint64_t uval = 0ULL;
            bool neg = false;
            if (spec == 'p') {
                uval = reinterpret_cast<uintptr_t>(va_arg(ap, void*));
            } else if (isSigned) {
                int64_t sv = (lenMod == 2) ? va_arg(ap, int64_t) : static_cast<int64_t>(va_arg(ap, int));
                if (sv < 0) { neg = true; uval = static_cast<uint64_t>(-(sv + 1)) + 1ULL; }
                else uval = static_cast<uint64_t>(sv);
            } else {
                uval = (lenMod == 2) ? va_arg(ap, uint64_t) : static_cast<uint64_t>(va_arg(ap, unsigned int));
            }
            const char* digits = (spec == 'X') ? "0123456789ABCDEF" : "0123456789abcdef";
            uint64_t base = (spec == 'x' || spec == 'X' || spec == 'p') ? 16ULL : 10ULL;
            char tmp[32]{};
            size_t len = 0u;
            if (uval == 0ULL) tmp[len++] = '0';
            else {
                while (uval > 0ULL && len < 31u) { tmp[len++] = digits[uval % base]; uval /= base; }
            }
            char signCh = neg ? '-' : (plusSign && isSigned ? '+' : '\0');
            size_t total = len + (signCh ? 1u : 0u);
            char padCh = (zeroPad && !leftAlign) ? '0' : ' ';
            if (signCh && padCh == '0') emit(signCh);
            if (!leftAlign) { for (size_t i = total; i < width; ++i) emit(padCh); }
            if (signCh && padCh != '0') emit(signCh);
            while (len > 0u) emit(tmp[--len]);
            if (leftAlign) { for (size_t i = total; i < width; ++i) emit(' '); }
        }
    }
    va_end(ap);
    lpOut[outPos] = '\0';
    return static_cast<int>(outPos);
}

} // extern "C"
