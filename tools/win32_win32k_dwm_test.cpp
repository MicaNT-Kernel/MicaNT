/**
 * @file win32_win32k_dwm_test.cpp
 * @brief Milestone 58 Live Hardware Verification Suite:
 *        100% Clean-Room Windows NT x64 Win32k / DWM Compositor, Multi-Window Z-Order,
 *        Hardware Input Injection, System Clipboard, & 118-Export WDDM (Dxgk*) WDK!
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll + USER32.dll + GDI32.dll -> NTDLL.dll IAT!
 *
 * Tests (8/8):
 *   [Test 1] Multi-Window Z-Order + PrismX Mica Backdrop + GDI Primitives + Pixel-Exact Occlusion Proof
 *   [Test 2] SendInput Hardware Mouse Click-to-Focus + Hit-Testing + Live Titlebar Drag + Keyboard State
 *   [Test 3] Cross-CR3 Multi-Process Windows + FindWindowW/EnumWindows/PostMessageW/SendMessageW + Isolation
 *   [Test 4] Ring-0 System Clipboard (Open/Empty/Set/Get/Seq) Across Isolated Hardware CR3s
 *   [Test 5] Window Management (SetWindowTextW/MoveWindow/ShowWindow Hide+Show) + Ring-0 SetTimer/KillTimer
 *   [Test 6] Dynamic Ring-0 PE32+ win32k.sys (\Device\Win32k IOCTL 0x00220080) WDDM Audit + Clean Unload
 *   [Test 7] Ring-0 118-Export WDK Dxgk* Audit (\Device\MicaDiag IOCTL 0x00220084)
 *   [Test 8] Process-Exit Auto-Reclaim (/leakwin: 2 Windows + Timer + Clipboard Lock) + Zero-Leak 118-WDK Audit
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/win32k_dwm.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t WS_EX_COMPOSITED  = 0x02000000u;
static constexpr uint32_t WS_OVERLAPPEDWIN  = 0x00CF0000u;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

using WndProcFn = int64_t (*)(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam);
using EnumWndFn = int32_t (*)(void* hWnd, int64_t lParam);

#pragma pack(push, 1)
struct Point { int32_t x; int32_t y; };
struct Rect  { int32_t left; int32_t top; int32_t right; int32_t bottom; };
struct Msg {
    void*    hwnd;
    uint32_t message;
    uint64_t wParam;
    int64_t  lParam;
    uint32_t time;
    Point    pt;
    uint32_t lPrivate;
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

struct Win32Input {
    uint32_t type;
    uint32_t flags;
    int32_t  dx;
    int32_t  dy;
    uint32_t vkOrScan;
    uint32_t ch;
};

// KERNEL32.dll IAT
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;

// GDI32.dll IAT
__declspec(dllimport) uint32_t    SetDCPenColor(void* hdc, uint32_t color) noexcept;
__declspec(dllimport) uint32_t    SetBkColor(void* hdc, uint32_t color) noexcept;
__declspec(dllimport) uint32_t    SetTextColor(void* hdc, uint32_t color) noexcept;
__declspec(dllimport) uint32_t    GetPixel(void* hdc, int x, int y) noexcept;
__declspec(dllimport) bool        GdiFillSolidRect(void* hdc, int x, int y, int w, int h, uint32_t color) noexcept;
__declspec(dllimport) bool        GdiAlphaFillRect(void* hdc, int x, int y, int w, int h, uint32_t bgra) noexcept;
__declspec(dllimport) bool        Rectangle(void* hdc, int l, int t, int r, int b) noexcept;
__declspec(dllimport) bool        Ellipse(void* hdc, int l, int t, int r, int b) noexcept;
__declspec(dllimport) bool        TextOutA(void* hdc, int x, int y, const char* s, int c) noexcept;
__declspec(dllimport) int32_t     GetDeviceCaps(void* hdc, int32_t index) noexcept;

// USER32.dll IAT
__declspec(dllimport) uint16_t    RegisterClassExW(const WndClassExW* wc) noexcept;
__declspec(dllimport) void*       CreateWindowExW(
    uint32_t exStyle, const wchar_t* cls, const wchar_t* title, uint32_t style,
    int x, int y, int w, int h, void* parent, void* menu, void* inst, void* param
) noexcept;
__declspec(dllimport) bool        DestroyWindow(void* hWnd) noexcept;
__declspec(dllimport) bool        ShowWindow(void* hWnd, int cmd) noexcept;
__declspec(dllimport) bool        UpdateWindow(void* hWnd) noexcept;
__declspec(dllimport) void*       BeginPaint(void* hWnd, PaintStruct* ps) noexcept;
__declspec(dllimport) bool        EndPaint(void* hWnd, const PaintStruct* ps) noexcept;
__declspec(dllimport) bool        GetMessageW(Msg* lpMsg, void* hWnd, uint32_t fMin, uint32_t fMax) noexcept;
__declspec(dllimport) bool        PeekMessageW(Msg* lpMsg, void* hWnd, uint32_t fMin, uint32_t fMax, uint32_t rem) noexcept;
__declspec(dllimport) bool        TranslateMessage(const Msg* lpMsg) noexcept;
__declspec(dllimport) int64_t     DispatchMessageW(const Msg* lpMsg) noexcept;
__declspec(dllimport) int64_t     DefWindowProcW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;
__declspec(dllimport) void        PostQuitMessage(int code) noexcept;
__declspec(dllimport) bool        PostMessageW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;
__declspec(dllimport) int64_t     SendMessageW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;
__declspec(dllimport) void*       FindWindowW(const wchar_t* cls, const wchar_t* title) noexcept;
__declspec(dllimport) bool        EnumWindows(EnumWndFn fn, int64_t lParam) noexcept;
__declspec(dllimport) bool        MoveWindow(void* hWnd, int x, int y, int w, int h, bool repaint) noexcept;
__declspec(dllimport) bool        SetForegroundWindow(void* hWnd) noexcept;
__declspec(dllimport) void*       GetForegroundWindow() noexcept;
__declspec(dllimport) bool        GetWindowRect(void* hWnd, Rect* rc) noexcept;
__declspec(dllimport) bool        SetWindowTextW(void* hWnd, const wchar_t* s) noexcept;
__declspec(dllimport) int32_t     GetWindowTextW(void* hWnd, wchar_t* s, int32_t cap) noexcept;
__declspec(dllimport) void*       WindowFromPoint(Point pt) noexcept;
__declspec(dllimport) uint32_t    GetWindowThreadProcessId(void* hWnd, uint32_t* outPid) noexcept;
__declspec(dllimport) bool        IsWindow(void* hWnd) noexcept;
__declspec(dllimport) bool        IsWindowVisible(void* hWnd) noexcept;
__declspec(dllimport) uint64_t    SetTimer(void* hWnd, uint64_t id, uint32_t ms, void* fn) noexcept;
__declspec(dllimport) bool        KillTimer(void* hWnd, uint64_t id) noexcept;
__declspec(dllimport) bool        OpenClipboard(void* hWnd) noexcept;
__declspec(dllimport) bool        CloseClipboard() noexcept;
__declspec(dllimport) bool        EmptyClipboard() noexcept;
__declspec(dllimport) void*       SetClipboardData(uint32_t fmt, void* hMem) noexcept;
__declspec(dllimport) void*       GetClipboardData(uint32_t fmt) noexcept;
__declspec(dllimport) bool        IsClipboardFormatAvailable(uint32_t fmt) noexcept;
__declspec(dllimport) uint32_t    GetClipboardSequenceNumber() noexcept;
__declspec(dllimport) uint32_t    SendInput(uint32_t c, const Win32Input* p, int32_t cb) noexcept;
__declspec(dllimport) bool        GetCursorPos(Point* pt) noexcept;
__declspec(dllimport) bool        SetCursorPos(int x, int y) noexcept;
__declspec(dllimport) int16_t     GetAsyncKeyState(int vk) noexcept;
__declspec(dllimport) int32_t     DwmSetWindowAttributeMica(void* hWnd, uint32_t attr, uint32_t val) noexcept;
__declspec(dllimport) int32_t     DwmGetWindowAttributeMica(void* hWnd, uint32_t attr, uint32_t* outVal) noexcept;
__declspec(dllimport) bool        ReadDwmBackbufferPixelMica(int32_t x, int32_t y, uint32_t* outBgra) noexcept;
__declspec(dllimport) int32_t     QueryWin32kTelemetryMica(micant::abi::MicaWin32kTelemetry* outTel) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

void*    g_stdout = nullptr;
char     g_lineBuf[512]{};
uint32_t g_lineLen = 0u;

void flushLine() noexcept {
    if (g_lineLen == 0u) return;
    if (!g_stdout) g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t w = 0u;
    WriteFile(g_stdout, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        char c = *s++;
        if (g_lineLen >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = c;
        if (c == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[32]{};
    int pos = 0;
    if (v == 0) { buf[pos++] = '0'; }
    else { while (v > 0) { buf[pos++] = static_cast<char>('0' + (v % 10)); v /= 10; } }
    char out[32]{};
    for (int i = 0; i < pos; ++i) out[i] = buf[pos - 1 - i];
    out[pos] = '\0';
    printStr(out);
}

void printHex(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[20]{};
    buf[0] = '0'; buf[1] = 'x';
    int n = 2;
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t d = static_cast<uint8_t>((v >> shift) & 0xFu);
        if (d != 0 || started || shift == 0) {
            started = true;
            buf[n++] = kHex[d];
        }
    }
    buf[n] = '\0';
    printStr(buf);
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !needle[0]) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool strEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == b[i];
}

bool wideEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == b[i];
}

void copyAscii(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

bool pixelMatches(uint32_t got, uint32_t expectedBgra) noexcept {
    if (got == expectedBgra) return true;
    // Also tolerate RGBX byte order if GOP PixelFormat == 0
    uint32_t swapped = 0xFF000000u |
        ((expectedBgra & 0xFFu) << 16) |
        (expectedBgra & 0xFF00u) |
        ((expectedBgra >> 16) & 0xFFu);
    return got == swapped;
}

// Parent test window tracking state
static constexpr uint32_t COL_WIN_A = 0xFF2050E0u; // Cobalt Blue
static constexpr uint32_t COL_WIN_B = 0xFF10C870u; // Emerald Green

void*    g_winA = nullptr;
void*    g_winB = nullptr;
uint32_t g_aKillFocus = 0u;
uint32_t g_bSetFocus  = 0u;
uint32_t g_bLDown     = 0u;
uint32_t g_bLUp       = 0u;
uint32_t g_bKeyDownA  = 0u;
uint32_t g_bKeyUpA    = 0u;
uint32_t g_bCharA     = 0u;
uint32_t g_aTimers    = 0u;
uint32_t g_gdiReadPx  = 0u;

int64_t ParentWndProc(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept {
    if (msg == micant::abi::MICA_WM_PAINT) {
        PaintStruct ps{};
        void* hdc = BeginPaint(hWnd, &ps);
        if (hdc) {
            if (hWnd == g_winA) {
                GdiFillSolidRect(hdc, 0, 0, 360, 240, COL_WIN_A);
                SetBkColor(hdc, 0xFF102850u);
                SetDCPenColor(hdc, 0xFF00E5FFu);
                Rectangle(hdc, 10, 10, 90, 60);
                Ellipse(hdc, 100, 10, 150, 60);
                GdiAlphaFillRect(hdc, 12, 12, 40, 20, 0x80FFFFFFu);
                SetTextColor(hdc, 0xFFFFFFFFu);
                TextOutA(hdc, 14, 70, "WinA Cobalt", 11);
                g_gdiReadPx = GetPixel(hdc, 179, 110);
            } else if (hWnd == g_winB) {
                GdiFillSolidRect(hdc, 0, 0, 360, 240, COL_WIN_B);
                SetTextColor(hdc, 0xFF081410u);
                TextOutA(hdc, 14, 14, "WinB Emerald Mica", 17);
            }
            EndPaint(hWnd, &ps);
        }
        return 0;
    }
    if (hWnd == g_winA) {
        if (msg == micant::abi::MICA_WM_KILLFOCUS) ++g_aKillFocus;
        if (msg == micant::abi::MICA_WM_TIMER && wParam == 58u) ++g_aTimers;
    } else if (hWnd == g_winB) {
        if (msg == micant::abi::MICA_WM_SETFOCUS)    ++g_bSetFocus;
        if (msg == micant::abi::MICA_WM_LBUTTONDOWN) ++g_bLDown;
        if (msg == micant::abi::MICA_WM_LBUTTONUP)   ++g_bLUp;
        if (msg == micant::abi::MICA_WM_KEYDOWN && wParam == 0x41u) ++g_bKeyDownA;
        if (msg == micant::abi::MICA_WM_KEYUP   && wParam == 0x41u) ++g_bKeyUpA;
        if (msg == micant::abi::MICA_WM_CHAR    && wParam == static_cast<uint64_t>('A')) ++g_bCharA;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

// ============================================================================
// Child Mode 1: /guichild — Isolated-CR3 DWM Window Process
// ============================================================================
bool g_childGotPost = false;

int64_t ChildWndProc(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept {
    if (msg == micant::abi::MICA_WM_PAINT) {
        PaintStruct ps{};
        void* hdc = BeginPaint(hWnd, &ps);
        if (hdc) {
            GdiFillSolidRect(hdc, 0, 0, 320, 200, 0xFF7028B8u);
            SetTextColor(hdc, 0xFFFFFFFFu);
            TextOutA(hdc, 16, 16, "M58 Isolated-CR3 Child", 22);
            EndPaint(hWnd, &ps);
        }
        return 0;
    }
    if (msg == micant::abi::MICA_WM_USER + 58u) {
        if (wParam == 0x1234ULL && lParam == 0x5678LL) g_childGotPost = true;
        return 1;
    }
    if (msg == micant::abi::MICA_WM_APP + 1u) {
        return (wParam == 0xCAFEULL && lParam == 0xBABELL) ? 0x58CAFE01LL : -1LL;
    }
    if (msg == micant::abi::MICA_WM_CLOSE) {
        DestroyWindow(hWnd);
        PostQuitMessage(g_childGotPost ? 0x5800 : 0xE399);
        return 0;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}

uint32_t runGuiChild() noexcept {
    WndClassExW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = &ChildWndProc;
    wc.lpszClassName = L"M58ChildCls";
    if (!RegisterClassExW(&wc)) return 0xE301u;

    void* hw = CreateWindowExW(
        WS_EX_COMPOSITED, L"M58ChildCls", L"M58-Child-Window", WS_OVERLAPPEDWIN,
        720, 160, 320, 200, nullptr, nullptr, nullptr, nullptr
    );
    if (!hw) return 0xE302u;
    UpdateWindow(hw);

    Msg m{};
    while (GetMessageW(&m, nullptr, 0u, 0u)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
    return static_cast<uint32_t>(m.wParam);
}

// ============================================================================
// Child Mode 2: /clipchild — Cross-CR3 Ring-0 Clipboard Client
// ============================================================================
uint32_t runClipChild() noexcept {
    if (!IsClipboardFormatAvailable(micant::abi::MICA_CF_TEXT)) return 0xE401u;
    if (!OpenClipboard(nullptr)) return 0xE402u;
    const char* got = static_cast<const char*>(GetClipboardData(micant::abi::MICA_CF_TEXT));
    bool okRead = (got != nullptr && strEq(got, "MICANT-M58-CLIPBOARD-NT-PARITY!"));
    if (!okRead) { CloseClipboard(); return 0xE403u; }
    if (!EmptyClipboard()) { CloseClipboard(); return 0xE404u; }
    static char kReply[] = "CLIP-REPLY-FROM-CHILD-CR3";
    if (!SetClipboardData(micant::abi::MICA_CF_TEXT, kReply)) { CloseClipboard(); return 0xE405u; }
    CloseClipboard();
    return 0x5811u;
}

// ============================================================================
// Child Mode 3: /leakwin — Intentionally Leaks 2 DWM Windows + Timer + Clipboard Lock!
// ============================================================================
uint32_t runLeakWinChild() noexcept {
    WndClassExW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = &DefWindowProcW;
    wc.lpszClassName = L"M58LeakCls";
    (void)RegisterClassExW(&wc);

    void* w1 = CreateWindowExW(WS_EX_COMPOSITED, L"M58LeakCls", L"M58-Leak-1", WS_OVERLAPPEDWIN, 600, 300, 240, 160, nullptr, nullptr, nullptr, nullptr);
    void* w2 = CreateWindowExW(WS_EX_COMPOSITED, L"M58LeakCls", L"M58-Leak-2", WS_OVERLAPPEDWIN, 640, 340, 240, 160, nullptr, nullptr, nullptr, nullptr);
    if (!w1 || !w2) return 0xE501u;
    (void)SetTimer(w1, 99u, 50u, nullptr);
    (void)OpenClipboard(w1);
    // Intentionally exit WITHOUT DestroyWindow, KillTimer, or CloseClipboard!
    return 0x5822u;
}

struct EnumCtx {
    void*    needle;
    uint32_t count;
    bool     found;
};

int32_t EnumCheckCb(void* hWnd, int64_t lParam) noexcept {
    auto* ctx = reinterpret_cast<EnumCtx*>(lParam);
    if (!ctx) return 0;
    ++ctx->count;
    if (hWnd == ctx->needle) ctx->found = true;
    return 1;
}

void drainParentMessages() noexcept {
    Msg m{};
    for (int i = 0; i < 64 && PeekMessageW(&m, nullptr, 0u, 0u, 1u); ++i) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmdLine = GetCommandLineA();
    if (strContains(cmdLine, "/guichild"))  ExitProcess(runGuiChild());
    if (strContains(cmdLine, "/clipchild")) ExitProcess(runClipChild());
    if (strContains(cmdLine, "/leakwin"))   ExitProcess(runLeakWinChild());

    printStr("======================================================================\r\n");
    printStr(" MicaNT Milestone 58: 100% Clean-Room NT x64 Win32k / DWM / WDDM\r\n");
    printStr(" (Multi-Window Z-Order + PrismX Mica + Input + Clipboard + 118 WDK)\r\n");
    printStr("======================================================================\r\n");

    uint32_t passed = 0u;

    WndClassExW wc{};
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = &ParentWndProc;
    wc.lpszClassName = L"M58ParentCls";
    uint16_t atom = RegisterClassExW(&wc);

    // ========================================================================
    // [Test 1] Multi-Window Z-Order + PrismX Mica Backdrop + GDI + Pixel-Exact Occlusion
    // ========================================================================
    {
        g_winA = CreateWindowExW(WS_EX_COMPOSITED, L"M58ParentCls", L"WinA-Cobalt", WS_OVERLAPPEDWIN, 120, 120, 360, 240, nullptr, nullptr, nullptr, nullptr);
        g_winB = CreateWindowExW(WS_EX_COMPOSITED, L"M58ParentCls", L"WinB-Emerald", WS_OVERLAPPEDWIN, 220, 180, 360, 240, nullptr, nullptr, nullptr, nullptr);

        int32_t dwmSet1 = DwmSetWindowAttributeMica(g_winB, micant::abi::MICA_DWMWA_SYSTEMBACKDROP_TYPE, micant::abi::MICA_DWMSBT_MAINWINDOW);
        int32_t dwmSet2 = DwmSetWindowAttributeMica(g_winB, micant::abi::MICA_DWMWA_BORDER_COLOR, 0xFF00FFAAu);
        uint32_t gotBackdrop = 0u, gotBorder = 0u;
        int32_t dwmGet1 = DwmGetWindowAttributeMica(g_winB, micant::abi::MICA_DWMWA_SYSTEMBACKDROP_TYPE, &gotBackdrop);
        int32_t dwmGet2 = DwmGetWindowAttributeMica(g_winB, micant::abi::MICA_DWMWA_BORDER_COLOR, &gotBorder);

        // Park mouse cursor at (10,10) so arrow sprite never covers overlap pixel (300,260)!
        (void)SetCursorPos(10, 10);
        UpdateWindow(g_winA);
        UpdateWindow(g_winB);

        uint32_t pxBTop = 0u, pxATop = 0u;
        bool r1 = ReadDwmBackbufferPixelMica(300, 260, &pxBTop);
        bool elevA = SetForegroundWindow(g_winA);
        bool r2 = ReadDwmBackbufferPixelMica(300, 260, &pxATop);

        int32_t devW = GetDeviceCaps(nullptr, 8);
        int32_t devH = GetDeviceCaps(nullptr, 10);
        int32_t devBpp = GetDeviceCaps(nullptr, 12);

        bool t1 = (atom != 0u && g_winA != nullptr && g_winB != nullptr &&
                   dwmSet1 == 0 && dwmSet2 == 0 && dwmGet1 == 0 && dwmGet2 == 0 &&
                   gotBackdrop == micant::abi::MICA_DWMSBT_MAINWINDOW && gotBorder == 0xFF00FFAAu &&
                   g_gdiReadPx == COL_WIN_A && r1 && pixelMatches(pxBTop, COL_WIN_B) &&
                   elevA && r2 && pixelMatches(pxATop, COL_WIN_A) &&
                   devW == 1920 && devH == 1080 && devBpp == 32);
        if (t1) {
            ++passed;
            printStr("[Test 1] PASS: Z-Order Occlusion (WinB="); printHex(pxBTop);
            printStr(" -> WinA="); printHex(pxATop);
            printStr(") + PrismX Mica Backdrop + GDI("); printDec(static_cast<uint64_t>(devW));
            printStr("x"); printDec(static_cast<uint64_t>(devH)); printStr("x32)\r\n");
        } else {
            printStr("[Test 1] FAIL: pxB="); printHex(pxBTop);
            printStr(" pxA="); printHex(pxATop);
            printStr(" gdiPx="); printHex(g_gdiReadPx);
            printStr(" bd="); printDec(gotBackdrop);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 2] SendInput Mouse Click-to-Focus + Hit-Testing + Titlebar Drag + Keyboard
    // ========================================================================
    {
        drainParentMessages();
        g_aKillFocus = 0u; g_bSetFocus = 0u; g_bLDown = 0u; g_bLUp = 0u;
        g_bKeyDownA = 0u; g_bKeyUpA = 0u; g_bCharA = 0u;

        void* hitOverlap = WindowFromPoint(Point{300, 260});
        void* hitBOnly   = WindowFromPoint(Point{520, 320});

        // Click exposed client area of WinB at (520, 320) -> elevates WinB & sends WM_KILLFOCUS/WM_SETFOCUS/LBUTTON!
        Win32Input clickB[2]{};
        clickB[0] = Win32Input{0u, micant::abi::MICA_MOUSEEVENTF_MOVE | micant::abi::MICA_MOUSEEVENTF_ABSOLUTE | micant::abi::MICA_MOUSEEVENTF_LEFTDOWN, 520, 320, 0u, 0u};
        clickB[1] = Win32Input{0u, micant::abi::MICA_MOUSEEVENTF_LEFTUP, 0, 0, 0u, 0u};
        uint32_t sentClick = SendInput(2u, clickB, sizeof(Win32Input));
        void* fgAfterClick = GetForegroundWindow();
        Point curAfterClick{};
        (void)GetCursorPos(&curAfterClick);

        // Drag WinB titlebar from (300, 192) -> (380, 232) (+80, +40)!
        Win32Input dragB[3]{};
        dragB[0] = Win32Input{0u, micant::abi::MICA_MOUSEEVENTF_MOVE | micant::abi::MICA_MOUSEEVENTF_ABSOLUTE | micant::abi::MICA_MOUSEEVENTF_LEFTDOWN, 300, 192, 0u, 0u};
        dragB[1] = Win32Input{0u, micant::abi::MICA_MOUSEEVENTF_MOVE | micant::abi::MICA_MOUSEEVENTF_ABSOLUTE, 380, 232, 0u, 0u};
        dragB[2] = Win32Input{0u, micant::abi::MICA_MOUSEEVENTF_LEFTUP, 0, 0, 0u, 0u};
        uint32_t sentDrag = SendInput(3u, dragB, sizeof(Win32Input));
        Rect rcB{};
        (void)GetWindowRect(g_winB, &rcB);

        // Keyboard input 'A' down + GetAsyncKeyState + key up!
        Win32Input kDown{1u, 0u, 0, 0, 0x41u, static_cast<uint32_t>('A')};
        Win32Input kUp{1u, micant::abi::MICA_KEYEVENTF_KEYUP, 0, 0, 0x41u, 0u};
        (void)SendInput(1u, &kDown, sizeof(Win32Input));
        int16_t ksDown = GetAsyncKeyState(0x41);
        (void)SendInput(1u, &kUp, sizeof(Win32Input));
        int16_t ksUp = GetAsyncKeyState(0x41);

        drainParentMessages();

        bool t2 = (hitOverlap == g_winA && hitBOnly == g_winB &&
                   sentClick == 2u && fgAfterClick == g_winB &&
                   curAfterClick.x == 520 && curAfterClick.y == 320 &&
                   sentDrag == 3u && rcB.left == 300 && rcB.top == 220 &&
                   (ksDown & static_cast<int16_t>(0x8000)) != 0 && ksUp == 0 &&
                   g_aKillFocus >= 1u && g_bSetFocus >= 1u &&
                   g_bLDown >= 1u && g_bLUp >= 1u &&
                   g_bKeyDownA >= 1u && g_bCharA >= 1u && g_bKeyUpA >= 1u);
        if (t2) {
            ++passed;
            printStr("[Test 2] PASS: SendInput Click-to-Focus + HitTest + Titlebar Drag (220,180 -> ");
            printDec(static_cast<uint64_t>(rcB.left)); printStr(","); printDec(static_cast<uint64_t>(rcB.top));
            printStr(") + Key/AsyncKeyState\r\n");
        } else {
            printStr("[Test 2] FAIL: hit="); printDec((hitOverlap == g_winA && hitBOnly == g_winB) ? 1u : 0u);
            printStr(" fg="); printDec((fgAfterClick == g_winB) ? 1u : 0u);
            printStr(" rc="); printDec(static_cast<uint64_t>(rcB.left)); printStr(","); printDec(static_cast<uint64_t>(rcB.top));
            printStr(" kf/sf/ld/lu="); printDec(g_aKillFocus); printDec(g_bSetFocus); printDec(g_bLDown); printDec(g_bLUp);
            printStr(" kd/ch/ku="); printDec(g_bKeyDownA); printDec(g_bCharA); printDec(g_bKeyUpA);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 3] Cross-CR3 Multi-Process Windows + FindWindowW/EnumWindows/PostMessageW/SendMessageW + Isolation
    // ========================================================================
    {
        ProcessInformation pi{};
        wchar_t childCmd[] = L"\\Windows\\System32\\win32_win32k_dwm_test.exe /guichild";
        bool spawned = (CreateProcessW(
            L"\\Windows\\System32\\win32_win32k_dwm_test.exe", childCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0);

        void* hChild = nullptr;
        for (int tries = 0; spawned && tries < 60; ++tries) {
            hChild = FindWindowW(nullptr, L"M58-Child-Window");
            if (hChild) break;
            Sleep(20u);
        }

        EnumCtx ectx{hChild, 0u, false};
        bool enumOk = hChild && EnumWindows(&EnumCheckCb, reinterpret_cast<int64_t>(&ectx));

        uint32_t childPid = 0u;
        if (hChild) (void)GetWindowThreadProcessId(hChild, &childPid);

        // Cross-process DestroyWindow MUST be denied by Ring-0 ownerPid check!
        bool crossDestroyDenied = hChild && !DestroyWindow(hChild) && IsWindow(hChild);

        bool posted = hChild && PostMessageW(hChild, micant::abi::MICA_WM_USER + 58u, 0x1234ULL, 0x5678LL);
        int64_t sendReply = hChild ? SendMessageW(hChild, micant::abi::MICA_WM_APP + 1u, 0xCAFEULL, 0xBABELL) : 0LL;

        if (hChild) (void)PostMessageW(hChild, micant::abi::MICA_WM_CLOSE, 0ULL, 0LL);

        uint32_t childExit = 0u;
        if (spawned) {
            (void)WaitForSingleObject(pi.hProcess, 15000u);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        bool t3 = (spawned && hChild != nullptr && enumOk && ectx.found && ectx.count >= 3u &&
                   childPid == pi.dwProcessId && crossDestroyDenied &&
                   posted && sendReply == 0x58CAFE01LL && childExit == 0x5800u);
        if (t3) {
            ++passed;
            printStr("[Test 3] PASS: Cross-CR3 Multi-Process Windows (Enum="); printDec(ectx.count);
            printStr(" PID="); printDec(childPid);
            printStr(" SendMsgReply="); printHex(static_cast<uint64_t>(sendReply));
            printStr(" CrossDestroy=DENIED ChildExit="); printHex(childExit);
            printStr(")\r\n");
        } else {
            printStr("[Test 3] FAIL: hChild="); printHex(reinterpret_cast<uint64_t>(hChild));
            printStr(" enum="); printDec(ectx.count);
            printStr(" pid="); printDec(childPid); printStr("/"); printDec(pi.dwProcessId);
            printStr(" den="); printDec(crossDestroyDenied ? 1u : 0u);
            printStr(" rep="); printHex(static_cast<uint64_t>(sendReply));
            printStr(" exit="); printHex(childExit);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 4] Ring-0 System Clipboard Across Isolated Hardware CR3s
    // ========================================================================
    {
        uint32_t seq0 = GetClipboardSequenceNumber();
        bool op1 = OpenClipboard(g_winA);
        bool em1 = op1 && EmptyClipboard();
        static char kClipOut[] = "MICANT-M58-CLIPBOARD-NT-PARITY!";
        bool st1 = em1 && (SetClipboardData(micant::abi::MICA_CF_TEXT, kClipOut) != nullptr);
        (void)CloseClipboard();
        uint32_t seq1 = GetClipboardSequenceNumber();
        bool avail1 = IsClipboardFormatAvailable(micant::abi::MICA_CF_TEXT);

        ProcessInformation pi{};
        wchar_t clipCmd[] = L"\\Windows\\System32\\win32_win32k_dwm_test.exe /clipchild";
        bool spawned = st1 && (CreateProcessW(
            L"\\Windows\\System32\\win32_win32k_dwm_test.exe", clipCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0);
        uint32_t clipExit = 0u;
        if (spawned) {
            (void)WaitForSingleObject(pi.hProcess, 15000u);
            (void)GetExitCodeProcess(pi.hProcess, &clipExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        uint32_t seq2 = GetClipboardSequenceNumber();
        bool op2 = OpenClipboard(g_winA);
        const char* replyStr = op2 ? static_cast<const char*>(GetClipboardData(micant::abi::MICA_CF_TEXT)) : nullptr;
        bool replyOk = (replyStr != nullptr && strEq(replyStr, "CLIP-REPLY-FROM-CHILD-CR3"));
        if (op2) CloseClipboard();

        bool t4 = (st1 && avail1 && seq1 > seq0 && spawned && clipExit == 0x5811u && seq2 > seq1 && replyOk);
        if (t4) {
            ++passed;
            printStr("[Test 4] PASS: Ring-0 Cross-CR3 Clipboard (Seq="); printDec(seq0);
            printStr("->"); printDec(seq1); printStr("->"); printDec(seq2);
            printStr(" ChildExit="); printHex(clipExit); printStr(")\r\n");
        } else {
            printStr("[Test 4] FAIL: st1="); printDec(st1 ? 1u : 0u);
            printStr(" exit="); printHex(clipExit);
            printStr(" repOk="); printDec(replyOk ? 1u : 0u);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 5] Window Management (Text/Move/ShowWindow) & Ring-0 SetTimer/KillTimer
    // ========================================================================
    {
        bool txtSet = SetWindowTextW(g_winA, L"M58-Renamed-WinA");
        wchar_t txtOut[64]{};
        int32_t txtLen = GetWindowTextW(g_winA, txtOut, 64);
        bool txtOk = (txtSet && txtLen == 16 && wideEq(txtOut, L"M58-Renamed-WinA"));

        bool mvOk = MoveWindow(g_winA, 140, 140, 360, 240, true);
        Rect rcA{};
        bool rcOk = mvOk && GetWindowRect(g_winA, &rcA) && rcA.left == 140 && rcA.top == 140;

        bool hidOk = ShowWindow(g_winA, micant::abi::MICA_SW_HIDE) && !IsWindowVisible(g_winA);
        bool shwOk = ShowWindow(g_winA, micant::abi::MICA_SW_SHOWNORMAL) && IsWindowVisible(g_winA);

        g_aTimers = 0u;
        uint64_t tid = SetTimer(g_winA, 58u, 20u, nullptr);
        for (int i = 0; i < 40 && g_aTimers < 2u; ++i) {
            Sleep(15u);
            drainParentMessages();
        }
        bool killed = KillTimer(g_winA, 58u);

        bool t5 = (txtOk && rcOk && hidOk && shwOk && tid == 58ULL && g_aTimers >= 2u && killed);
        if (t5) {
            ++passed;
            printStr("[Test 5] PASS: SetWindowText/MoveWindow/ShowWindow(Hide->Show) + Ring-0 WM_TIMER(ticks=");
            printDec(g_aTimers); printStr(")+KillTimer\r\n");
        } else {
            printStr("[Test 5] FAIL: txt="); printDec(txtOk ? 1u : 0u);
            printStr(" rc="); printDec(rcOk ? 1u : 0u);
            printStr(" h/s="); printDec(hidOk ? 1u : 0u); printDec(shwOk ? 1u : 0u);
            printStr(" tmr="); printDec(g_aTimers); printStr(" kill="); printDec(killed ? 1u : 0u);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 6] Dynamic Ring-0 PE32+ win32k.sys (\Device\Win32k) WDDM Audit + Clean Unload
    // ========================================================================
    {
        int32_t ldOk = LoadDriverMica("\\Windows\\System32\\drivers\\win32k.sys", "win32k.sys");
        micant::abi::MicaWin32kDriverAuditReq inReq{0u, 0u};
        micant::abi::MicaWin32kDriverAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        copyAscii(io.deviceName, sizeof(io.deviceName), "\\Device\\Win32k");
        io.ioControlCode = micant::abi::MICA_IOCTL_WIN32K_AUDIT;
        io.inputPtr      = reinterpret_cast<uint64_t>(&inReq);
        io.inputLength   = sizeof(inReq);
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        bool ioOk = (ldOk != 0 && DeviceIoControlMica(&io) != 0 && io.outBytesReturned == sizeof(rep));
        int32_t unOk = (ldOk != 0) ? UnloadDriverMica("win32k.sys") : 0;

        bool t6 = (ldOk != 0 && ioOk && unOk != 0 &&
                   rep.magic == micant::abi::MICA_WIN32K_58_MAGIC &&
                   rep.adapterRegistered == 1u &&
                   rep.modeWidth == 1920u && rep.modeHeight == 1080u &&
                   rep.modeBpp == 32u && rep.modeRefreshHz == 60u &&
                   rep.allocCreateDestroyOk == 1u && rep.presentOk == 1u &&
                   rep.vsyncAfter > rep.vsyncBefore &&
                   rep.driverSelfBaseVa >= 0xFFFFFA8000000000ULL);
        if (t6) {
            ++passed;
            printStr("[Test 6] PASS: Dynamic Ring-0 win32k.sys (\\Device\\Win32k Base=");
            printHex(rep.driverSelfBaseVa);
            printStr(") WDDM3.2 1920x1080x32 VSync="); printDec(rep.vsyncBefore);
            printStr("->"); printDec(rep.vsyncAfter);
            printStr(" + Clean Unload\r\n");
        } else {
            printStr("[Test 6] FAIL: ld="); printDec(static_cast<uint64_t>(ldOk));
            printStr(" io="); printDec(ioOk ? 1u : 0u);
            printStr(" un="); printDec(static_cast<uint64_t>(unOk));
            printStr(" ad="); printDec(rep.adapterRegistered);
            printStr(" wh="); printDec(rep.modeWidth); printStr("x"); printDec(rep.modeHeight);
            printStr(" al/pr="); printDec(rep.allocCreateDestroyOk); printDec(rep.presentOk);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 7] Ring-0 118-Export WDK Dxgk* Audit (\Device\MicaDiag IOCTL 0x00220084)
    // ========================================================================
    {
        micant::abi::MicaDxgkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        copyAscii(io.deviceName, sizeof(io.deviceName), "\\Device\\MicaDiag");
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_DXGKRNL_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        bool ioOk = (DeviceIoControlMica(&io) != 0 && io.outBytesReturned == sizeof(rep));

        bool t7 = (ioOk &&
                   rep.magic == micant::abi::MICA_WIN32K_58_MAGIC &&
                   rep.wdkExportsVerified == 6u &&
                   rep.adapterRegUnregOk == 1u &&
                   rep.allocCreateDestroyOk == 1u &&
                   rep.presentOk == 1u &&
                   rep.modeQueryOk == 1u &&
                   rep.observedWidth == 1920u &&
                   rep.observedHeight == 1080u &&
                   rep.observedBpp == 32u);
        if (t7) {
            ++passed;
            printStr("[Test 7] PASS: Ring-0 118-Export WDK Dxgk* Audit (6/6 Dxgk* Exports + 1920x1080x32 VSync=");
            printDec(rep.vsyncObserved); printStr(")\r\n");
        } else {
            printStr("[Test 7] FAIL: io="); printDec(ioOk ? 1u : 0u);
            printStr(" ad="); printDec(rep.adapterRegUnregOk);
            printStr(" al="); printDec(rep.allocCreateDestroyOk);
            printStr(" pr="); printDec(rep.presentOk);
            printStr(" md="); printDec(rep.modeQueryOk);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 8] Process-Exit Auto-Reclaim (/leakwin) + Zero-Leak 118-WDK Telemetry Audit
    // ========================================================================
    {
        if (g_winA) { DestroyWindow(g_winA); g_winA = nullptr; }
        if (g_winB) { DestroyWindow(g_winB); g_winB = nullptr; }

        micant::abi::MicaWin32kTelemetry beforeTel{}, afterTel{};
        (void)QueryWin32kTelemetryMica(&beforeTel);

        ProcessInformation pi{};
        wchar_t leakCmd[] = L"\\Windows\\System32\\win32_win32k_dwm_test.exe /leakwin";
        bool spawned = (CreateProcessW(
            L"\\Windows\\System32\\win32_win32k_dwm_test.exe", leakCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0);
        uint32_t leakExit = 0u;
        if (spawned) {
            (void)WaitForSingleObject(pi.hProcess, 15000u);
            (void)GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        int32_t telOk = QueryWin32kTelemetryMica(&afterTel);
        bool t8 = (spawned && leakExit == 0x5822u && telOk != 0 &&
                   afterTel.magic == micant::abi::MICA_WIN32K_58_MAGIC &&
                   afterTel.wdkExportsTotal == 118u &&
                   afterTel.activeWindows == 0u &&
                   afterTel.visibleWindows == 0u &&
                   afterTel.activeTimers == 0u &&
                   afterTel.registeredGfxAdapters == 0u &&
                   afterTel.activeDxgSurfaces == 0u &&
                   afterTel.clipboardOwnerPid == 0u &&
                   afterTel.totalAutoReclaimedWindows >= beforeTel.totalAutoReclaimedWindows + 2ULL &&
                   afterTel.totalWindowsCreated > 0ULL &&
                   afterTel.totalWindowsCreated == afterTel.totalWindowsDestroyed &&
                   afterTel.totalCompositeFrames >= 5ULL &&
                   afterTel.totalWdkGfxCalls >= 12ULL);
        if (t8) {
            ++passed;
            printStr("[Test 8] PASS: Auto-Reclaim(2 windows+timer+clipboard on PID exit) + Zero-Leak Audit (WDK=");
            printDec(afterTel.wdkExportsTotal);
            printStr(" ActiveWin="); printDec(afterTel.activeWindows);
            printStr(" Created/Destroyed="); printDec(afterTel.totalWindowsCreated);
            printStr("/"); printDec(afterTel.totalWindowsDestroyed);
            printStr(" Reclaimed="); printDec(afterTel.totalAutoReclaimedWindows);
            printStr(" Frames="); printDec(afterTel.totalCompositeFrames);
            printStr(" DxgkCalls="); printDec(afterTel.totalWdkGfxCalls);
            printStr(")\r\n");
        } else {
            printStr("[Test 8] FAIL: exit="); printHex(leakExit);
            printStr(" wdk="); printDec(afterTel.wdkExportsTotal);
            printStr(" act="); printDec(afterTel.activeWindows);
            printStr(" tmr="); printDec(afterTel.activeTimers);
            printStr(" clip="); printDec(afterTel.clipboardOwnerPid);
            printStr(" cr/ds="); printDec(afterTel.totalWindowsCreated); printStr("/"); printDec(afterTel.totalWindowsDestroyed);
            printStr(" recl="); printDec(afterTel.totalAutoReclaimedWindows);
            printStr(" gfx="); printDec(afterTel.totalWdkGfxCalls);
            printStr("\r\n");
        }
    }

    if (passed == 8u) {
        printStr("Milestone 58 Win32k + DWM + Clipboard + Input + WDDM Suite: 8/8 ALL PASS!\r\n");
    } else {
        printStr("Milestone 58 Win32k + DWM + Clipboard + Input + WDDM Suite: ");
        printDec(passed);
        printStr("/8 PASSED\r\n");
    }
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
