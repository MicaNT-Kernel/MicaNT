/**
 * @file prism3d_app.cpp
 * @brief Sovereign Dynamic Ring-3 PrismX 3D + Mica Frosted Glass Showcase
 *        (C:\Windows\System32\prism3d.exe).
 *
 * ZERO direct `syscall` instructions! Imports ONLY KERNEL32.dll + GDI32.dll
 * (DeviceIoControlMica, QuerySystemModulesMica, GdiCreateSurfaceDC, GdiBlitBgra32,
 *  TextOutA, BitBlt -> NTDLL.dll -> Ring 0).
 *
 * Demonstrates:
 *  1. Cross-ring bit-exact 3D rasterizer parity: calls Ring-0 `\Device\PrismX`
 *     (`prismx.sys` @ high-half PML4[501] with CR4.SMEP + CR4.SMAP locked) and
 *     compares its 64x64 Phong-shaded Z-buffered framebuffer CRC32 against the
 *     identical Ring-3 `prismx::rt` render.
 *  2. Presents a live 580x420 perspective-correct 3D Blinn-Phong Cube + orbiting
 *     Octahedron + real `prismx::rt::applyMicaBackdropBlur` frosted Mica glass
 *     HUD panel directly onto the 1920x1080 UEFI GOP display via GDI32.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/prismx_rt.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) d[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

// kernel32.dll
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) void*       VirtualAlloc(void* lpAddress, size_t dwSize, uint32_t flAllocationType, uint32_t flProtect) noexcept;
__declspec(dllimport) int32_t     VirtualFree(void* lpAddress, size_t dwSize, uint32_t dwFreeType) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t     QuerySystemModulesMica(void* outBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;

// gdi32.dll
__declspec(dllimport) void*    GdiCreateSurfaceDC(int x, int y, int width, int height) noexcept;
__declspec(dllimport) bool     GdiBlitBgra32(void* hdc, int dstX, int dstY, int w, int h, const uint32_t* src, int pitch) noexcept;
__declspec(dllimport) uint32_t SetTextColor(void* hdc, uint32_t color) noexcept;
__declspec(dllimport) bool     TextOutA(void* hdc, int x, int y, const char* lpString, int c) noexcept;
__declspec(dllimport) bool     BitBlt(void* dst, int xD, int yD, int w, int h, void* src, int xS, int yS, uint32_t rop) noexcept;
__declspec(dllimport) bool     DeleteDC(void* hdc) noexcept;

// user32.dll (for interactive DWM window mode: `prism3d.exe --window`)
using WndProcFn = int64_t (*)(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam);

#pragma pack(push, 1)
struct Point { int32_t x; int32_t y; };
struct Rect  { int32_t left; int32_t top; int32_t right; int32_t bottom; };
struct Msg {
    void* hwnd; uint32_t message; uint64_t wParam; int64_t lParam; uint32_t time; Point pt; uint32_t lPrivate;
};
#pragma pack(pop)

struct WndClassExW {
    uint32_t cbSize; uint32_t style; WndProcFn lpfnWndProc; int32_t cbClsExtra; int32_t cbWndExtra;
    void* hInstance; void* hIcon; void* hCursor; void* hbrBackground;
    const wchar_t* lpszMenuName; const wchar_t* lpszClassName; void* hIconSm;
};

struct PaintStruct {
    void* hdc; int32_t fErase; Rect rcPaint; int32_t fRestore; int32_t fIncUpdate; uint8_t rgbReserved[32];
};

__declspec(dllimport) uint16_t RegisterClassExW(const WndClassExW* lpWndClass) noexcept;
__declspec(dllimport) void*    CreateWindowExW(uint32_t dwExStyle, const wchar_t* lpClass, const wchar_t* lpTitle,
                                               uint32_t dwStyle, int X, int Y, int nW, int nH,
                                               void*, void*, void*, void*) noexcept;
__declspec(dllimport) bool     ShowWindow(void* hWnd, int nCmdShow) noexcept;
__declspec(dllimport) bool     UpdateWindow(void* hWnd) noexcept;
__declspec(dllimport) bool     InvalidateRect(void* hWnd, const Rect* lpRect, bool bErase) noexcept;
__declspec(dllimport) bool     DestroyWindow(void* hWnd) noexcept;
__declspec(dllimport) void*    BeginPaint(void* hWnd, PaintStruct* lpPaint) noexcept;
__declspec(dllimport) bool     EndPaint(void* hWnd, const PaintStruct* lpPaint) noexcept;
__declspec(dllimport) bool     PeekMessageW(Msg* lpMsg, void* hWnd, uint32_t min, uint32_t max, uint32_t rm) noexcept;
__declspec(dllimport) bool     TranslateMessage(const Msg* lpMsg) noexcept;
__declspec(dllimport) int64_t  DispatchMessageW(const Msg* lpMsg) noexcept;
__declspec(dllimport) int64_t  DefWindowProcW(void* hWnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept;
__declspec(dllimport) void     PostQuitMessage(int nExitCode) noexcept;

} // extern "C"

namespace {

constexpr uint32_t BENCH_W = 64u;
constexpr uint32_t BENCH_H = 64u;
constexpr uint32_t HERO_W  = 580u;
constexpr uint32_t HERO_H  = 420u;

alignas(16) uint32_t s_benchColor[BENCH_W * BENCH_H];
alignas(16) float    s_benchDepth[BENCH_W * BENCH_H];
alignas(16) uint32_t s_blurScratch[HERO_W];
uint32_t*            g_heroColor = nullptr;
float*               g_heroDepth = nullptr;

void*  g_hOut = nullptr;
char   g_line[256]{};
size_t g_pos = 0;

void flushLine() noexcept {
    if (g_pos == 0) return;
    uint32_t w = 0;
    WriteFile(g_hOut, g_line, static_cast<uint32_t>(g_pos), &w, nullptr);
    g_pos = 0;
}

void emit(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        if (g_pos + 1 >= sizeof(g_line)) flushLine();
        g_line[g_pos++] = *s;
        if (*s == '\n') flushLine();
        ++s;
    }
}

void emitDec(uint64_t val) noexcept {
    char buf[24]{};
    int p = 0;
    if (val == 0) { buf[p++] = '0'; }
    else {
        char rev[24]{};
        int r = 0;
        while (val > 0 && r < 22) { rev[r++] = static_cast<char>('0' + (val % 10)); val /= 10; }
        while (r > 0) buf[p++] = rev[--r];
    }
    buf[p] = '\0';
    emit(buf);
}

void emitHex32(uint32_t v) noexcept {
    static const char* hex = "0123456789ABCDEF";
    char buf[11];
    buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0';
    emit(buf);
}

void appendStr(char* dst, size_t& pos, size_t cap, const char* s) noexcept {
    while (s && *s && pos + 1 < cap) dst[pos++] = *s++;
    dst[pos] = '\0';
}

void appendDec(char* dst, size_t& pos, size_t cap, uint64_t val) noexcept {
    char rev[24]{};
    int r = 0;
    if (val == 0) rev[r++] = '0';
    else { while (val > 0 && r < 22) { rev[r++] = static_cast<char>('0' + (val % 10)); val /= 10; } }
    while (r > 0 && pos + 1 < cap) dst[pos++] = rev[--r];
    dst[pos] = '\0';
}

void appendHex32(char* dst, size_t& pos, size_t cap, uint32_t v) noexcept {
    static const char* hex = "0123456789ABCDEF";
    appendStr(dst, pos, cap, "0x");
    for (int i = 0; i < 8 && pos + 1 < cap; ++i) dst[pos++] = hex[(v >> (28 - i * 4)) & 0xFu];
    dst[pos] = '\0';
}

uint32_t popcount32(uint32_t m) noexcept {
    uint32_t c = 0;
    while (m) { c += (m & 1u); m >>= 1; }
    return c;
}

uint32_t computeCrc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
    }
    return ~crc;
}

static const prismx::rt::Vertex3D kCubeVerts[24] = {
    {{-1,-1,-1},{0,0,-1},{0,1},{0.05f,0.88f,1.00f}},
    {{-1, 1,-1},{0,0,-1},{0,0},{0.05f,0.88f,1.00f}},
    {{ 1, 1,-1},{0,0,-1},{1,0},{0.05f,0.88f,1.00f}},
    {{ 1,-1,-1},{0,0,-1},{1,1},{0.05f,0.88f,1.00f}},
    {{ 1,-1, 1},{0,0, 1},{0,1},{0.90f,0.25f,0.85f}},
    {{ 1, 1, 1},{0,0, 1},{0,0},{0.90f,0.25f,0.85f}},
    {{-1, 1, 1},{0,0, 1},{1,0},{0.90f,0.25f,0.85f}},
    {{-1,-1, 1},{0,0, 1},{1,1},{0.90f,0.25f,0.85f}},
    {{-1, 1,-1},{0, 1,0},{0,1},{1.00f,0.82f,0.22f}},
    {{-1, 1, 1},{0, 1,0},{0,0},{1.00f,0.82f,0.22f}},
    {{ 1, 1, 1},{0, 1,0},{1,0},{1.00f,0.82f,0.22f}},
    {{ 1, 1,-1},{0, 1,0},{1,1},{1.00f,0.82f,0.22f}},
    {{-1,-1, 1},{0,-1,0},{0,1},{0.28f,0.38f,0.92f}},
    {{-1,-1,-1},{0,-1,0},{0,0},{0.28f,0.38f,0.92f}},
    {{ 1,-1,-1},{0,-1,0},{1,0},{0.28f,0.38f,0.92f}},
    {{ 1,-1, 1},{0,-1,0},{1,1},{0.28f,0.38f,0.92f}},
    {{ 1,-1,-1},{ 1,0,0},{0,1},{0.20f,0.92f,0.62f}},
    {{ 1, 1,-1},{ 1,0,0},{0,0},{0.20f,0.92f,0.62f}},
    {{ 1, 1, 1},{ 1,0,0},{1,0},{0.20f,0.92f,0.62f}},
    {{ 1,-1, 1},{ 1,0,0},{1,1},{0.20f,0.92f,0.62f}},
    {{-1,-1, 1},{-1,0,0},{0,1},{1.00f,0.40f,0.36f}},
    {{-1, 1, 1},{-1,0,0},{0,0},{1.00f,0.40f,0.36f}},
    {{-1, 1,-1},{-1,0,0},{1,0},{1.00f,0.40f,0.36f}},
    {{-1,-1,-1},{-1,0,0},{1,1},{1.00f,0.40f,0.36f}},
};
static const uint32_t kCubeIndices[36] = {
     0, 1, 2,  0, 2, 3,
     4, 5, 6,  4, 6, 7,
     8, 9,10,  8,10,11,
    12,13,14, 12,14,15,
    16,17,18, 16,18,19,
    20,21,22, 20,22,23
};

prismx::rt::RasterStats renderBench64() noexcept {
    using namespace prismx::rt;
    Surface32 surf{ s_benchColor, BENCH_W, BENCH_H, BENCH_W };
    surf.clear(0xFF0C1426u);
    clearDepthBuffer(s_benchDepth, BENCH_W, BENCH_H, BENCH_W, 1.0f);

    RenderState3D rs{};
    rs.model = Mat4f::rotationY(0.62f) * Mat4f::rotationX(0.42f);
    rs.cameraPos = Vec3f{ 0.0f, 0.35f, -3.7f };
    rs.view = Mat4f::lookAtLH(rs.cameraPos, Vec3f{ 0.0f, 0.0f, 0.0f }, Vec3f{ 0.0f, 1.0f, 0.0f });
    rs.projection = Mat4f::perspectiveLH(52.0f * math::kDegToRad, 1.0f, 0.1f, 50.0f);
    rs.light.directionToLight = Vec3f{ 0.55f, 0.72f, -0.45f };
    rs.light.color = Vec3f{ 1.0f, 0.98f, 0.95f };
    rs.light.ambient = Vec3f{ 0.18f, 0.22f, 0.30f };
    rs.light.specularStrength = 0.55f;
    rs.light.shininess = 32.0f;
    rs.cullMode = CullMode::Back;
    rs.depthTest = true;
    rs.depthWrite = true;

    RasterStats st = drawMeshIndexed(surf, s_benchDepth, kCubeVerts, 24, kCubeIndices, 36, rs, BENCH_W);
    drawRoundedRect(surf, 2, 2, 60, 60, 8.0f, 0u, 0xCC00E5FFu, 1.5f);
    return st;
}

prismx::rt::RasterStats renderHeroShowcase(float yawOffset = 0.0f, float pitchOffset = 0.0f) noexcept {
    using namespace prismx::rt;
    if (!g_heroColor || !g_heroDepth) return RasterStats{};
    Surface32 surf{ g_heroColor, HERO_W, HERO_H, HERO_W };

    // 1. Deep-Space Studio Radial/Vertical Gradient + Perspective Horizon Grid
    for (uint32_t y = 0; y < HERO_H; ++y) {
        uint8_t r = static_cast<uint8_t>(9 + (y * 18) / HERO_H);
        uint8_t g = static_cast<uint8_t>(14 + (y * 28) / HERO_H);
        uint8_t b = static_cast<uint8_t>(30 + (y * 54) / HERO_H);
        uint32_t* row = surf.rowPtr(y);
        for (uint32_t x = 0; x < HERO_W; ++x) {
            int32_t dx = static_cast<int32_t>(x) - static_cast<int32_t>(HERO_W / 2);
            int32_t dy = static_cast<int32_t>(y) - static_cast<int32_t>(HERO_H / 2 - 20);
            int32_t dist2 = (dx * dx + dy * dy) / 650;
            int32_t boost = (dist2 < 45) ? (45 - dist2) : 0;
            uint8_t rr = static_cast<uint8_t>((r + boost / 2 > 255) ? 255 : (r + boost / 2));
            uint8_t gg = static_cast<uint8_t>((g + boost > 255) ? 255 : (g + boost));
            uint8_t bb = static_cast<uint8_t>((b + boost + boost / 2 > 255) ? 255 : (b + boost + boost / 2));
            row[x] = packBGRA(bb, gg, rr, 255u);
        }
    }
    // Subtle cyan studio grid lines behind the 3D geometry
    for (uint32_t gy = 60; gy < HERO_H - 96; gy += 36) {
        fillRectAlpha(surf, 16, static_cast<int32_t>(gy), static_cast<int32_t>(HERO_W - 32), 1, 0x2600E5FFu);
    }
    for (uint32_t gx = 32; gx < HERO_W - 16; gx += 44) {
        fillRectAlpha(surf, static_cast<int32_t>(gx), 56, 1, static_cast<int32_t>(HERO_H - 152), 0x1E00E5FFu);
    }

    clearDepthBuffer(g_heroDepth, HERO_W, HERO_H, HERO_W, 1.0f);

    // 2. Primary Hero 3D Blinn-Phong Perspective-Correct PrismX Cube
    RenderState3D rs{};
    rs.cameraPos = Vec3f{ 0.0f, 0.55f, -4.4f };
    rs.view = Mat4f::lookAtLH(rs.cameraPos, Vec3f{ 0.0f, -0.15f, 0.0f }, Vec3f{ 0.0f, 1.0f, 0.0f });
    rs.projection = Mat4f::perspectiveLH(48.0f * math::kDegToRad,
                                         static_cast<float>(HERO_W) / static_cast<float>(HERO_H),
                                         0.1f, 50.0f);
    rs.light.directionToLight = Vec3f{ 0.60f, 0.78f, -0.52f };
    rs.light.color = Vec3f{ 1.0f, 0.99f, 0.96f };
    rs.light.ambient = Vec3f{ 0.20f, 0.24f, 0.34f };
    rs.light.specularStrength = 0.65f;
    rs.light.shininess = 40.0f;
    rs.cullMode = CullMode::Back;
    rs.depthTest = true;
    rs.depthWrite = true;

    rs.model = Mat4f::translation(-0.62f, 0.10f, 0.0f) *
               Mat4f::rotationY(0.68f + yawOffset) * Mat4f::rotationX(0.44f + pitchOffset) * Mat4f::scale(0.95f);
    RasterStats st1 = drawMeshIndexed(surf, g_heroDepth, kCubeVerts, 24, kCubeIndices, 36, rs, HERO_W);

    // 3. Secondary Orbiting 3D PrismX Cube (Demonstrates True Float Z-Buffer Inter-Object Occlusion!)
    rs.model = Mat4f::translation(1.30f, -0.05f, 0.45f) *
               Mat4f::rotationY(-0.92f - yawOffset * 1.4f) * Mat4f::rotationZ(0.55f + pitchOffset) * Mat4f::scale(0.58f);
    RasterStats st2 = drawMeshIndexed(surf, g_heroDepth, kCubeVerts, 24, kCubeIndices, 36, rs, HERO_W);

    // 4. Authentic Wave-11 PrismX SSE2 Frosted Mica Backdrop Blur (Granlund-Montgomery blurRectBox),
    //    Anti-Aliased SDF Rounded Chrome (fillRoundedRectAlpha), & RGBA32 Alpha Sprite Blit (blitRgba32)!
    MicaBackdropParams mica{};
    mica.blurRadius = 4u;
    mica.blurPasses = 2u;
    mica.tintBGRA = 0xAA0F1C32u;
    mica.luminosityOpacity = 42u;
    applyMicaBackdropBlur(surf, RectI{ 12, 12, static_cast<int32_t>(HERO_W - 24), 38 }, mica, s_blurScratch, HERO_W);
    fillRoundedRectAlpha(surf, static_cast<int32_t>(HERO_W - 56), 17, 36, 28, 7.0f, 0x3C00E5FFu);
    drawRoundedRect(surf, 12, 12, static_cast<int32_t>(HERO_W - 24), 38, 10.0f, 0u, 0xE600E5FFu, 1.5f);

    // Procedural 20x20 glowing PrismX diamond emblem composited via SSE2 blitRgba32
    alignas(16) uint32_t emblemPx[20 * 20];
    for (int32_t ey = 0; ey < 20; ++ey) {
        for (int32_t ex = 0; ex < 20; ++ex) {
            int32_t dx = ex - 9; if (dx < 0) dx = -dx;
            int32_t dy = ey - 9; if (dy < 0) dy = -dy;
            int32_t md = dx + dy;
            if (md <= 8) {
                uint8_t a = static_cast<uint8_t>(255 - md * 14);
                uint8_t r = static_cast<uint8_t>(40 + (8 - md) * 20);
                uint8_t g = static_cast<uint8_t>(220 + (8 - md) * 4);
                uint8_t b = 255u;
                emblemPx[ey * 20 + ex] = packBGRA(b, g, r, a);
            } else {
                emblemPx[ey * 20 + ex] = 0u;
            }
        }
    }
    Surface32 emblemSurf{ emblemPx, 20u, 20u, 20u };
    blitRgba32(surf, static_cast<int32_t>(HERO_W - 48), 21, emblemSurf, nullptr, nullptr, 240u, AlphaMode::Straight);

    applyMicaBackdropBlur(surf, RectI{ 12, static_cast<int32_t>(HERO_H - 92), static_cast<int32_t>(HERO_W - 24), 80 },
                          mica, s_blurScratch, HERO_W);
    drawRoundedRect(surf, 12, static_cast<int32_t>(HERO_H - 92), static_cast<int32_t>(HERO_W - 24), 80,
                    12.0f, 0u, 0xCC48E6B0u, 1.5f);

    // Outer SDF Anti-Aliased Rounded Chrome Frame
    drawRoundedRect(surf, 1, 1, static_cast<int32_t>(HERO_W - 2), static_cast<int32_t>(HERO_H - 2),
                    14.0f, 0u, 0xFF00E5FFu, 2.0f);

    st1.trianglesSubmitted  += st2.trianglesSubmitted;
    st1.trianglesRasterized += st2.trianglesRasterized;
    st1.pixelsShaded        += st2.pixelsShaded;
    return st1;
}

// --- Interactive DWM Window Mode (`prism3d.exe --window`) ---
constexpr uint32_t WS_EX_COMPOSITED = 0x02000000u;
constexpr uint32_t WM_PAINT         = 0x000Fu;
constexpr uint32_t WM_CLOSE         = 0x0010u;
constexpr uint32_t WM_QUIT          = 0x0012u;
constexpr uint32_t WM_KEYDOWN       = 0x0100u;

float    g_winYaw     = 0.0f;
float    g_winPitch   = 0.0f;
bool     g_winRunning = true;
bool     g_winSpin    = true;
uint32_t g_winFrames  = 0;
uint32_t g_winR3Crc   = 0;
bool     g_winParity  = false;
micant::abi::MicaSystemModuleSnapshot g_winSnap{};

bool hasFlag(const char* cmd, const char* flag) noexcept {
    if (!cmd || !flag) return false;
    for (size_t i = 0; cmd[i]; ++i) {
        size_t j = 0;
        while (flag[j] && cmd[i + j]) {
            char a = cmd[i + j];
            char b = flag[j];
            if (a >= 'A' && a <= 'Z') a = static_cast<char>(a + 32);
            if (b >= 'A' && b <= 'Z') b = static_cast<char>(b + 32);
            if (a != b) break;
            ++j;
        }
        if (flag[j] == '\0') return true;
    }
    return false;
}

void drawHudOverlay(void* hdc, const prismx::rt::RasterStats& heroStats,
                    uint32_t r3Crc, bool parityOk,
                    const micant::abi::MicaSystemModuleSnapshot& snap,
                    const char* footerText) noexcept {
    SetTextColor(hdc, 0xFF00E5FFu);
    TextOutA(hdc, 28, 27,
             PRISMX_RT_HAS_SSE2 ? "PRISMX RT v1.2 [SSE2 BLUR+BLIT+SDF] | 3D PHONG + MICA"
                                : "PRISMX RT v1.2 [SCALAR] | 3D PHONG + MICA FROSTED GLASS",
             -1);

    char hud1[96]{};
    size_t p1 = 0;
    appendStr(hud1, p1, sizeof(hud1), "R0==R3 CRC32=");
    appendHex32(hud1, p1, sizeof(hud1), r3Crc);
    appendStr(hud1, p1, sizeof(hud1), parityOk ? " [EXACT MATCH]" : " [MISMATCH]");
    appendStr(hud1, p1, sizeof(hud1), " | Pix=");
    appendDec(hud1, p1, sizeof(hud1), heroStats.pixelsShaded);
    SetTextColor(hdc, 0xFF64F0A0u);
    TextOutA(hdc, 28, static_cast<int>(HERO_H - 74), hud1, -1);

    char hud2[96]{};
    size_t p2 = 0;
    appendStr(hud2, p2, sizeof(hud2), "SMEP=");
    appendDec(hud2, p2, sizeof(hud2), popcount32(snap.smepCoresMask));
    appendStr(hud2, p2, sizeof(hud2), " | SMAP=");
    appendDec(hud2, p2, sizeof(hud2), popcount32(snap.smapCoresMask));
    appendStr(hud2, p2, sizeof(hud2), " | NVMe(42)=");
    appendDec(hud2, p2, sizeof(hud2), snap.nvmeMsiIrqs);
    appendStr(hud2, p2, sizeof(hud2), " | NIC(43)=");
    appendDec(hud2, p2, sizeof(hud2), snap.nicMsiIrqs);
    appendStr(hud2, p2, sizeof(hud2), " | W^X=");
    appendDec(hud2, p2, sizeof(hud2), snap.wxProtectedPages);
    SetTextColor(hdc, 0xFFE6F2FFu);
    TextOutA(hdc, 28, static_cast<int>(HERO_H - 52), hud2, -1);

    SetTextColor(hdc, 0xFF8FB8E8u);
    TextOutA(hdc, 28, static_cast<int>(HERO_H - 30), footerText, -1);
}

int64_t Prism3DWndProc(void* hwnd, uint32_t msg, uint64_t wParam, int64_t lParam) noexcept {
    switch (msg) {
        case WM_PAINT: {
            PaintStruct ps{};
            void* hdc = BeginPaint(hwnd, &ps);
            if (hdc && g_heroColor && g_heroDepth) {
                auto st = renderHeroShowcase(g_winYaw, g_winPitch);
                ++g_winFrames;
                GdiBlitBgra32(hdc, 0, 0, static_cast<int>(HERO_W), static_cast<int>(HERO_H),
                              g_heroColor, static_cast<int>(HERO_W));
                drawHudOverlay(hdc, st, g_winR3Crc, g_winParity, g_winSnap,
                               "DWM Window Mode | Arrows: Orbit | Space: Spin | Esc: Close");
            }
            if (hdc) EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_KEYDOWN: {
            if (wParam == 0x1Bu /*VK_ESCAPE*/) { g_winRunning = false; PostQuitMessage(0); return 0; }
            if (wParam == 0x20u /*VK_SPACE*/)  { g_winSpin = !g_winSpin; return 0; }
            if (wParam == 0x25u /*VK_LEFT*/)   { g_winYaw   -= 0.18f; InvalidateRect(hwnd, nullptr, false); return 0; }
            if (wParam == 0x27u /*VK_RIGHT*/)  { g_winYaw   += 0.18f; InvalidateRect(hwnd, nullptr, false); return 0; }
            if (wParam == 0x26u /*VK_UP*/)     { g_winPitch -= 0.14f; InvalidateRect(hwnd, nullptr, false); return 0; }
            if (wParam == 0x28u /*VK_DOWN*/)   { g_winPitch += 0.14f; InvalidateRect(hwnd, nullptr, false); return 0; }
            return 0;
        }
        case WM_CLOSE:
            g_winRunning = false;
            DestroyWindow(hwnd);
            PostQuitMessage(0);
            return 0;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
    }
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(0xFFFFFFF5u);

    // 1. Invoke Ring-0 prismx.sys via NtDeviceIoControlFile (0x7B, CR4.SMAP LOCKED in Ring 0!)
    micant::abi::MicaPrismXRenderReply r0Rep{};
    micant::abi::MicaDeviceIoControlReq req{};
    const char* devName = "\\Device\\PrismX";
    for (size_t i = 0; devName[i] && i + 1 < sizeof(req.deviceName); ++i) req.deviceName[i] = devName[i];
    req.ioControlCode = micant::abi::MICA_IOCTL_PRISMX_RENDER3D;
    req.outputLength  = sizeof(r0Rep);
    req.outputPtr     = reinterpret_cast<uint64_t>(&r0Rep);
    bool r0Ok = DeviceIoControlMica(&req) != 0;

    // 2. Run IDENTICAL deterministic 64x64 3D PrismX scene in Ring 3 and verify bit-exact CRC32 parity!
    auto r3Bench = renderBench64();
    uint32_t r3Crc = computeCrc32(reinterpret_cast<const uint8_t*>(s_benchColor), sizeof(s_benchColor));
    bool parityOk = r0Ok && (r0Rep.framebufferCrc32 == r3Crc) && (r0Rep.pixelsShaded == r3Bench.pixelsShaded);

    // 3. Query live hardware telemetry (4-core SMEP/SMAP + NVMe PCIe MSI IRQ count)
    micant::abi::MicaSystemModuleSnapshot snap{};
    QuerySystemModulesMica(&snap, sizeof(snap));

    // 4. Dynamically allocate Ring-3 framebuffer + float Z-buffer via VirtualAlloc (keeps PE SizeOfImage < 100 KB!)
    const size_t fbBytes = static_cast<size_t>(HERO_W) * static_cast<size_t>(HERO_H) * sizeof(uint32_t);
    g_heroColor = static_cast<uint32_t*>(VirtualAlloc(nullptr, fbBytes, 0x3000u, 0x04u));
    g_heroDepth = static_cast<float*>(VirtualAlloc(nullptr, fbBytes, 0x3000u, 0x04u));

    const char* cmdLine = GetCommandLineA();
    const bool windowMode = hasFlag(cmdLine, "--window");
    const bool oneshotWin = hasFlag(cmdLine, "--oneshot");

    if (windowMode && g_heroColor && g_heroDepth) {
        g_winR3Crc  = r3Crc;
        g_winParity = parityOk;
        g_winSnap   = snap;

        WndClassExW wc{};
        wc.cbSize        = sizeof(wc);
        wc.lpfnWndProc   = Prism3DWndProc;
        wc.lpszClassName = L"MicaPrism3DWindow";
        RegisterClassExW(&wc);

        void* hwnd = CreateWindowExW(
            WS_EX_COMPOSITED, L"MicaPrism3DWindow",
            L"PrismX 3D + Mica Frosted Glass (Interactive DWM)",
            0x10CF0000u, 1280, 480, static_cast<int>(HERO_W), static_cast<int>(HERO_H),
            nullptr, nullptr, nullptr, nullptr
        );
        if (hwnd) {
            ShowWindow(hwnd, 5);
            UpdateWindow(hwnd);
            const uint32_t maxFrames = oneshotWin ? 3u : 600u;
            uint32_t spins = 0;
            while (g_winRunning && spins < maxFrames) {
                Msg m{};
                while (PeekMessageW(&m, hwnd, 0, 0, 1)) {
                    if (m.message == WM_QUIT) { g_winRunning = false; break; }
                    TranslateMessage(&m);
                    DispatchMessageW(&m);
                }
                if (!g_winRunning) break;
                if (g_winSpin) {
                    g_winYaw += 0.08f;
                    InvalidateRect(hwnd, nullptr, false);
                }
                Sleep(30);
                ++spins;
            }
            DestroyWindow(hwnd);
        }
        emit("[prism3d] Interactive DWM Window Mode: ");
        emit(hwnd ? "OK (Frames=" : "FAIL (Frames=");
        emitDec(g_winFrames);
        emit(" | R0==R3 CRC32="); emitHex32(r3Crc);
        emit(parityOk ? " MATCH)\r\n" : " MISMATCH)\r\n");
        flushLine();

        VirtualFree(g_heroColor, 0, 0x8000u);
        VirtualFree(g_heroDepth, 0, 0x8000u);
        ExitProcess((parityOk && hwnd != nullptr) ? 0u : 1u);
    }

    auto heroStats = renderHeroShowcase();
    void* hdc = (g_heroColor && g_heroDepth)
        ? GdiCreateSurfaceDC(1310, 525, static_cast<int>(HERO_W), static_cast<int>(HERO_H))
        : nullptr;
    if (hdc) {
        GdiBlitBgra32(hdc, 0, 0, static_cast<int>(HERO_W), static_cast<int>(HERO_H), g_heroColor, static_cast<int>(HERO_W));
        drawHudOverlay(hdc, heroStats, r3Crc, parityOk, snap,
                       "0-Syscall Dynamic Ring-3 App (KERNEL32+USER32+GDI32 -> NTDLL)");
    }

    // 5. Emit verified stdout telemetry FIRST, then present the 3D+Mica showcase onto the right half of the 1080p GOP!
    emit("[prism3d] Ring-0 \\Device\\PrismX (64x64): ");
    if (r0Ok) {
        emit("Tris="); emitDec(r0Rep.trianglesRasterized); emit("/"); emitDec(r0Rep.trianglesSubmitted);
        emit(" | Pix="); emitDec(r0Rep.pixelsShaded);
        emit(" | CRC32="); emitHex32(r0Rep.framebufferCrc32);
        emit("\r\n");
    } else {
        emit("NOT LOADED\r\n");
    }
    emit("[prism3d] Ring-3 PrismX RT     (64x64): Tris=");
    emitDec(r3Bench.trianglesRasterized); emit("/"); emitDec(r3Bench.trianglesSubmitted);
    emit(" | Pix="); emitDec(r3Bench.pixelsShaded);
    emit(" | CRC32="); emitHex32(r3Crc);
    emit(parityOk ? " -> R0==R3 BIT-EXACT PARITY PASS!\r\n" : " -> PARITY MISMATCH!\r\n");

    emit("[prism3d] Hero 580x420 3D+Mica GOP Present: ");
    emit(hdc ? "OK (Pix=" : "FAIL (Pix=");
    emitDec(heroStats.pixelsShaded);
    emit(PRISMX_RT_HAS_SSE2 ? " | SIMD=SSE2 | NVMe MSI=" : " | SIMD=SCALAR | NVMe MSI=");
    emitDec(snap.nvmeMsiIrqs);
    emit(" | NIC MSI=");
    emitDec(snap.nicMsiIrqs);
    emit(")\r\n");
    flushLine();

    bool gopOk = false;
    if (hdc) {
        gopOk = BitBlt(nullptr, 1310, 525, static_cast<int>(HERO_W), static_cast<int>(HERO_H), hdc, 0, 0, 0);
        DeleteDC(hdc);
    }
    if (g_heroColor) VirtualFree(g_heroColor, 0, 0x8000u);
    if (g_heroDepth) VirtualFree(g_heroDepth, 0, 0x8000u);

    ExitProcess((parityOk && gopOk) ? 0u : 1u);
}
