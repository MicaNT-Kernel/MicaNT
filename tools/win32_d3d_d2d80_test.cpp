/**
 * @file win32_d3d_d2d80_test.cpp
 * @brief Milestone 80 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Sovereign d3d11.dll (39th Known DLL: Device/Context/SwapChain/Buffer/Texture2D/RTV/Clear/Draw/Flush),
 *        Sovereign d2d1.dll (40th Known DLL — Landmark 40 System32 DLLs: Factory/Matrix/HwndRT/Brush/sret/Raster),
 *        Unmodified Retail C++23 Direct3D 11 + Direct2D Application (Exit=0x80),
 *        4-Core AP Concurrency & Dual 0x70/0x72 Handle Auto-Reclaim,
 *        Landmark 272-Export Unique WDK Audit (micadiag.sys 268 IAT),
 *        and Zero-Leak M80 Ring-0 Telemetry (40 Known DLLs, 54 API-Sets, 272 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/d3d_d2d80.hpp"

template <typename Fn>
static inline Fn VSlot(void* obj, size_t idx) noexcept {
    auto** vtbl = *static_cast<void***>(obj);
    return reinterpret_cast<Fn>(vtbl[idx]);
}

extern "C" {

static constexpr uint32_t STD_OUT_H       = static_cast<uint32_t>(-11);
static constexpr uint32_t STARTF_STDHAND  = 0x00000100u;
static constexpr uint32_t WAIT_INF        = 0xFFFFFFFFu;

struct Win64Guid { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
struct Win64Rational { uint32_t num; uint32_t den; };
struct Win64ModeDesc { uint32_t w; uint32_t h; Win64Rational rr; uint32_t fmt; uint32_t scan; uint32_t scale; };
struct Win64SampleDesc { uint32_t count; uint32_t quality; };
struct Win64ScDesc {
    Win64ModeDesc bufferDesc; Win64SampleDesc sampleDesc; uint32_t bufferUsage; uint32_t bufferCount;
    uint32_t pad0; void* outputWindow; int32_t windowed; uint32_t swapEffect; uint32_t flags; uint32_t pad1;
};
struct Win64FrameStats { uint32_t pc; uint32_t prc; uint32_t src; uint32_t pad0; int64_t qpc; int64_t gpu; };
struct Win64BufDesc { uint32_t byteWidth; uint32_t usage; uint32_t bindFlags; uint32_t cpuAccess; uint32_t misc; uint32_t stride; };
struct Win64Tex2DDesc {
    uint32_t w; uint32_t h; uint32_t mips; uint32_t arr; uint32_t fmt;
    Win64SampleDesc sample; uint32_t usage; uint32_t bind; uint32_t cpu; uint32_t misc;
};
struct Win64Viewport { float x; float y; float w; float h; float minD; float maxD; };
struct Win64MappedSub { void* pData; uint32_t rowPitch; uint32_t depthPitch; };
struct Win64SurfDesc { uint32_t w; uint32_t h; uint32_t fmt; Win64SampleDesc sample; };
struct Win64MappedRect { int32_t pitch; uint32_t pad0; uint8_t* pBits; };

struct Win64PixelFormat { uint32_t format; uint32_t alphaMode; };
struct Win64SizeU { uint32_t width; uint32_t height; };
struct Win64SizeF { float width; float height; };
struct Win64Point2F { float x; float y; };
struct Win64RectF { float left; float top; float right; float bottom; };
struct Win64Ellipse { Win64Point2F point; float radiusX; float radiusY; };
struct Win64ColorF { float r; float g; float b; float a; };
struct Win64Matrix3x2F { float m11; float m12; float m21; float m22; float dx; float dy; };
struct Win64RtProps { uint32_t type; Win64PixelFormat pixFmt; float dpiX; float dpiY; uint32_t usage; uint32_t minLvl; };
struct Win64HwndRtProps { void* hwnd; Win64SizeU pixelSize; uint32_t presentOpts; uint32_t pad0; };

struct SecurityAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb; uint32_t pad0; wchar_t* lpReserved; wchar_t* lpDesktop; wchar_t* lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags;
    uint16_t wShowWindow; uint16_t cbReserved2; uint32_t pad1; uint8_t* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

using ThreadStartFn = uint32_t (*)(void*);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecurityAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inherit,
    uint32_t flags, void* env, const wchar_t* cwd, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryD3dD2d80TelemetryMica(micant::abi::MicaD3dD2d80Telemetry* outTel) noexcept;

// Sovereign d3d11.dll imports
__declspec(dllimport) int32_t  D3D11CreateDeviceAndSwapChain(
    void* pAdapter, uint32_t driverType, void* sw, uint32_t flags,
    const uint32_t* pFls, uint32_t flCount, uint32_t sdkVer,
    const Win64ScDesc* pScDesc, void** ppSc, void** ppDev, uint32_t* pFl, void** ppCtx
) noexcept;
__declspec(dllimport) uint64_t D3D11CreateRawDeviceHandleMica(uint32_t fl, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  D3D11DestroyRawDeviceHandleMica(uint64_t h) noexcept;
__declspec(dllimport) int32_t  D3D11QueryDeviceInfoMica(void* pDev, micant::abi::MicaD3d11DevInfo* outInfo) noexcept;

// Sovereign d2d1.dll imports
__declspec(dllimport) int32_t  D2D1CreateFactory(uint32_t type, const Win64Guid* riid, const void* opts, void** ppFac) noexcept;
__declspec(dllimport) void     D2D1MakeRotateMatrix(float angleDeg, Win64Point2F center, Win64Matrix3x2F* m) noexcept;
__declspec(dllimport) void     D2D1MakeSkewMatrix(float ax, float ay, Win64Point2F center, Win64Matrix3x2F* m) noexcept;
__declspec(dllimport) int32_t  D2D1IsMatrixInvertible(const Win64Matrix3x2F* m) noexcept;
__declspec(dllimport) int32_t  D2D1InvertMatrix(Win64Matrix3x2F* m) noexcept;
__declspec(dllimport) void     D2D1SinCos(float rad, float* s, float* c) noexcept;
__declspec(dllimport) float    D2D1Vec3Length(float x, float y, float z) noexcept;
__declspec(dllimport) float    D2D1ComputeMaximumScaleFactor(const Win64Matrix3x2F* m) noexcept;
__declspec(dllimport) uint64_t D2D1CreateRawRenderTargetHandleMica(uint64_t hwnd, uint32_t w, uint32_t h) noexcept;
__declspec(dllimport) int32_t  D2D1DestroyRawRenderTargetHandleMica(uint64_t h) noexcept;
__declspec(dllimport) int32_t  D2D1QueryRtInfoMica(void* pRt, micant::abi::MicaD2d1RtInfo* outInfo) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static constexpr Win64Guid kIidTex2D      = {0x6F15AAF2u,0xD208u,0x4E89u,{0x9A,0xB4,0x48,0x95,0x35,0xD3,0x4F,0x9C}};
static constexpr Win64Guid kIidDxgiSurf   = {0xCAFCB56Cu,0x6AC3u,0x4889u,{0xBF,0x47,0x9E,0x23,0xBB,0xD2,0x60,0xEC}};
static constexpr Win64Guid kIidD2dFactory = {0x06152247u,0x6F50u,0x465Au,{0x92,0x45,0x11,0x8B,0xFD,0x3B,0x60,0x07}};

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void FlushLine() noexcept {
    if (g_hOut && g_lineLen > 0u) {
        uint32_t wr = 0u;
        (void)WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
        g_lineLen = 0u;
    }
}
static void AppCh(char c) noexcept {
    if (g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = c;
}
static void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        char c = *s++;
        AppCh(c);
        if (c == '\n') FlushLine();
    }
}
static void AppDec(uint64_t v) noexcept {
    char buf[32]{};
    int pos = 0;
    if (v == 0ULL) { AppCh('0'); return; }
    while (v > 0ULL && pos < 30) { buf[pos++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
    while (pos > 0) AppCh(buf[--pos]);
}
static void AppHex32(uint32_t v) noexcept {
    static constexpr char kH[] = "0123456789ABCDEF";
    AppStr("0x");
    for (int i = 7; i >= 0; --i) AppCh(kH[(v >> (i * 4)) & 0xFu]);
}

static bool HasWideSub(const wchar_t* hay, const wchar_t* ndl) noexcept {
    if (!hay || !ndl) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (ndl[j] && hay[i + j] == ndl[j]) ++j;
        if (!ndl[j]) return true;
    }
    return false;
}
static bool HasAsciiSub(const char* hay, uint32_t len, const char* ndl) noexcept {
    uint32_t nLen = 0u;
    while (ndl[nLen]) ++nLen;
    if (nLen == 0u || nLen > len) return false;
    for (uint32_t i = 0u; i + nLen <= len; ++i) {
        bool ok = true;
        for (uint32_t j = 0u; j < nLen; ++j) {
            if (hay[i + j] != ndl[j]) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

static float FabsF(float x) noexcept { return (x < 0.0f) ? -x : x; }

static uint32_t ComRelease(void* obj) noexcept {
    if (!obj) return 0u;
    return VSlot<uint32_t(*)(void*)>(obj, 2u)(obj);
}

static bool RunChildCapture(
    const wchar_t* exePath, wchar_t* cmdLine,
    uint32_t* outExit, char* outBuf, uint32_t outCap, uint32_t* outLen
) noexcept {
    void* hRd = nullptr;
    void* hWr = nullptr;
    SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;
    StartupInfoW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_STDHAND;
    si.hStdOutput = hWr;
    si.hStdError  = hWr;
    ProcessInfo pi{};
    int32_t ok = CreateProcessW(exePath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    (void)CloseHandle(hWr);
    if (!ok) { (void)CloseHandle(hRd); return false; }
    (void)WaitForSingleObject(pi.hProcess, WAIT_INF);
    uint32_t ec = 0xFFFFFFFFu;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    if (outExit) *outExit = ec;
    uint32_t total = 0u;
    while (total + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + total, outCap - 1u - total, &got, nullptr) || got == 0u) break;
        total += got;
    }
    if (outCap > 0u) outBuf[total] = '\0';
    if (outLen) *outLen = total;
    (void)CloseHandle(hRd);
    (void)CloseHandle(pi.hThread);
    (void)CloseHandle(pi.hProcess);
    return true;
}

struct ApWorkerCtx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApG80Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    bool allOk = true;
    for (uint32_t i = 0u; i < 4u; ++i) {
        uint64_t dh = D3D11CreateRawDeviceHandleMica(0xB100u, 0u);
        uint64_t rh = D2D1CreateRawRenderTargetHandleMica(0x9000ULL + ctx->id, 64u, 64u);
        if (dh == 0ULL || rh == 0ULL) allOk = false;
        if (dh != 0ULL && D3D11DestroyRawDeviceHandleMica(dh) == 0) allOk = false;
        if (rh != 0ULL && D2D1DestroyRawRenderTargetHandleMica(rh) == 0) allOk = false;
    }
    __atomic_store_n(&ctx->ok, allOk ? 1u : 0u, __ATOMIC_RELEASE);
    return allOk ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Child leak mode: intentionally leak 2 D3D11 (0x70) + 2 D2D1 (0x72) Ring-0 handles!
    if (HasWideSub(GetCommandLineW(), L"/g80-leak")) {
        uint64_t d1 = D3D11CreateRawDeviceHandleMica(0xB100u, 0u);
        uint64_t d2 = D3D11CreateRawDeviceHandleMica(0xB000u, 0u);
        uint64_t r1 = D2D1CreateRawRenderTargetHandleMica(0x8010ULL, 64u, 64u);
        uint64_t r2 = D2D1CreateRawRenderTargetHandleMica(0x8020ULL, 128u, 128u);
        ExitProcess((d1 != 0ULL && d2 != 0ULL && r1 != 0ULL && r2 != 0ULL) ? 0x7Eu : 1u);
    }

    AppStr("=== [MILESTONE 80] Sovereign d3d11.dll (39) + d2d1.dll (40) + Retail D3D11/D2D1 + 272-WDK ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign d3d11.dll Device, SwapChain, RTV, Clear, Draw & Pixel Readback
    // ------------------------------------------------------------------------
    {
        Win64ScDesc scd{};
        scd.bufferDesc   = { 64u, 64u, {60u, 1u}, 87u, 0u, 0u };
        scd.sampleDesc   = { 1u, 0u };
        scd.bufferUsage  = 0x20u;
        scd.bufferCount  = 2u;
        scd.outputWindow = reinterpret_cast<void*>(0x8001ULL);
        scd.windowed     = 1;

        uint32_t flReq[2] = { 0xB100u, 0xB000u };
        uint32_t gotFl = 0u;
        void *pSc = nullptr, *pDev = nullptr, *pCtx = nullptr;
        int32_t hr = D3D11CreateDeviceAndSwapChain(nullptr, 1u, nullptr, 0u, flReq, 2u, 7u, &scd, &pSc, &pDev, &gotFl, &pCtx);

        void* pBb = nullptr;
        if (hr == 0 && pSc) hr = VSlot<int32_t(*)(void*, uint32_t, const Win64Guid*, void**)>(pSc, 9u)(pSc, 0u, &kIidTex2D, &pBb);
        void* pRtv = nullptr;
        if (hr == 0 && pDev && pBb) hr = VSlot<int32_t(*)(void*, void*, const void*, void**)>(pDev, 9u)(pDev, pBb, nullptr, &pRtv);

        Win64BufDesc bd{ 128u, 2u, 1u, 0x10000u, 0u, 0u };
        void* pVb = nullptr;
        if (hr == 0 && pDev) hr = VSlot<int32_t(*)(void*, const Win64BufDesc*, const void*, void**)>(pDev, 3u)(pDev, &bd, nullptr, &pVb);

        bool mapOk = false;
        if (pCtx && pVb) {
            Win64MappedSub ms{};
            if (VSlot<int32_t(*)(void*, void*, uint32_t, uint32_t, uint32_t, Win64MappedSub*)>(pCtx, 14u)(pCtx, pVb, 0u, 4u, 0u, &ms) == 0 && ms.pData) {
                static_cast<uint32_t*>(ms.pData)[0] = 0x4D494341u;
                VSlot<void(*)(void*, void*, uint32_t)>(pCtx, 15u)(pCtx, pVb, 0u);
                mapOk = true;
            }
        }

        if (pCtx && pRtv) {
            void* rtvs[1] = { pRtv };
            VSlot<void(*)(void*, uint32_t, void* const*, void*)>(pCtx, 33u)(pCtx, 1u, rtvs, nullptr);
            Win64Viewport vp{ 0.0f, 0.0f, 64.0f, 64.0f, 0.0f, 1.0f };
            VSlot<void(*)(void*, uint32_t, const Win64Viewport*)>(pCtx, 44u)(pCtx, 1u, &vp);
            float col[4] = { 0.25f, 0.5f, 0.75f, 1.0f };
            VSlot<void(*)(void*, void*, const float*)>(pCtx, 50u)(pCtx, pRtv, col);
            VSlot<void(*)(void*, uint32_t, uint32_t)>(pCtx, 13u)(pCtx, 6u, 0u);
            VSlot<void(*)(void*, uint32_t, uint32_t, int32_t)>(pCtx, 12u)(pCtx, 3u, 0u, 0);
            VSlot<void(*)(void*)>(pCtx, 111u)(pCtx); // Flush
        }
        int32_t presHr = pSc ? VSlot<int32_t(*)(void*, uint32_t, uint32_t)>(pSc, 8u)(pSc, 1u, 0u) : -1;

        // Read back rendered pixel via IDXGISurface::Map (verifies Clear + Draw pixels live!)
        bool pixOk = false;
        void* pSurf = nullptr;
        if (pSc && VSlot<int32_t(*)(void*, uint32_t, const Win64Guid*, void**)>(pSc, 9u)(pSc, 0u, &kIidDxgiSurf, &pSurf) == 0 && pSurf) {
            Win64MappedRect mr{};
            if (VSlot<int32_t(*)(void*, Win64MappedRect*, uint32_t)>(pSurf, 9u)(pSurf, &mr, 1u) == 0 && mr.pBits && mr.pitch == 256) {
                // Pixel (0,0) was cleared to BGRA ~= (191, 128, 64, 255)
                uint8_t b0 = mr.pBits[0], g0 = mr.pBits[1], r0 = mr.pBits[2], a0 = mr.pBits[3];
                pixOk = (b0 >= 188u && b0 <= 194u && g0 >= 125u && g0 <= 131u && r0 >= 61u && r0 <= 67u && a0 == 255u);
                VSlot<int32_t(*)(void*)>(pSurf, 10u)(pSurf);
            }
            ComRelease(pSurf);
        }

        micant::abi::MicaD3d11DevInfo info{};
        int32_t qOk = pDev ? D3D11QueryDeviceInfoMica(pDev, &info) : 0;

        bool ok = (hr == 0 && presHr == 0 && gotFl == 0xB100u && mapOk && pixOk && qOk != 0 &&
                   info.clearCalls >= 1u && info.drawCalls >= 2u && info.verticesSubmitted >= 9u &&
                   info.flushCalls >= 1u && info.lastRtCrc32 != 0u);
        ComRelease(pVb); ComRelease(pRtv); ComRelease(pBb); ComRelease(pSc); ComRelease(pCtx); ComRelease(pDev);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign d3d11.dll Device/RTV/Clear/Draw/Flush (fl=");
        AppHex32(gotFl); AppStr(" drw="); AppDec(info.drawCalls); AppStr(" crc="); AppHex32(info.lastRtCrc32); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign d3d11.dll Staging CopyResource + UpdateSubresource + ResizeBuffers
    // ------------------------------------------------------------------------
    {
        Win64ScDesc scd{};
        scd.bufferDesc   = { 64u, 64u, {60u, 1u}, 87u, 0u, 0u };
        scd.sampleDesc   = { 1u, 0u };
        scd.bufferUsage  = 0x20u;
        scd.bufferCount  = 2u;
        scd.outputWindow = reinterpret_cast<void*>(0x8002ULL);
        scd.windowed     = 1;

        void *pSc = nullptr, *pDev = nullptr, *pCtx = nullptr;
        int32_t hr = D3D11CreateDeviceAndSwapChain(nullptr, 1u, nullptr, 0u, nullptr, 0u, 7u, &scd, &pSc, &pDev, nullptr, &pCtx);

        Win64BufDesc bd{ 64u, 0u, 4u, 0u, 0u, 0u };
        void *pSrc = nullptr, *pDst = nullptr;
        if (hr == 0 && pDev) {
            hr |= VSlot<int32_t(*)(void*, const Win64BufDesc*, const void*, void**)>(pDev, 3u)(pDev, &bd, nullptr, &pSrc);
            hr |= VSlot<int32_t(*)(void*, const Win64BufDesc*, const void*, void**)>(pDev, 3u)(pDev, &bd, nullptr, &pDst);
        }
        uint32_t seed[16]{};
        for (uint32_t i = 0u; i < 16u; ++i) seed[i] = 0x80800000u + i;
        bool copyOk = false;
        if (hr == 0 && pCtx && pSrc && pDst) {
            VSlot<void(*)(void*, void*, uint32_t, const void*, const void*, uint32_t, uint32_t)>(pCtx, 48u)(pCtx, pSrc, 0u, nullptr, seed, 64u, 0u);
            VSlot<void(*)(void*, void*, void*)>(pCtx, 47u)(pCtx, pDst, pSrc);
            Win64MappedSub ms{};
            if (VSlot<int32_t(*)(void*, void*, uint32_t, uint32_t, uint32_t, Win64MappedSub*)>(pCtx, 14u)(pCtx, pDst, 0u, 1u, 0u, &ms) == 0 && ms.pData) {
                const auto* got = static_cast<const uint32_t*>(ms.pData);
                copyOk = (got[0] == 0x80800000u && got[15] == 0x8080000Fu);
                VSlot<void(*)(void*, void*, uint32_t)>(pCtx, 15u)(pCtx, pDst, 0u);
            }
        }
        int32_t resHr = pSc ? VSlot<int32_t(*)(void*, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t)>(pSc, 13u)(pSc, 3u, 128u, 96u, 87u, 0u) : -1;
        Win64ScDesc gotSc{};
        if (pSc) (void)VSlot<int32_t(*)(void*, Win64ScDesc*)>(pSc, 12u)(pSc, &gotSc);

        bool ok = (hr == 0 && copyOk && resHr == 0 && gotSc.bufferDesc.w == 128u && gotSc.bufferDesc.h == 96u && gotSc.bufferCount == 3u);
        ComRelease(pDst); ComRelease(pSrc); ComRelease(pSc); ComRelease(pCtx); ComRelease(pDev);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign d3d11.dll CopyResource/UpdateSubresource/Resize (copy=");
        AppDec(copyOk ? 1u : 0u); AppStr(" res="); AppDec(gotSc.bufferDesc.w); AppStr("x"); AppDec(gotSc.bufferDesc.h); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign d2d1.dll Matrix Math + Verified Hidden-sret COM ABI
    // ------------------------------------------------------------------------
    {
        Win64Matrix3x2F rot{};
        D2D1MakeRotateMatrix(90.0f, Win64Point2F{ 0.0f, 0.0f }, &rot);
        int32_t isInv = D2D1IsMatrixInvertible(&rot);
        int32_t invOk = D2D1InvertMatrix(&rot);
        float len3 = D2D1Vec3Length(3.0f, 4.0f, 12.0f); // exact 13.0
        float scMax = D2D1ComputeMaximumScaleFactor(&rot);
        float sv = 0.0f, cv = 0.0f;
        D2D1SinCos(0.0f, &sv, &cv);

        void* pFac = nullptr;
        int32_t hr = D2D1CreateFactory(0u, &kIidD2dFactory, nullptr, &pFac);
        float dpiX = 0.0f, dpiY = 0.0f;
        if (pFac) VSlot<void(*)(void*, float*, float*)>(pFac, 4u)(pFac, &dpiX, &dpiY);

        Win64RtProps rtp{ 0u, {87u, 1u}, 96.0f, 96.0f, 0u, 0u };
        Win64HwndRtProps hwp{ reinterpret_cast<void*>(0x8003ULL), {80u, 60u}, 0u, 0u };
        void* pRt = nullptr;
        if (hr == 0 && pFac) hr = VSlot<int32_t(*)(void*, const Win64RtProps*, const Win64HwndRtProps*, void**)>(pFac, 14u)(pFac, &rtp, &hwp, &pRt);

        Win64SizeU sretPx{};
        Win64SizeF sretDip{};
        Win64PixelFormat sretPf{};
        if (pRt) {
            (void)VSlot<Win64SizeU*(*)(void*, Win64SizeU*)>(pRt, 54u)(pRt, &sretPx);
            (void)VSlot<Win64SizeF*(*)(void*, Win64SizeF*)>(pRt, 53u)(pRt, &sretDip);
            (void)VSlot<Win64PixelFormat*(*)(void*, Win64PixelFormat*)>(pRt, 50u)(pRt, &sretPf);
        }

        bool ok = (hr == 0 && isInv == 1 && invOk == 1 && FabsF(rot.m12 + 1.0f) < 0.02f &&
                   FabsF(len3 - 13.0f) < 0.02f && FabsF(scMax - 1.0f) < 0.02f && FabsF(cv - 1.0f) < 0.01f &&
                   FabsF(dpiX - 96.0f) < 0.1f && sretPx.width == 80u && sretPx.height == 60u &&
                   FabsF(sretDip.width - 80.0f) < 0.1f && sretPf.format == 87u);
        ComRelease(pRt); ComRelease(pFac);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign d2d1.dll Matrix/Math/sret ABI (len=");
        AppDec(static_cast<uint32_t>(len3 + 0.5f)); AppStr(" px="); AppDec(sretPx.width); AppStr("x"); AppDec(sretPx.height); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign d2d1.dll HwndRenderTarget Rasterization & Ring-0 CRC32 Mutation
    // ------------------------------------------------------------------------
    {
        void* pFac = nullptr;
        int32_t hr = D2D1CreateFactory(0u, &kIidD2dFactory, nullptr, &pFac);
        Win64RtProps rtp{ 0u, {87u, 1u}, 96.0f, 96.0f, 0u, 0u };
        Win64HwndRtProps hwp{ reinterpret_cast<void*>(0x8004ULL), {64u, 64u}, 0u, 0u };
        void* pRt = nullptr;
        if (hr == 0 && pFac) hr = VSlot<int32_t(*)(void*, const Win64RtProps*, const Win64HwndRtProps*, void**)>(pFac, 14u)(pFac, &rtp, &hwp, &pRt);

        void* pBrush = nullptr;
        Win64ColorF col{ 0.9f, 0.3f, 0.1f, 1.0f };
        if (hr == 0 && pRt) hr = VSlot<int32_t(*)(void*, const Win64ColorF*, const void*, void**)>(pRt, 8u)(pRt, &col, nullptr, &pBrush);

        micant::abi::MicaD2d1RtInfo info1{}, info2{};
        if (hr == 0 && pRt && pBrush) {
            // Frame 1: Clear only
            Win64ColorF bg{ 0.1f, 0.1f, 0.2f, 1.0f };
            VSlot<void(*)(void*)>(pRt, 48u)(pRt); // BeginDraw
            VSlot<void(*)(void*, const Win64ColorF*)>(pRt, 47u)(pRt, &bg);
            (void)VSlot<int32_t(*)(void*, uint64_t*, uint64_t*)>(pRt, 49u)(pRt, nullptr, nullptr);
            (void)D2D1QueryRtInfoMica(pRt, &info1);

            // Frame 2: Clear + FillRect + DrawRect + DrawLine + FillEllipse
            Win64RectF rc{ 6.0f, 6.0f, 58.0f, 58.0f };
            Win64Ellipse el{ {32.0f, 32.0f}, 14.0f, 10.0f };
            VSlot<void(*)(void*)>(pRt, 48u)(pRt);
            VSlot<void(*)(void*, const Win64ColorF*)>(pRt, 47u)(pRt, &bg);
            VSlot<void(*)(void*, const Win64RectF*, void*)>(pRt, 17u)(pRt, &rc, pBrush);
            VSlot<void(*)(void*, const Win64RectF*, void*, float, void*)>(pRt, 16u)(pRt, &rc, pBrush, 1.0f, nullptr);
            VSlot<void(*)(void*, Win64Point2F, Win64Point2F, void*, float, void*)>(pRt, 15u)(pRt, {2.0f, 2.0f}, {60.0f, 60.0f}, pBrush, 1.0f, nullptr);
            VSlot<void(*)(void*, const Win64Ellipse*, void*)>(pRt, 21u)(pRt, &el, pBrush);
            (void)VSlot<int32_t(*)(void*, uint64_t*, uint64_t*)>(pRt, 49u)(pRt, nullptr, nullptr);
            Win64SizeU newSz{ 96u, 72u };
            (void)VSlot<int32_t(*)(void*, const Win64SizeU*)>(pRt, 58u)(pRt, &newSz);
            (void)D2D1QueryRtInfoMica(pRt, &info2);
        }

        bool ok = (hr == 0 && info1.endDrawCalls == 1u && info2.endDrawCalls == 2u &&
                   info2.drawPrimitives >= 8u && info1.lastRtCrc32 != 0u &&
                   info2.lastRtCrc32 != 0u && info1.lastRtCrc32 != info2.lastRtCrc32 &&
                   info2.width == 96u && info2.height == 72u);
        ComRelease(pBrush); ComRelease(pRt); ComRelease(pFac);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign d2d1.dll HwndRT Raster/Resize (prims=");
        AppDec(info2.drawPrimitives); AppStr(" crc="); AppHex32(info2.lastRtCrc32); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 Direct3D 11 + Direct2D Binary (Exit=0x80)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_d3d11_d2d1_cxx23.exe";
        uint32_t ec = 0u;
        char out[512]{};
        uint32_t outLen = 0u;
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_d3d11_d2d1_cxx23.exe", cmd, &ec, out, sizeof(out), &outLen);
        bool ok = (ran && ec == 0x80u && HasAsciiSub(out, outLen, "UNMOD_D3D11_D2D1_OK"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 D3D11+D2D1 Utility (exit=");
        AppHex32(ec); AppStr(" out="); AppDec(outLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core AP Concurrent D3D11/D2D1 Stress & Dual 0x70/0x72 Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaD3dD2d80Telemetry before{};
        (void)QueryD3dD2d80TelemetryMica(&before);

        ApWorkerCtx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].id = i + 1u;
            th[i] = CreateThread(nullptr, 0u, &ApG80Worker, &ctx[i], 0u, nullptr);
        }
        uint32_t workersOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], WAIT_INF);
                (void)CloseHandle(th[i]);
            }
            if (__atomic_load_n(&ctx[i].ok, __ATOMIC_ACQUIRE) != 0u) ++workersOk;
        }

        wchar_t leakCmd[] = L"win32_d3d_d2d80_test.exe /g80-leak";
        uint32_t leakEc = 0u;
        char leakOut[64]{};
        uint32_t leakLen = 0u;
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_d3d_d2d80_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaD3dD2d80Telemetry after{};
        (void)QueryD3dD2d80TelemetryMica(&after);

        uint32_t dRecl = after.d3dDevsAutoReclaimed - before.d3dDevsAutoReclaimed;
        uint32_t rRecl = after.d2dRtsAutoReclaimed  - before.d2dRtsAutoReclaimed;
        bool ok = (workersOk == 4u && ranLeak && leakEc == 0x7Eu &&
                   dRecl == 2u && rRecl == 2u &&
                   after.d3dDevsActive == 0u && after.d2dRtsActive == 0u &&
                   after.apD3dD2dCalls >= 4u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: AP-Core D3D11/D2D1 & Dual 0x70/0x72 Auto-Reclaim (workers=");
        AppDec(workersOk); AppStr("/4 dRecl=+"); AppDec(dRecl); AppStr(" rRecl=+"); AppDec(rRecl); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 272-Export Unique WDK Audit (micadiag.sys 268 IAT)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaD3dD2d80WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_D3DD2D80_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_D3D_D2D80_MAGIC &&
                   rep.wdkTotalExports == 272u &&
                   rep.prefixOk == 1u &&
                   rep.caseCharOk == 1u &&
                   rep.downcaseStrOk == 1u &&
                   rep.strToIntDecVal == 272u &&
                   rep.strToIntHexVal == 0xD380u &&
                   rep.intToStrOk == 1u &&
                   rep.fillAndCmpUlongOk == 1u &&
                   rep.cmpMismatchOff == 28u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 272-Export WDK Unicode/Memory Audit (wdk=");
        AppDec(rep.wdkTotalExports); AppStr(" dec="); AppDec(rep.strToIntDecVal);
        AppStr(" hex="); AppHex32(rep.strToIntHexVal); AppStr(" cmpOff="); AppDec(rep.cmpMismatchOff); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M80 Telemetry (40 Known DLLs, 54 API-Sets, 272 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaD3dD2d80Telemetry tel{};
        int32_t qOk = QueryD3dD2d80TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_D3D_D2D80_MAGIC &&
                   tel.d3dDevsActive == 0u &&
                   tel.d2dRtsActive == 0u &&
                   tel.d3dDevsAutoReclaimed >= 2u &&
                   tel.d2dRtsAutoReclaimed >= 2u &&
                   tel.d3dClearsTotal >= 2u &&
                   tel.d3dDrawsTotal >= 3u &&
                   tel.d3dFlushesTotal >= 2u &&
                   tel.d2dEndDrawsTotal >= 3u &&
                   tel.d2dPrimitivesTotal >= 10u &&
                   tel.apD3dD2dCalls >= 4u &&
                   tel.wdkD3dD2dCalls >= 8u &&
                   tel.wdkExportCount == 272u &&
                   tel.knownDllCount == 40u &&
                   tel.apiSetContractCount >= 54u &&
                   tel.lastD3dCrc32 != 0u &&
                   tel.lastD2dCrc32 != 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M80 Telemetry (dAct="); AppDec(tel.d3dDevsActive);
        AppStr(" rAct="); AppDec(tel.d2dRtsActive);
        AppStr(" recl="); AppDec(tel.d3dDevsAutoReclaimed); AppStr("/"); AppDec(tel.d2dRtsAutoReclaimed);
        AppStr(" drw="); AppDec(tel.d3dDrawsTotal);
        AppStr(" end="); AppDec(tel.d2dEndDrawsTotal);
        AppStr(" ap="); AppDec(tel.apD3dD2dCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount);
        AppStr(" apisets="); AppDec(tel.apiSetContractCount); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 80] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
