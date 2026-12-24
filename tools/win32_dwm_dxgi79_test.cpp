/**
 * @file win32_dwm_dxgi79_test.cpp
 * @brief Milestone 79 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign dwmapi.dll (37th Known DLL: Composition, Dark/Mica Attributes, Margins, Timing, 0x6C Thumbnails),
 *        Sovereign dxgi.dll (38th Known DLL: WDDM 3.2 Factory1/Adapter1/Output/SwapChain/Surface, 0x6E Handles),
 *        Unmodified Retail C++23 Desktop DWM + DXGI Utility,
 *        4-Core AP Concurrency & Dual 0x6C/0x6E Handle Auto-Reclaim,
 *        & Landmark 264-Export WDK Complete RTL_BITMAP Suite Audit!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dwm_dxgi79.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win64Guid { uint32_t data1; uint16_t data2; uint16_t data3; uint8_t data4[8]; };
struct Win64Luid { uint32_t lowPart; int32_t highPart; };
struct Win64Rect { int32_t left, top, right, bottom; };
struct Win64Size { int32_t cx, cy; };
struct Win64Rational { uint32_t num, den; };

#pragma pack(push, 1)
struct Win64Margins { int32_t l, r, t, b; };
struct Win64DwmBlurBehind { uint32_t dwFlags; int32_t fEnable; void* hRgn; int32_t fTrans; };
struct Win64DwmThumbProps { uint32_t dwFlags; Win64Rect rcDst; Win64Rect rcSrc; uint8_t opacity; int32_t fVis; int32_t fSrcClient; };
struct Win64DwmTimingInfo {
    uint32_t cbSize;
    Win64Rational rateRefresh;
    uint64_t qpcRefreshPeriod;
    Win64Rational rateCompose;
    uint64_t qpcVBlank;
    uint64_t cRefresh;
    uint8_t  rest[248];
};
#pragma pack(pop)
static_assert(sizeof(Win64DwmTimingInfo) == 292);

struct Win64DxgiModeDesc { uint32_t w, h; Win64Rational rr; uint32_t fmt, scan, scale; };
struct Win64DxgiSampleDesc { uint32_t cnt, qual; };
struct Win64DxgiSwapChainDesc {
    Win64DxgiModeDesc bufferDesc; Win64DxgiSampleDesc sampleDesc;
    uint32_t usage, count, pad0; void* hwnd; int32_t windowed; uint32_t swapEffect, flags, pad1;
};
struct Win64DxgiAdapterDesc1 {
    uint16_t desc[128]; uint32_t vid, did, sub, rev;
    uint64_t dedVram, dedSys, shrSys; Win64Luid luid; uint32_t flags, pad0;
};
struct Win64DxgiOutputDesc { uint16_t name[32]; Win64Rect coords; int32_t attached; uint32_t rot; void* mon; };
struct Win64DxgiSurfaceDesc { uint32_t w, h, fmt; Win64DxgiSampleDesc sample; };
struct Win64DxgiMappedRect { int32_t pitch; uint32_t pad0; uint8_t* pBits; };
struct Win64DxgiFrameStats { uint32_t presCnt, presRef, syncRef, pad0; int64_t qpc, gpu; };

struct DxgiSurfaceVtbl {
    int32_t  (*QI)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void* _p[5];
    int32_t  (*GetDesc)(void*, Win64DxgiSurfaceDesc*);
    int32_t  (*Map)(void*, Win64DxgiMappedRect*, uint32_t);
    int32_t  (*Unmap)(void*);
};
struct DxgiOutputVtbl {
    int32_t  (*QI)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void* _p[4];
    int32_t  (*GetDesc)(void*, Win64DxgiOutputDesc*);
    int32_t  (*GetDisplayModeList)(void*, uint32_t, uint32_t, uint32_t*, Win64DxgiModeDesc*);
    int32_t  (*FindClosestMatchingMode)(void*, const Win64DxgiModeDesc*, Win64DxgiModeDesc*, void*);
    int32_t  (*WaitForVBlank)(void*);
    void* _p2[7];
    int32_t  (*GetFrameStatistics)(void*, Win64DxgiFrameStats*);
};
struct DxgiAdapter1Vtbl {
    int32_t  (*QI)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void* _p[4];
    int32_t  (*EnumOutputs)(void*, uint32_t, void**);
    void* _getDesc;
    void* _chk;
    int32_t  (*GetDesc1)(void*, Win64DxgiAdapterDesc1*);
};
struct DxgiSwapChainVtbl {
    int32_t  (*QI)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void* _p[5];
    int32_t  (*Present)(void*, uint32_t, uint32_t);
    int32_t  (*GetBuffer)(void*, uint32_t, const Win64Guid*, void**);
    void* _fs[2];
    int32_t  (*GetDesc)(void*, Win64DxgiSwapChainDesc*);
    int32_t  (*ResizeBuffers)(void*, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
    void* _rt;
    void* _out;
    int32_t  (*GetFrameStatistics)(void*, Win64DxgiFrameStats*);
    int32_t  (*GetLastPresentCount)(void*, uint32_t*);
};
struct DxgiFactory1Vtbl {
    int32_t  (*QI)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void* _p[4];
    int32_t  (*EnumAdapters)(void*, uint32_t, void**);
    int32_t  (*MakeWindowAssociation)(void*, void*, uint32_t);
    int32_t  (*GetWindowAssociation)(void*, void**);
    int32_t  (*CreateSwapChain)(void*, void*, const Win64DxgiSwapChainDesc*, void**);
    void* _sw;
    int32_t  (*EnumAdapters1)(void*, uint32_t, void**);
    int32_t  (*IsCurrent)(void*);
};
struct ComObj { const void* lpVtbl; };

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags,
    void* env, const wchar_t* cwd, void* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryDwmDxgi79TelemetryMica(micant::abi::MicaDwmDxgi79Telemetry* outTel) noexcept;

// --- Dynamic Imports: dwmapi.dll (37th Known DLL!) ---
__declspec(dllimport) int32_t  DwmIsCompositionEnabled(int32_t* pfEnabled) noexcept;
__declspec(dllimport) int32_t  DwmSetWindowAttribute(void* hwnd, uint32_t attr, const void* pv, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  DwmGetWindowAttribute(void* hwnd, uint32_t attr, void* pv, uint32_t cb) noexcept;
__declspec(dllimport) int32_t  DwmExtendFrameIntoClientArea(void* hwnd, const Win64Margins* pMar) noexcept;
__declspec(dllimport) int32_t  DwmEnableBlurBehindWindow(void* hwnd, const Win64DwmBlurBehind* pBlur) noexcept;
__declspec(dllimport) int32_t  DwmGetCompositionTimingInfo(void* hwnd, Win64DwmTimingInfo* pInfo) noexcept;
__declspec(dllimport) int32_t  DwmFlush() noexcept;
__declspec(dllimport) int32_t  DwmGetColorizationColor(uint32_t* pClr, int32_t* pfOpaque) noexcept;
__declspec(dllimport) int32_t  DwmRegisterThumbnail(void* dst, void* src, void** phThumb) noexcept;
__declspec(dllimport) int32_t  DwmUpdateThumbnailProperties(void* hThumb, const Win64DwmThumbProps* pProps) noexcept;
__declspec(dllimport) int32_t  DwmQueryThumbnailSourceSize(void* hThumb, Win64Size* pSize) noexcept;
__declspec(dllimport) int32_t  DwmUnregisterThumbnail(void* hThumb) noexcept;

// --- Dynamic Imports: dxgi.dll (38th Known DLL!) ---
__declspec(dllimport) int32_t  CreateDXGIFactory1(const Win64Guid* riid, void** ppFactory) noexcept;
__declspec(dllimport) uint64_t DxgiCreateRawSwapChainHandleMica(uint64_t hwnd, uint32_t w, uint32_t h) noexcept;
__declspec(dllimport) int32_t  DxgiDestroyRawSwapChainHandleMica(uint64_t scHandle) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static constexpr Win64Guid kIidFactory1 = {0x770AAE78u,0xF26Fu,0x4DBAu,{0xA8,0x29,0x25,0x3C,0x83,0xD1,0xB3,0x87}};
static constexpr Win64Guid kIidSurface  = {0xCAFCB56Cu,0x6AC3u,0x4889u,{0xBF,0x47,0x9E,0x23,0xBB,0xD2,0x60,0xEC}};

static char   s_outBuf[512]{};
static size_t s_outLen = 0u;
static void AppCh(char c) noexcept { if (s_outLen + 1u < sizeof(s_outBuf)) s_outBuf[s_outLen++] = c; }
static void AppStr(const char* s) noexcept { while (*s) AppCh(*s++); }
static void Flush(void* hOut) noexcept {
    if (s_outLen > 0u) {
        uint32_t wr = 0u;
        WriteFile(hOut, s_outBuf, static_cast<uint32_t>(s_outLen), &wr, nullptr);
        s_outLen = 0u;
    }
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{}; size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u) AppCh(tmp[--n]);
}
static void AppHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (uint32_t i = 0u; i < digits; ++i) AppCh(kHex[(v >> ((digits - 1u - i) * 4u)) & 0xFu]);
}
static bool WContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == 0) return true;
    }
    return false;
}
static bool ContainsStr(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u; while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { m = false; break; }
        if (m) return true;
    }
    return false;
}

static bool RunChildCapture(
    const wchar_t* exePath, wchar_t* cmdLine, uint32_t* outExit,
    char* outBuf, size_t outCap, size_t* outBytes
) noexcept {
    void *hRd = nullptr, *hWr = nullptr;
    SecAttr sa{sizeof(SecAttr), nullptr, 1};
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = 0x00000100u;
    si.hStdOutput = hWr;
    si.hStdError  = hWr;

    ProcessInfo pi{};
    int32_t created = CreateProcessW(exePath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    CloseHandle(hWr);
    if (!created) { CloseHandle(hRd); return false; }

    (void)WaitForSingleObject(pi.hProcess, 30000u);
    uint32_t ec = 0xFFFFFFFFu;
    (void)GetExitCodeProcess(pi.hProcess, &ec);
    if (outExit) *outExit = ec;

    size_t total = 0u;
    while (total + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + total, static_cast<uint32_t>(outCap - 1u - total), &got, nullptr) || got == 0u) break;
        total += got;
    }
    if (outCap > 0u) outBuf[total] = '\0';
    if (outBytes) *outBytes = total;

    CloseHandle(hRd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

struct ApWorkerCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
    uint32_t          idx;
};

static uint32_t ApDwmDxgiWorker(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    if (!ctx) return 1u;
    ctx->cpuId = GetCurrentProcessorNumber();

    bool allOk = true;
    for (uint32_t k = 0u; k < 3u && allOk; ++k) {
        if (DwmFlush() != 0) { allOk = false; break; }
        void* hT = nullptr;
        void* w1 = reinterpret_cast<void*>(static_cast<uintptr_t>(0x79100u + ctx->idx * 16u + k));
        void* w2 = reinterpret_cast<void*>(static_cast<uintptr_t>(0x79200u + ctx->idx * 16u + k));
        if (DwmRegisterThumbnail(w1, w2, &hT) != 0 || !hT || DwmUnregisterThumbnail(hT) != 0) {
            allOk = false; break;
        }
        uint64_t scH = DxgiCreateRawSwapChainHandleMica(reinterpret_cast<uint64_t>(w1), 640u, 480u);
        if (scH == 0ULL || DxgiDestroyRawSwapChainHandleMica(scH) == 0) {
            allOk = false; break;
        }
    }
    ctx->ok = allOk ? 1u : 0u;
    return allOk ? 0u : 2u;
}

static void RunLeakChild() noexcept {
    // Leak 2 Ring-0 0x6C DWM Thumbnail handles + 2 Ring-0 0x6E DXGI SwapChain handles -> auto-reclaimed on exit!
    void *t1 = nullptr, *t2 = nullptr;
    void* w1 = reinterpret_cast<void*>(static_cast<uintptr_t>(0x79901u));
    void* w2 = reinterpret_cast<void*>(static_cast<uintptr_t>(0x79902u));
    int32_t okT = (DwmRegisterThumbnail(w1, w2, &t1) == 0 && DwmRegisterThumbnail(w2, w1, &t2) == 0 && t1 && t2) ? 1 : 0;
    uint64_t s1 = DxgiCreateRawSwapChainHandleMica(0x79901ULL, 800u, 600u);
    uint64_t s2 = DxgiCreateRawSwapChainHandleMica(0x79902ULL, 640u, 480u);
    bool tagsOk = ((reinterpret_cast<uint64_t>(t1) & 0xFF000000ULL) == micant::abi::MICA_DWM_THUMB_HANDLE_TAG) &&
                  ((s1 & 0xFF000000ULL) == micant::abi::MICA_DXGI_SWAPCHAIN_HANDLE_TAG);
    ExitProcess((okT && s1 != 0ULL && s2 != 0ULL && tagsOk) ? 0x7Du : 0xEEu);
}

} // namespace

void mainCRTStartup() noexcept {
    if (WContains(GetCommandLineW(), L"/dd-leak")) {
        RunLeakChild();
        return;
    }

    void* hOut = GetStdHandle(0xFFFFFFF5u);
    AppStr("=== [MILESTONE 79] Sovereign dwmapi.dll (37) + dxgi.dll (38) + Retail DWM/DXGI + 264-WDK ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;
    void* testHwnd  = reinterpret_cast<void*>(static_cast<uintptr_t>(0x00079010u));
    void* testHwnd2 = reinterpret_cast<void*>(static_cast<uintptr_t>(0x00079020u));

    // ------------------------------------------------------------------------
    // Test 1: Sovereign dwmapi.dll Composition, Dark/Mica Attributes, Margins, Blur & Timing
    // ------------------------------------------------------------------------
    {
        int32_t compEn = 0;
        uint32_t setDark = 1u, setMica = 2u, setCorner = 2u, setBorder = 0x00D47800u;
        uint32_t gotDark = 0u, gotMica = 0u, gotCorner = 0u, gotBorder = 0u;
        Win64Rect bounds{};
        Win64Margins mar{ -1, -1, -1, -1 };
        Win64DwmBlurBehind blur{ 1u, 1, nullptr, 0 };
        Win64DwmTimingInfo ti1{}, ti2{};
        ti1.cbSize = sizeof(ti1); ti2.cbSize = sizeof(ti2);
        uint32_t argb = 0u; int32_t opaque = 1;

        bool ok = (DwmIsCompositionEnabled(&compEn) == 0 && compEn == 1) &&
                  (DwmSetWindowAttribute(testHwnd, 20u, &setDark, 4u) == 0) &&
                  (DwmSetWindowAttribute(testHwnd, 38u, &setMica, 4u) == 0) &&
                  (DwmSetWindowAttribute(testHwnd, 33u, &setCorner, 4u) == 0) &&
                  (DwmSetWindowAttribute(testHwnd, 34u, &setBorder, 4u) == 0) &&
                  (DwmGetWindowAttribute(testHwnd, 20u, &gotDark, 4u) == 0 && gotDark == 1u) &&
                  (DwmGetWindowAttribute(testHwnd, 38u, &gotMica, 4u) == 0 && gotMica == 2u) &&
                  (DwmGetWindowAttribute(testHwnd, 33u, &gotCorner, 4u) == 0 && gotCorner == 2u) &&
                  (DwmGetWindowAttribute(testHwnd, 34u, &gotBorder, 4u) == 0 && gotBorder == 0x00D47800u) &&
                  (DwmGetWindowAttribute(testHwnd, 9u, &bounds, sizeof(bounds)) == 0 && bounds.right == 880 && bounds.bottom == 660) &&
                  (DwmExtendFrameIntoClientArea(testHwnd, &mar) == 0) &&
                  (DwmEnableBlurBehindWindow(testHwnd, &blur) == 0) &&
                  (DwmGetCompositionTimingInfo(testHwnd, &ti1) == 0) &&
                  (DwmFlush() == 0) &&
                  (DwmGetCompositionTimingInfo(testHwnd, &ti2) == 0) &&
                  (ti2.cRefresh == ti1.cRefresh + 1ULL && ti2.rateRefresh.num == 60000u) &&
                  (DwmGetColorizationColor(&argb, &opaque) == 0 && argb == 0xD90078D4u && opaque == 0);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign dwmapi.dll Composition/Attrs/Timing (dark=");
        AppDec(gotDark); AppStr(" mica="); AppDec(gotMica);
        AppStr(" ref="); AppDec(ti2.cRefresh); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign dwmapi.dll Ring-0 0x6C Thumbnail Lifecycle
    // ------------------------------------------------------------------------
    {
        void* hThumb = nullptr;
        Win64DwmThumbProps tp{ 7u, {0,0,400,300}, {0,0,800,600}, 240u, 1, 0 };
        Win64Size sz{};
        bool ok = (DwmRegisterThumbnail(testHwnd, testHwnd2, &hThumb) == 0 && hThumb != nullptr &&
                   ((reinterpret_cast<uint64_t>(hThumb) & 0xFF000000ULL) == micant::abi::MICA_DWM_THUMB_HANDLE_TAG) &&
                   DwmUpdateThumbnailProperties(hThumb, &tp) == 0 &&
                   DwmQueryThumbnailSourceSize(hThumb, &sz) == 0 && sz.cx == 800 && sz.cy == 600 &&
                   DwmUnregisterThumbnail(hThumb) == 0 &&
                   DwmUnregisterThumbnail(hThumb) != 0); // Double-unregister cleanly rejected!
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign dwmapi.dll 0x6C Thumbnail Lifecycle (src=");
        AppDec(static_cast<uint32_t>(sz.cx)); AppStr("x"); AppDec(static_cast<uint32_t>(sz.cy)); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign dxgi.dll WDDM 3.2 Factory1/Adapter1/Output Enumeration
    // ------------------------------------------------------------------------
    {
        void *pFacRaw = nullptr, *pAdapRaw = nullptr, *pOutRaw = nullptr, *pMiss = nullptr;
        Win64DxgiAdapterDesc1 ad{};
        Win64DxgiOutputDesc od{};
        uint32_t nModes = 0u;
        Win64DxgiModeDesc modes[2]{};
        bool ok = false;

        if (CreateDXGIFactory1(&kIidFactory1, &pFacRaw) == 0 && pFacRaw) {
            auto* fvt = static_cast<const DxgiFactory1Vtbl*>(static_cast<ComObj*>(pFacRaw)->lpVtbl);
            bool missOk = (static_cast<uint32_t>(fvt->EnumAdapters1(pFacRaw, 1u, &pMiss)) == 0x887A0002u);
            if (missOk && fvt->IsCurrent(pFacRaw) == 1 && fvt->EnumAdapters1(pFacRaw, 0u, &pAdapRaw) == 0 && pAdapRaw) {
                auto* avt = static_cast<const DxgiAdapter1Vtbl*>(static_cast<ComObj*>(pAdapRaw)->lpVtbl);
                if (avt->GetDesc1(pAdapRaw, &ad) == 0 && ad.vid == 0x1234u && ad.luid.lowPart == 0x4D494341u &&
                    avt->EnumOutputs(pAdapRaw, 0u, &pOutRaw) == 0 && pOutRaw) {
                    auto* ovt = static_cast<const DxgiOutputVtbl*>(static_cast<ComObj*>(pOutRaw)->lpVtbl);
                    ok = (ovt->GetDesc(pOutRaw, &od) == 0 && od.attached == 1 &&
                          od.coords.right == 1920 && od.coords.bottom == 1080 &&
                          ovt->GetDisplayModeList(pOutRaw, 87u, 0u, &nModes, nullptr) == 0 && nModes == 2u &&
                          ovt->GetDisplayModeList(pOutRaw, 87u, 0u, &nModes, modes) == 0 &&
                          modes[0].w == 1920u && modes[0].h == 1080u &&
                          ovt->WaitForVBlank(pOutRaw) == 0);
                    ovt->Release(pOutRaw);
                }
                avt->Release(pAdapRaw);
            }
            fvt->Release(pFacRaw);
        }
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign dxgi.dll WDDM 3.2 Adapter/Output Enum (gop=");
        AppDec(static_cast<uint32_t>(od.coords.right)); AppStr("x"); AppDec(static_cast<uint32_t>(od.coords.bottom));
        AppStr(" modes="); AppDec(nModes); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign dxgi.dll SwapChain Present, Surface Map/Unmap & ResizeBuffers
    // ------------------------------------------------------------------------
    {
        void *pFacRaw = nullptr, *pScRaw = nullptr, *pSurfRaw = nullptr;
        uint32_t presCnt = 0u;
        Win64DxgiSwapChainDesc resized{};
        bool ok = false;

        if (CreateDXGIFactory1(&kIidFactory1, &pFacRaw) == 0 && pFacRaw) {
            auto* fvt = static_cast<const DxgiFactory1Vtbl*>(static_cast<ComObj*>(pFacRaw)->lpVtbl);
            Win64DxgiSwapChainDesc scd{};
            scd.bufferDesc = { 800u, 600u, {60000u, 1000u}, 87u, 0u, 0u };
            scd.sampleDesc = { 1u, 0u };
            scd.usage = 0x20u; scd.count = 2u; scd.hwnd = testHwnd; scd.windowed = 1;

            if (fvt->CreateSwapChain(pFacRaw, pFacRaw, &scd, &pScRaw) == 0 && pScRaw) {
                auto* svt = static_cast<const DxgiSwapChainVtbl*>(static_cast<ComObj*>(pScRaw)->lpVtbl);
                if (svt->GetBuffer(pScRaw, 0u, &kIidSurface, &pSurfRaw) == 0 && pSurfRaw) {
                    auto* uvt = static_cast<const DxgiSurfaceVtbl*>(static_cast<ComObj*>(pSurfRaw)->lpVtbl);
                    Win64DxgiSurfaceDesc sd{};
                    Win64DxgiMappedRect mr{};
                    if (uvt->GetDesc(pSurfRaw, &sd) == 0 && sd.w == 800u && sd.h == 600u &&
                        uvt->Map(pSurfRaw, &mr, 3u) == 0 && mr.pBits != nullptr) {
                        *reinterpret_cast<uint32_t*>(mr.pBits) = 0xDEADBEEFu;
                        uint32_t readBack = *reinterpret_cast<uint32_t*>(mr.pBits);
                        uvt->Unmap(pSurfRaw);
                        Win64DxgiFrameStats fs{};
                        ok = (readBack == 0xDEADBEEFu &&
                              svt->Present(pScRaw, 1u, 0u) == 0 &&
                              svt->Present(pScRaw, 1u, 0u) == 0 &&
                              svt->GetLastPresentCount(pScRaw, &presCnt) == 0 && presCnt == 2u &&
                              svt->GetFrameStatistics(pScRaw, &fs) == 0 && fs.presCnt == 2u &&
                              svt->ResizeBuffers(pScRaw, 3u, 1280u, 720u, 87u, 0u) == 0 &&
                              svt->GetDesc(pScRaw, &resized) == 0 &&
                              resized.bufferDesc.w == 1280u && resized.bufferDesc.h == 720u && resized.count == 3u);
                    }
                    uvt->Release(pSurfRaw);
                }
                svt->Release(pScRaw);
            }
            fvt->Release(pFacRaw);
        }
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign dxgi.dll SwapChain/Surface/Resize (pres=");
        AppDec(presCnt); AppStr(" res="); AppDec(resized.bufferDesc.w); AppStr("x"); AppDec(resized.bufferDesc.h); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 Desktop DWM + DXGI Utility (Exit=0x79)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_dwm_dxgi_cxx23.exe";
        uint32_t ec = 0u;
        char childOut[512]{};
        size_t outLen = 0u;
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_dwm_dxgi_cxx23.exe", cmd, &ec, childOut, sizeof(childOut), &outLen);
        bool ok = (ran && ec == 0x79u &&
                   ContainsStr(childOut, outLen, "M79_UNMOD_DWM_DXGI: dwm=1 dark=1 mica=2 gop=1920x1080 modes=2 pres=2"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 DWM/DXGI Utility (exit=");
        AppHex(ec, 2u); AppStr(" out="); AppDec(outLen); AppStr("B)\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core AP Concurrent DWM/DXGI Stress & Dual 0x6C/0x6E Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDwmDxgi79Telemetry before{};
        (void)QueryDwmDxgi79TelemetryMica(&before);

        ApWorkerCtx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].idx = i;
            th[i] = CreateThread(nullptr, 0u, &ApDwmDxgiWorker, &ctx[i], 0u, nullptr);
        }
        uint32_t apOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], 15000u);
                CloseHandle(th[i]);
                if (ctx[i].ok) ++apOk;
            }
        }

        wchar_t leakCmd[] = L"win32_dwm_dxgi79_test.exe /dd-leak";
        uint32_t leakEc = 0u;
        char leakOut[64]{};
        size_t leakLen = 0u;
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_dwm_dxgi79_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaDwmDxgi79Telemetry after{};
        (void)QueryDwmDxgi79TelemetryMica(&after);
        uint32_t tRecl = after.dwmThumbsAutoReclaimed - before.dwmThumbsAutoReclaimed;
        uint32_t sRecl = after.dxgiSwapChainsAutoReclaimed - before.dxgiSwapChainsAutoReclaimed;

        bool ok = (apOk == 4u && ranLeak && leakEc == 0x7Du &&
                   tRecl == 2u && sRecl == 2u &&
                   after.dwmThumbsActive == 0u && after.dxgiSwapChainsActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: AP-Core DWM/DXGI & Dual 0x6C/0x6E Auto-Reclaim (workers=");
        AppDec(apOk); AppStr("/4 tRecl=+"); AppDec(tRecl); AppStr(" sRecl=+"); AppDec(sRecl); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 264-Export WDK Complete RTL_BITMAP Suite Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDwmDxgi79WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_DWMDXGI79_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioctlOk = DeviceIoControlMica(&req);
        bool ok = (ioctlOk != 0 &&
                   rep.magic == micant::abi::MICA_DWM_DXGI79_MAGIC &&
                   rep.wdkTotalExports == 264u &&
                   rep.setAllAndAreSetOk == 1u &&
                   rep.clearAllAndAreClearOk == 1u &&
                   rep.findClearIdx == 10u &&
                   rep.findSetIdx == 24u &&
                   rep.findSetAndClearIdx == 24u &&
                   rep.numClearBefore == 46u &&
                   rep.numClearAfter == 54u &&
                   rep.rangeNegCheckOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 264-Export WDK RTL_BITMAP Audit (wdk=");
        AppDec(rep.wdkTotalExports); AppStr(" clr="); AppDec(rep.findClearIdx);
        AppStr(" set="); AppDec(rep.findSetIdx); AppStr(" rem=");
        AppDec(rep.numClearBefore); AppStr("->"); AppDec(rep.numClearAfter); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak Milestone 79 Telemetry Seal
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDwmDxgi79Telemetry tel{};
        int32_t qOk = QueryDwmDxgi79TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_DWM_DXGI79_MAGIC &&
                   tel.dwmAttrSetsTotal >= 6u &&
                   tel.dwmFlushesTotal >= 4u &&
                   tel.dwmThumbsActive == 0u &&
                   tel.dwmThumbsAutoReclaimed >= 2u &&
                   tel.dxgiSwapChainsActive == 0u &&
                   tel.dxgiSwapChainsAutoReclaimed >= 2u &&
                   tel.dxgiPresentsTotal >= 4u &&
                   tel.dxgiVBlanksTotal >= 2u &&
                   tel.apDwmDxgiCalls >= 4u &&
                   tel.wdkDwmDxgiCalls >= 8u &&
                   tel.wdkExportCount == 264u &&
                   tel.knownDllCount == 38u &&
                   tel.apiSetContractCount >= 52u &&
                   tel.gopWidth == 1920u && tel.gopHeight == 1080u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M79 Telemetry (tAct="); AppDec(tel.dwmThumbsActive);
        AppStr(" sAct="); AppDec(tel.dxgiSwapChainsActive);
        AppStr(" recl="); AppDec(tel.dwmThumbsAutoReclaimed); AppStr("/"); AppDec(tel.dxgiSwapChainsAutoReclaimed);
        AppStr(" pres="); AppDec(tel.dxgiPresentsTotal);
        AppStr(" ap="); AppDec(tel.apDwmDxgiCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount);
        AppStr(" apisets="); AppDec(tel.apiSetContractCount);
        AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 79] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
