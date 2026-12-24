/**
 * @file win32_d3d12_dw81_test.cpp
 * @brief Milestone 81 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Sovereign dwrite.dll (41st Known DLL: FontCollection/Family/Font/Metrics/TextLayout/HitTest),
 *        Sovereign d3d12.dll (42nd Known DLL: Device/Queue/Alloc/Heap/Resource/RTV/CmdList/Fence/sret),
 *        Unmodified Retail C++23 Direct3D 12 + DirectWrite Utility (Exit=0x81),
 *        4-Core AP Concurrency & Dual 0x74/0x76 Handle Auto-Reclaim,
 *        Landmark 280-Export Unique WDK Audit (micadiag.sys 276 IAT, IOCTL 0x0022010C),
 *        and Zero-Leak M81 Ring-0 Telemetry (42 Known DLLs, 56 API-Sets, 280 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/d3d12_dwrite81.hpp"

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
struct Win64Luid { uint32_t lowPart; int32_t highPart; };
struct Win64SampleDesc { uint32_t count; uint32_t quality; };
struct Win64CmdQueueDesc { uint32_t type; int32_t priority; uint32_t flags; uint32_t nodeMask; };
struct Win64DescHeapDesc { uint32_t type; uint32_t numDescriptors; uint32_t flags; uint32_t nodeMask; };
struct Win64CpuDescHandle { size_t ptr; };
struct Win64GpuDescHandle { uint64_t ptr; };
struct Win64HeapProps { uint32_t type; uint32_t cpu; uint32_t pool; uint32_t cmask; uint32_t vmask; };
struct Win64ResDesc {
    uint32_t dimension; uint32_t pad0; uint64_t alignment; uint64_t width;
    uint32_t height; uint16_t depth; uint16_t mips; uint32_t format;
    Win64SampleDesc sample; uint32_t layout; uint32_t flags; uint32_t pad1;
};
struct Win64Range { size_t begin; size_t end; };

struct Win64FontMetrics {
    uint16_t designUnitsPerEm; uint16_t ascent; uint16_t descent; int16_t lineGap;
    uint16_t capHeight; uint16_t xHeight; int16_t underlinePos; uint16_t underlineThick;
    int16_t strikePos; uint16_t strikeThick;
};
struct Win64TextMetrics {
    float left; float top; float width; float widthTrail; float height;
    float layoutWidth; float layoutHeight; uint32_t maxBidi; uint32_t lineCount;
};
struct Win64HitTestMetrics {
    uint32_t textPosition; uint32_t length; float left; float top; float width; float height;
    uint32_t bidiLevel; int32_t isText; int32_t isTrimmed;
};
struct Win64LineMetrics {
    uint32_t length; uint32_t trailWs; uint32_t newlineLen;
    float height; float baseline; int32_t isTrimmed;
};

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
__declspec(dllimport) void*    CreateEventW(void* sa, int32_t manualReset, int32_t initState, const wchar_t* name) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryD3d12DWrite81TelemetryMica(micant::abi::MicaD3d12DWrite81Telemetry* outTel) noexcept;

// Sovereign d3d12.dll imports
__declspec(dllimport) int32_t  D3D12CreateDevice(void* pAdapter, uint32_t minFl, const Win64Guid* riid, void** ppDev) noexcept;
__declspec(dllimport) int32_t  D3D12SerializeRootSignature(const void* pRs, uint32_t ver, void** ppBlob, void** ppErr) noexcept;
__declspec(dllimport) uint64_t D3D12CreateRawDeviceHandleMica(uint32_t fl) noexcept;
__declspec(dllimport) int32_t  D3D12DestroyRawDeviceHandleMica(uint64_t h) noexcept;
__declspec(dllimport) uint64_t D3D12CreateRawFenceHandleMica(uint64_t initVal) noexcept;
__declspec(dllimport) int32_t  D3D12DestroyRawFenceHandleMica(uint64_t h) noexcept;
__declspec(dllimport) int32_t  D3D12QueryDeviceInfoMica(void* pDev, micant::abi::MicaD3d12DevInfo* outInfo) noexcept;

// Sovereign dwrite.dll imports
__declspec(dllimport) int32_t  DWriteCreateFactory(uint32_t factoryType, const Win64Guid* iid, void** factory) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static constexpr Win64Guid kIidD3d12Device   = {0x189819F1u,0x1DB6u,0x4B57u,{0xBE,0x54,0x18,0x21,0x33,0x9B,0x85,0xF7}};
static constexpr Win64Guid kIidD3d12Queue    = {0x0EC870A6u,0x5D7Eu,0x4C22u,{0x8C,0xFC,0x5B,0xAA,0xE0,0x76,0x16,0xED}};
static constexpr Win64Guid kIidD3d12Alloc    = {0x6102DEE4u,0xAF59u,0x4B09u,{0xB9,0x99,0xB4,0x4D,0x73,0xF0,0x9B,0x24}};
static constexpr Win64Guid kIidD3d12GfxList  = {0x5B160D0Fu,0xAC1Bu,0x4185u,{0x8B,0xA8,0xB3,0xAE,0x42,0xA5,0xA4,0x55}};
static constexpr Win64Guid kIidD3d12Fence    = {0x0A753DCFu,0xC4D8u,0x4B91u,{0xAD,0xF6,0xBE,0x5A,0x60,0xD9,0x5A,0x76}};
static constexpr Win64Guid kIidD3d12DescHeap = {0x8EFB471Du,0x616Cu,0x4F49u,{0x90,0xF7,0x12,0x7B,0xB7,0x63,0xFA,0x51}};
static constexpr Win64Guid kIidD3d12Resource = {0x696442BEu,0xA72Eu,0x4059u,{0xBC,0x79,0x5B,0x5C,0x98,0x04,0x0F,0xAD}};
static constexpr Win64Guid kIidD3d12RootSig  = {0xC54A6B66u,0x72DFu,0x4EE8u,{0x8B,0xE5,0xA9,0x46,0xA1,0x42,0x92,0x14}};
static constexpr Win64Guid kIidDWriteFactory = {0xB859EE5Au,0xD838u,0x4B5Bu,{0xA2,0xE8,0x1A,0xDC,0x7D,0x93,0xDB,0x48}};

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
static bool WideEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == 0 && b[i] == 0;
}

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

static uint32_t ApG81Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    bool allOk = true;
    for (uint32_t i = 0u; i < 6u; ++i) {
        uint64_t dh = D3D12CreateRawDeviceHandleMica(0xC100u);
        uint64_t fh = D3D12CreateRawFenceHandleMica(static_cast<uint64_t>(ctx->id) * 10ULL + i);
        if (dh == 0ULL || fh == 0ULL) allOk = false;
        if (dh != 0ULL && D3D12DestroyRawDeviceHandleMica(dh) == 0) allOk = false;
        if (fh != 0ULL && D3D12DestroyRawFenceHandleMica(fh) == 0) allOk = false;
    }
    __atomic_store_n(&ctx->ok, allOk ? 1u : 0u, __ATOMIC_RELEASE);
    return allOk ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Child leak mode: intentionally leak 2 D3D12 Device (0x74) + 2 D3D12 Fence (0x76) Ring-0 handles!
    if (HasWideSub(GetCommandLineW(), L"/g81-leak")) {
        uint64_t d1 = D3D12CreateRawDeviceHandleMica(0xC100u);
        uint64_t d2 = D3D12CreateRawDeviceHandleMica(0xC000u);
        uint64_t f1 = D3D12CreateRawFenceHandleMica(100ULL);
        uint64_t f2 = D3D12CreateRawFenceHandleMica(200ULL);
        ExitProcess((d1 != 0ULL && d2 != 0ULL && f1 != 0ULL && f2 != 0ULL) ? 0x7Fu : 1u);
    }

    AppStr("=== [MILESTONE 81] Sovereign dwrite.dll (41) + d3d12.dll (42) + Retail D3D12/DWrite + 280-WDK ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign d3d12.dll Device, Queue, Allocator, RTV Heap, RT, CmdList, Exec & Pixel Readback
    // ------------------------------------------------------------------------
    {
        void* pDev = nullptr;
        int32_t hr = D3D12CreateDevice(nullptr, 0xC100u, &kIidD3d12Device, &pDev);

        Win64CmdQueueDesc qd{ 0u, 0, 0u, 0u };
        void *pQ = nullptr, *pAlloc = nullptr, *pHeap = nullptr, *pRt = nullptr, *pCl = nullptr;
        if (hr == 0 && pDev) hr = VSlot<int32_t(*)(void*, const Win64CmdQueueDesc*, const Win64Guid*, void**)>(pDev, 8u)(pDev, &qd, &kIidD3d12Queue, &pQ);
        if (hr == 0 && pDev) hr = VSlot<int32_t(*)(void*, uint32_t, const Win64Guid*, void**)>(pDev, 9u)(pDev, 0u, &kIidD3d12Alloc, &pAlloc);

        Win64DescHeapDesc dhd{ 2u, 4u, 0u, 0u }; // RTV heap
        if (hr == 0 && pDev) hr = VSlot<int32_t(*)(void*, const Win64DescHeapDesc*, const Win64Guid*, void**)>(pDev, 14u)(pDev, &dhd, &kIidD3d12DescHeap, &pHeap);

        Win64CpuDescHandle cpuH{};
        if (pHeap) (void)VSlot<Win64CpuDescHandle*(*)(void*, Win64CpuDescHandle*)>(pHeap, 9u)(pHeap, &cpuH);

        Win64HeapProps hp{ 1u, 0u, 0u, 1u, 1u };
        Win64ResDesc rd{};
        rd.dimension = 3u; // Texture2D
        rd.width     = 64u;
        rd.height    = 64u;
        rd.depth     = 1u;
        rd.mips      = 1u;
        rd.format    = 87u; // BGRA8_UNORM
        rd.sample    = { 1u, 0u };
        if (hr == 0 && pDev) {
            hr = VSlot<int32_t(*)(void*, const Win64HeapProps*, uint32_t, const Win64ResDesc*, uint32_t, const void*, const Win64Guid*, void**)>(pDev, 27u)(
                pDev, &hp, 0u, &rd, 4u, nullptr, &kIidD3d12Resource, &pRt
            );
        }
        uint64_t gpuVa = pRt ? VSlot<uint64_t(*)(void*)>(pRt, 11u)(pRt) : 0ULL;
        if (pDev && pRt && cpuH.ptr != 0u) {
            VSlot<void(*)(void*, void*, const void*, Win64CpuDescHandle)>(pDev, 20u)(pDev, pRt, nullptr, cpuH);
        }
        if (hr == 0 && pDev && pAlloc) {
            hr = VSlot<int32_t(*)(void*, uint32_t, uint32_t, void*, void*, const Win64Guid*, void**)>(pDev, 12u)(
                pDev, 0u, 0u, pAlloc, nullptr, &kIidD3d12GfxList, &pCl
            );
        }

        if (hr == 0 && pCl && pQ) {
            uint8_t dummyBar[32]{};
            VSlot<void(*)(void*, uint32_t, const void*)>(pCl, 26u)(pCl, 2u, dummyBar);
            VSlot<void(*)(void*, uint32_t, const Win64CpuDescHandle*, int32_t, const void*)>(pCl, 46u)(pCl, 1u, &cpuH, 0, nullptr);
            float rgba[4] = { 0.25f, 0.50f, 0.75f, 1.0f };
            VSlot<void(*)(void*, Win64CpuDescHandle, const float*, uint32_t, const void*)>(pCl, 48u)(pCl, cpuH, rgba, 0u, nullptr);
            VSlot<void(*)(void*, uint32_t, uint32_t, uint32_t, uint32_t)>(pCl, 12u)(pCl, 6u, 1u, 0u, 0u);
            hr = VSlot<int32_t(*)(void*)>(pCl, 9u)(pCl);
            void* lists[1] = { pCl };
            VSlot<void(*)(void*, uint32_t, void* const*)>(pQ, 10u)(pQ, 1u, lists);
        }

        bool pixOk = false;
        if (pRt) {
            void* pBits = nullptr;
            if (VSlot<int32_t(*)(void*, uint32_t, const Win64Range*, void**)>(pRt, 8u)(pRt, 0u, nullptr, &pBits) == 0 && pBits) {
                const auto* px = static_cast<const uint8_t*>(pBits);
                // Corner (0,0) has clear color BGRA ~= (191, 128, 64, 255); center (20,20) has triangle draw!
                const uint8_t* tri = px + (20u * 64u + 20u) * 4u;
                pixOk = (px[0] >= 188u && px[0] <= 194u && px[1] >= 125u && px[1] <= 131u &&
                         px[2] >= 61u && px[2] <= 67u && px[3] == 255u && tri[0] == 0xF0u && tri[3] == 0xFFu);
                VSlot<void(*)(void*, uint32_t, const Win64Range*)>(pRt, 9u)(pRt, 0u, nullptr);
            }
        }

        micant::abi::MicaD3d12DevInfo info{};
        int32_t qOk = pDev ? D3D12QueryDeviceInfoMica(pDev, &info) : 0;

        bool ok = (hr == 0 && gpuVa != 0ULL && (gpuVa & 0xFFFFULL) == 0ULL && pixOk && qOk != 0 &&
                   info.featureLevel == 0xC100u && info.cmdListsExecuted == 1u &&
                   info.drawCalls == 1u && info.clearCalls == 1u && info.barriersSubmitted == 2u &&
                   info.lastRtCrc32 != 0u);
        ComRelease(pCl); ComRelease(pRt); ComRelease(pHeap); ComRelease(pAlloc); ComRelease(pQ); ComRelease(pDev);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign d3d12.dll Device/Queue/Heap/RT/CmdList/Exec (fl=");
        AppHex32(info.featureLevel); AppStr(" crc="); AppHex32(info.lastRtCrc32); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign d3d12.dll Fence/SetEventOnCompletion/Signal + RootSig + CopyResource + sret ABI
    // ------------------------------------------------------------------------
    {
        void* pDev = nullptr;
        int32_t hr = D3D12CreateDevice(nullptr, 0xC100u, &kIidD3d12Device, &pDev);

        Win64Luid luid{};
        if (pDev) (void)VSlot<Win64Luid*(*)(void*, Win64Luid*)>(pDev, 43u)(pDev, &luid);

        void *pBlob = nullptr, *pRs = nullptr;
        uint8_t dummyRs[40]{};
        if (hr == 0) hr = D3D12SerializeRootSignature(dummyRs, 1u, &pBlob, nullptr);
        if (hr == 0 && pDev && pBlob) {
            void*  bPtr = VSlot<void*(*)(void*)>(pBlob, 3u)(pBlob);
            size_t bSz  = VSlot<size_t(*)(void*)>(pBlob, 4u)(pBlob);
            hr = VSlot<int32_t(*)(void*, uint32_t, const void*, size_t, const Win64Guid*, void**)>(pDev, 16u)(
                pDev, 0u, bPtr, bSz, &kIidD3d12RootSig, &pRs
            );
        }

        Win64CmdQueueDesc qd{ 0u, 0, 0u, 0u };
        void *pQ = nullptr, *pAlloc = nullptr, *pCl = nullptr, *pSrc = nullptr, *pDst = nullptr, *pFence = nullptr;
        if (hr == 0 && pDev) hr = VSlot<int32_t(*)(void*, const Win64CmdQueueDesc*, const Win64Guid*, void**)>(pDev, 8u)(pDev, &qd, &kIidD3d12Queue, &pQ);
        if (hr == 0 && pDev) hr = VSlot<int32_t(*)(void*, uint32_t, const Win64Guid*, void**)>(pDev, 9u)(pDev, 0u, &kIidD3d12Alloc, &pAlloc);
        if (hr == 0 && pDev && pAlloc) hr = VSlot<int32_t(*)(void*, uint32_t, uint32_t, void*, void*, const Win64Guid*, void**)>(pDev, 12u)(pDev, 0u, 0u, pAlloc, nullptr, &kIidD3d12GfxList, &pCl);

        Win64HeapProps hp{ 2u, 0u, 0u, 1u, 1u }; // Upload
        Win64ResDesc bd{};
        bd.dimension = 1u; bd.width = 128u; bd.height = 1u; bd.depth = 1u; bd.mips = 1u; bd.sample = {1u, 0u}; bd.layout = 1u;
        if (hr == 0 && pDev) {
            hr |= VSlot<int32_t(*)(void*, const Win64HeapProps*, uint32_t, const Win64ResDesc*, uint32_t, const void*, const Win64Guid*, void**)>(pDev, 27u)(pDev, &hp, 0u, &bd, 0u, nullptr, &kIidD3d12Resource, &pSrc);
            hr |= VSlot<int32_t(*)(void*, const Win64HeapProps*, uint32_t, const Win64ResDesc*, uint32_t, const void*, const Win64Guid*, void**)>(pDev, 27u)(pDev, &hp, 0u, &bd, 0u, nullptr, &kIidD3d12Resource, &pDst);
        }

        bool copyOk = false;
        Win64ResDesc gotRd{};
        if (hr == 0 && pSrc && pDst && pCl && pQ) {
            (void)VSlot<Win64ResDesc*(*)(void*, Win64ResDesc*)>(pSrc, 10u)(pSrc, &gotRd);
            void* mSrc = nullptr;
            if (VSlot<int32_t(*)(void*, uint32_t, const Win64Range*, void**)>(pSrc, 8u)(pSrc, 0u, nullptr, &mSrc) == 0 && mSrc) {
                for (uint32_t i = 0u; i < 32u; ++i) static_cast<uint32_t*>(mSrc)[i] = 0x81810000u + i;
                VSlot<void(*)(void*, uint32_t, const Win64Range*)>(pSrc, 9u)(pSrc, 0u, nullptr);
            }
            VSlot<void(*)(void*, void*, void*)>(pCl, 17u)(pCl, pDst, pSrc);
            (void)VSlot<int32_t(*)(void*)>(pCl, 9u)(pCl);
            void* lists[1] = { pCl };
            VSlot<void(*)(void*, uint32_t, void* const*)>(pQ, 10u)(pQ, 1u, lists);
            void* mDst = nullptr;
            if (VSlot<int32_t(*)(void*, uint32_t, const Win64Range*, void**)>(pDst, 8u)(pDst, 0u, nullptr, &mDst) == 0 && mDst) {
                const auto* got = static_cast<const uint32_t*>(mDst);
                copyOk = (got[0] == 0x81810000u && got[31] == 0x8181001Fu);
                VSlot<void(*)(void*, uint32_t, const Win64Range*)>(pDst, 9u)(pDst, 0u, nullptr);
            }
        }

        uint64_t fVal = 0ULL;
        uint32_t waitSt = 0xFFFFFFFFu;
        if (hr == 0 && pDev && pQ) {
            hr = VSlot<int32_t(*)(void*, uint64_t, uint32_t, const Win64Guid*, void**)>(pDev, 36u)(pDev, 10ULL, 0u, &kIidD3d12Fence, &pFence);
            void* hEv = CreateEventW(nullptr, 0, 0, nullptr);
            if (hr == 0 && pFence && hEv) {
                hr |= VSlot<int32_t(*)(void*, uint64_t, void*)>(pFence, 9u)(pFence, 77ULL, hEv);
                hr |= VSlot<int32_t(*)(void*, void*, uint64_t)>(pQ, 14u)(pQ, pFence, 77ULL);
                waitSt = WaitForSingleObject(hEv, 5000u);
                fVal   = VSlot<uint64_t(*)(void*)>(pFence, 8u)(pFence);
            }
            if (hEv) (void)CloseHandle(hEv);
        }

        bool ok = (hr == 0 && luid.lowPart == 0x4D494341u && pRs != nullptr &&
                   gotRd.width == 128u && copyOk && waitSt == 0u && fVal == 77ULL);
        ComRelease(pFence); ComRelease(pDst); ComRelease(pSrc); ComRelease(pCl);
        ComRelease(pAlloc); ComRelease(pQ); ComRelease(pRs); ComRelease(pBlob); ComRelease(pDev);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign d3d12.dll Fence/Event/RootSig/Copy/sret ABI (fence=");
        AppDec(fVal); AppStr(" luid="); AppHex32(luid.lowPart); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign dwrite.dll System FontCollection, Family, Font, LocalizedStrings & Metrics
    // ------------------------------------------------------------------------
    {
        void *pFac = nullptr, *pColl = nullptr, *pFam = nullptr, *pNames = nullptr, *pFont = nullptr;
        int32_t hr = DWriteCreateFactory(0u, &kIidDWriteFactory, &pFac);
        if (hr == 0 && pFac) hr = VSlot<int32_t(*)(void*, void**, int32_t)>(pFac, 3u)(pFac, &pColl, 0);

        uint32_t famCnt = pColl ? VSlot<uint32_t(*)(void*)>(pColl, 3u)(pColl) : 0u;
        uint32_t idx = 0xFFFFFFFFu;
        int32_t exists = 0;
        if (pColl) (void)VSlot<int32_t(*)(void*, const wchar_t*, uint32_t*, int32_t*)>(pColl, 5u)(pColl, L"Cascadia Mono", &idx, &exists);
        if (hr == 0 && pColl && exists) hr = VSlot<int32_t(*)(void*, uint32_t, void**)>(pColl, 4u)(pColl, idx, &pFam);

        wchar_t famNameBuf[64]{};
        if (hr == 0 && pFam) {
            hr = VSlot<int32_t(*)(void*, void**)>(pFam, 6u)(pFam, &pNames);
            if (hr == 0 && pNames) hr = VSlot<int32_t(*)(void*, uint32_t, wchar_t*, uint32_t)>(pNames, 8u)(pNames, 0u, famNameBuf, 64u);
            hr |= VSlot<int32_t(*)(void*, uint32_t, void**)>(pFam, 5u)(pFam, 0u, &pFont);
        }

        Win64FontMetrics fm{};
        int32_t hasA = 0;
        if (pFont) {
            VSlot<void(*)(void*, Win64FontMetrics*)>(pFont, 11u)(pFont, &fm);
            (void)VSlot<int32_t(*)(void*, uint32_t, int32_t*)>(pFont, 12u)(pFont, static_cast<uint32_t>('M'), &hasA);
        }

        bool ok = (hr == 0 && famCnt == 3u && exists == 1 && idx == 2u &&
                   WideEq(famNameBuf, L"Cascadia Mono") && fm.designUnitsPerEm == 2048u && hasA == 1);
        ComRelease(pFont); ComRelease(pNames); ComRelease(pFam); ComRelease(pColl); ComRelease(pFac);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign dwrite.dll FontCollection/Family/Font/Metrics (fam=");
        AppDec(famCnt); AppStr(" upem="); AppDec(fm.designUnitsPerEm); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign dwrite.dll TextFormat & TextLayout Multi-Line Wrap, LineMetrics & HitTest
    // ------------------------------------------------------------------------
    {
        void *pFac = nullptr, *pFmt = nullptr, *pLay = nullptr;
        int32_t hr = DWriteCreateFactory(0u, &kIidDWriteFactory, &pFac);
        if (hr == 0 && pFac) {
            hr = VSlot<int32_t(*)(void*, const wchar_t*, void*, uint32_t, uint32_t, uint32_t, float, const wchar_t*, void**)>(pFac, 15u)(
                pFac, L"Consolas", nullptr, 400u, 0u, 5u, 20.0f, L"en-us", &pFmt
            );
        }
        static constexpr wchar_t kText[] = L"MicaNT DirectWrite\nLine Two Wraps Cleanly Across Box";
        uint32_t txtLen = 0u;
        while (kText[txtLen]) ++txtLen;
        if (hr == 0 && pFac && pFmt) {
            hr = VSlot<int32_t(*)(void*, const wchar_t*, uint32_t, void*, float, float, void**)>(pFac, 18u)(
                pFac, kText, txtLen, pFmt, 180.0f, 200.0f, &pLay
            );
        }

        Win64TextMetrics tm{};
        Win64LineMetrics lm[8]{};
        uint32_t actualLines = 0u;
        int32_t isTrail = 0, isInside = 0;
        Win64HitTestMetrics hm1{}, hm2{};
        float posX = 0.0f, posY = 0.0f;
        if (hr == 0 && pLay) {
            hr |= VSlot<int32_t(*)(void*, Win64TextMetrics*)>(pLay, 60u)(pLay, &tm);
            hr |= VSlot<int32_t(*)(void*, Win64LineMetrics*, uint32_t, uint32_t*)>(pLay, 59u)(pLay, lm, 8u, &actualLines);
            // fontSize=20 -> glyphW=12px -> px=37 -> col=3!
            hr |= VSlot<int32_t(*)(void*, float, float, int32_t*, int32_t*, Win64HitTestMetrics*)>(pLay, 64u)(pLay, 37.0f, 5.0f, &isTrail, &isInside, &hm1);
            hr |= VSlot<int32_t(*)(void*, uint32_t, int32_t, float*, float*, Win64HitTestMetrics*)>(pLay, 65u)(pLay, 5u, 0, &posX, &posY, &hm2);
        }

        bool ok = (hr == 0 && tm.lineCount >= 3u && actualLines == tm.lineCount &&
                   tm.width > 100.0f && isInside == 1 && hm1.textPosition == 3u &&
                   posX >= 59.0f && posX <= 61.0f);
        ComRelease(pLay); ComRelease(pFmt); ComRelease(pFac);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign dwrite.dll TextLayout Wrap/LineMetrics/HitTest (lines=");
        AppDec(tm.lineCount); AppStr(" hit="); AppDec(hm1.textPosition); AppStr(" x5="); AppDec(static_cast<uint32_t>(posX + 0.5f)); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 Direct3D 12 + DirectWrite Utility (Exit=0x81)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_d3d12_dwrite_cxx23.exe";
        uint32_t ec = 0u;
        char out[512]{};
        uint32_t outLen = 0u;
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_d3d12_dwrite_cxx23.exe", cmd, &ec, out, sizeof(out), &outLen);
        bool ok = (ran && ec == 0x81u && HasAsciiSub(out, outLen, "UNMOD_D3D12_DWRITE_OK"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 D3D12+DWrite Utility (exit=");
        AppHex32(ec); AppStr(" out="); AppDec(outLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core AP Concurrent D3D12/DWrite Stress & Dual 0x74/0x76 Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaD3d12DWrite81Telemetry before{};
        (void)QueryD3d12DWrite81TelemetryMica(&before);

        ApWorkerCtx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].id = i + 1u;
            th[i] = CreateThread(nullptr, 0u, &ApG81Worker, &ctx[i], 0u, nullptr);
        }
        uint32_t workersOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], WAIT_INF);
                (void)CloseHandle(th[i]);
            }
            if (__atomic_load_n(&ctx[i].ok, __ATOMIC_ACQUIRE) != 0u) ++workersOk;
        }

        wchar_t leakCmd[] = L"win32_d3d12_dw81_test.exe /g81-leak";
        uint32_t leakEc = 0u;
        char leakOut[64]{};
        uint32_t leakLen = 0u;
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_d3d12_dw81_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaD3d12DWrite81Telemetry after{};
        (void)QueryD3d12DWrite81TelemetryMica(&after);

        uint32_t dRecl = after.d3d12DevsAutoReclaimed   - before.d3d12DevsAutoReclaimed;
        uint32_t fRecl = after.d3d12FencesAutoReclaimed - before.d3d12FencesAutoReclaimed;
        bool ok = (workersOk == 4u && ranLeak && leakEc == 0x7Fu &&
                   dRecl == 2u && fRecl == 2u &&
                   after.d3d12DevsActive == 0u && after.d3d12FencesActive == 0u &&
                   after.apD3d12DwCalls >= 4u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: AP-Core D3D12/DWrite & Dual 0x74/0x76 Auto-Reclaim (workers=");
        AppDec(workersOk); AppStr("/4 dRecl=+"); AppDec(dRecl); AppStr(" fRecl=+"); AppDec(fRecl); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 280-Export Unique WDK Audit (micadiag.sys 276 IAT, IOCTL 0x0022010C)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaD3d12DWrite81WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_D3D12DW81_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_D3D12_DWRITE81_MAGIC &&
                   rep.wdkTotalExports == 280u &&
                   rep.crc32Observed == 0xCBF43926u &&
                   rep.upperCharOk == 1u &&
                   rep.strEqCmpOk == 1u &&
                   rep.strCopyUpperOk == 1u &&
                   rep.strPrefixOk == 1u &&
                   rep.int64UniHexOk == 1u &&
                   rep.int64UniDecOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 280-Export WDK CRC32/ANSI/Int64 Audit (wdk=");
        AppDec(rep.wdkTotalExports); AppStr(" crc="); AppHex32(rep.crc32Observed); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M81 Telemetry (42 Known DLLs, 56 API-Sets, 280 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaD3d12DWrite81Telemetry tel{};
        int32_t qOk = QueryD3d12DWrite81TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_D3D12_DWRITE81_MAGIC &&
                   tel.d3d12DevsActive == 0u &&
                   tel.d3d12FencesActive == 0u &&
                   tel.d3d12DevsAutoReclaimed >= 2u &&
                   tel.d3d12FencesAutoReclaimed >= 2u &&
                   tel.d3d12CmdListsExecTotal >= 3u &&
                   tel.d3d12FenceSignalsTotal >= 2u &&
                   tel.d3d12DrawsTotal >= 2u &&
                   tel.dwriteLayoutsTotal >= 2u &&
                   tel.dwriteGlyphsTotal >= 80u &&
                   tel.apD3d12DwCalls >= 4u &&
                   tel.wdkD3d12DwCalls >= 10u &&
                   tel.wdkExportCount == 280u &&
                   tel.knownDllCount == 42u &&
                   tel.apiSetContractCount >= 56u &&
                   tel.lastD3d12Crc32 != 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M81 Telemetry (dAct="); AppDec(tel.d3d12DevsActive);
        AppStr(" fAct="); AppDec(tel.d3d12FencesActive);
        AppStr(" recl="); AppDec(tel.d3d12DevsAutoReclaimed); AppStr("/"); AppDec(tel.d3d12FencesAutoReclaimed);
        AppStr(" exec="); AppDec(tel.d3d12CmdListsExecTotal);
        AppStr(" lay="); AppDec(tel.dwriteLayoutsTotal);
        AppStr(" ap="); AppDec(tel.apD3d12DwCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount);
        AppStr(" apisets="); AppDec(tel.apiSetContractCount); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 81] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
