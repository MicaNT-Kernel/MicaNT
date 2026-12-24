/**
 * @file dxgi.cpp
 * @brief Sovereign Windows NT x64 DirectX Graphics Infrastructure DLL
 *        (C:\Windows\System32\dxgi.dll, 38th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, exposing binary-exact
 * Win64 COM vtables for IDXGIFactory/1/2, IDXGIAdapter/1, IDXGIOutput, IDXGISwapChain,
 * and IDXGISurface backed by Ring-0 BareMetalDwmDxgi79Engine (SSN 0x10E, 0x6E SwapChain handles).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dwm_dxgi79.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDwmDxgiOpMica(micant::abi::MicaDwmDxgiOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

static constexpr uint32_t HEAP_ZERO_MEM = 0x00000008u;

static constexpr int32_t HR_S_OK                       = 0;
static constexpr int32_t HR_E_NOTIMPL                  = static_cast<int32_t>(0x80004001u);
static constexpr int32_t HR_E_NOINTERFACE              = static_cast<int32_t>(0x80004002u);
static constexpr int32_t HR_E_POINTER                  = static_cast<int32_t>(0x80004003u);
static constexpr int32_t HR_E_OUTOFMEMORY              = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t HR_E_INVALIDARG               = static_cast<int32_t>(0x80070057u);
static constexpr int32_t HR_DXGI_ERROR_INVALID_CALL    = static_cast<int32_t>(0x887A0001u);
static constexpr int32_t HR_DXGI_ERROR_NOT_FOUND       = static_cast<int32_t>(0x887A0002u);
static constexpr int32_t HR_DXGI_ERROR_UNSUPPORTED     = static_cast<int32_t>(0x887A0004u);

struct Win64Guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};
static_assert(sizeof(Win64Guid) == 16);

static constexpr Win64Guid kIidIUnknown           = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static constexpr Win64Guid kIidDxgiObject         = {0xAEC22FB8u,0x76F3u,0x4639u,{0x9B,0xE0,0x28,0xEB,0x43,0xA6,0x7A,0x2E}};
static constexpr Win64Guid kIidDxgiDeviceSubObj   = {0x3D3E0379u,0xF9DEu,0x4D58u,{0xBB,0x6C,0x18,0xD6,0x29,0x92,0xF1,0xA6}};
static constexpr Win64Guid kIidDxgiSurface        = {0xCAFCB56Cu,0x6AC3u,0x4889u,{0xBF,0x47,0x9E,0x23,0xBB,0xD2,0x60,0xEC}};
static constexpr Win64Guid kIidDxgiAdapter        = {0x2411E7E1u,0x12ACu,0x4CCFu,{0xBD,0x14,0x97,0x98,0xE8,0x53,0x4D,0xC0}};
static constexpr Win64Guid kIidDxgiAdapter1       = {0x29038F61u,0x3839u,0x4626u,{0x91,0xFD,0x08,0x68,0x79,0x01,0x1A,0x05}};
static constexpr Win64Guid kIidDxgiOutput         = {0xAE02EEDBu,0xC735u,0x4690u,{0x8D,0x52,0x5A,0x8D,0xC2,0x02,0x13,0xAA}};
static constexpr Win64Guid kIidDxgiSwapChain      = {0x310D36A0u,0xD2E7u,0x4C0Au,{0xAA,0x04,0x6A,0x9D,0x23,0xB8,0x88,0x6A}};
static constexpr Win64Guid kIidDxgiFactory        = {0x7B7166ECu,0x21C7u,0x44AEu,{0xB2,0x1A,0xC9,0xAE,0x32,0x1A,0xE3,0x69}};
static constexpr Win64Guid kIidDxgiFactory1       = {0x770AAE78u,0xF26Fu,0x4DBAu,{0xA8,0x29,0x25,0x3C,0x83,0xD1,0xB3,0x87}};
static constexpr Win64Guid kIidDxgiFactory2       = {0x50C83A1Cu,0xE072u,0x4C48u,{0x87,0xB0,0x36,0x30,0xFA,0x36,0xA6,0xD0}};

// Binary-exact Win64 DXGI Structures (natural alignment, verified against <dxgi1_2.h>)
struct Win64Luid { uint32_t lowPart; int32_t highPart; };
struct Win64Rect { int32_t left, top, right, bottom; };
struct Win64Rational { uint32_t numerator; uint32_t denominator; };

struct Win64DxgiModeDesc {
    uint32_t      width;
    uint32_t      height;
    Win64Rational refreshRate;
    uint32_t      format;
    uint32_t      scanlineOrdering;
    uint32_t      scaling;
};
static_assert(sizeof(Win64DxgiModeDesc) == 28);

struct Win64DxgiSampleDesc {
    uint32_t count;
    uint32_t quality;
};
static_assert(sizeof(Win64DxgiSampleDesc) == 8);

struct Win64DxgiSwapChainDesc {
    Win64DxgiModeDesc   bufferDesc;   // 0..27
    Win64DxgiSampleDesc sampleDesc;   // 28..35
    uint32_t            bufferUsage;  // 36
    uint32_t            bufferCount;  // 40
    uint32_t            pad0;         // 44
    void*               outputWindow; // 48
    int32_t             windowed;     // 56
    uint32_t            swapEffect;   // 60
    uint32_t            flags;        // 64
    uint32_t            pad1;         // 68
};
static_assert(sizeof(Win64DxgiSwapChainDesc) == 72);

struct Win64DxgiAdapterDesc {
    uint16_t  description[128];       // 0..255
    uint32_t  vendorId;               // 256
    uint32_t  deviceId;               // 260
    uint32_t  subSysId;               // 264
    uint32_t  revision;               // 268
    uint64_t  dedicatedVideoMemory;   // 272
    uint64_t  dedicatedSystemMemory;  // 280
    uint64_t  sharedSystemMemory;     // 288
    Win64Luid adapterLuid;            // 296..303
};
static_assert(sizeof(Win64DxgiAdapterDesc) == 304);

struct Win64DxgiAdapterDesc1 {
    uint16_t  description[128];       // 0..255
    uint32_t  vendorId;               // 256
    uint32_t  deviceId;               // 260
    uint32_t  subSysId;               // 264
    uint32_t  revision;               // 268
    uint64_t  dedicatedVideoMemory;   // 272
    uint64_t  dedicatedSystemMemory;  // 280
    uint64_t  sharedSystemMemory;     // 288
    Win64Luid adapterLuid;            // 296..303
    uint32_t  flags;                  // 304
    uint32_t  pad0;                   // 308
};
static_assert(sizeof(Win64DxgiAdapterDesc1) == 312);

struct Win64DxgiOutputDesc {
    uint16_t  deviceName[32];         // 0..63
    Win64Rect desktopCoordinates;     // 64..79
    int32_t   attachedToDesktop;      // 80
    uint32_t  rotation;               // 84
    void*     monitor;                // 88..95
};
static_assert(sizeof(Win64DxgiOutputDesc) == 96);

struct Win64DxgiSurfaceDesc {
    uint32_t            width;
    uint32_t            height;
    uint32_t            format;
    Win64DxgiSampleDesc sampleDesc;
};
static_assert(sizeof(Win64DxgiSurfaceDesc) == 20);

struct Win64DxgiMappedRect {
    int32_t  pitch;
    uint32_t pad0;
    uint8_t* pBits;
};
static_assert(sizeof(Win64DxgiMappedRect) == 16);

struct Win64DxgiFrameStats {
    uint32_t presentCount;
    uint32_t presentRefreshCount;
    uint32_t syncRefreshCount;
    uint32_t pad0;
    int64_t  syncQpcTime;
    int64_t  syncGpuTime;
};
static_assert(sizeof(Win64DxgiFrameStats) == 32);

static bool GuidEq(const Win64Guid* a, const Win64Guid* b) noexcept {
    if (!a || !b) return false;
    const auto* pa = reinterpret_cast<const uint8_t*>(a);
    const auto* pb = reinterpret_cast<const uint8_t*>(b);
    for (size_t i = 0u; i < 16u; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

static void AsciiToWide16(const char* src, uint16_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<uint16_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = 0u;
}

static uint32_t CallRing0(micant::abi::MicaDwmDxgiOpReq& req) noexcept {
    uint64_t st = NtDwmDxgiOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return 0x80070057u;
    return req.status;
}

// ============================================================================
// Forward Declarations of Sovereign DXGI COM Objects
// ============================================================================
struct DxgiSurfaceObj;
struct DxgiSwapChainObj;
struct DxgiOutputObj;
struct DxgiAdapterObj;
struct DxgiFactoryObj;

static int32_t StubSetPrivateData(void*, const Win64Guid*, uint32_t, const void*) noexcept { return HR_S_OK; }
static int32_t StubSetPrivateDataIface(void*, const Win64Guid*, const void*) noexcept { return HR_S_OK; }
static int32_t StubGetPrivateData(void*, const Win64Guid*, uint32_t*, void*) noexcept { return HR_DXGI_ERROR_NOT_FOUND; }
static int32_t StubGetParent(void*, const Win64Guid*, void** ppParent) noexcept {
    if (ppParent) *ppParent = nullptr;
    return HR_E_NOINTERFACE;
}
static int32_t StubGetDevice(void*, const Win64Guid*, void** ppDevice) noexcept {
    if (ppDevice) *ppDevice = nullptr;
    return HR_E_NOINTERFACE;
}

// ============================================================================
// 1. IDXGISurface (11 Vtable Slots)
// ============================================================================
struct DxgiSurfaceVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*GetParent)(void*, const Win64Guid*, void**);
    int32_t  (*GetDevice)(void*, const Win64Guid*, void**);
    int32_t  (*GetDesc)(void*, Win64DxgiSurfaceDesc*);
    int32_t  (*Map)(void*, Win64DxgiMappedRect*, uint32_t);
    int32_t  (*Unmap)(void*);
};

struct DxgiSurfaceObj {
    const DxgiSurfaceVtbl* lpVtbl;
    volatile uint32_t      refCount;
    Win64DxgiSurfaceDesc   desc;
    uint8_t*               pixels;
    uint32_t               pitch;
};

static int32_t SurfQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) ||
        GuidEq(riid, &kIidDxgiDeviceSubObj) || GuidEq(riid, &kIidDxgiSurface)) {
        auto* o = static_cast<DxgiSurfaceObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t SurfAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DxgiSurfaceObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t SurfRelease(void* self) noexcept {
    auto* o = static_cast<DxgiSurfaceObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->pixels) HeapFree(GetProcessHeap(), 0u, o->pixels);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static int32_t SurfGetDesc(void* self, Win64DxgiSurfaceDesc* pDesc) noexcept {
    if (!self || !pDesc) return HR_E_INVALIDARG;
    *pDesc = static_cast<DxgiSurfaceObj*>(self)->desc;
    return HR_S_OK;
}
static int32_t SurfMap(void* self, Win64DxgiMappedRect* pLockedRect, uint32_t /*flags*/) noexcept {
    if (!self || !pLockedRect) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiSurfaceObj*>(self);
    pLockedRect->pitch = static_cast<int32_t>(o->pitch);
    pLockedRect->pad0  = 0u;
    pLockedRect->pBits = o->pixels;
    return HR_S_OK;
}
static int32_t SurfUnmap(void* /*self*/) noexcept { return HR_S_OK; }

static const DxgiSurfaceVtbl kSurfVtbl = {
    &SurfQI, &SurfAddRef, &SurfRelease,
    &StubSetPrivateData, &StubSetPrivateDataIface, &StubGetPrivateData, &StubGetParent, &StubGetDevice,
    &SurfGetDesc, &SurfMap, &SurfUnmap
};

// ============================================================================
// 2. IDXGIOutput (19 Vtable Slots)
// ============================================================================
struct DxgiOutputVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*GetParent)(void*, const Win64Guid*, void**);
    int32_t  (*GetDesc)(void*, Win64DxgiOutputDesc*);
    int32_t  (*GetDisplayModeList)(void*, uint32_t, uint32_t, uint32_t*, Win64DxgiModeDesc*);
    int32_t  (*FindClosestMatchingMode)(void*, const Win64DxgiModeDesc*, Win64DxgiModeDesc*, void*);
    int32_t  (*WaitForVBlank)(void*);
    int32_t  (*TakeOwnership)(void*, void*, int32_t);
    void     (*ReleaseOwnership)(void*);
    int32_t  (*GetGammaControlCapabilities)(void*, void*);
    int32_t  (*SetGammaControl)(void*, const void*);
    int32_t  (*GetGammaControl)(void*, void*);
    int32_t  (*SetDisplaySurface)(void*, void*);
    int32_t  (*GetDisplaySurfaceData)(void*, void*);
    int32_t  (*GetFrameStatistics)(void*, Win64DxgiFrameStats*);
};

struct DxgiOutputObj {
    const DxgiOutputVtbl* lpVtbl;
    volatile uint32_t     refCount;
};

static int32_t OutQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) || GuidEq(riid, &kIidDxgiOutput)) {
        auto* o = static_cast<DxgiOutputObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t OutAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DxgiOutputObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t OutRelease(void* self) noexcept {
    auto* o = static_cast<DxgiOutputObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) HeapFree(GetProcessHeap(), 0u, o);
    return r;
}
static int32_t OutGetDesc(void* /*self*/, Win64DxgiOutputDesc* pDesc) noexcept {
    if (!pDesc) return HR_E_INVALIDARG;
    micant::abi::MicaDxgiOutputInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_QUERY_OUTPUT;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallRing0(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    memset(pDesc, 0, sizeof(*pDesc));
    AsciiToWide16(info.deviceName, pDesc->deviceName, 32u);
    pDesc->desktopCoordinates.left   = info.left;
    pDesc->desktopCoordinates.top    = info.top;
    pDesc->desktopCoordinates.right  = info.right;
    pDesc->desktopCoordinates.bottom = info.bottom;
    pDesc->attachedToDesktop         = info.attachedToDesktop ? 1 : 0;
    pDesc->rotation                  = info.rotation;
    pDesc->monitor                   = reinterpret_cast<void*>(0x00010001ULL);
    return HR_S_OK;
}
static int32_t OutGetDisplayModeList(
    void* /*self*/, uint32_t enumFormat, uint32_t /*flags*/, uint32_t* pNumModes, Win64DxgiModeDesc* pDesc
) noexcept {
    if (!pNumModes) return HR_E_INVALIDARG;
    // Canonical 32-bit BGRA (87) / RGBA (28) modes backed by live UEFI GOP
    if (enumFormat != 87u && enumFormat != 28u) {
        *pNumModes = 0u;
        return HR_S_OK;
    }
    micant::abi::MicaDxgiOutputInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_QUERY_OUTPUT;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    (void)CallRing0(req);
    uint32_t gopW = (info.right > info.left) ? static_cast<uint32_t>(info.right - info.left) : 1920u;
    uint32_t gopH = (info.bottom > info.top) ? static_cast<uint32_t>(info.bottom - info.top) : 1080u;

    if (!pDesc) {
        *pNumModes = 2u;
        return HR_S_OK;
    }
    uint32_t cap = *pNumModes;
    if (cap >= 1u) {
        pDesc[0] = { gopW, gopH, { 60000u, 1000u }, enumFormat, 1u, 1u };
    }
    if (cap >= 2u) {
        pDesc[1] = { 1280u, 720u, { 60000u, 1000u }, enumFormat, 1u, 1u };
    }
    *pNumModes = (cap >= 2u) ? 2u : cap;
    return HR_S_OK;
}
static int32_t OutFindClosestMode(
    void* /*self*/, const Win64DxgiModeDesc* pModeToMatch, Win64DxgiModeDesc* pClosest, void* /*dev*/
) noexcept {
    if (!pModeToMatch || !pClosest) return HR_E_INVALIDARG;
    *pClosest = *pModeToMatch;
    if (pClosest->width == 0u)  pClosest->width  = 1920u;
    if (pClosest->height == 0u) pClosest->height = 1080u;
    if (pClosest->refreshRate.numerator == 0u) {
        pClosest->refreshRate.numerator   = 60000u;
        pClosest->refreshRate.denominator = 1000u;
    }
    if (pClosest->format == 0u) pClosest->format = 87u;
    return HR_S_OK;
}
static int32_t OutWaitForVBlank(void* /*self*/) noexcept {
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op = micant::abi::MICA_DD_OP_DXGI_WAIT_VBLANK;
    return static_cast<int32_t>(CallRing0(req));
}
static int32_t OutTakeOwnership(void*, void*, int32_t) noexcept { return HR_S_OK; }
static void    OutReleaseOwnership(void*) noexcept {}
static int32_t OutNotImpl1(void*, void*) noexcept { return HR_E_NOTIMPL; }
static int32_t OutNotImplC(void*, const void*) noexcept { return HR_E_NOTIMPL; }
static int32_t OutGetFrameStats(void* /*self*/, Win64DxgiFrameStats* pStats) noexcept {
    if (!pStats) return HR_E_INVALIDARG;
    micant::abi::MicaDxgiOutputInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_QUERY_OUTPUT;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallRing0(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    memset(pStats, 0, sizeof(*pStats));
    pStats->presentRefreshCount = static_cast<uint32_t>(info.vblankCount);
    pStats->syncRefreshCount    = static_cast<uint32_t>(info.vblankCount);
    pStats->syncQpcTime         = static_cast<int64_t>(info.lastVBlankQpc);
    return HR_S_OK;
}

static const DxgiOutputVtbl kOutVtbl = {
    &OutQI, &OutAddRef, &OutRelease,
    &StubSetPrivateData, &StubSetPrivateDataIface, &StubGetPrivateData, &StubGetParent,
    &OutGetDesc, &OutGetDisplayModeList, &OutFindClosestMode, &OutWaitForVBlank,
    &OutTakeOwnership, &OutReleaseOwnership, &OutNotImpl1, &OutNotImplC, &OutNotImpl1,
    &OutNotImpl1, &OutNotImpl1, &OutGetFrameStats
};

// ============================================================================
// 3. IDXGIAdapter1 (11 Vtable Slots)
// ============================================================================
struct DxgiAdapter1Vtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*GetParent)(void*, const Win64Guid*, void**);
    int32_t  (*EnumOutputs)(void*, uint32_t, void**);
    int32_t  (*GetDesc)(void*, Win64DxgiAdapterDesc*);
    int32_t  (*CheckInterfaceSupport)(void*, const Win64Guid*, int64_t*);
    int32_t  (*GetDesc1)(void*, Win64DxgiAdapterDesc1*);
};

struct DxgiAdapterObj {
    const DxgiAdapter1Vtbl* lpVtbl;
    volatile uint32_t       refCount;
};

static int32_t AdapQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) ||
        GuidEq(riid, &kIidDxgiAdapter) || GuidEq(riid, &kIidDxgiAdapter1)) {
        auto* o = static_cast<DxgiAdapterObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t AdapAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DxgiAdapterObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t AdapRelease(void* self) noexcept {
    auto* o = static_cast<DxgiAdapterObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) HeapFree(GetProcessHeap(), 0u, o);
    return r;
}
static int32_t AdapEnumOutputs(void* /*self*/, uint32_t outputIdx, void** ppOutput) noexcept {
    if (!ppOutput) return HR_E_POINTER;
    *ppOutput = nullptr;
    if (outputIdx != 0u) return HR_DXGI_ERROR_NOT_FOUND;
    auto* out = static_cast<DxgiOutputObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(DxgiOutputObj)));
    if (!out) return HR_E_OUTOFMEMORY;
    out->lpVtbl   = &kOutVtbl;
    out->refCount = 1u;
    *ppOutput = out;
    return HR_S_OK;
}
static int32_t AdapGetDesc1(void* /*self*/, Win64DxgiAdapterDesc1* pDesc) noexcept {
    if (!pDesc) return HR_E_INVALIDARG;
    micant::abi::MicaDxgiAdapterInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_QUERY_ADAPTER;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallRing0(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    memset(pDesc, 0, sizeof(*pDesc));
    AsciiToWide16(info.description, pDesc->description, 128u);
    pDesc->vendorId              = info.vendorId;
    pDesc->deviceId              = info.deviceId;
    pDesc->subSysId              = info.subSysId;
    pDesc->revision              = info.revision;
    pDesc->dedicatedVideoMemory  = info.dedicatedVideoMemory;
    pDesc->dedicatedSystemMemory = info.dedicatedSystemMemory;
    pDesc->sharedSystemMemory    = info.sharedSystemMemory;
    pDesc->adapterLuid.lowPart   = info.luidLow;
    pDesc->adapterLuid.highPart  = info.luidHigh;
    pDesc->flags                 = info.flags;
    return HR_S_OK;
}
static int32_t AdapGetDesc(void* self, Win64DxgiAdapterDesc* pDesc) noexcept {
    if (!pDesc) return HR_E_INVALIDARG;
    Win64DxgiAdapterDesc1 d1{};
    int32_t hr = AdapGetDesc1(self, &d1);
    if (hr < 0) return hr;
    memcpy(pDesc, &d1, sizeof(Win64DxgiAdapterDesc));
    return HR_S_OK;
}
static int32_t AdapCheckIfaceSupport(void*, const Win64Guid*, int64_t* pUmdVer) noexcept {
    if (pUmdVer) *pUmdVer = 0x000A000065F40000LL; // WDDM 10.0.26100.0
    return HR_S_OK;
}

static const DxgiAdapter1Vtbl kAdapVtbl = {
    &AdapQI, &AdapAddRef, &AdapRelease,
    &StubSetPrivateData, &StubSetPrivateDataIface, &StubGetPrivateData, &StubGetParent,
    &AdapEnumOutputs, &AdapGetDesc, &AdapCheckIfaceSupport, &AdapGetDesc1
};

// ============================================================================
// 4. IDXGISwapChain (18 Vtable Slots, Backed by Ring-0 0x6E Handle!)
// ============================================================================
struct DxgiSwapChainVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*GetParent)(void*, const Win64Guid*, void**);
    int32_t  (*GetDevice)(void*, const Win64Guid*, void**);
    int32_t  (*Present)(void*, uint32_t, uint32_t);
    int32_t  (*GetBuffer)(void*, uint32_t, const Win64Guid*, void**);
    int32_t  (*SetFullscreenState)(void*, int32_t, void*);
    int32_t  (*GetFullscreenState)(void*, int32_t*, void**);
    int32_t  (*GetDesc)(void*, Win64DxgiSwapChainDesc*);
    int32_t  (*ResizeBuffers)(void*, uint32_t, uint32_t, uint32_t, uint32_t, uint32_t);
    int32_t  (*ResizeTarget)(void*, const Win64DxgiModeDesc*);
    int32_t  (*GetContainingOutput)(void*, void**);
    int32_t  (*GetFrameStatistics)(void*, Win64DxgiFrameStats*);
    int32_t  (*GetLastPresentCount)(void*, uint32_t*);
};

struct DxgiSwapChainObj {
    const DxgiSwapChainVtbl* lpVtbl;
    volatile uint32_t        refCount;
    uint64_t                 r0Handle;
    Win64DxgiSwapChainDesc   desc;
    int32_t                  fullscreen;
    uint32_t                 lastPresentCount;
    DxgiSurfaceObj*          backBuffer;
};

static int32_t ScQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) ||
        GuidEq(riid, &kIidDxgiDeviceSubObj) || GuidEq(riid, &kIidDxgiSwapChain)) {
        auto* o = static_cast<DxgiSwapChainObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t ScAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DxgiSwapChainObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t ScRelease(void* self) noexcept {
    auto* o = static_cast<DxgiSwapChainObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->r0Handle != 0ULL) {
            micant::abi::MicaDwmDxgiOpReq req{};
            req.op     = micant::abi::MICA_DD_OP_DXGI_SC_DESTROY;
            req.handle = o->r0Handle;
            (void)CallRing0(req);
            o->r0Handle = 0ULL;
        }
        if (o->backBuffer) {
            SurfRelease(o->backBuffer);
            o->backBuffer = nullptr;
        }
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static int32_t ScPresent(void* self, uint32_t syncInterval, uint32_t /*flags*/) noexcept {
    if (!self) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiSwapChainObj*>(self);
    micant::abi::MicaDxgiSwapChainInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_SC_PRESENT;
    req.handle      = o->r0Handle;
    req.param1      = syncInterval;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallRing0(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    o->lastPresentCount = info.presentCount;
    return HR_S_OK;
}
static int32_t ScGetBuffer(void* self, uint32_t bufferIdx, const Win64Guid* riid, void** ppSurface) noexcept {
    if (!ppSurface) return HR_E_POINTER;
    *ppSurface = nullptr;
    if (!self || !riid || bufferIdx != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    auto* o = static_cast<DxgiSwapChainObj*>(self);
    if (!o->backBuffer) return HR_E_OUTOFMEMORY;
    return SurfQI(o->backBuffer, riid, ppSurface);
}
static int32_t ScSetFullscreen(void* self, int32_t fs, void* /*target*/) noexcept {
    if (!self) return HR_E_INVALIDARG;
    static_cast<DxgiSwapChainObj*>(self)->fullscreen = fs ? 1 : 0;
    return HR_S_OK;
}
static int32_t ScGetFullscreen(void* self, int32_t* pFs, void** ppTarget) noexcept {
    if (!self) return HR_E_INVALIDARG;
    if (pFs) *pFs = static_cast<DxgiSwapChainObj*>(self)->fullscreen;
    if (ppTarget) *ppTarget = nullptr;
    return HR_S_OK;
}
static int32_t ScGetDesc(void* self, Win64DxgiSwapChainDesc* pDesc) noexcept {
    if (!self || !pDesc) return HR_E_INVALIDARG;
    *pDesc = static_cast<DxgiSwapChainObj*>(self)->desc;
    return HR_S_OK;
}
static int32_t ScResizeBuffers(
    void* self, uint32_t bufCnt, uint32_t w, uint32_t h, uint32_t newFmt, uint32_t flags
) noexcept {
    if (!self) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiSwapChainObj*>(self);
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DXGI_SC_RESIZE;
    req.handle = o->r0Handle;
    req.param1 = w;
    req.param2 = h;
    req.param3 = newFmt;
    req.param4 = bufCnt;
    req.val32  = flags;
    if (CallRing0(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    if (bufCnt) o->desc.bufferCount       = bufCnt;
    if (w)      o->desc.bufferDesc.width  = w;
    if (h)      o->desc.bufferDesc.height = h;
    if (newFmt) o->desc.bufferDesc.format = newFmt;
    o->desc.flags = flags;
    if (o->backBuffer) {
        if (w)      o->backBuffer->desc.width  = w;
        if (h)      o->backBuffer->desc.height = h;
        if (newFmt) o->backBuffer->desc.format = newFmt;
    }
    return HR_S_OK;
}
static int32_t ScResizeTarget(void* self, const Win64DxgiModeDesc* pNew) noexcept {
    if (!self || !pNew) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiSwapChainObj*>(self);
    if (pNew->width)  o->desc.bufferDesc.width  = pNew->width;
    if (pNew->height) o->desc.bufferDesc.height = pNew->height;
    return HR_S_OK;
}
static int32_t ScGetContainingOutput(void* /*self*/, void** ppOut) noexcept {
    return AdapEnumOutputs(nullptr, 0u, ppOut);
}
static int32_t ScGetFrameStats(void* self, Win64DxgiFrameStats* pStats) noexcept {
    if (!self || !pStats) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiSwapChainObj*>(self);
    micant::abi::MicaDxgiSwapChainInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_SC_STATS;
    req.handle      = o->r0Handle;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallRing0(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    memset(pStats, 0, sizeof(*pStats));
    pStats->presentCount        = info.presentCount;
    pStats->presentRefreshCount = info.syncRefreshCount;
    pStats->syncRefreshCount    = info.syncRefreshCount;
    pStats->syncQpcTime         = static_cast<int64_t>(info.lastPresentQpc);
    return HR_S_OK;
}
static int32_t ScGetLastPresentCount(void* self, uint32_t* pLast) noexcept {
    if (!self || !pLast) return HR_E_INVALIDARG;
    *pLast = static_cast<DxgiSwapChainObj*>(self)->lastPresentCount;
    return HR_S_OK;
}

static const DxgiSwapChainVtbl kScVtbl = {
    &ScQI, &ScAddRef, &ScRelease,
    &StubSetPrivateData, &StubSetPrivateDataIface, &StubGetPrivateData, &StubGetParent, &StubGetDevice,
    &ScPresent, &ScGetBuffer, &ScSetFullscreen, &ScGetFullscreen,
    &ScGetDesc, &ScResizeBuffers, &ScResizeTarget, &ScGetContainingOutput,
    &ScGetFrameStats, &ScGetLastPresentCount
};

// ============================================================================
// 5. IDXGIFactory2 (25 Vtable Slots: Serves IDXGIFactory / 1 / 2!)
// ============================================================================
struct DxgiFactory2Vtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*GetParent)(void*, const Win64Guid*, void**);
    int32_t  (*EnumAdapters)(void*, uint32_t, void**);
    int32_t  (*MakeWindowAssociation)(void*, void*, uint32_t);
    int32_t  (*GetWindowAssociation)(void*, void**);
    int32_t  (*CreateSwapChain)(void*, void*, const Win64DxgiSwapChainDesc*, void**);
    int32_t  (*CreateSoftwareAdapter)(void*, void*, void**);
    int32_t  (*EnumAdapters1)(void*, uint32_t, void**);
    int32_t  (*IsCurrent)(void*);
    int32_t  (*IsWindowedStereoEnabled)(void*);
    int32_t  (*CreateSwapChainForHwnd)(void*, void*, void*, const void*, const void*, void*, void**);
    int32_t  (*CreateSwapChainForCoreWindow)(void*, void*, void*, const void*, void*, void**);
    int32_t  (*GetSharedResourceAdapterLuid)(void*, void*, Win64Luid*);
    int32_t  (*RegisterStereoStatusWindow)(void*, void*, uint32_t, uint32_t*);
    int32_t  (*RegisterStereoStatusEvent)(void*, void*, uint32_t*);
    void     (*UnregisterStereoStatus)(void*, uint32_t);
    int32_t  (*RegisterOcclusionStatusWindow)(void*, void*, uint32_t, uint32_t*);
    int32_t  (*RegisterOcclusionStatusEvent)(void*, void*, uint32_t*);
    void     (*UnregisterOcclusionStatus)(void*, uint32_t);
    int32_t  (*CreateSwapChainForComposition)(void*, void*, const void*, void*, void**);
};

struct DxgiFactoryObj {
    const DxgiFactory2Vtbl* lpVtbl;
    volatile uint32_t       refCount;
    void*                   assocHwnd;
    uint32_t                assocFlags;
};

static int32_t FacQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) ||
        GuidEq(riid, &kIidDxgiFactory) || GuidEq(riid, &kIidDxgiFactory1) || GuidEq(riid, &kIidDxgiFactory2)) {
        auto* o = static_cast<DxgiFactoryObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t FacAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DxgiFactoryObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t FacRelease(void* self) noexcept {
    auto* o = static_cast<DxgiFactoryObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) HeapFree(GetProcessHeap(), 0u, o);
    return r;
}
static int32_t FacEnumAdapters1(void* /*self*/, uint32_t idx, void** ppAdapter) noexcept {
    if (!ppAdapter) return HR_E_POINTER;
    *ppAdapter = nullptr;
    if (idx != 0u) return HR_DXGI_ERROR_NOT_FOUND;
    auto* a = static_cast<DxgiAdapterObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(DxgiAdapterObj)));
    if (!a) return HR_E_OUTOFMEMORY;
    a->lpVtbl   = &kAdapVtbl;
    a->refCount = 1u;
    *ppAdapter = a;
    return HR_S_OK;
}
static int32_t FacEnumAdapters(void* self, uint32_t idx, void** ppAdapter) noexcept {
    return FacEnumAdapters1(self, idx, ppAdapter);
}
static int32_t FacMakeWindowAssoc(void* self, void* hwnd, uint32_t flags) noexcept {
    if (!self) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiFactoryObj*>(self);
    o->assocHwnd  = hwnd;
    o->assocFlags = flags;
    return HR_S_OK;
}
static int32_t FacGetWindowAssoc(void* self, void** pHwnd) noexcept {
    if (!self || !pHwnd) return HR_E_INVALIDARG;
    *pHwnd = static_cast<DxgiFactoryObj*>(self)->assocHwnd;
    return HR_S_OK;
}
static int32_t FacCreateSwapChain(
    void* /*self*/, void* pDevice, const Win64DxgiSwapChainDesc* pDesc, void** ppSwapChain
) noexcept {
    if (!ppSwapChain) return HR_E_POINTER;
    *ppSwapChain = nullptr;
    if (!pDevice || !pDesc) return HR_E_INVALIDARG;

    uint32_t w = pDesc->bufferDesc.width  ? pDesc->bufferDesc.width  : 640u;
    uint32_t h = pDesc->bufferDesc.height ? pDesc->bufferDesc.height : 480u;
    uint32_t fmt = pDesc->bufferDesc.format ? pDesc->bufferDesc.format : 87u;
    uint32_t bc = pDesc->bufferCount ? pDesc->bufferCount : 2u;

    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DXGI_SC_CREATE;
    req.hwnd   = reinterpret_cast<uint64_t>(pDesc->outputWindow);
    req.param1 = w;
    req.param2 = h;
    req.param3 = fmt;
    req.param4 = bc;
    req.val32  = (pDesc->windowed ? 1u : 0u) | ((pDesc->swapEffect & 0xFFu) << 8);
    req.mLeft  = static_cast<int32_t>(pDesc->flags);
    uint32_t hr = CallRing0(req);
    if (hr != 0u || req.handle == 0ULL) return HR_E_OUTOFMEMORY;

    auto* sc = static_cast<DxgiSwapChainObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(DxgiSwapChainObj)));
    if (!sc) {
        micant::abi::MicaDwmDxgiOpReq d{};
        d.op = micant::abi::MICA_DD_OP_DXGI_SC_DESTROY; d.handle = req.handle;
        (void)CallRing0(d);
        return HR_E_OUTOFMEMORY;
    }

    auto* surf = static_cast<DxgiSurfaceObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(DxgiSurfaceObj)));
    if (surf) {
        surf->lpVtbl             = &kSurfVtbl;
        surf->refCount           = 1u;
        surf->desc.width         = w;
        surf->desc.height        = h;
        surf->desc.format        = fmt;
        surf->desc.sampleDesc    = { pDesc->sampleDesc.count ? pDesc->sampleDesc.count : 1u, pDesc->sampleDesc.quality };
        uint32_t surfW           = (w > 128u) ? 128u : w;
        uint32_t surfH           = (h > 128u) ? 128u : h;
        surf->pitch              = surfW * 4u;
        surf->pixels             = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, static_cast<size_t>(surf->pitch) * surfH));
    }

    sc->lpVtbl           = &kScVtbl;
    sc->refCount         = 1u;
    sc->r0Handle         = req.handle;
    sc->desc             = *pDesc;
    sc->desc.bufferDesc.width  = w;
    sc->desc.bufferDesc.height = h;
    sc->desc.bufferDesc.format = fmt;
    sc->desc.bufferCount       = bc;
    sc->fullscreen       = pDesc->windowed ? 0 : 1;
    sc->lastPresentCount = 0u;
    sc->backBuffer       = surf;
    *ppSwapChain         = sc;
    return HR_S_OK;
}
static int32_t FacCreateSwAdapter(void*, void*, void** ppA) noexcept { return FacEnumAdapters1(nullptr, 0u, ppA); }
static int32_t FacIsCurrent(void*) noexcept { return 1; }
static int32_t FacStereo(void*) noexcept { return 0; }
static int32_t FacCreateScHwnd(void* self, void* dev, void* hwnd, const void* /*d1*/, const void*, void*, void** ppSc) noexcept {
    Win64DxgiSwapChainDesc d{};
    d.bufferDesc = { 640u, 480u, {60000u, 1000u}, 87u, 0u, 0u };
    d.sampleDesc = { 1u, 0u };
    d.bufferUsage = 0x20u;
    d.bufferCount = 2u;
    d.outputWindow = hwnd;
    d.windowed = 1;
    return FacCreateSwapChain(self, dev, &d, ppSc);
}
static int32_t FacCreateScCore(void*, void*, void*, const void*, void*, void** ppSc) noexcept { if (ppSc) *ppSc = nullptr; return HR_E_NOTIMPL; }
static int32_t FacSharedLuid(void*, void*, Win64Luid* pLuid) noexcept {
    if (!pLuid) return HR_E_INVALIDARG;
    pLuid->lowPart = 0x4D494341u; pLuid->highPart = 1;
    return HR_S_OK;
}
static int32_t FacRegWin(void*, void*, uint32_t, uint32_t* pC) noexcept { if (pC) *pC = 1u; return HR_S_OK; }
static int32_t FacRegEv(void*, void*, uint32_t* pC) noexcept { if (pC) *pC = 1u; return HR_S_OK; }
static void    FacUnreg(void*, uint32_t) noexcept {}
static int32_t FacCreateScComp(void*, void*, const void*, void*, void** ppSc) noexcept { if (ppSc) *ppSc = nullptr; return HR_E_NOTIMPL; }

static const DxgiFactory2Vtbl kFacVtbl = {
    &FacQI, &FacAddRef, &FacRelease,
    &StubSetPrivateData, &StubSetPrivateDataIface, &StubGetPrivateData, &StubGetParent,
    &FacEnumAdapters, &FacMakeWindowAssoc, &FacGetWindowAssoc, &FacCreateSwapChain, &FacCreateSwAdapter,
    &FacEnumAdapters1, &FacIsCurrent, &FacStereo,
    &FacCreateScHwnd, &FacCreateScCore, &FacSharedLuid,
    &FacRegWin, &FacRegEv, &FacUnreg, &FacRegWin, &FacRegEv, &FacUnreg, &FacCreateScComp
};

} // namespace

// ============================================================================
// Exported Win32 DXGI Factory Entry Points
// ============================================================================

__declspec(dllexport) int32_t CreateDXGIFactory2(uint32_t /*Flags*/, const Win64Guid* riid, void** ppFactory) noexcept {
    if (!ppFactory) return HR_E_POINTER;
    *ppFactory = nullptr;
    if (!riid) return HR_E_INVALIDARG;
    auto* f = static_cast<DxgiFactoryObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(DxgiFactoryObj)));
    if (!f) return HR_E_OUTOFMEMORY;
    f->lpVtbl   = &kFacVtbl;
    f->refCount = 1u;
    int32_t hr = FacQI(f, riid, ppFactory);
    FacRelease(f);
    return hr;
}

__declspec(dllexport) int32_t CreateDXGIFactory1(const Win64Guid* riid, void** ppFactory) noexcept {
    return CreateDXGIFactory2(0u, riid, ppFactory);
}

__declspec(dllexport) int32_t CreateDXGIFactory(const Win64Guid* riid, void** ppFactory) noexcept {
    return CreateDXGIFactory2(0u, riid, ppFactory);
}

__declspec(dllexport) int32_t DXGIDeclareAdapterRemovalSupport() noexcept {
    return HR_S_OK;
}

__declspec(dllexport) int32_t DXGIGetDebugInterface1(uint32_t /*Flags*/, const Win64Guid* /*riid*/, void** ppDebug) noexcept {
    if (ppDebug) *ppDebug = nullptr;
    return HR_DXGI_ERROR_UNSUPPORTED;
}

// Direct MicaNT Ring-0 0x6E SwapChain Handle Helpers (for leak/auto-reclaim verification)
__declspec(dllexport) uint64_t DxgiCreateRawSwapChainHandleMica(uint64_t hwnd, uint32_t w, uint32_t h) noexcept {
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DXGI_SC_CREATE;
    req.hwnd   = hwnd;
    req.param1 = w;
    req.param2 = h;
    req.param3 = 87u;
    req.param4 = 2u;
    req.val32  = 1u;
    return (CallRing0(req) == 0u) ? req.handle : 0ULL;
}

__declspec(dllexport) int32_t DxgiDestroyRawSwapChainHandleMica(uint64_t scHandle) noexcept {
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DXGI_SC_DESTROY;
    req.handle = scHandle;
    return (CallRing0(req) == 0u) ? 1 : 0;
}

} // extern "C"
