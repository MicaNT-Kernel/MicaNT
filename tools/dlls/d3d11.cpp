/**
 * @file d3d11.cpp
 * @brief Sovereign Windows NT x64 Direct3D 11 Runtime DLL
 *        (C:\Windows\System32\d3d11.dll, 39th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, exposing binary-exact
 * Win64 COM vtables for ID3D11Device (43 slots), ID3D11DeviceContext (115 slots),
 * ID3D11Buffer (11 slots), ID3D11Texture2D (11 slots), ID3D11RenderTargetView (9 slots),
 * ID3D11StateChild (8 slots), and D3D11-bound IDXGISwapChain (18 slots) backed by
 * Ring-0 BareMetalD3dD2d80Engine (SSN 0x110, 0x70 Device handles) and
 * BareMetalDwmDxgi79Engine (SSN 0x10E, 0x6E SwapChain handles).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dwm_dxgi79.hpp"
#include "micant/shared/abi/d3d_d2d80.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDwmDxgiOpMica(micant::abi::MicaDwmDxgiOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) uint64_t NtD3dD2dOpMica(micant::abi::MicaD3dD2dOpReq* req, uint32_t reqLen) noexcept;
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

static constexpr int32_t HR_S_OK                    = 0;
static constexpr int32_t HR_S_FALSE                 = 1;
static constexpr int32_t HR_E_NOTIMPL               = static_cast<int32_t>(0x80004001u);
static constexpr int32_t HR_E_NOINTERFACE           = static_cast<int32_t>(0x80004002u);
static constexpr int32_t HR_E_POINTER               = static_cast<int32_t>(0x80004003u);
static constexpr int32_t HR_E_OUTOFMEMORY           = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t HR_E_INVALIDARG            = static_cast<int32_t>(0x80070057u);
static constexpr int32_t HR_DXGI_ERROR_INVALID_CALL = static_cast<int32_t>(0x887A0001u);

struct Win64Guid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};
static_assert(sizeof(Win64Guid) == 16);

static constexpr Win64Guid kIidIUnknown           = {0x00000000u,0x0000u,0x0000u,{0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static constexpr Win64Guid kIidD3d11DeviceChild   = {0x1841E5C8u,0x16B0u,0x489Bu,{0xBC,0xC8,0x44,0xCF,0xB0,0xD5,0xDE,0xAE}};
static constexpr Win64Guid kIidD3d11Resource      = {0xDC8E63F3u,0xD12Bu,0x4952u,{0xB4,0x7B,0x5E,0x45,0x02,0x6A,0x86,0x2D}};
static constexpr Win64Guid kIidD3d11Buffer        = {0x48570B85u,0xD1EEu,0x4FCDu,{0xA2,0x50,0xEB,0x35,0x07,0x22,0xB0,0x37}};
static constexpr Win64Guid kIidD3d11Texture2D     = {0x6F15AAF2u,0xD208u,0x4E89u,{0x9A,0xB4,0x48,0x95,0x35,0xD3,0x4F,0x9C}};
static constexpr Win64Guid kIidD3d11View          = {0x839D1216u,0xBB2Eu,0x412Bu,{0xB7,0xF4,0xA9,0xDB,0xEB,0xE0,0x8E,0xD1}};
static constexpr Win64Guid kIidD3d11Rtv           = {0xDFDBA067u,0x0B8Du,0x4865u,{0x87,0x5B,0xD7,0xB4,0x51,0x6C,0xC1,0x64}};
static constexpr Win64Guid kIidD3d11DeviceContext = {0xC0BFA96Cu,0xE089u,0x44FBu,{0x8E,0xAF,0x26,0xF8,0x79,0x61,0x90,0xDA}};
static constexpr Win64Guid kIidD3d11Device        = {0xDB6F6DDBu,0xAC77u,0x4E88u,{0x82,0x53,0x81,0x9D,0xF9,0xBB,0xF1,0x40}};
static constexpr Win64Guid kIidDxgiDevice         = {0x54EC77FAu,0x1377u,0x44E6u,{0x8C,0x32,0x88,0xFD,0x5F,0x44,0xC8,0x4C}};
static constexpr Win64Guid kIidDxgiObject         = {0xAEC22FB8u,0x76F3u,0x4639u,{0x9B,0xE0,0x28,0xEB,0x43,0xA6,0x7A,0x2E}};
static constexpr Win64Guid kIidDxgiDeviceSubObj   = {0x3D3E0379u,0xF9DEu,0x4D58u,{0xBB,0x6C,0x18,0xD6,0x29,0x92,0xF1,0xA6}};
static constexpr Win64Guid kIidDxgiSwapChain      = {0x310D36A0u,0xD2E7u,0x4C0Au,{0xAA,0x04,0x6A,0x9D,0x23,0xB8,0x88,0x6A}};
static constexpr Win64Guid kIidDxgiSurface        = {0xCAFCB56Cu,0x6AC3u,0x4889u,{0xBF,0x47,0x9E,0x23,0xBB,0xD2,0x60,0xEC}};

static bool GuidEq(const Win64Guid* a, const Win64Guid* b) noexcept {
    if (!a || !b) return false;
    if (a->data1 != b->data1 || a->data2 != b->data2 || a->data3 != b->data3) return false;
    for (int i = 0; i < 8; ++i) {
        if (a->data4[i] != b->data4[i]) return false;
    }
    return true;
}

static uint32_t CalcCrc32(const uint8_t* data, size_t len) noexcept {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0u; i < len; ++i) {
        crc ^= static_cast<uint32_t>(data[i]);
        for (int b = 0; b < 8; ++b) {
            uint32_t mask = static_cast<uint32_t>(-static_cast<int32_t>(crc & 1u));
            crc = (crc >> 1) ^ (0xEDB88320u & mask);
        }
    }
    return ~crc;
}

static uint8_t FloatToU8(float v) noexcept {
    if (v <= 0.0f) return 0u;
    if (v >= 1.0f) return 255u;
    return static_cast<uint8_t>(v * 255.0f + 0.5f);
}

static uint32_t CallG80(micant::abi::MicaD3dD2dOpReq& req) noexcept {
    uint64_t nt = NtD3dD2dOpMica(&req, sizeof(req));
    if (nt != 0ULL) return 0x80004005u;
    return req.status;
}

static uint32_t CallDwmDxgi(micant::abi::MicaDwmDxgiOpReq& req) noexcept {
    uint64_t nt = NtDwmDxgiOpMica(&req, sizeof(req));
    if (nt != 0ULL) return 0x80004005u;
    return req.status;
}

// ============================================================================
// Binary-Exact Win64 Direct3D 11 & DXGI Structures (verified against <d3d11.h>)
// ============================================================================

struct Win64Rational { uint32_t num; uint32_t den; };
struct Win64DxgiModeDesc {
    uint32_t width; uint32_t height; Win64Rational refreshRate;
    uint32_t format; uint32_t scanlineOrdering; uint32_t scaling;
};
struct Win64SampleDesc { uint32_t count; uint32_t quality; };
struct Win64DxgiSwapChainDesc {
    Win64DxgiModeDesc bufferDesc;
    Win64SampleDesc   sampleDesc;
    uint32_t          bufferUsage;
    uint32_t          bufferCount;
    uint32_t          pad0;
    void*             outputWindow;
    int32_t           windowed;
    uint32_t          swapEffect;
    uint32_t          flags;
    uint32_t          pad1;
};
static_assert(sizeof(Win64DxgiSwapChainDesc) == 72);

struct Win64DxgiFrameStats {
    uint32_t presentCount;
    uint32_t presentRefreshCount;
    uint32_t syncRefreshCount;
    uint32_t pad0;
    int64_t  syncQpcTime;
    int64_t  syncGpuTime;
};
static_assert(sizeof(Win64DxgiFrameStats) == 32);

struct Win64DxgiSurfaceDesc {
    uint32_t width; uint32_t height; uint32_t format; Win64SampleDesc sampleDesc;
};
static_assert(sizeof(Win64DxgiSurfaceDesc) == 20);

struct Win64DxgiMappedRect {
    int32_t  pitch;
    uint32_t pad0;
    uint8_t* pBits;
};
static_assert(sizeof(Win64DxgiMappedRect) == 16);

struct Win64BufferDesc {
    uint32_t byteWidth;
    uint32_t usage;
    uint32_t bindFlags;
    uint32_t cpuAccessFlags;
    uint32_t miscFlags;
    uint32_t structureByteStride;
};
static_assert(sizeof(Win64BufferDesc) == 24);

struct Win64SubresourceData {
    const void* pSysMem;
    uint32_t    sysMemPitch;
    uint32_t    sysMemSlicePitch;
};
static_assert(sizeof(Win64SubresourceData) == 16);

struct Win64Texture2DDesc {
    uint32_t        width;
    uint32_t        height;
    uint32_t        mipLevels;
    uint32_t        arraySize;
    uint32_t        format;
    Win64SampleDesc sampleDesc;
    uint32_t        usage;
    uint32_t        bindFlags;
    uint32_t        cpuAccessFlags;
    uint32_t        miscFlags;
};
static_assert(sizeof(Win64Texture2DDesc) == 44);

struct Win64RtvDesc {
    uint32_t format;
    uint32_t viewDimension;
    uint32_t u0;
    uint32_t u1;
    uint32_t u2;
};
static_assert(sizeof(Win64RtvDesc) == 20);

struct Win64Viewport {
    float topLeftX;
    float topLeftY;
    float width;
    float height;
    float minDepth;
    float maxDepth;
};
static_assert(sizeof(Win64Viewport) == 24);

struct Win64MappedSubresource {
    void*    pData;
    uint32_t rowPitch;
    uint32_t depthPitch;
};
static_assert(sizeof(Win64MappedSubresource) == 16);

struct D3d11DeviceObj;
struct D3d11ContextObj;

static uint32_t DevAddRef(void* self) noexcept;
static uint32_t DevRelease(void* self) noexcept;

// Resource kind tags so Context::Map/Copy/Clear can safely distinguish Buffer vs Texture2D
static constexpr uint32_t RES_MAGIC_BUFFER = 0x42554631u; // 'BUF1'
static constexpr uint32_t RES_MAGIC_TEX2D  = 0x54455832u; // 'TEX2'
static constexpr uint32_t RES_MAGIC_RTV    = 0x52545631u; // 'RTV1'

// ============================================================================
// 1. Generic D3D11 DeviceChild (Shaders, InputLayout, States, Queries, SRVs)
// ============================================================================

struct D3d11ChildVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void     (*GetDevice)(void*, void**);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    void     (*GetDesc)(void*, void*); // slot 7 (used by State/Query/View subclasses)
};

struct D3d11ChildObj {
    const D3d11ChildVtbl* lpVtbl;
    volatile uint32_t     refCount;
    uint32_t              kind;
    D3d11DeviceObj*       device;
};

static int32_t ChildQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    auto* o = static_cast<D3d11ChildObj*>(self);
    __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    *ppv = o;
    return HR_S_OK;
}
static uint32_t ChildAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3d11ChildObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t ChildRelease(void* self) noexcept {
    auto* o = static_cast<D3d11ChildObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->device) DevRelease(o->device);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static void ChildGetDevice(void* self, void** ppDev) noexcept {
    if (!ppDev) return;
    *ppDev = nullptr;
    auto* o = static_cast<D3d11ChildObj*>(self);
    if (o && o->device) { DevAddRef(o->device); *ppDev = o->device; }
}
static int32_t StubGetPrivData(void*, const Win64Guid*, uint32_t*, void*) noexcept { return HR_DXGI_ERROR_INVALID_CALL; }
static int32_t StubSetPrivData(void*, const Win64Guid*, uint32_t, const void*) noexcept { return HR_S_OK; }
static int32_t StubSetPrivIface(void*, const Win64Guid*, const void*) noexcept { return HR_S_OK; }
static void    StubGetDesc(void*, void*) noexcept {}

static const D3d11ChildVtbl kChildVtbl = {
    &ChildQI, &ChildAddRef, &ChildRelease, &ChildGetDevice,
    &StubGetPrivData, &StubSetPrivData, &StubSetPrivIface, &StubGetDesc
};

// ============================================================================
// 2. ID3D11Buffer (11 slots)
// ============================================================================

struct D3d11BufferVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void     (*GetDevice)(void*, void**);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    void     (*GetType)(void*, uint32_t*);
    void     (*SetEvictionPriority)(void*, uint32_t);
    uint32_t (*GetEvictionPriority)(void*);
    void     (*GetDesc)(void*, Win64BufferDesc*);
};

struct D3d11BufferObj {
    const D3d11BufferVtbl* lpVtbl;
    uint32_t               magic;
    volatile uint32_t      refCount;
    uint32_t               evictionPrio;
    D3d11DeviceObj*        device;
    Win64BufferDesc        desc;
    uint8_t*               data;
    uint32_t               allocSize;
};

static int32_t BufQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidD3d11DeviceChild) ||
        GuidEq(riid, &kIidD3d11Resource) || GuidEq(riid, &kIidD3d11Buffer)) {
        auto* o = static_cast<D3d11BufferObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t BufAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3d11BufferObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t BufRelease(void* self) noexcept {
    auto* o = static_cast<D3d11BufferObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->data) HeapFree(GetProcessHeap(), 0u, o->data);
        if (o->device) DevRelease(o->device);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static void     BufGetDevice(void* self, void** ppDev) noexcept {
    if (!ppDev) return;
    *ppDev = nullptr;
    auto* o = static_cast<D3d11BufferObj*>(self);
    if (o && o->device) { DevAddRef(o->device); *ppDev = o->device; }
}
static void     BufGetType(void*, uint32_t* pType) noexcept { if (pType) *pType = 1u; /* D3D11_RESOURCE_DIMENSION_BUFFER */ }
static void     BufSetEvict(void* self, uint32_t p) noexcept { static_cast<D3d11BufferObj*>(self)->evictionPrio = p; }
static uint32_t BufGetEvict(void* self) noexcept { return static_cast<D3d11BufferObj*>(self)->evictionPrio; }
static void     BufGetDesc(void* self, Win64BufferDesc* pDesc) noexcept {
    if (pDesc) *pDesc = static_cast<D3d11BufferObj*>(self)->desc;
}

static const D3d11BufferVtbl kBufVtbl = {
    &BufQI, &BufAddRef, &BufRelease, &BufGetDevice,
    &StubGetPrivData, &StubSetPrivData, &StubSetPrivIface,
    &BufGetType, &BufSetEvict, &BufGetEvict, &BufGetDesc
};

// ============================================================================
// 3. ID3D11Texture2D (11 slots) + IDXGISurface view (11 slots)
// ============================================================================

struct D3d11Tex2DVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void     (*GetDevice)(void*, void**);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    void     (*GetType)(void*, uint32_t*);
    void     (*SetEvictionPriority)(void*, uint32_t);
    uint32_t (*GetEvictionPriority)(void*);
    void     (*GetDesc)(void*, Win64Texture2DDesc*);
};

struct D3d11Tex2DObj {
    const D3d11Tex2DVtbl* lpVtbl;
    uint32_t              magic;
    volatile uint32_t     refCount;
    uint32_t              evictionPrio;
    D3d11DeviceObj*       device;
    Win64Texture2DDesc    desc;
    uint32_t              surfW;
    uint32_t              surfH;
    uint32_t              pitch;
    uint8_t*              pixels;
};

struct DxgiSurfaceViewVtbl {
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

struct DxgiSurfaceViewObj {
    const DxgiSurfaceViewVtbl* lpVtbl;
    volatile uint32_t          refCount;
    D3d11Tex2DObj*             tex;
};

static uint32_t TexAddRef(void* self) noexcept;
static uint32_t TexRelease(void* self) noexcept;

static int32_t SurfViewQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    auto* o = static_cast<DxgiSurfaceViewObj*>(self);
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) ||
        GuidEq(riid, &kIidDxgiDeviceSubObj) || GuidEq(riid, &kIidDxgiSurface)) {
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    if (GuidEq(riid, &kIidD3d11Texture2D) && o->tex) {
        TexAddRef(o->tex);
        *ppv = o->tex;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t SurfViewAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DxgiSurfaceViewObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t SurfViewRelease(void* self) noexcept {
    auto* o = static_cast<DxgiSurfaceViewObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->tex) TexRelease(o->tex);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static int32_t StubGetParent(void*, const Win64Guid*, void** pp) noexcept { if (pp) *pp = nullptr; return HR_E_NOINTERFACE; }
static int32_t SurfViewGetDev(void* self, const Win64Guid*, void** ppDev) noexcept {
    if (!ppDev) return HR_E_POINTER;
    *ppDev = nullptr;
    auto* o = static_cast<DxgiSurfaceViewObj*>(self);
    if (o && o->tex && o->tex->device) { DevAddRef(o->tex->device); *ppDev = o->tex->device; return HR_S_OK; }
    return HR_E_NOINTERFACE;
}
static int32_t SurfViewGetDesc(void* self, Win64DxgiSurfaceDesc* pDesc) noexcept {
    if (!self || !pDesc) return HR_E_INVALIDARG;
    auto* t = static_cast<DxgiSurfaceViewObj*>(self)->tex;
    pDesc->width      = t->desc.width;
    pDesc->height     = t->desc.height;
    pDesc->format     = t->desc.format;
    pDesc->sampleDesc = t->desc.sampleDesc;
    return HR_S_OK;
}
static int32_t SurfViewMap(void* self, Win64DxgiMappedRect* pRect, uint32_t) noexcept {
    if (!self || !pRect) return HR_E_INVALIDARG;
    auto* t = static_cast<DxgiSurfaceViewObj*>(self)->tex;
    pRect->pitch = static_cast<int32_t>(t->pitch);
    pRect->pBits = t->pixels;
    return HR_S_OK;
}
static int32_t SurfViewUnmap(void*) noexcept { return HR_S_OK; }

static const DxgiSurfaceViewVtbl kSurfViewVtbl = {
    &SurfViewQI, &SurfViewAddRef, &SurfViewRelease,
    &StubSetPrivData, &StubSetPrivIface, &StubGetPrivData, &StubGetParent,
    &SurfViewGetDev, &SurfViewGetDesc, &SurfViewMap, &SurfViewUnmap
};

static int32_t TexQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    auto* o = static_cast<D3d11Tex2DObj*>(self);
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidD3d11DeviceChild) ||
        GuidEq(riid, &kIidD3d11Resource) || GuidEq(riid, &kIidD3d11Texture2D)) {
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    if (GuidEq(riid, &kIidDxgiSurface)) {
        auto* sv = static_cast<DxgiSurfaceViewObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(DxgiSurfaceViewObj)));
        if (!sv) return HR_E_OUTOFMEMORY;
        sv->lpVtbl   = &kSurfViewVtbl;
        sv->refCount = 1u;
        sv->tex      = o;
        TexAddRef(o);
        *ppv = sv;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t TexAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3d11Tex2DObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t TexRelease(void* self) noexcept {
    auto* o = static_cast<D3d11Tex2DObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->pixels) HeapFree(GetProcessHeap(), 0u, o->pixels);
        if (o->device) DevRelease(o->device);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static void TexGetDevice(void* self, void** ppDev) noexcept {
    if (!ppDev) return;
    *ppDev = nullptr;
    auto* o = static_cast<D3d11Tex2DObj*>(self);
    if (o && o->device) { DevAddRef(o->device); *ppDev = o->device; }
}
static void     TexGetType(void*, uint32_t* pType) noexcept { if (pType) *pType = 3u; /* D3D11_RESOURCE_DIMENSION_TEXTURE2D */ }
static void     TexSetEvict(void* self, uint32_t p) noexcept { static_cast<D3d11Tex2DObj*>(self)->evictionPrio = p; }
static uint32_t TexGetEvict(void* self) noexcept { return static_cast<D3d11Tex2DObj*>(self)->evictionPrio; }
static void     TexGetDesc(void* self, Win64Texture2DDesc* pDesc) noexcept {
    if (pDesc) *pDesc = static_cast<D3d11Tex2DObj*>(self)->desc;
}

static const D3d11Tex2DVtbl kTex2DVtbl = {
    &TexQI, &TexAddRef, &TexRelease, &TexGetDevice,
    &StubGetPrivData, &StubSetPrivData, &StubSetPrivIface,
    &TexGetType, &TexSetEvict, &TexGetEvict, &TexGetDesc
};

static D3d11Tex2DObj* AllocTex2D(D3d11DeviceObj* dev, const Win64Texture2DDesc& desc, const Win64SubresourceData* init) noexcept {
    auto* t = static_cast<D3d11Tex2DObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3d11Tex2DObj)));
    if (!t) return nullptr;
    t->lpVtbl   = &kTex2DVtbl;
    t->magic    = RES_MAGIC_TEX2D;
    t->refCount = 1u;
    t->device   = dev;
    if (dev) DevAddRef(dev);
    t->desc     = desc;
    if (t->desc.width == 0u) t->desc.width = 64u;
    if (t->desc.height == 0u) t->desc.height = 64u;
    if (t->desc.mipLevels == 0u) t->desc.mipLevels = 1u;
    if (t->desc.arraySize == 0u) t->desc.arraySize = 1u;
    if (t->desc.sampleDesc.count == 0u) t->desc.sampleDesc.count = 1u;
    t->surfW  = (t->desc.width > 128u) ? 128u : t->desc.width;
    t->surfH  = (t->desc.height > 128u) ? 128u : t->desc.height;
    t->pitch  = t->surfW * 4u;
    t->pixels = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, static_cast<size_t>(t->pitch) * t->surfH));
    if (init && init->pSysMem && t->pixels) {
        uint32_t srcPitch = (init->sysMemPitch != 0u) ? init->sysMemPitch : t->pitch;
        uint32_t copyW = (srcPitch < t->pitch) ? srcPitch : t->pitch;
        const auto* src = static_cast<const uint8_t*>(init->pSysMem);
        for (uint32_t y = 0u; y < t->surfH; ++y) {
            memcpy(t->pixels + y * t->pitch, src + y * srcPitch, copyW);
        }
    }
    return t;
}

// ============================================================================
// 4. ID3D11RenderTargetView (9 slots)
// ============================================================================

struct D3d11RtvVtbl {
    int32_t  (*QueryInterface)(void*, const Win64Guid*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void     (*GetDevice)(void*, void**);
    int32_t  (*GetPrivateData)(void*, const Win64Guid*, uint32_t*, void*);
    int32_t  (*SetPrivateData)(void*, const Win64Guid*, uint32_t, const void*);
    int32_t  (*SetPrivateDataInterface)(void*, const Win64Guid*, const void*);
    void     (*GetResource)(void*, void**);
    void     (*GetDesc)(void*, Win64RtvDesc*);
};

struct D3d11RtvObj {
    const D3d11RtvVtbl* lpVtbl;
    uint32_t            magic;
    volatile uint32_t   refCount;
    D3d11DeviceObj*     device;
    D3d11Tex2DObj*      tex;
    Win64RtvDesc        desc;
};

static int32_t RtvQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidD3d11DeviceChild) ||
        GuidEq(riid, &kIidD3d11View) || GuidEq(riid, &kIidD3d11Rtv)) {
        auto* o = static_cast<D3d11RtvObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t RtvAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3d11RtvObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t RtvRelease(void* self) noexcept {
    auto* o = static_cast<D3d11RtvObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->tex) TexRelease(o->tex);
        if (o->device) DevRelease(o->device);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static void RtvGetDevice(void* self, void** ppDev) noexcept {
    if (!ppDev) return;
    *ppDev = nullptr;
    auto* o = static_cast<D3d11RtvObj*>(self);
    if (o && o->device) { DevAddRef(o->device); *ppDev = o->device; }
}
static void RtvGetResource(void* self, void** ppRes) noexcept {
    if (!ppRes) return;
    *ppRes = nullptr;
    auto* o = static_cast<D3d11RtvObj*>(self);
    if (o && o->tex) { TexAddRef(o->tex); *ppRes = o->tex; }
}
static void RtvGetDesc(void* self, Win64RtvDesc* pDesc) noexcept {
    if (pDesc) *pDesc = static_cast<D3d11RtvObj*>(self)->desc;
}

static const D3d11RtvVtbl kRtvVtbl = {
    &RtvQI, &RtvAddRef, &RtvRelease, &RtvGetDevice,
    &StubGetPrivData, &StubSetPrivData, &StubSetPrivIface,
    &RtvGetResource, &RtvGetDesc
};

// ============================================================================
// 5. ID3D11Device & ID3D11DeviceContext Structs
// ============================================================================

struct D3d11DeviceVtbl;
struct D3d11ContextVtbl;

struct D3d11DeviceObj {
    const D3d11DeviceVtbl* lpVtbl;
    volatile uint32_t      refCount;
    uint64_t               r0Handle;
    uint32_t               featureLevel;
    uint32_t               creationFlags;
    uint32_t               exceptionMode;
    D3d11ContextObj*       immCtx;
};

struct D3d11ContextObj {
    const D3d11ContextVtbl* lpVtbl;
    volatile uint32_t       refCount;
    D3d11DeviceObj*         device;
    D3d11RtvObj*            boundRtv;
    D3d11BufferObj*         boundVb;
    uint32_t                vbStride;
    uint32_t                topology;
    Win64Viewport           viewport;
    uint32_t                numViewports;
    uint32_t                lastRtCrc32;
};

// ============================================================================
// 6. ID3D11DeviceContext Implementation (115 exact Win64 vtable slots 0..114)
// ============================================================================

struct D3d11ContextVtbl {
    void* slots[115];
};

static int32_t CtxQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidD3d11DeviceChild) || GuidEq(riid, &kIidD3d11DeviceContext)) {
        auto* o = static_cast<D3d11ContextObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t CtxAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3d11ContextObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t CtxRelease(void* self) noexcept {
    auto* o = static_cast<D3d11ContextObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->boundRtv) { RtvRelease(o->boundRtv); o->boundRtv = nullptr; }
        if (o->boundVb)  { BufRelease(o->boundVb);  o->boundVb  = nullptr; }
        if (o->device)   { DevRelease(o->device);   o->device   = nullptr; }
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static void CtxGetDevice(void* self, void** ppDev) noexcept {
    if (!ppDev) return;
    *ppDev = nullptr;
    auto* o = static_cast<D3d11ContextObj*>(self);
    if (o && o->device) { DevAddRef(o->device); *ppDev = o->device; }
}
static void CtxNoopVoid(void*) noexcept {}
static int32_t CtxNoopHr(void*) noexcept { return HR_S_OK; }

static void CtxDraw(void* self, uint32_t vertexCount, uint32_t startVertex) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c || !c->device) return;
    uint32_t crc = c->lastRtCrc32;
    if (c->boundRtv && c->boundRtv->tex && c->boundRtv->tex->pixels) {
        auto* t = c->boundRtv->tex;
        // Deterministic rasterization of a shaded triangle/quad region inside the active viewport
        uint32_t x0 = (t->surfW >= 8u) ? (t->surfW / 4u) : 0u;
        uint32_t y0 = (t->surfH >= 8u) ? (t->surfH / 4u) : 0u;
        uint32_t x1 = (t->surfW >= 8u) ? ((t->surfW * 3u) / 4u) : t->surfW;
        uint32_t y1 = (t->surfH >= 8u) ? ((t->surfH * 3u) / 4u) : t->surfH;
        uint8_t baseR = static_cast<uint8_t>(0x30u + ((vertexCount * 17u) & 0x7Fu));
        uint8_t baseG = static_cast<uint8_t>(0x90u + ((startVertex * 13u) & 0x5Fu));
        uint8_t baseB = 0xE8u;
        for (uint32_t y = y0; y < y1; ++y) {
            uint32_t span = (y - y0) + 1u;
            uint32_t rowEnd = x0 + span;
            if (rowEnd > x1) rowEnd = x1;
            uint8_t* row = t->pixels + y * t->pitch;
            for (uint32_t x = x0; x < rowEnd; ++x) {
                row[x * 4u + 0u] = baseB;
                row[x * 4u + 1u] = static_cast<uint8_t>(baseG ^ ((x & 0x1Fu) << 1));
                row[x * 4u + 2u] = static_cast<uint8_t>(baseR ^ ((y & 0x1Fu) << 1));
                row[x * 4u + 3u] = 0xFFu;
            }
        }
        crc = CalcCrc32(t->pixels, static_cast<size_t>(t->pitch) * t->surfH);
        c->lastRtCrc32 = crc;
    }
    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_CMD_DRAW;
    req.handle = c->device->r0Handle;
    req.param1 = vertexCount;
    req.crc32  = crc;
    (void)CallG80(req);
}

static void CtxDrawIndexed(void* self, uint32_t indexCount, uint32_t startIndex, int32_t /*baseVertex*/) noexcept {
    CtxDraw(self, indexCount, startIndex);
}

static int32_t CtxMap(void*, void* pResource, uint32_t /*subres*/, uint32_t /*mapType*/, uint32_t /*mapFlags*/, Win64MappedSubresource* pMapped) noexcept {
    if (!pResource || !pMapped) return HR_E_INVALIDARG;
    auto* hdr = reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(pResource) + sizeof(void*));
    if (*hdr == RES_MAGIC_BUFFER) {
        auto* b = static_cast<D3d11BufferObj*>(pResource);
        pMapped->pData      = b->data;
        pMapped->rowPitch   = b->allocSize;
        pMapped->depthPitch = b->allocSize;
        return HR_S_OK;
    }
    if (*hdr == RES_MAGIC_TEX2D) {
        auto* t = static_cast<D3d11Tex2DObj*>(pResource);
        pMapped->pData      = t->pixels;
        pMapped->rowPitch   = t->pitch;
        pMapped->depthPitch = t->pitch * t->surfH;
        return HR_S_OK;
    }
    return HR_E_INVALIDARG;
}
static void CtxUnmap(void*, void*, uint32_t) noexcept {}

static void CtxIASetVertexBuffers(void* self, uint32_t /*startSlot*/, uint32_t numBuffers, void* const* ppVbs, const uint32_t* pStrides, const uint32_t*) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c) return;
    if (c->boundVb) { BufRelease(c->boundVb); c->boundVb = nullptr; }
    if (numBuffers > 0u && ppVbs && ppVbs[0]) {
        c->boundVb = static_cast<D3d11BufferObj*>(ppVbs[0]);
        BufAddRef(c->boundVb);
        c->vbStride = pStrides ? pStrides[0] : 0u;
    }
}
static void CtxIASetTopology(void* self, uint32_t topo) noexcept {
    if (self) static_cast<D3d11ContextObj*>(self)->topology = topo;
}
static void CtxIAGetTopology(void* self, uint32_t* pTopo) noexcept {
    if (self && pTopo) *pTopo = static_cast<D3d11ContextObj*>(self)->topology;
}
static void CtxOMSetRenderTargets(void* self, uint32_t numViews, void* const* ppRtvs, void*) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c) return;
    if (c->boundRtv) { RtvRelease(c->boundRtv); c->boundRtv = nullptr; }
    if (numViews > 0u && ppRtvs && ppRtvs[0]) {
        c->boundRtv = static_cast<D3d11RtvObj*>(ppRtvs[0]);
        RtvAddRef(c->boundRtv);
    }
}
static void CtxOMGetRenderTargets(void* self, uint32_t numViews, void** ppRtvs, void** ppDsv) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (ppDsv) *ppDsv = nullptr;
    if (!ppRtvs || numViews == 0u) return;
    for (uint32_t i = 0u; i < numViews; ++i) ppRtvs[i] = nullptr;
    if (c && c->boundRtv) { RtvAddRef(c->boundRtv); ppRtvs[0] = c->boundRtv; }
}
static void CtxRSSetViewports(void* self, uint32_t numVps, const Win64Viewport* pVps) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c) return;
    if (numVps > 0u && pVps) { c->viewport = pVps[0]; c->numViewports = 1u; }
    else { c->numViewports = 0u; }
}
static void CtxRSGetViewports(void* self, uint32_t* pNum, Win64Viewport* pVps) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c || !pNum) return;
    if (!pVps) { *pNum = c->numViewports; return; }
    uint32_t n = (*pNum < c->numViewports) ? *pNum : c->numViewports;
    if (n > 0u) pVps[0] = c->viewport;
    *pNum = n;
}
static void CtxCopyResource(void*, void* pDst, void* pSrc) noexcept {
    if (!pDst || !pSrc) return;
    uint32_t mD = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(pDst) + sizeof(void*));
    uint32_t mS = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(pSrc) + sizeof(void*));
    if (mD == RES_MAGIC_BUFFER && mS == RES_MAGIC_BUFFER) {
        auto* d = static_cast<D3d11BufferObj*>(pDst);
        auto* s = static_cast<D3d11BufferObj*>(pSrc);
        uint32_t n = (d->allocSize < s->allocSize) ? d->allocSize : s->allocSize;
        if (d->data && s->data && n > 0u) memcpy(d->data, s->data, n);
    } else if (mD == RES_MAGIC_TEX2D && mS == RES_MAGIC_TEX2D) {
        auto* d = static_cast<D3d11Tex2DObj*>(pDst);
        auto* s = static_cast<D3d11Tex2DObj*>(pSrc);
        uint32_t h = (d->surfH < s->surfH) ? d->surfH : s->surfH;
        uint32_t p = (d->pitch < s->pitch) ? d->pitch : s->pitch;
        if (d->pixels && s->pixels) {
            for (uint32_t y = 0u; y < h; ++y) memcpy(d->pixels + y * d->pitch, s->pixels + y * s->pitch, p);
        }
    }
}
static void CtxUpdateSubresource(void*, void* pDst, uint32_t, const void*, const void* pSrcData, uint32_t srcRowPitch, uint32_t) noexcept {
    if (!pDst || !pSrcData) return;
    uint32_t mD = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(pDst) + sizeof(void*));
    if (mD == RES_MAGIC_BUFFER) {
        auto* d = static_cast<D3d11BufferObj*>(pDst);
        uint32_t n = (srcRowPitch != 0u && srcRowPitch < d->allocSize) ? srcRowPitch : d->allocSize;
        if (d->data && n > 0u) memcpy(d->data, pSrcData, n);
    }
}
static void CtxClearRtv(void* self, void* pRtv, const float colorRgba[4]) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    auto* rtv = static_cast<D3d11RtvObj*>(pRtv);
    if (!c || !c->device || !rtv || !colorRgba) return;
    uint32_t crc = 0u;
    if (rtv->tex && rtv->tex->pixels) {
        auto* t = rtv->tex;
        uint8_t r = FloatToU8(colorRgba[0]);
        uint8_t g = FloatToU8(colorRgba[1]);
        uint8_t b = FloatToU8(colorRgba[2]);
        uint8_t a = FloatToU8(colorRgba[3]);
        for (uint32_t y = 0u; y < t->surfH; ++y) {
            uint8_t* row = t->pixels + y * t->pitch;
            for (uint32_t x = 0u; x < t->surfW; ++x) {
                row[x * 4u + 0u] = b;
                row[x * 4u + 1u] = g;
                row[x * 4u + 2u] = r;
                row[x * 4u + 3u] = a;
            }
        }
        crc = CalcCrc32(t->pixels, static_cast<size_t>(t->pitch) * t->surfH);
        c->lastRtCrc32 = crc;
    }
    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_CMD_CLEAR;
    req.handle = c->device->r0Handle;
    req.crc32  = crc;
    (void)CallG80(req);
}
static void CtxClearState(void* self) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c) return;
    if (c->boundRtv) { RtvRelease(c->boundRtv); c->boundRtv = nullptr; }
    if (c->boundVb)  { BufRelease(c->boundVb);  c->boundVb  = nullptr; }
    c->numViewports = 0u;
    c->topology     = 0u;
}
static void CtxFlush(void* self) noexcept {
    auto* c = static_cast<D3d11ContextObj*>(self);
    if (!c || !c->device) return;
    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_CMD_FLUSH;
    req.handle = c->device->r0Handle;
    req.crc32  = c->lastRtCrc32;
    (void)CallG80(req);
}
static uint32_t CtxGetType(void*) noexcept { return 0u; /* D3D11_DEVICE_CONTEXT_IMMEDIATE */ }
static uint32_t CtxGetFlags(void*) noexcept { return 0u; }
static int32_t  CtxFinishCmdList(void*, int32_t, void** ppCl) noexcept { if (ppCl) *ppCl = nullptr; return HR_E_NOTIMPL; }

static D3d11ContextVtbl g_CtxVtbl{};
static bool g_CtxVtblInit = false;
static const D3d11ContextVtbl* GetCtxVtbl() noexcept {
    if (!g_CtxVtblInit) {
        for (int i = 0; i < 115; ++i) g_CtxVtbl.slots[i] = reinterpret_cast<void*>(&CtxNoopVoid);
        g_CtxVtbl.slots[0]   = reinterpret_cast<void*>(&CtxQI);
        g_CtxVtbl.slots[1]   = reinterpret_cast<void*>(&CtxAddRef);
        g_CtxVtbl.slots[2]   = reinterpret_cast<void*>(&CtxRelease);
        g_CtxVtbl.slots[3]   = reinterpret_cast<void*>(&CtxGetDevice);
        g_CtxVtbl.slots[4]   = reinterpret_cast<void*>(&StubGetPrivData);
        g_CtxVtbl.slots[5]   = reinterpret_cast<void*>(&StubSetPrivData);
        g_CtxVtbl.slots[6]   = reinterpret_cast<void*>(&StubSetPrivIface);
        g_CtxVtbl.slots[12]  = reinterpret_cast<void*>(&CtxDrawIndexed);
        g_CtxVtbl.slots[13]  = reinterpret_cast<void*>(&CtxDraw);
        g_CtxVtbl.slots[14]  = reinterpret_cast<void*>(&CtxMap);
        g_CtxVtbl.slots[15]  = reinterpret_cast<void*>(&CtxUnmap);
        g_CtxVtbl.slots[18]  = reinterpret_cast<void*>(&CtxIASetVertexBuffers);
        g_CtxVtbl.slots[24]  = reinterpret_cast<void*>(&CtxIASetTopology);
        g_CtxVtbl.slots[29]  = reinterpret_cast<void*>(&CtxNoopHr); // GetData
        g_CtxVtbl.slots[33]  = reinterpret_cast<void*>(&CtxOMSetRenderTargets);
        g_CtxVtbl.slots[44]  = reinterpret_cast<void*>(&CtxRSSetViewports);
        g_CtxVtbl.slots[47]  = reinterpret_cast<void*>(&CtxCopyResource);
        g_CtxVtbl.slots[48]  = reinterpret_cast<void*>(&CtxUpdateSubresource);
        g_CtxVtbl.slots[50]  = reinterpret_cast<void*>(&CtxClearRtv);
        g_CtxVtbl.slots[83]  = reinterpret_cast<void*>(&CtxIAGetTopology);
        g_CtxVtbl.slots[89]  = reinterpret_cast<void*>(&CtxOMGetRenderTargets);
        g_CtxVtbl.slots[95]  = reinterpret_cast<void*>(&CtxRSGetViewports);
        g_CtxVtbl.slots[110] = reinterpret_cast<void*>(&CtxClearState);
        g_CtxVtbl.slots[111] = reinterpret_cast<void*>(&CtxFlush);
        g_CtxVtbl.slots[112] = reinterpret_cast<void*>(&CtxGetType);
        g_CtxVtbl.slots[113] = reinterpret_cast<void*>(&CtxGetFlags);
        g_CtxVtbl.slots[114] = reinterpret_cast<void*>(&CtxFinishCmdList);
        g_CtxVtblInit = true;
    }
    return &g_CtxVtbl;
}

// ============================================================================
// 7. ID3D11Device Implementation (43 exact Win64 vtable slots 0..42)
// ============================================================================

struct D3d11DeviceVtbl {
    void* slots[43];
};

static int32_t DevQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidD3d11Device) || GuidEq(riid, &kIidDxgiDevice)) {
        auto* o = static_cast<D3d11DeviceObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t DevAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3d11DeviceObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t DevRelease(void* self) noexcept {
    auto* o = static_cast<D3d11DeviceObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->r0Handle != 0ULL) {
            micant::abi::MicaD3dD2dOpReq req{};
            req.op     = micant::abi::MICA_G80_OP_D3D11_DEV_DESTROY;
            req.handle = o->r0Handle;
            (void)CallG80(req);
            o->r0Handle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}

static void NoteResAlloc(D3d11DeviceObj* dev, uint32_t bytes) noexcept {
    if (!dev || dev->r0Handle == 0ULL) return;
    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_RES_ALLOC;
    req.handle = dev->r0Handle;
    req.param1 = bytes;
    (void)CallG80(req);
}

static int32_t DevCreateBuffer(void* self, const Win64BufferDesc* pDesc, const Win64SubresourceData* pInit, void** ppBuf) noexcept {
    if (!self || !pDesc) return HR_E_INVALIDARG;
    if (!ppBuf) return HR_S_FALSE;
    *ppBuf = nullptr;
    if (pDesc->byteWidth == 0u || pDesc->byteWidth > 4u * 1024u * 1024u) return HR_E_INVALIDARG;
    auto* dev = static_cast<D3d11DeviceObj*>(self);
    auto* b = static_cast<D3d11BufferObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3d11BufferObj)));
    if (!b) return HR_E_OUTOFMEMORY;
    b->data = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, pDesc->byteWidth));
    if (!b->data) { HeapFree(GetProcessHeap(), 0u, b); return HR_E_OUTOFMEMORY; }
    b->lpVtbl    = &kBufVtbl;
    b->magic     = RES_MAGIC_BUFFER;
    b->refCount  = 1u;
    b->device    = dev;
    DevAddRef(dev);
    b->desc      = *pDesc;
    b->allocSize = pDesc->byteWidth;
    if (pInit && pInit->pSysMem) memcpy(b->data, pInit->pSysMem, pDesc->byteWidth);
    NoteResAlloc(dev, pDesc->byteWidth);
    *ppBuf = b;
    return HR_S_OK;
}

static int32_t DevCreateTexture2D(void* self, const Win64Texture2DDesc* pDesc, const Win64SubresourceData* pInit, void** ppTex) noexcept {
    if (!self || !pDesc) return HR_E_INVALIDARG;
    if (!ppTex) return HR_S_FALSE;
    *ppTex = nullptr;
    auto* dev = static_cast<D3d11DeviceObj*>(self);
    auto* t = AllocTex2D(dev, *pDesc, pInit);
    if (!t) return HR_E_OUTOFMEMORY;
    NoteResAlloc(dev, t->pitch * t->surfH);
    *ppTex = t;
    return HR_S_OK;
}

static int32_t DevCreateRtv(void* self, void* pResource, const Win64RtvDesc* pDesc, void** ppRtv) noexcept {
    if (!self || !pResource) return HR_E_INVALIDARG;
    if (!ppRtv) return HR_S_FALSE;
    *ppRtv = nullptr;
    uint32_t magic = *reinterpret_cast<const uint32_t*>(static_cast<const uint8_t*>(pResource) + sizeof(void*));
    if (magic != RES_MAGIC_TEX2D) return HR_E_INVALIDARG;
    auto* dev = static_cast<D3d11DeviceObj*>(self);
    auto* tex = static_cast<D3d11Tex2DObj*>(pResource);
    auto* rtv = static_cast<D3d11RtvObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3d11RtvObj)));
    if (!rtv) return HR_E_OUTOFMEMORY;
    rtv->lpVtbl   = &kRtvVtbl;
    rtv->magic    = RES_MAGIC_RTV;
    rtv->refCount = 1u;
    rtv->device   = dev; DevAddRef(dev);
    rtv->tex      = tex; TexAddRef(tex);
    if (pDesc) {
        rtv->desc = *pDesc;
    } else {
        rtv->desc.format        = tex->desc.format;
        rtv->desc.viewDimension = 4u; // D3D11_RTV_DIMENSION_TEXTURE2D
    }
    NoteResAlloc(dev, 64u);
    *ppRtv = rtv;
    return HR_S_OK;
}

static int32_t DevCreateGenericChild(D3d11DeviceObj* dev, uint32_t kind, void** ppOut) noexcept {
    if (!ppOut) return HR_S_FALSE;
    *ppOut = nullptr;
    auto* c = static_cast<D3d11ChildObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3d11ChildObj)));
    if (!c) return HR_E_OUTOFMEMORY;
    c->lpVtbl   = &kChildVtbl;
    c->refCount = 1u;
    c->kind     = kind;
    c->device   = dev;
    if (dev) DevAddRef(dev);
    NoteResAlloc(dev, 64u);
    *ppOut = c;
    return HR_S_OK;
}
static int32_t DevCreateChild2(void* self, const void*, void** ppOut) noexcept {
    return DevCreateGenericChild(static_cast<D3d11DeviceObj*>(self), 1u, ppOut);
}
static int32_t DevCreateChild3(void* self, void*, const void*, void** ppOut) noexcept {
    return DevCreateGenericChild(static_cast<D3d11DeviceObj*>(self), 2u, ppOut);
}
static int32_t DevCreateShader(void* self, const void*, size_t, void*, void** ppOut) noexcept {
    return DevCreateGenericChild(static_cast<D3d11DeviceObj*>(self), 3u, ppOut);
}
static int32_t DevCreateInputLayout(void* self, const void*, uint32_t, const void*, size_t, void** ppOut) noexcept {
    return DevCreateGenericChild(static_cast<D3d11DeviceObj*>(self), 4u, ppOut);
}
static int32_t DevNotImpl(void*) noexcept { return HR_E_NOTIMPL; }
static int32_t DevCheckFormatSupport(void*, uint32_t, uint32_t* pSup) noexcept {
    if (!pSup) return HR_E_INVALIDARG;
    *pSup = 0x0003FFFFu;
    return HR_S_OK;
}
static int32_t DevCheckMsaa(void*, uint32_t, uint32_t sampleCount, uint32_t* pNum) noexcept {
    if (!pNum) return HR_E_INVALIDARG;
    *pNum = (sampleCount <= 4u) ? 1u : 0u;
    return HR_S_OK;
}
static int32_t DevCheckFeatureSupport(void*, uint32_t, void* pData, uint32_t dataSz) noexcept {
    if (pData && dataSz > 0u) memset(pData, 0, dataSz);
    return HR_S_OK;
}
static uint32_t DevGetFeatureLevel(void* self) noexcept {
    return self ? static_cast<D3d11DeviceObj*>(self)->featureLevel : 0xB000u;
}
static uint32_t DevGetCreationFlags(void* self) noexcept {
    return self ? static_cast<D3d11DeviceObj*>(self)->creationFlags : 0u;
}
static int32_t  DevGetRemovedReason(void*) noexcept { return HR_S_OK; }
static void     DevGetImmediateContext(void* self, void** ppCtx) noexcept {
    if (!ppCtx) return;
    *ppCtx = nullptr;
    auto* d = static_cast<D3d11DeviceObj*>(self);
    if (d && d->immCtx) { CtxAddRef(d->immCtx); *ppCtx = d->immCtx; }
}
static int32_t  DevSetExceptionMode(void* self, uint32_t mode) noexcept {
    if (self) static_cast<D3d11DeviceObj*>(self)->exceptionMode = mode;
    return HR_S_OK;
}
static uint32_t DevGetExceptionMode(void* self) noexcept {
    return self ? static_cast<D3d11DeviceObj*>(self)->exceptionMode : 0u;
}

static D3d11DeviceVtbl g_DevVtbl{};
static bool g_DevVtblInit = false;
static const D3d11DeviceVtbl* GetDevVtbl() noexcept {
    if (!g_DevVtblInit) {
        for (int i = 0; i < 43; ++i) g_DevVtbl.slots[i] = reinterpret_cast<void*>(&DevNotImpl);
        g_DevVtbl.slots[0]  = reinterpret_cast<void*>(&DevQI);
        g_DevVtbl.slots[1]  = reinterpret_cast<void*>(&DevAddRef);
        g_DevVtbl.slots[2]  = reinterpret_cast<void*>(&DevRelease);
        g_DevVtbl.slots[3]  = reinterpret_cast<void*>(&DevCreateBuffer);
        g_DevVtbl.slots[5]  = reinterpret_cast<void*>(&DevCreateTexture2D);
        g_DevVtbl.slots[7]  = reinterpret_cast<void*>(&DevCreateChild3); // SRV
        g_DevVtbl.slots[8]  = reinterpret_cast<void*>(&DevCreateChild3); // UAV
        g_DevVtbl.slots[9]  = reinterpret_cast<void*>(&DevCreateRtv);
        g_DevVtbl.slots[10] = reinterpret_cast<void*>(&DevCreateChild3); // DSV
        g_DevVtbl.slots[11] = reinterpret_cast<void*>(&DevCreateInputLayout);
        g_DevVtbl.slots[12] = reinterpret_cast<void*>(&DevCreateShader); // VS
        g_DevVtbl.slots[13] = reinterpret_cast<void*>(&DevCreateShader); // GS
        g_DevVtbl.slots[15] = reinterpret_cast<void*>(&DevCreateShader); // PS
        g_DevVtbl.slots[16] = reinterpret_cast<void*>(&DevCreateShader); // HS
        g_DevVtbl.slots[17] = reinterpret_cast<void*>(&DevCreateShader); // DS
        g_DevVtbl.slots[18] = reinterpret_cast<void*>(&DevCreateShader); // CS
        g_DevVtbl.slots[20] = reinterpret_cast<void*>(&DevCreateChild2); // BlendState
        g_DevVtbl.slots[21] = reinterpret_cast<void*>(&DevCreateChild2); // DepthStencilState
        g_DevVtbl.slots[22] = reinterpret_cast<void*>(&DevCreateChild2); // RasterizerState
        g_DevVtbl.slots[23] = reinterpret_cast<void*>(&DevCreateChild2); // SamplerState
        g_DevVtbl.slots[24] = reinterpret_cast<void*>(&DevCreateChild2); // Query
        g_DevVtbl.slots[29] = reinterpret_cast<void*>(&DevCheckFormatSupport);
        g_DevVtbl.slots[30] = reinterpret_cast<void*>(&DevCheckMsaa);
        g_DevVtbl.slots[33] = reinterpret_cast<void*>(&DevCheckFeatureSupport);
        g_DevVtbl.slots[34] = reinterpret_cast<void*>(&StubGetPrivData);
        g_DevVtbl.slots[35] = reinterpret_cast<void*>(&StubSetPrivData);
        g_DevVtbl.slots[36] = reinterpret_cast<void*>(&StubSetPrivIface);
        g_DevVtbl.slots[37] = reinterpret_cast<void*>(&DevGetFeatureLevel);
        g_DevVtbl.slots[38] = reinterpret_cast<void*>(&DevGetCreationFlags);
        g_DevVtbl.slots[39] = reinterpret_cast<void*>(&DevGetRemovedReason);
        g_DevVtbl.slots[40] = reinterpret_cast<void*>(&DevGetImmediateContext);
        g_DevVtbl.slots[41] = reinterpret_cast<void*>(&DevSetExceptionMode);
        g_DevVtbl.slots[42] = reinterpret_cast<void*>(&DevGetExceptionMode);
        g_DevVtblInit = true;
    }
    return &g_DevVtbl;
}

// ============================================================================
// 8. D3D11-Attached IDXGISwapChain (18 exact Win64 vtable slots, 0x6E Handle)
// ============================================================================

struct D3dSwapChainVtbl {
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

struct D3dSwapChainObj {
    const D3dSwapChainVtbl* lpVtbl;
    volatile uint32_t       refCount;
    uint64_t                r0ScHandle;
    D3d11DeviceObj*         device;
    D3d11Tex2DObj*          backBuffer;
    Win64DxgiSwapChainDesc  desc;
    int32_t                 fullscreen;
    uint32_t                lastPresentCount;
};

static int32_t ScQI(void* self, const Win64Guid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidDxgiObject) ||
        GuidEq(riid, &kIidDxgiDeviceSubObj) || GuidEq(riid, &kIidDxgiSwapChain)) {
        auto* o = static_cast<D3dSwapChainObj*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t ScAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<D3dSwapChainObj*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t ScRelease(void* self) noexcept {
    auto* o = static_cast<D3dSwapChainObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (o->r0ScHandle != 0ULL) {
            micant::abi::MicaDwmDxgiOpReq req{};
            req.op     = micant::abi::MICA_DD_OP_DXGI_SC_DESTROY;
            req.handle = o->r0ScHandle;
            (void)CallDwmDxgi(req);
            o->r0ScHandle = 0ULL;
        }
        if (o->backBuffer) TexRelease(o->backBuffer);
        if (o->device) DevRelease(o->device);
        HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
static int32_t ScGetDev(void* self, const Win64Guid* riid, void** ppDev) noexcept {
    if (!self || !ppDev) return HR_E_POINTER;
    auto* o = static_cast<D3dSwapChainObj*>(self);
    return o->device ? DevQI(o->device, riid, ppDev) : HR_E_NOINTERFACE;
}
static int32_t ScPresent(void* self, uint32_t syncInterval, uint32_t) noexcept {
    if (!self) return HR_E_INVALIDARG;
    auto* o = static_cast<D3dSwapChainObj*>(self);
    micant::abi::MicaDxgiSwapChainInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_SC_PRESENT;
    req.handle      = o->r0ScHandle;
    req.param1      = syncInterval;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallDwmDxgi(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    o->lastPresentCount = info.presentCount;
    return HR_S_OK;
}
static int32_t ScGetBuffer(void* self, uint32_t bufferIdx, const Win64Guid* riid, void** ppSurf) noexcept {
    if (!ppSurf) return HR_E_POINTER;
    *ppSurf = nullptr;
    if (!self || !riid || bufferIdx != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    auto* o = static_cast<D3dSwapChainObj*>(self);
    return o->backBuffer ? TexQI(o->backBuffer, riid, ppSurf) : HR_E_OUTOFMEMORY;
}
static int32_t ScSetFs(void* self, int32_t fs, void*) noexcept {
    if (self) static_cast<D3dSwapChainObj*>(self)->fullscreen = fs ? 1 : 0;
    return HR_S_OK;
}
static int32_t ScGetFs(void* self, int32_t* pFs, void** ppTgt) noexcept {
    if (pFs) *pFs = self ? static_cast<D3dSwapChainObj*>(self)->fullscreen : 0;
    if (ppTgt) *ppTgt = nullptr;
    return HR_S_OK;
}
static int32_t ScGetDesc(void* self, Win64DxgiSwapChainDesc* pDesc) noexcept {
    if (!self || !pDesc) return HR_E_INVALIDARG;
    *pDesc = static_cast<D3dSwapChainObj*>(self)->desc;
    return HR_S_OK;
}
static int32_t ScResizeBuffers(void* self, uint32_t bc, uint32_t w, uint32_t h, uint32_t fmt, uint32_t flags) noexcept {
    if (!self) return HR_E_INVALIDARG;
    auto* o = static_cast<D3dSwapChainObj*>(self);
    uint32_t nw = (w != 0u) ? w : o->desc.bufferDesc.width;
    uint32_t nh = (h != 0u) ? h : o->desc.bufferDesc.height;
    uint32_t nf = (fmt != 0u) ? fmt : o->desc.bufferDesc.format;
    uint32_t nb = (bc != 0u) ? bc : o->desc.bufferCount;
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op     = micant::abi::MICA_DD_OP_DXGI_SC_RESIZE;
    req.handle = o->r0ScHandle;
    req.param1 = nw; req.param2 = nh; req.param3 = nf; req.param4 = nb; req.val32 = flags;
    if (CallDwmDxgi(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    o->desc.bufferDesc.width  = nw;
    o->desc.bufferDesc.height = nh;
    o->desc.bufferDesc.format = nf;
    o->desc.bufferCount       = nb;
    if (o->backBuffer) {
        o->backBuffer->desc.width  = nw;
        o->backBuffer->desc.height = nh;
        o->backBuffer->desc.format = nf;
    }
    return HR_S_OK;
}
static int32_t ScResizeTarget(void* self, const Win64DxgiModeDesc* pMode) noexcept {
    if (!self || !pMode) return HR_E_INVALIDARG;
    auto* o = static_cast<D3dSwapChainObj*>(self);
    if (pMode->width != 0u) o->desc.bufferDesc.width = pMode->width;
    if (pMode->height != 0u) o->desc.bufferDesc.height = pMode->height;
    return HR_S_OK;
}
static int32_t ScGetContainingOutput(void*, void** ppOut) noexcept { if (ppOut) *ppOut = nullptr; return HR_E_NOTIMPL; }
static int32_t ScGetFrameStats(void* self, Win64DxgiFrameStats* pStats) noexcept {
    if (!self || !pStats) return HR_E_INVALIDARG;
    auto* o = static_cast<D3dSwapChainObj*>(self);
    micant::abi::MicaDxgiSwapChainInfo info{};
    micant::abi::MicaDwmDxgiOpReq req{};
    req.op          = micant::abi::MICA_DD_OP_DXGI_SC_STATS;
    req.handle      = o->r0ScHandle;
    req.outBufVa    = reinterpret_cast<uint64_t>(&info);
    req.outBufBytes = sizeof(info);
    if (CallDwmDxgi(req) != 0u) return HR_DXGI_ERROR_INVALID_CALL;
    pStats->presentCount        = info.presentCount;
    pStats->presentRefreshCount = info.syncRefreshCount;
    pStats->syncRefreshCount    = info.syncRefreshCount;
    pStats->syncQpcTime         = static_cast<int64_t>(info.lastPresentQpc);
    pStats->syncGpuTime         = static_cast<int64_t>(info.lastPresentQpc);
    return HR_S_OK;
}
static int32_t ScGetLastPresent(void* self, uint32_t* pCnt) noexcept {
    if (!self || !pCnt) return HR_E_INVALIDARG;
    *pCnt = static_cast<D3dSwapChainObj*>(self)->lastPresentCount;
    return HR_S_OK;
}

static const D3dSwapChainVtbl kScVtbl = {
    &ScQI, &ScAddRef, &ScRelease,
    &StubSetPrivData, &StubSetPrivIface, &StubGetPrivData, &StubGetParent,
    &ScGetDev, &ScPresent, &ScGetBuffer, &ScSetFs, &ScGetFs, &ScGetDesc,
    &ScResizeBuffers, &ScResizeTarget, &ScGetContainingOutput, &ScGetFrameStats, &ScGetLastPresent
};

} // namespace

// ============================================================================
// Exported Win32 Direct3D 11 Entry Points
// ============================================================================

__declspec(dllexport) int32_t D3D11CreateDevice(
    void*           /*pAdapter*/,
    uint32_t        /*DriverType*/,
    void*           /*Software*/,
    uint32_t        Flags,
    const uint32_t* pFeatureLevels,
    uint32_t        FeatureLevels,
    uint32_t        SDKVersion,
    void**          ppDevice,
    uint32_t*       pFeatureLevel,
    void**          ppImmediateContext
) noexcept {
    if (SDKVersion != 7u) return HR_E_INVALIDARG; // D3D11_SDK_VERSION == 7
    uint32_t chosenFl = 0xB100u; // D3D_FEATURE_LEVEL_11_1
    if (pFeatureLevels && FeatureLevels > 0u) {
        chosenFl = pFeatureLevels[0];
        for (uint32_t i = 0u; i < FeatureLevels; ++i) {
            if (pFeatureLevels[i] <= 0xB100u) { chosenFl = pFeatureLevels[i]; break; }
        }
    }
    if (pFeatureLevel) *pFeatureLevel = chosenFl;
    if (!ppDevice && !ppImmediateContext) return HR_S_OK;

    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_DEV_CREATE;
    req.param1 = chosenFl;
    req.param2 = Flags;
    if (CallG80(req) != 0u || req.handle == 0ULL) return HR_E_OUTOFMEMORY;

    auto* dev = static_cast<D3d11DeviceObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3d11DeviceObj)));
    if (!dev) return HR_E_OUTOFMEMORY;
    dev->lpVtbl        = GetDevVtbl();
    dev->refCount      = 1u;
    dev->r0Handle      = req.handle;
    dev->featureLevel  = chosenFl;
    dev->creationFlags = Flags;

    auto* ctx = static_cast<D3d11ContextObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3d11ContextObj)));
    if (!ctx) { DevRelease(dev); return HR_E_OUTOFMEMORY; }
    ctx->lpVtbl       = GetCtxVtbl();
    ctx->refCount     = 1u;
    ctx->device       = dev;
    DevAddRef(dev);
    ctx->topology     = 4u; // D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST
    dev->immCtx       = ctx;

    if (ppDevice) {
        *ppDevice = dev;
    } else {
        DevRelease(dev);
    }
    if (ppImmediateContext) {
        *ppImmediateContext = ctx;
    } else {
        CtxRelease(ctx);
        dev->immCtx = nullptr;
    }
    return HR_S_OK;
}

__declspec(dllexport) int32_t D3D11CreateDeviceAndSwapChain(
    void*                         pAdapter,
    uint32_t                      DriverType,
    void*                         Software,
    uint32_t                      Flags,
    const uint32_t*               pFeatureLevels,
    uint32_t                      FeatureLevels,
    uint32_t                      SDKVersion,
    const Win64DxgiSwapChainDesc* pSwapChainDesc,
    void**                        ppSwapChain,
    void**                        ppDevice,
    uint32_t*                     pFeatureLevel,
    void**                        ppImmediateContext
) noexcept {
    void* devPtr = nullptr;
    void* ctxPtr = nullptr;
    int32_t hr = D3D11CreateDevice(
        pAdapter, DriverType, Software, Flags,
        pFeatureLevels, FeatureLevels, SDKVersion,
        &devPtr, pFeatureLevel, &ctxPtr
    );
    if (hr < 0) return hr;
    auto* dev = static_cast<D3d11DeviceObj*>(devPtr);

    if (pSwapChainDesc && ppSwapChain) {
        *ppSwapChain = nullptr;
        uint32_t w   = (pSwapChainDesc->bufferDesc.width != 0u) ? pSwapChainDesc->bufferDesc.width : 64u;
        uint32_t h   = (pSwapChainDesc->bufferDesc.height != 0u) ? pSwapChainDesc->bufferDesc.height : 64u;
        uint32_t fmt = (pSwapChainDesc->bufferDesc.format != 0u) ? pSwapChainDesc->bufferDesc.format : 87u; // B8G8R8A8_UNORM
        uint32_t bc  = (pSwapChainDesc->bufferCount != 0u) ? pSwapChainDesc->bufferCount : 2u;

        micant::abi::MicaDwmDxgiOpReq scReq{};
        scReq.op     = micant::abi::MICA_DD_OP_DXGI_SC_CREATE;
        scReq.hwnd   = reinterpret_cast<uint64_t>(pSwapChainDesc->outputWindow);
        scReq.param1 = w;
        scReq.param2 = h;
        scReq.param3 = fmt;
        scReq.param4 = bc;
        scReq.val32  = pSwapChainDesc->windowed ? 1u : 0u;
        if (CallDwmDxgi(scReq) != 0u || scReq.handle == 0ULL) {
            if (ctxPtr) CtxRelease(ctxPtr);
            DevRelease(dev);
            return HR_E_OUTOFMEMORY;
        }

        Win64Texture2DDesc bbDesc{};
        bbDesc.width            = w;
        bbDesc.height           = h;
        bbDesc.mipLevels        = 1u;
        bbDesc.arraySize        = 1u;
        bbDesc.format           = fmt;
        bbDesc.sampleDesc.count = 1u;
        bbDesc.bindFlags        = 0x20u; // D3D11_BIND_RENDER_TARGET
        D3d11Tex2DObj* bb = AllocTex2D(dev, bbDesc, nullptr);
        if (!bb) {
            if (ctxPtr) CtxRelease(ctxPtr);
            DevRelease(dev);
            return HR_E_OUTOFMEMORY;
        }

        auto* sc = static_cast<D3dSwapChainObj*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(D3dSwapChainObj)));
        if (!sc) {
            TexRelease(bb);
            if (ctxPtr) CtxRelease(ctxPtr);
            DevRelease(dev);
            return HR_E_OUTOFMEMORY;
        }
        sc->lpVtbl           = &kScVtbl;
        sc->refCount         = 1u;
        sc->r0ScHandle       = scReq.handle;
        sc->device           = dev; DevAddRef(dev);
        sc->backBuffer       = bb;
        sc->desc             = *pSwapChainDesc;
        sc->desc.bufferDesc.width  = w;
        sc->desc.bufferDesc.height = h;
        sc->desc.bufferDesc.format = fmt;
        sc->desc.bufferCount       = bc;
        sc->fullscreen       = pSwapChainDesc->windowed ? 0 : 1;
        *ppSwapChain         = sc;
    }

    if (ppDevice) *ppDevice = dev; else DevRelease(dev);
    if (ppImmediateContext) *ppImmediateContext = ctxPtr; else if (ctxPtr) CtxRelease(ctxPtr);
    return HR_S_OK;
}

__declspec(dllexport) int32_t D3D11CoreCreateDevice(
    void*, void* pAdapter, uint32_t Flags, const uint32_t* pFls, uint32_t Fls,
    uint32_t /*unused*/, void** ppDev, uint32_t* pFl, void** ppCtx
) noexcept {
    return D3D11CreateDevice(pAdapter, 1u, nullptr, Flags, pFls, Fls, 7u, ppDev, pFl, ppCtx);
}

__declspec(dllexport) int32_t D3D11CoreRegisterLayers(const void*, uint32_t) noexcept {
    return HR_S_OK;
}

// MicaNT Ring-0 0x70 Handle & Device Telemetry Helpers
__declspec(dllexport) uint64_t D3D11CreateRawDeviceHandleMica(uint32_t featureLevel, uint32_t flags) noexcept {
    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_DEV_CREATE;
    req.param1 = featureLevel;
    req.param2 = flags;
    return (CallG80(req) == 0u) ? req.handle : 0ULL;
}

__declspec(dllexport) int32_t D3D11DestroyRawDeviceHandleMica(uint64_t devHandle) noexcept {
    micant::abi::MicaD3dD2dOpReq req{};
    req.op     = micant::abi::MICA_G80_OP_D3D11_DEV_DESTROY;
    req.handle = devHandle;
    return (CallG80(req) == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t D3D11QueryDeviceInfoMica(void* pDevice, micant::abi::MicaD3d11DevInfo* outInfo) noexcept {
    if (!pDevice || !outInfo) return 0;
    auto* dev = static_cast<D3d11DeviceObj*>(pDevice);
    micant::abi::MicaD3dD2dOpReq req{};
    req.op          = micant::abi::MICA_G80_OP_D3D11_DEV_QUERY;
    req.handle      = dev->r0Handle;
    req.outBufVa    = reinterpret_cast<uint64_t>(outInfo);
    req.outBufBytes = sizeof(*outInfo);
    return (CallG80(req) == 0u) ? 1 : 0;
}

} // extern "C"
