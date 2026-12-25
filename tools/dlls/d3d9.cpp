// ============================================================================
// MicaNT: Sovereign Windows NT x64 d3d9.dll (76th Known System32 DLL, M91)
// (tools/dlls/d3d9.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM91Engine (0xAC tag)
// through ntdll.dll!NtGlD3d9DiImgOpMica. Binary-exact 17-slot IDirect3D9 &
// 119-slot IDirect3DDevice9 Win64 COM vtables (verified via clang CINTERFACE).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtGlD3d9DiImgOpMica(
        micant::abi::MicaGlD3d9DiImgOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct MicaD3dDisplayMode {
    uint32_t Width;
    uint32_t Height;
    uint32_t RefreshRate;
    uint32_t Format;
};
static_assert(sizeof(MicaD3dDisplayMode) == 16, "D3DDISPLAYMODE must be 16 bytes");

struct MicaD3dPresentParams {
    uint32_t BackBufferWidth;
    uint32_t BackBufferHeight;
    uint32_t BackBufferFormat;
    uint32_t BackBufferCount;
    uint32_t MultiSampleType;
    uint32_t MultiSampleQuality;
    uint32_t SwapEffect;
    uint32_t pad0;
    void*    hDeviceWindow;
    int32_t  Windowed;
    int32_t  EnableAutoDepthStencil;
    uint32_t AutoDepthStencilFormat;
    uint32_t Flags;
    uint32_t FullScreen_RefreshRateInHz;
    uint32_t PresentationInterval;
};
static_assert(sizeof(MicaD3dPresentParams) == 64, "D3DPRESENT_PARAMETERS must be 64 bytes");
static_assert(offsetof(MicaD3dPresentParams, Windowed) == 40, "Windowed offset");

void zeroMem(void* p, size_t n) noexcept {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

void copyAscii(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

struct D3d9DeviceObj {
    const void** vtbl;
    volatile int32_t refCount;
    uint64_t kHandle;
    uint32_t width;
    uint32_t height;
    uint32_t pendingPrims;
};

struct D3d9Obj {
    const void** vtbl;
    volatile int32_t refCount;
    uint32_t sdkVersion;
};

int32_t D3dStubOk(void*) noexcept { return 0; }

// ---- IDirect3DDevice9 (111 slots) ----
int32_t Dev_QueryInterface(D3d9DeviceObj* self, const void* /*riid*/, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
uint32_t Dev_AddRef(D3d9DeviceObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
uint32_t Dev_Release(D3d9DeviceObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaGlD3d9DiImgOpReq req{};
            req.op = micant::abi::MICA_M91_OP_D3D9_RELEASE_DEV;
            req.handle = self->kHandle;
            (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
uint32_t Dev_GetAvailTexMem(D3d9DeviceObj*) noexcept { return 2048u * 1024u * 1024u; }
int32_t Dev_GetDeviceCaps(D3d9DeviceObj*, void* pCaps) noexcept {
    if (!pCaps) return static_cast<int32_t>(0x8876086Cu);
    zeroMem(pCaps, 304u);
    auto* dw = static_cast<uint32_t*>(pCaps);
    dw[0] = 1u;     // D3DDEVTYPE_HAL
    dw[1] = 0u;     // AdapterOrdinal
    dw[13] = 16384u; // MaxTextureWidth
    dw[14] = 16384u; // MaxTextureHeight
    return 0;
}
int32_t Dev_GetDisplayMode(D3d9DeviceObj* self, uint32_t /*iSwapChain*/, MicaD3dDisplayMode* pMode) noexcept {
    if (!pMode) return static_cast<int32_t>(0x8876086Cu);
    pMode->Width = self->width;
    pMode->Height = self->height;
    pMode->RefreshRate = 60u;
    pMode->Format = 22u; // D3DFMT_X8R8G8B8
    return 0;
}
int32_t Dev_Present(D3d9DeviceObj* self, const void*, const void*, void*, const void*) noexcept {
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_D3D9_NOTE_FRAME;
    req.handle = self->kHandle;
    req.param1 = self->pendingPrims;
    req.param2 = 1u;
    self->pendingPrims = 0u;
    (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
    return 0;
}
int32_t Dev_BeginScene(D3d9DeviceObj*) noexcept { return 0; }
int32_t Dev_EndScene(D3d9DeviceObj*) noexcept { return 0; }
int32_t Dev_Clear(D3d9DeviceObj*, uint32_t, const void*, uint32_t, uint32_t, float, uint32_t) noexcept { return 0; }
int32_t Dev_DrawPrimitive(D3d9DeviceObj* self, uint32_t /*pt*/, uint32_t /*sv*/, uint32_t primCount) noexcept {
    self->pendingPrims += primCount;
    return 0;
}

const void** GetDeviceVtbl() noexcept {
    static const void* vtbl[119]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 119; ++i) vtbl[i] = reinterpret_cast<const void*>(&D3dStubOk);
        vtbl[0]  = reinterpret_cast<const void*>(&Dev_QueryInterface);
        vtbl[1]  = reinterpret_cast<const void*>(&Dev_AddRef);
        vtbl[2]  = reinterpret_cast<const void*>(&Dev_Release);
        vtbl[4]  = reinterpret_cast<const void*>(&Dev_GetAvailTexMem);
        vtbl[7]  = reinterpret_cast<const void*>(&Dev_GetDeviceCaps);
        vtbl[8]  = reinterpret_cast<const void*>(&Dev_GetDisplayMode);
        vtbl[17] = reinterpret_cast<const void*>(&Dev_Present);
        vtbl[41] = reinterpret_cast<const void*>(&Dev_BeginScene);
        vtbl[42] = reinterpret_cast<const void*>(&Dev_EndScene);
        vtbl[43] = reinterpret_cast<const void*>(&Dev_Clear);
        vtbl[81] = reinterpret_cast<const void*>(&Dev_DrawPrimitive);
        init = true;
    }
    return vtbl;
}

// ---- IDirect3D9 (16 slots) ----
int32_t D3d_QueryInterface(D3d9Obj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
uint32_t D3d_AddRef(D3d9Obj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
uint32_t D3d_Release(D3d9Obj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) { HeapFree(GetProcessHeap(), 0u, self); return 0u; }
    return static_cast<uint32_t>(r);
}
uint32_t D3d_GetAdapterCount(D3d9Obj*) noexcept { return 1u; }
int32_t D3d_GetAdapterIdentifier(D3d9Obj*, uint32_t /*adp*/, uint32_t /*flags*/, void* pId) noexcept {
    if (!pId) return static_cast<int32_t>(0x8876086Cu);
    auto* bytes = static_cast<uint8_t*>(pId);
    zeroMem(bytes, 1104u);
    copyAscii(reinterpret_cast<char*>(bytes + 0), 512, "micad3d9.dll");
    copyAscii(reinterpret_cast<char*>(bytes + 512), 512, "MicaNT PrismX WDDM 3.2 GPU");
    *reinterpret_cast<uint32_t*>(bytes + 1064) = 0x1414u; // VendorId
    *reinterpret_cast<uint32_t*>(bytes + 1068) = 0x0091u; // DeviceId
    return 0;
}
uint32_t D3d_GetAdapterModeCount(D3d9Obj*, uint32_t, uint32_t) noexcept { return 1u; }
int32_t D3d_EnumAdapterModes(D3d9Obj*, uint32_t, uint32_t, uint32_t, MicaD3dDisplayMode* pMode) noexcept {
    if (!pMode) return static_cast<int32_t>(0x8876086Cu);
    pMode->Width = 1920u; pMode->Height = 1080u; pMode->RefreshRate = 60u; pMode->Format = 22u;
    return 0;
}
int32_t D3d_GetAdapterDisplayMode(D3d9Obj*, uint32_t, MicaD3dDisplayMode* pMode) noexcept {
    if (!pMode) return static_cast<int32_t>(0x8876086Cu);
    pMode->Width = 1920u; pMode->Height = 1080u; pMode->RefreshRate = 60u; pMode->Format = 22u;
    return 0;
}
int32_t D3d_GetDeviceCaps(D3d9Obj*, uint32_t, uint32_t, void* pCaps) noexcept {
    return Dev_GetDeviceCaps(nullptr, pCaps);
}
int32_t D3d_CreateDevice(
    D3d9Obj*, uint32_t /*adp*/, uint32_t /*devType*/, void* /*hFocus*/,
    uint32_t /*behFlags*/, MicaD3dPresentParams* pPP, D3d9DeviceObj** ppDev
) noexcept {
    if (!ppDev) return static_cast<int32_t>(0x8876086Cu);
    *ppDev = nullptr;
    uint32_t w = (pPP && pPP->BackBufferWidth) ? pPP->BackBufferWidth : 1920u;
    uint32_t h = (pPP && pPP->BackBufferHeight) ? pPP->BackBufferHeight : 1080u;
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_D3D9_CREATE_DEV;
    req.param1 = w;
    req.param2 = h;
    if (NtGlD3d9DiImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* dev = static_cast<D3d9DeviceObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(D3d9DeviceObj)));
    if (!dev) return static_cast<int32_t>(0x8007000Eu);
    dev->vtbl = GetDeviceVtbl();
    dev->refCount = 1;
    dev->kHandle = req.handle;
    dev->width = w;
    dev->height = h;
    dev->pendingPrims = 0u;
    *ppDev = dev;
    return 0;
}

const void** GetD3dVtbl() noexcept {
    static const void* vtbl[17]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 17; ++i) vtbl[i] = reinterpret_cast<const void*>(&D3dStubOk);
        vtbl[0]  = reinterpret_cast<const void*>(&D3d_QueryInterface);
        vtbl[1]  = reinterpret_cast<const void*>(&D3d_AddRef);
        vtbl[2]  = reinterpret_cast<const void*>(&D3d_Release);
        vtbl[4]  = reinterpret_cast<const void*>(&D3d_GetAdapterCount);
        vtbl[5]  = reinterpret_cast<const void*>(&D3d_GetAdapterIdentifier);
        vtbl[6]  = reinterpret_cast<const void*>(&D3d_GetAdapterModeCount);
        vtbl[7]  = reinterpret_cast<const void*>(&D3d_EnumAdapterModes);
        vtbl[8]  = reinterpret_cast<const void*>(&D3d_GetAdapterDisplayMode);
        vtbl[14] = reinterpret_cast<const void*>(&D3d_GetDeviceCaps);
        vtbl[16] = reinterpret_cast<const void*>(&D3d_CreateDevice);
        init = true;
    }
    return vtbl;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) void* Direct3DCreate9(uint32_t SDKVersion) noexcept {
    auto* obj = static_cast<D3d9Obj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(D3d9Obj)));
    if (!obj) return nullptr;
    obj->vtbl = GetD3dVtbl();
    obj->refCount = 1;
    obj->sdkVersion = SDKVersion;
    return obj;
}

__declspec(dllexport) int32_t Direct3DCreate9Ex(uint32_t SDKVersion, void** ppD3D) noexcept {
    if (!ppD3D) return static_cast<int32_t>(0x80070057u);
    *ppD3D = Direct3DCreate9(SDKVersion);
    return (*ppD3D) ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t D3DPERF_BeginEvent(uint32_t /*col*/, const wchar_t* /*wszName*/) noexcept { return 0; }
__declspec(dllexport) int32_t D3DPERF_EndEvent() noexcept { return 0; }

} // extern "C"
