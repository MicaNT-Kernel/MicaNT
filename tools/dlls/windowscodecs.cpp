// ============================================================================
// MicaNT: Sovereign System32 Known DLL #106 — windowscodecs.dll
// (Windows Imaging Component / WIC, tools/dlls/windowscodecs.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtEseTdhDxvaWicOpMica
// & kernel32.dll LocalAlloc/LocalFree). Exact Win64 CINTERFACE COM vtables:
//   IWICImagingFactoryVtbl = 28 slots, IWICBitmapVtbl = 11 slots!
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtEseTdhDxvaWicOpMica(
    micant::abi::MicaEseTdhDxvaWicOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;

struct WIC_GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

struct WIC_RECT {
    int32_t X;
    int32_t Y;
    int32_t Width;
    int32_t Height;
};
static_assert(sizeof(WIC_RECT) == 16u, "WICRect must be 16 bytes");

struct MicaWicBitmapVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**); // 0
    uint32_t (*AddRef)(void*);                              // 1
    uint32_t (*Release)(void*);                             // 2
    int32_t  (*GetSize)(void*, uint32_t*, uint32_t*);       // 3
    int32_t  (*GetPixelFormat)(void*, WIC_GUID*);           // 4
    int32_t  (*GetResolution)(void*, double*, double*);     // 5
    int32_t  (*CopyPalette)(void*, void*);                  // 6
    int32_t  (*CopyPixels)(void*, const WIC_RECT*, uint32_t, uint32_t, uint8_t*); // 7
    int32_t  (*Lock)(void*, const WIC_RECT*, uint32_t, void**); // 8
    int32_t  (*SetPalette)(void*, void*);                   // 9
    int32_t  (*SetResolution)(void*, double, double);       // 10
};
static_assert(sizeof(MicaWicBitmapVtbl) == 11u * sizeof(void*), "IWICBitmapVtbl must have 11 slots");

struct MicaWicBitmapObj {
    const MicaWicBitmapVtbl* lpVtbl;
    volatile uint32_t        refCount;
    uint32_t                 width;
    uint32_t                 height;
    uint64_t                 kHandle;
    WIC_GUID                 pixelFormat;
    double                   dpiX;
    double                   dpiY;
    uint8_t*                 pixels;
    uint32_t                 stride;
    uint32_t                 bufSize;
};

struct MicaWicFactoryVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**); // 0
    uint32_t (*AddRef)(void*);                              // 1
    uint32_t (*Release)(void*);                             // 2
    void*    slots3to16[14];                                // 3..16
    int32_t  (*CreateBitmap)(void*, uint32_t, uint32_t, const WIC_GUID*, uint32_t, void**); // 17
    void*    slots18to19[2];                                // 18..19
    int32_t  (*CreateBitmapFromMemory)(void*, uint32_t, uint32_t, const WIC_GUID*, uint32_t, uint32_t, uint8_t*, void**); // 20
    void*    slots21to27[7];                                // 21..27
};
static_assert(sizeof(MicaWicFactoryVtbl) == 28u * sizeof(void*), "IWICImagingFactoryVtbl must have 28 slots");

struct MicaWicFactoryObj {
    const MicaWicFactoryVtbl* lpVtbl;
    volatile uint32_t         refCount;
    uint64_t                  kHandle;
};

namespace {

static constexpr WIC_GUID kGuidContainerPng = {
    0x1B7CFAF4u, 0x713Fu, 0x473Cu, { 0xBBu, 0xCDu, 0x61u, 0x37u, 0x42u, 0x5Fu, 0xAEu, 0xAFu }
};
static constexpr WIC_GUID kGuidContainerBmp = {
    0x0AF1D87Eu, 0xFCFEu, 0x4188u, { 0xBDu, 0xEBu, 0xA7u, 0x90u, 0x64u, 0x71u, 0xCBu, 0xE3u }
};
static constexpr WIC_GUID kGuidPixel32bppBGRA = {
    0x6FDDC324u, 0x4E03u, 0x4BFEu, { 0xB1u, 0x85u, 0x3Du, 0x77u, 0x76u, 0x8Du, 0xC9u, 0x0Fu }
};

bool guidEq(const WIC_GUID* a, const WIC_GUID* b) noexcept {
    if (!a || !b) return false;
    if (a->Data1 != b->Data1 || a->Data2 != b->Data2 || a->Data3 != b->Data3) return false;
    for (int i = 0; i < 8; ++i) if (a->Data4[i] != b->Data4[i]) return false;
    return true;
}

bool wEqIgnoreCase(const uint16_t* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i]) {
        uint16_t ca = a[i];
        uint16_t cb = static_cast<uint8_t>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<uint16_t>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<uint16_t>(cb - 'A' + 'a');
        if (ca != cb) return false;
        ++i;
    }
    return a[i] == 0u && b[i] == '\0';
}

int32_t BmpQI(void* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
    *ppv = o;
    return 0;
}
uint32_t BmpAddRef(void* self) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    return __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
}
uint32_t BmpRelease(void* self) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
    if (r == 0u) {
        if (o->kHandle) {
            micant::abi::MicaEseTdhDxvaWicOpReq req{};
            req.op     = micant::abi::MICA_M98_OP_WIC_CLOSE_CTX;
            req.handle = o->kHandle;
            (void)NtEseTdhDxvaWicOpMica(&req, sizeof(req));
        }
        if (o->pixels) LocalFree(o->pixels);
        LocalFree(o);
    }
    return r;
}
int32_t BmpGetSize(void* self, uint32_t* pw, uint32_t* ph) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    if (!o || !pw || !ph) return static_cast<int32_t>(0x80070057u);
    *pw = o->width; *ph = o->height;
    return 0;
}
int32_t BmpGetPixelFormat(void* self, WIC_GUID* pf) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    if (!o || !pf) return static_cast<int32_t>(0x80070057u);
    *pf = o->pixelFormat;
    return 0;
}
int32_t BmpGetResolution(void* self, double* px, double* py) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    if (!o || !px || !py) return static_cast<int32_t>(0x80070057u);
    *px = o->dpiX; *py = o->dpiY;
    return 0;
}
int32_t BmpCopyPalette(void* /*self*/, void* /*pal*/) { return static_cast<int32_t>(0x88982F45u); }
int32_t BmpCopyPixels(void* self, const WIC_RECT* /*prc*/, uint32_t cbStride, uint32_t cbBuf, uint8_t* pbBuf) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    if (!o || !pbBuf) return static_cast<int32_t>(0x80070057u);
    uint32_t rows = o->height;
    uint32_t rowBytes = (o->stride < cbStride) ? o->stride : cbStride;
    for (uint32_t y = 0; y < rows; ++y) {
        if (y * cbStride + rowBytes > cbBuf) break;
        for (uint32_t x = 0; x < rowBytes; ++x) {
            pbBuf[y * cbStride + x] = o->pixels ? o->pixels[y * o->stride + x] : 0u;
        }
    }
    return 0;
}
int32_t BmpLock(void* /*self*/, const WIC_RECT* /*prc*/, uint32_t /*flags*/, void** /*ppLock*/) { return static_cast<int32_t>(0x80004001u); }
int32_t BmpSetPalette(void* /*self*/, void* /*pal*/) { return 0; }
int32_t BmpSetResolution(void* self, double dx, double dy) {
    auto* o = static_cast<MicaWicBitmapObj*>(self);
    if (!o) return static_cast<int32_t>(0x80070057u);
    o->dpiX = dx; o->dpiY = dy;
    return 0;
}

static const MicaWicBitmapVtbl g_bmpVtbl = {
    &BmpQI, &BmpAddRef, &BmpRelease,
    &BmpGetSize, &BmpGetPixelFormat, &BmpGetResolution,
    &BmpCopyPalette, &BmpCopyPixels, &BmpLock, &BmpSetPalette, &BmpSetResolution
};

int32_t FactCreateBitmapCommon(uint32_t w, uint32_t h, const WIC_GUID* pf, uint32_t stride, uint32_t bufSz, const uint8_t* initData, void** ppBmp) {
    if (!ppBmp || w == 0u || h == 0u || w > 1024u || h > 1024u) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op     = micant::abi::MICA_M98_OP_WIC_OPEN_CTX;
    req.param1 = w;
    req.param2 = h;
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    auto* o = static_cast<MicaWicBitmapObj*>(LocalAlloc(0x0040u, sizeof(MicaWicBitmapObj)));
    if (!o) return static_cast<int32_t>(0x8007000Eu);
    uint32_t useStride = stride ? stride : (w * 4u);
    uint32_t useSz = bufSz ? bufSz : (useStride * h);
    auto* px = static_cast<uint8_t*>(LocalAlloc(0x0040u, useSz));
    if (!px) { LocalFree(o); return static_cast<int32_t>(0x8007000Eu); }
    if (initData) {
        for (uint32_t i = 0; i < useSz; ++i) px[i] = initData[i];
    }
    o->lpVtbl      = &g_bmpVtbl;
    o->refCount    = 1u;
    o->width       = w;
    o->height      = h;
    o->kHandle     = req.handle;
    o->pixelFormat = pf ? *pf : kGuidPixel32bppBGRA;
    o->dpiX        = 96.0;
    o->dpiY        = 96.0;
    o->pixels      = px;
    o->stride      = useStride;
    o->bufSize     = useSz;
    *ppBmp         = o;
    return 0;
}

int32_t FactQI(void* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* o = static_cast<MicaWicFactoryObj*>(self);
    __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
    *ppv = o;
    return 0;
}
uint32_t FactAddRef(void* self) {
    auto* o = static_cast<MicaWicFactoryObj*>(self);
    return __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
}
uint32_t FactRelease(void* self) {
    auto* o = static_cast<MicaWicFactoryObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_SEQ_CST);
    if (r == 0u) {
        if (o->kHandle) {
            micant::abi::MicaEseTdhDxvaWicOpReq req{};
            req.op     = micant::abi::MICA_M98_OP_WIC_CLOSE_CTX;
            req.handle = o->kHandle;
            (void)NtEseTdhDxvaWicOpMica(&req, sizeof(req));
        }
        LocalFree(o);
    }
    return r;
}
int32_t FactCreateBitmap(void* /*self*/, uint32_t w, uint32_t h, const WIC_GUID* pf, uint32_t /*opt*/, void** ppBmp) {
    return FactCreateBitmapCommon(w, h, pf, 0u, 0u, nullptr, ppBmp);
}
int32_t FactCreateBitmapFromMemory(void* /*self*/, uint32_t w, uint32_t h, const WIC_GUID* pf, uint32_t stride, uint32_t bufSz, uint8_t* pbBuf, void** ppBmp) {
    return FactCreateBitmapCommon(w, h, pf, stride, bufSz, pbBuf, ppBmp);
}

static const MicaWicFactoryVtbl g_factVtbl = {
    &FactQI, &FactAddRef, &FactRelease,
    {},
    &FactCreateBitmap,
    {},
    &FactCreateBitmapFromMemory,
    {}
};

} // namespace

__declspec(dllexport) int32_t WICCreateImagingFactory_Proxy(uint32_t /*sdkVer*/, void** ppFactory) noexcept {
    if (!ppFactory) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_WIC_OPEN_CTX;
    if (NtEseTdhDxvaWicOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);
    auto* o = static_cast<MicaWicFactoryObj*>(LocalAlloc(0x0040u, sizeof(MicaWicFactoryObj)));
    if (!o) return static_cast<int32_t>(0x8007000Eu);
    o->lpVtbl   = &g_factVtbl;
    o->refCount = 1u;
    o->kHandle  = req.handle;
    *ppFactory  = o;
    return 0;
}

__declspec(dllexport) int32_t WICMapGuidToShortName(const WIC_GUID* guid, uint32_t cchName, uint16_t* wzName, uint32_t* pcchActual) noexcept {
    if (!guid) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_WIC_NOTE_OP;
    (void)NtEseTdhDxvaWicOpMica(&req, sizeof(req));
    const char* nm = nullptr;
    if (guidEq(guid, &kGuidContainerPng)) nm = "png";
    else if (guidEq(guid, &kGuidContainerBmp)) nm = "bmp";
    else return static_cast<int32_t>(0x88982F81u); // WINCODEC_ERR_PROPERTYNOTFOUND
    uint32_t need = 4u; // 3 chars + NUL
    if (pcchActual) *pcchActual = need;
    if (wzName && cchName >= need) {
        for (uint32_t i = 0; i < 3u; ++i) wzName[i] = static_cast<uint8_t>(nm[i]);
        wzName[3] = 0u;
    }
    return 0;
}

__declspec(dllexport) int32_t WICMapShortNameToGuid(const uint16_t* wzName, WIC_GUID* pGuid) noexcept {
    if (!wzName || !pGuid) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_WIC_NOTE_OP;
    (void)NtEseTdhDxvaWicOpMica(&req, sizeof(req));
    if (wEqIgnoreCase(wzName, "png")) { *pGuid = kGuidContainerPng; return 0; }
    if (wEqIgnoreCase(wzName, "bmp")) { *pGuid = kGuidContainerBmp; return 0; }
    return static_cast<int32_t>(0x88982F81u);
}

__declspec(dllexport) int32_t WICMapSchemaToName(const WIC_GUID* guid, uint16_t* /*pwzSchema*/, uint32_t cchName, uint16_t* wzName, uint32_t* pcchActual) noexcept {
    return WICMapGuidToShortName(guid, cchName, wzName, pcchActual);
}

__declspec(dllexport) int32_t WICConvertBitmapSource(const WIC_GUID* dstFormat, void* pISrc, void** ppIDst) noexcept {
    if (!dstFormat || !pISrc || !ppIDst) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_WIC_NOTE_OP;
    (void)NtEseTdhDxvaWicOpMica(&req, sizeof(req));
    auto* src = static_cast<MicaWicBitmapObj*>(pISrc);
    return FactCreateBitmapCommon(src->width, src->height, dstFormat, src->stride, src->bufSize, src->pixels, ppIDst);
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
