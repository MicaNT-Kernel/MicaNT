// ============================================================================
// MicaNT: Sovereign System32 ddraw.dll (124th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes DirectDraw 0xF4 device/clipper handles via
// ntdll!NtDmoDdDcDciOpMica and COM allocation via kernel32!LocalAlloc/Free.
// Binary-exact <ddraw.h> 23-slot IDirectDraw & 9-slot IDirectDrawClipper ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtDmoDdDcDciOpMica(
    micant::abi::MicaDmoDdDcDciOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;
}

namespace {

uint64_t openDDrawHandle(uint32_t kind, uint32_t flags, const char* lbl) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic = micant::abi::MICA_M103_MAGIC;
    req.op    = micant::abi::MICA_M103_OP_DDRAW_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    if (lbl) {
        size_t i = 0;
        while (lbl[i] && i + 1u < sizeof(req.text)) { req.text[i] = lbl[i]; ++i; }
    }
    if (NtDmoDdDcDciOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

void closeDDrawHandle(uint64_t h) noexcept {
    if (!h) return;
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic  = micant::abi::MICA_M103_MAGIC;
    req.op     = micant::abi::MICA_M103_OP_DDRAW_CLOSE;
    req.handle = h;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
}

void noteDDrawOp(uint32_t code) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic = micant::abi::MICA_M103_MAGIC;
    req.op    = micant::abi::MICA_M103_OP_DDRAW_NOTE;
    req.arg0  = code;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
}

// --- 9-slot IDirectDrawClipper COM Object ---
struct MicaDDClipper;
struct MicaDDClipperVtbl {
    int32_t  (*QueryInterface)(MicaDDClipper*, const void*, void**) noexcept;
    uint32_t (*AddRef)(MicaDDClipper*) noexcept;
    uint32_t (*Release)(MicaDDClipper*) noexcept;
    int32_t  (*GetClipList)(MicaDDClipper*, void*, void*, uint32_t*) noexcept;
    int32_t  (*GetHWnd)(MicaDDClipper*, void**) noexcept;
    int32_t  (*Initialize)(MicaDDClipper*, void*, uint32_t) noexcept;
    int32_t  (*IsClipListChanged)(MicaDDClipper*, int32_t*) noexcept;
    int32_t  (*SetClipList)(MicaDDClipper*, void*, uint32_t) noexcept;
    int32_t  (*SetHWnd)(MicaDDClipper*, uint32_t, void*) noexcept;
};
static_assert(sizeof(MicaDDClipperVtbl) == 9u * sizeof(void*), "IDirectDrawClipperVtbl must be 9 slots");

struct MicaDDClipper {
    const MicaDDClipperVtbl* lpVtbl;
    volatile uint32_t        refCount;
    uint64_t                 kHandle;
    void*                    hwnd;
};

int32_t  clipQI(MicaDDClipper* self, const void*, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}
uint32_t clipAddRef(MicaDDClipper* self) noexcept { return __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_RELAXED); }
uint32_t clipRelease(MicaDDClipper* self) noexcept {
    uint32_t r = __atomic_sub_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) { closeDDrawHandle(self->kHandle); LocalFree(self); }
    return r;
}
int32_t clipGetClipList(MicaDDClipper*, void*, void*, uint32_t* sz) noexcept { if (sz) *sz = 0u; return 0; }
int32_t clipGetHWnd(MicaDDClipper* self, void** outH) noexcept { if (!outH) return static_cast<int32_t>(0x80004003u); *outH = self->hwnd; return 0; }
int32_t clipInit(MicaDDClipper*, void*, uint32_t) noexcept { return 0; }
int32_t clipChanged(MicaDDClipper*, int32_t* ch) noexcept { if (ch) *ch = 0; return 0; }
int32_t clipSetList(MicaDDClipper*, void*, uint32_t) noexcept { return 0; }
int32_t clipSetHWnd(MicaDDClipper* self, uint32_t, void* hw) noexcept { self->hwnd = hw; noteDDrawOp(2u); return 0; }

static const MicaDDClipperVtbl kClipperVtbl {
    &clipQI, &clipAddRef, &clipRelease,
    &clipGetClipList, &clipGetHWnd, &clipInit,
    &clipChanged, &clipSetList, &clipSetHWnd
};

MicaDDClipper* createClipperObj(uint32_t flags) noexcept {
    uint64_t kh = openDDrawHandle(2u, flags, "DDClipper");
    if (!kh) return nullptr;
    auto* obj = static_cast<MicaDDClipper*>(LocalAlloc(0x0040u, sizeof(MicaDDClipper)));
    if (!obj) { closeDDrawHandle(kh); return nullptr; }
    obj->lpVtbl   = &kClipperVtbl;
    obj->refCount = 1u;
    obj->kHandle  = kh;
    obj->hwnd     = nullptr;
    return obj;
}

// --- 23-slot IDirectDraw COM Object ---
struct MicaDirectDraw;
struct MicaDirectDrawVtbl {
    int32_t  (*QueryInterface)(MicaDirectDraw*, const void*, void**) noexcept;
    uint32_t (*AddRef)(MicaDirectDraw*) noexcept;
    uint32_t (*Release)(MicaDirectDraw*) noexcept;
    int32_t  (*Compact)(MicaDirectDraw*) noexcept;
    int32_t  (*CreateClipper)(MicaDirectDraw*, uint32_t, void**, void*) noexcept;
    int32_t  (*CreatePalette)(MicaDirectDraw*, uint32_t, void*, void**, void*) noexcept;
    int32_t  (*CreateSurface)(MicaDirectDraw*, void*, void**, void*) noexcept;
    int32_t  (*DuplicateSurface)(MicaDirectDraw*, void*, void**) noexcept;
    int32_t  (*EnumDisplayModes)(MicaDirectDraw*, uint32_t, void*, void*, void*) noexcept;
    int32_t  (*EnumSurfaces)(MicaDirectDraw*, uint32_t, void*, void*, void*) noexcept;
    int32_t  (*FlipToGDISurface)(MicaDirectDraw*) noexcept;
    int32_t  (*GetCaps)(MicaDirectDraw*, void*, void*) noexcept;
    int32_t  (*GetDisplayMode)(MicaDirectDraw*, void*) noexcept;
    int32_t  (*GetFourCCCodes)(MicaDirectDraw*, uint32_t*, uint32_t*) noexcept;
    int32_t  (*GetGDISurface)(MicaDirectDraw*, void**) noexcept;
    int32_t  (*GetMonitorFrequency)(MicaDirectDraw*, uint32_t*) noexcept;
    int32_t  (*GetScanLine)(MicaDirectDraw*, uint32_t*) noexcept;
    int32_t  (*GetVerticalBlankStatus)(MicaDirectDraw*, int32_t*) noexcept;
    int32_t  (*Initialize)(MicaDirectDraw*, void*) noexcept;
    int32_t  (*RestoreDisplayMode)(MicaDirectDraw*) noexcept;
    int32_t  (*SetCooperativeLevel)(MicaDirectDraw*, void*, uint32_t) noexcept;
    int32_t  (*SetDisplayMode)(MicaDirectDraw*, uint32_t, uint32_t, uint32_t) noexcept;
    int32_t  (*WaitForVerticalBlank)(MicaDirectDraw*, uint32_t, void*) noexcept;
};
static_assert(sizeof(MicaDirectDrawVtbl) == 23u * sizeof(void*), "IDirectDrawVtbl must be 23 slots");

struct MicaDirectDraw {
    const MicaDirectDrawVtbl* lpVtbl;
    volatile uint32_t         refCount;
    uint64_t                  kHandle;
    uint32_t                  coopFlags;
    uint32_t                  width;
    uint32_t                  height;
    uint32_t                  bpp;
};

int32_t ddQI(MicaDirectDraw* self, const void*, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}
uint32_t ddAddRef(MicaDirectDraw* self) noexcept { return __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_RELAXED); }
uint32_t ddRelease(MicaDirectDraw* self) noexcept {
    uint32_t r = __atomic_sub_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) { closeDDrawHandle(self->kHandle); LocalFree(self); }
    return r;
}
int32_t ddCompact(MicaDirectDraw*) noexcept { return 0; }
int32_t ddCreateClipper(MicaDirectDraw*, uint32_t fl, void** outClip, void*) noexcept {
    if (!outClip) return static_cast<int32_t>(0x80004003u);
    auto* c = createClipperObj(fl);
    *outClip = c;
    return c ? 0 : static_cast<int32_t>(0x8007000Eu);
}
int32_t ddStubUnimpl(MicaDirectDraw*, ...) noexcept { return static_cast<int32_t>(0x80004001u); }
int32_t ddFlipToGdi(MicaDirectDraw*) noexcept { return 0; }
int32_t ddGetCaps(MicaDirectDraw*, void*, void*) noexcept { return 0; }
int32_t ddGetMode(MicaDirectDraw*, void*) noexcept { return 0; }
int32_t ddGetFourCC(MicaDirectDraw*, uint32_t* n, uint32_t*) noexcept { if (n) *n = 0u; return 0; }
int32_t ddGetGdiSurf(MicaDirectDraw*, void** p) noexcept { if (p) *p = nullptr; return static_cast<int32_t>(0x80004001u); }
int32_t ddGetFreq(MicaDirectDraw*, uint32_t* hz) noexcept {
    if (!hz) return static_cast<int32_t>(0x80004003u);
    *hz = 60u;
    noteDDrawOp(3u);
    return 0;
}
int32_t ddGetScan(MicaDirectDraw*, uint32_t* sl) noexcept { if (sl) *sl = 108u; return 0; }
int32_t ddGetVb(MicaDirectDraw*, int32_t* vb) noexcept { if (vb) *vb = 0; return 0; }
int32_t ddInit(MicaDirectDraw*, void*) noexcept { return 0; }
int32_t ddRestore(MicaDirectDraw*) noexcept { return 0; }
int32_t ddSetCoop(MicaDirectDraw* self, void*, uint32_t fl) noexcept { self->coopFlags = fl; noteDDrawOp(4u); return 0; }
int32_t ddSetMode(MicaDirectDraw* self, uint32_t w, uint32_t h, uint32_t bpp) noexcept {
    self->width = w; self->height = h; self->bpp = bpp;
    noteDDrawOp(5u);
    return 0;
}
int32_t ddWaitVb(MicaDirectDraw*, uint32_t, void*) noexcept { noteDDrawOp(6u); return 0; }

static const MicaDirectDrawVtbl kDirectDrawVtbl {
    &ddQI, &ddAddRef, &ddRelease, &ddCompact, &ddCreateClipper,
    reinterpret_cast<int32_t(*)(MicaDirectDraw*, uint32_t, void*, void**, void*) noexcept>(&ddStubUnimpl),
    reinterpret_cast<int32_t(*)(MicaDirectDraw*, void*, void**, void*) noexcept>(&ddStubUnimpl),
    reinterpret_cast<int32_t(*)(MicaDirectDraw*, void*, void**) noexcept>(&ddStubUnimpl),
    reinterpret_cast<int32_t(*)(MicaDirectDraw*, uint32_t, void*, void*, void*) noexcept>(&ddStubUnimpl),
    reinterpret_cast<int32_t(*)(MicaDirectDraw*, uint32_t, void*, void*, void*) noexcept>(&ddStubUnimpl),
    &ddFlipToGdi, &ddGetCaps, &ddGetMode, &ddGetFourCC, &ddGetGdiSurf,
    &ddGetFreq, &ddGetScan, &ddGetVb, &ddInit, &ddRestore,
    &ddSetCoop, &ddSetMode, &ddWaitVb
};

volatile uint32_t g_ddThreadLockDepth = 0u;

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t DirectDrawCreate(void* /*lpGUID*/, void** lplpDD, void* pUnkOuter) noexcept {
    if (pUnkOuter) return static_cast<int32_t>(0x80040110u); // CLASS_E_NOAGGREGATION
    if (!lplpDD) return static_cast<int32_t>(0x80004003u);
    *lplpDD = nullptr;
    uint64_t kh = openDDrawHandle(1u, 0u, "DirectDraw");
    if (!kh) return static_cast<int32_t>(0x8007000Eu);
    auto* obj = static_cast<MicaDirectDraw*>(LocalAlloc(0x0040u, sizeof(MicaDirectDraw)));
    if (!obj) { closeDDrawHandle(kh); return static_cast<int32_t>(0x8007000Eu); }
    obj->lpVtbl   = &kDirectDrawVtbl;
    obj->refCount = 1u;
    obj->kHandle  = kh;
    obj->width    = 1920u;
    obj->height   = 1080u;
    obj->bpp      = 32u;
    *lplpDD = obj;
    return 0;
}

__declspec(dllexport) int32_t DirectDrawCreateEx(void* lpGuid, void** lplpDD, const void* /*iid*/, void* pUnkOuter) noexcept {
    return DirectDrawCreate(lpGuid, lplpDD, pUnkOuter);
}

__declspec(dllexport) int32_t DirectDrawCreateClipper(uint32_t dwFlags, void** lplpDDClipper, void* pUnkOuter) noexcept {
    if (pUnkOuter) return static_cast<int32_t>(0x80040110u);
    if (!lplpDDClipper) return static_cast<int32_t>(0x80004003u);
    auto* c = createClipperObj(dwFlags);
    *lplpDDClipper = c;
    return c ? 0 : static_cast<int32_t>(0x8007000Eu);
}

using DDEnumCbA   = int32_t (*)(void*, char*, char*, void*) noexcept;
using DDEnumCbW   = int32_t (*)(void*, uint16_t*, uint16_t*, void*) noexcept;
using DDEnumExCbA = int32_t (*)(void*, char*, char*, void*, void*) noexcept;
using DDEnumExCbW = int32_t (*)(void*, uint16_t*, uint16_t*, void*, void*) noexcept;

__declspec(dllexport) int32_t DirectDrawEnumerateA(DDEnumCbA lpCallback, void* lpContext) noexcept {
    if (!lpCallback) return static_cast<int32_t>(0x80070057u);
    noteDDrawOp(7u);
    char desc[] = "MicaNT Primary Display Driver";
    char name[] = "display";
    (void)lpCallback(nullptr, desc, name, lpContext);
    return 0;
}

__declspec(dllexport) int32_t DirectDrawEnumerateW(DDEnumCbW lpCallback, void* lpContext) noexcept {
    if (!lpCallback) return static_cast<int32_t>(0x80070057u);
    noteDDrawOp(8u);
    uint16_t desc[] = { 'M','i','c','a','N','T',' ','D','i','s','p','l','a','y',0 };
    uint16_t name[] = { 'd','i','s','p','l','a','y',0 };
    (void)lpCallback(nullptr, desc, name, lpContext);
    return 0;
}

__declspec(dllexport) int32_t DirectDrawEnumerateExA(DDEnumExCbA lpCallback, void* lpContext, uint32_t /*dwFlags*/) noexcept {
    if (!lpCallback) return static_cast<int32_t>(0x80070057u);
    noteDDrawOp(9u);
    char desc[] = "MicaNT Primary Display Driver";
    char name[] = "display";
    (void)lpCallback(nullptr, desc, name, lpContext, reinterpret_cast<void*>(0x00010001ULL));
    return 0;
}

__declspec(dllexport) int32_t DirectDrawEnumerateExW(DDEnumExCbW lpCallback, void* lpContext, uint32_t /*dwFlags*/) noexcept {
    if (!lpCallback) return static_cast<int32_t>(0x80070057u);
    noteDDrawOp(10u);
    uint16_t desc[] = { 'M','i','c','a','N','T',' ','D','i','s','p','l','a','y',0 };
    uint16_t name[] = { 'd','i','s','p','l','a','y',0 };
    (void)lpCallback(nullptr, desc, name, lpContext, reinterpret_cast<void*>(0x00010001ULL));
    return 0;
}

__declspec(dllexport) void AcquireDDThreadLock() noexcept {
    __atomic_add_fetch(&g_ddThreadLockDepth, 1u, __ATOMIC_ACQ_REL);
    noteDDrawOp(11u);
}

__declspec(dllexport) void ReleaseDDThreadLock() noexcept {
    if (__atomic_load_n(&g_ddThreadLockDepth, __ATOMIC_ACQUIRE) > 0u) {
        __atomic_sub_fetch(&g_ddThreadLockDepth, 1u, __ATOMIC_ACQ_REL);
    }
    noteDDrawOp(12u);
}

__declspec(dllexport) int32_t SetAppCompatData(uint32_t /*dwType*/, uint32_t /*dwValue*/) noexcept {
    noteDDrawOp(13u);
    return 0;
}

} // extern "C"
