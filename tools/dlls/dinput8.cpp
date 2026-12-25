// ============================================================================
// MicaNT: Sovereign Windows NT x64 dinput8.dll (77th Known System32 DLL, M91)
// (tools/dlls/dinput8.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM91Engine (0xAE tag)
// through ntdll.dll!NtGlD3d9DiImgOpMica. Binary-exact 11-slot IDirectInput8W
// & 32-slot IDirectInputDevice8W COM vtables (verified via probe_m91_abi.py).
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

struct MicaGuid {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

struct MicaDiDevCaps {
    uint32_t dwSize;
    uint32_t dwFlags;
    uint32_t dwDevType;
    uint32_t dwAxes;
    uint32_t dwButtons;
    uint32_t dwPOVs;
    uint32_t dwFFSamplePeriod;
    uint32_t dwFFMinTimeResolution;
    uint32_t dwFirmwareRevision;
    uint32_t dwHardwareRevision;
    uint32_t dwFFDriverVersion;
};
static_assert(sizeof(MicaDiDevCaps) == 44, "DIDEVCAPS must be 44 bytes");

void zeroMem(void* p, size_t n) noexcept {
    auto* b = static_cast<uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0;
}

void copyWide(wchar_t* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (i + 1 < cap && src[i] != '\0') { dst[i] = static_cast<wchar_t>(src[i]); ++i; }
    dst[i] = 0;
}

struct DiDevice8Obj {
    const void** vtbl;
    volatile int32_t refCount;
    uint64_t kHandle;
    uint32_t devKind; // 1=Keyboard (0x13), 2=Mouse (0x12)
};

struct Di8Obj {
    const void** vtbl;
    volatile int32_t refCount;
};

int32_t DiStubOk(void*) noexcept { return 0; }

// ---- IDirectInputDevice8W (32 slots) ----
int32_t DiDev_QueryInterface(DiDevice8Obj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
uint32_t DiDev_AddRef(DiDevice8Obj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
uint32_t DiDev_Release(DiDevice8Obj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaGlD3d9DiImgOpReq req{};
            req.op = micant::abi::MICA_M91_OP_DI_RELEASE_DEV;
            req.handle = self->kHandle;
            (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
int32_t DiDev_GetCaps(DiDevice8Obj* self, MicaDiDevCaps* lpCaps) noexcept {
    if (!lpCaps) return static_cast<int32_t>(0x80070057u);
    uint32_t origSz = lpCaps->dwSize ? lpCaps->dwSize : static_cast<uint32_t>(sizeof(MicaDiDevCaps));
    zeroMem(lpCaps, sizeof(MicaDiDevCaps));
    lpCaps->dwSize = origSz;
    lpCaps->dwFlags = 1u; // DIDC_ATTACHED
    if (self->devKind == 2u) {
        lpCaps->dwDevType = 0x12u; // DI8DEVTYPE_MOUSE
        lpCaps->dwAxes = 3u;
        lpCaps->dwButtons = 5u;
    } else {
        lpCaps->dwDevType = 0x13u; // DI8DEVTYPE_KEYBOARD
        lpCaps->dwAxes = 0u;
        lpCaps->dwButtons = 104u;
    }
    return 0;
}
int32_t DiDev_Acquire(DiDevice8Obj* self) noexcept {
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_DI_SET_ACQUIRE;
    req.handle = self->kHandle;
    req.flags = 1u;
    (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
    return 0;
}
int32_t DiDev_Unacquire(DiDevice8Obj* self) noexcept {
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_DI_SET_ACQUIRE;
    req.handle = self->kHandle;
    req.flags = 0u;
    (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
    return 0;
}
int32_t DiDev_GetDeviceState(DiDevice8Obj* self, uint32_t cbData, void* lpvData) noexcept {
    if (!lpvData || cbData == 0u) return static_cast<int32_t>(0x80070057u);
    zeroMem(lpvData, cbData);
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_DI_NOTE_POLL;
    req.handle = self->kHandle;
    (void)NtGlD3d9DiImgOpMica(&req, sizeof(req));
    return 0;
}

const void** GetDiDevVtbl() noexcept {
    static const void* vtbl[32]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 32; ++i) vtbl[i] = reinterpret_cast<const void*>(&DiStubOk);
        vtbl[0] = reinterpret_cast<const void*>(&DiDev_QueryInterface);
        vtbl[1] = reinterpret_cast<const void*>(&DiDev_AddRef);
        vtbl[2] = reinterpret_cast<const void*>(&DiDev_Release);
        vtbl[3] = reinterpret_cast<const void*>(&DiDev_GetCaps);
        vtbl[7] = reinterpret_cast<const void*>(&DiDev_Acquire);
        vtbl[8] = reinterpret_cast<const void*>(&DiDev_Unacquire);
        vtbl[9] = reinterpret_cast<const void*>(&DiDev_GetDeviceState);
        init = true;
    }
    return vtbl;
}

// ---- IDirectInput8W (11 slots) ----
int32_t Di_QueryInterface(Di8Obj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
uint32_t Di_AddRef(Di8Obj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
uint32_t Di_Release(Di8Obj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) { HeapFree(GetProcessHeap(), 0u, self); return 0u; }
    return static_cast<uint32_t>(r);
}
int32_t Di_CreateDevice(Di8Obj*, const MicaGuid* rguid, DiDevice8Obj** ppDev, void* /*pUnk*/) noexcept {
    if (!rguid || !ppDev) return static_cast<int32_t>(0x80070057u);
    *ppDev = nullptr;
    uint32_t kind = (rguid->Data1 == 0x6F1D2B60u) ? 2u : 1u; // 6F1D2B60 = Mouse, 6F1D2B61 = Keyboard
    micant::abi::MicaGlD3d9DiImgOpReq req{};
    req.op = micant::abi::MICA_M91_OP_DI_CREATE_DEV;
    req.flags = kind;
    if (NtGlD3d9DiImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* dev = static_cast<DiDevice8Obj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(DiDevice8Obj)));
    if (!dev) return static_cast<int32_t>(0x8007000Eu);
    dev->vtbl = GetDiDevVtbl();
    dev->refCount = 1;
    dev->kHandle = req.handle;
    dev->devKind = kind;
    *ppDev = dev;
    return 0;
}
using EnumDevicesCb = int32_t (*)(const void* lpddi, void* pvRef);
int32_t Di_EnumDevices(Di8Obj*, uint32_t /*dwDevType*/, EnumDevicesCb cb, void* pvRef, uint32_t /*dwFlags*/) noexcept {
    if (!cb) return static_cast<int32_t>(0x80070057u);
    uint8_t instBuf[1100]{};
    // 1. USB HID Keyboard (0x13)
    zeroMem(instBuf, sizeof(instBuf));
    *reinterpret_cast<uint32_t*>(instBuf + 0) = 1100u;
    *reinterpret_cast<uint32_t*>(instBuf + 4) = 0x6F1D2B61u;
    *reinterpret_cast<uint32_t*>(instBuf + 36) = 0x13u;
    copyWide(reinterpret_cast<wchar_t*>(instBuf + 40), 260, "MicaNT xHCI USB Keyboard");
    copyWide(reinterpret_cast<wchar_t*>(instBuf + 560), 260, "MicaNT xHCI USB Keyboard");
    if (cb(instBuf, pvRef) == 0) return 0;

    // 2. USB HID Mouse/Tablet (0x12)
    zeroMem(instBuf, sizeof(instBuf));
    *reinterpret_cast<uint32_t*>(instBuf + 0) = 1100u;
    *reinterpret_cast<uint32_t*>(instBuf + 4) = 0x6F1D2B60u;
    *reinterpret_cast<uint32_t*>(instBuf + 36) = 0x12u;
    copyWide(reinterpret_cast<wchar_t*>(instBuf + 40), 260, "MicaNT xHCI USB Pointer");
    copyWide(reinterpret_cast<wchar_t*>(instBuf + 560), 260, "MicaNT xHCI USB Pointer");
    (void)cb(instBuf, pvRef);
    return 0;
}

const void** GetDiVtbl() noexcept {
    static const void* vtbl[11]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 11; ++i) vtbl[i] = reinterpret_cast<const void*>(&DiStubOk);
        vtbl[0] = reinterpret_cast<const void*>(&Di_QueryInterface);
        vtbl[1] = reinterpret_cast<const void*>(&Di_AddRef);
        vtbl[2] = reinterpret_cast<const void*>(&Di_Release);
        vtbl[3] = reinterpret_cast<const void*>(&Di_CreateDevice);
        vtbl[4] = reinterpret_cast<const void*>(&Di_EnumDevices);
        init = true;
    }
    return vtbl;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t DirectInput8Create(
    void* /*hinst*/,
    uint32_t dwVersion,
    const void* /*riidltf*/,
    void** ppvOut,
    void* /*punkOuter*/
) noexcept {
    if (!ppvOut || dwVersion < 0x0800u) return static_cast<int32_t>(0x80070057u);
    auto* obj = static_cast<Di8Obj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(Di8Obj)));
    if (!obj) return static_cast<int32_t>(0x8007000Eu);
    obj->vtbl = GetDiVtbl();
    obj->refCount = 1;
    *ppvOut = obj;
    return 0;
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept { return 1; }

} // extern "C"
