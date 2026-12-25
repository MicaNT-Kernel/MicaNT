// ============================================================================
// MicaNT: Sovereign dinput.dll (173rd Known System32 DLL — Milestone 115)
// DirectInput Legacy/7 COM Runtime (8-slot IDirectInputA/W vtable, 0xFF21)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x156).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtMiUiaDiQtzOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaDirectInputObj;

struct MicaDirectInputVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaDirectInputObj* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaDirectInputObj* self);
    uint32_t (__stdcall *Release)(MicaDirectInputObj* self);
    int32_t  (__stdcall *CreateDevice)(MicaDirectInputObj* self, const void* rguid, void** ppDev, void* pUnkOuter);
    int32_t  (__stdcall *EnumDevices)(MicaDirectInputObj* self, uint32_t devType, void* cb, void* pvRef, uint32_t flags);
    int32_t  (__stdcall *GetDeviceStatus)(MicaDirectInputObj* self, const void* rguid);
    int32_t  (__stdcall *RunControlPanel)(MicaDirectInputObj* self, void* hwnd, uint32_t flags);
    int32_t  (__stdcall *Initialize)(MicaDirectInputObj* self, void* hinst, uint32_t ver);
};

struct MicaDirectInputObj {
    const MicaDirectInputVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t version;
    uint64_t kHandle;
};

int32_t __stdcall Di_QueryInterface(MicaDirectInputObj* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u); // E_POINTER
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Di_AddRef(MicaDirectInputObj* self) {
    if (!self) return 0u;
    return ++self->refCount;
}

uint32_t __stdcall Di_Release(MicaDirectInputObj* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaMiUiaDiQtzOpReq req{};
            req.magic  = micant::abi::MICA_M115_MAGIC;
            req.op     = micant::abi::MICA_M115_OP_DI_CLOSE;
            req.handle = self->kHandle;
            NtMiUiaDiQtzOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall Di_CreateDevice(MicaDirectInputObj* self, const void* /*rguid*/, void** ppDev, void* /*pUnkOuter*/) {
    if (ppDev) *ppDev = nullptr;
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_DI_NOTE;
    req.arg0  = 1u;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    return static_cast<int32_t>(0x80040154u); // DIERR_DEVICENOTREG
}

int32_t __stdcall Di_EnumDevices(MicaDirectInputObj* self, uint32_t devType, void* /*cb*/, void* /*pvRef*/, uint32_t /*flags*/) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_DI_NOTE;
    req.arg0  = devType;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    return 0; // DI_OK
}

int32_t __stdcall Di_GetDeviceStatus(MicaDirectInputObj* self, const void* /*rguid*/) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_DI_NOTE;
    req.arg0  = 2u;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    return 0; // DI_OK (attached)
}

int32_t __stdcall Di_RunControlPanel(MicaDirectInputObj* self, void* /*hwnd*/, uint32_t /*flags*/) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_DI_NOTE;
    req.arg0  = 3u;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    return 0;
}

int32_t __stdcall Di_Initialize(MicaDirectInputObj* self, void* /*hinst*/, uint32_t ver) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->version = ver;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_DI_NOTE;
    req.arg0  = ver;
    NtMiUiaDiQtzOpMica(&req, sizeof(req));
    return 0;
}

const MicaDirectInputVtbl g_diVtbl = {
    &Di_QueryInterface,
    &Di_AddRef,
    &Di_Release,
    &Di_CreateDevice,
    &Di_EnumDevices,
    &Di_GetDeviceStatus,
    &Di_RunControlPanel,
    &Di_Initialize
};

int32_t createDirectInputCore(uint32_t dwVersion, void** ppDI) {
    if (!ppDI) return static_cast<int32_t>(0x80004003u); // E_POINTER
    *ppDI = nullptr;
    micant::abi::MicaMiUiaDiQtzOpReq req{};
    req.magic = micant::abi::MICA_M115_MAGIC;
    req.op    = micant::abi::MICA_M115_OP_DI_OPEN;
    req.arg0  = dwVersion;
    req.val64 = dwVersion;
    if (NtMiUiaDiQtzOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu); // E_OUTOFMEMORY
    }
    auto* obj = static_cast<MicaDirectInputObj*>(
        HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MicaDirectInputObj)));
    if (!obj) {
        micant::abi::MicaMiUiaDiQtzOpReq cl{};
        cl.magic  = micant::abi::MICA_M115_MAGIC;
        cl.op     = micant::abi::MICA_M115_OP_DI_CLOSE;
        cl.handle = req.handle;
        NtMiUiaDiQtzOpMica(&cl, sizeof(cl));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl   = &g_diVtbl;
    obj->refCount = 1u;
    obj->version  = dwVersion;
    obj->kHandle  = req.handle;
    *ppDI = obj;
    return 0; // DI_OK
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall DirectInputCreateA(
    void* /*hinst*/, uint32_t dwVersion, void** ppDI, void* /*pUnkOuter*/) {
    return createDirectInputCore(dwVersion, ppDI);
}

__declspec(dllexport) int32_t __stdcall DirectInputCreateW(
    void* /*hinst*/, uint32_t dwVersion, void** ppDI, void* /*pUnkOuter*/) {
    return createDirectInputCore(dwVersion, ppDI);
}

__declspec(dllexport) int32_t __stdcall DirectInputCreateEx(
    void* /*hinst*/, uint32_t dwVersion, const void* /*riid*/, void** ppvOut, void* /*pUnkOuter*/) {
    return createDirectInputCore(dwVersion, ppvOut);
}

__declspec(dllexport) int32_t __stdcall DllCanUnloadNow() { return 0; }
__declspec(dllexport) int32_t __stdcall DllGetClassObject(const void*, const void*, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040111u);
}
__declspec(dllexport) int32_t __stdcall DllRegisterServer()   { return 0; }
__declspec(dllexport) int32_t __stdcall DllUnregisterServer() { return 0; }

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
