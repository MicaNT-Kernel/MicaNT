// ============================================================================
// MicaNT: Sovereign d3dxof.dll (175th Known System32 DLL — Milestone 116)
// DirectX X-File (.x) Object Loader (6-slot COM IDirectXFile, 0xFF22)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x158).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtDxofCspD3dc46Xi2OpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaDirectXFileObj;

struct MicaDirectXFileVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaDirectXFileObj* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaDirectXFileObj* self);
    uint32_t (__stdcall *Release)(MicaDirectXFileObj* self);
    int32_t  (__stdcall *CreateEnumObject)(MicaDirectXFileObj* self, void* src, uint32_t opts, void** ppEnum);
    int32_t  (__stdcall *CreateSaveObject)(MicaDirectXFileObj* self, const char* file, uint32_t fmt, void** ppSave);
    int32_t  (__stdcall *RegisterTemplates)(MicaDirectXFileObj* self, void* data, uint32_t cbSize);
};

struct MicaDirectXFileObj {
    const MicaDirectXFileVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t templateBytes;
    uint64_t kHandle;
};

int32_t __stdcall Dxof_QueryInterface(MicaDirectXFileObj* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Dxof_AddRef(MicaDirectXFileObj* self) {
    return self ? ++self->refCount : 0u;
}

uint32_t __stdcall Dxof_Release(MicaDirectXFileObj* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
            req.magic  = micant::abi::MICA_M116_MAGIC;
            req.op     = micant::abi::MICA_M116_OP_DXOF_CLOSE;
            req.handle = self->kHandle;
            NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall Dxof_CreateEnumObject(MicaDirectXFileObj* self, void* /*src*/, uint32_t opts, void** ppEnum) {
    if (ppEnum) *ppEnum = nullptr;
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_DXOF_NOTE;
    req.arg0  = opts;
    NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
    return static_cast<int32_t>(0x88760389u); // DXFILEERR_BADFILE
}

int32_t __stdcall Dxof_CreateSaveObject(MicaDirectXFileObj* self, const char* /*file*/, uint32_t fmt, void** ppSave) {
    if (ppSave) *ppSave = nullptr;
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_DXOF_NOTE;
    req.arg0  = fmt;
    NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
    return static_cast<int32_t>(0x88760389u);
}

int32_t __stdcall Dxof_RegisterTemplates(MicaDirectXFileObj* self, void* data, uint32_t cbSize) {
    if (!self || !data || cbSize == 0u) return static_cast<int32_t>(0x80070057u);
    self->templateBytes += cbSize;
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_DXOF_NOTE;
    req.arg0  = cbSize;
    NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
    return 0; // DXFILE_OK
}

const MicaDirectXFileVtbl g_dxofVtbl = {
    &Dxof_QueryInterface,
    &Dxof_AddRef,
    &Dxof_Release,
    &Dxof_CreateEnumObject,
    &Dxof_CreateSaveObject,
    &Dxof_RegisterTemplates
};

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall DirectXFileCreate(void** lplpDirectXFile) {
    if (!lplpDirectXFile) return static_cast<int32_t>(0x80004003u);
    *lplpDirectXFile = nullptr;
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_DXOF_OPEN;
    req.val64 = 0x44584F46ULL; // 'DXOF'
    if (NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* obj = static_cast<MicaDirectXFileObj*>(
        HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MicaDirectXFileObj)));
    if (!obj) {
        micant::abi::MicaDxofCspD3dc46Xi2OpReq cl{};
        cl.magic  = micant::abi::MICA_M116_MAGIC;
        cl.op     = micant::abi::MICA_M116_OP_DXOF_CLOSE;
        cl.handle = req.handle;
        NtDxofCspD3dc46Xi2OpMica(&cl, sizeof(cl));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl        = &g_dxofVtbl;
    obj->refCount      = 1u;
    obj->templateBytes = 0u;
    obj->kHandle       = req.handle;
    *lplpDirectXFile = obj;
    return 0; // DXFILE_OK
}

__declspec(dllexport) int32_t __stdcall DllCanUnloadNow() { return 0; }
__declspec(dllexport) int32_t __stdcall DllGetClassObject(const void*, const void*, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040111u);
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
