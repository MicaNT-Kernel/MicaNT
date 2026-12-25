// ============================================================================
// MicaNT: Sovereign pstorec.dll (197th Known System32 DLL — Milestone 121)
// Windows Protected Storage Client (COM IPStore + 0xFF32 Ring-0 Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x162).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc38D3dx9PstMsftOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaPStoreObj;

struct MicaPStoreVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaPStoreObj* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaPStoreObj* self);
    uint32_t (__stdcall *Release)(MicaPStoreObj* self);
    int32_t  (__stdcall *GetInfo)(MicaPStoreObj* self, void** ppProps);
};

struct MicaPStoreObj {
    const MicaPStoreVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t flags;
    uint64_t kHandle; // Ring-0 0xFF32 MICA_PSTORE_HANDLE_TAG
};

int32_t __stdcall PStore_QI(MicaPStoreObj* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall PStore_AddRef(MicaPStoreObj* self) { return self ? ++self->refCount : 0u; }

uint32_t __stdcall PStore_Release(MicaPStoreObj* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
            req.magic  = micant::abi::MICA_M121_MAGIC;
            req.op     = micant::abi::MICA_M121_OP_PSTORE_CLOSE;
            req.handle = self->kHandle;
            NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall PStore_GetInfo(MicaPStoreObj* self, void** ppProps) {
    if (!self || !ppProps) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic  = micant::abi::MICA_M121_MAGIC;
    req.op     = micant::abi::MICA_M121_OP_PSTORE_NOTE;
    req.arg0   = 1u;
    req.handle = self->kHandle;
    NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
    *ppProps = nullptr;
    return 0;
}

const MicaPStoreVtbl g_pstoreVtbl = {
    &PStore_QI, &PStore_AddRef, &PStore_Release, &PStore_GetInfo
};

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall PStoreCreateInstance(void** ppProvider, const void* /*pProviderID*/, void* /*pReserved*/, uint32_t dwFlags) {
    if (!ppProvider) return static_cast<int32_t>(0x80070057u);
    *ppProvider = nullptr;
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic = micant::abi::MICA_M121_MAGIC;
    req.op    = micant::abi::MICA_M121_OP_PSTORE_OPEN;
    req.flags = dwFlags;
    req.val64 = 0x50535452ULL; // 'PSTR'
    if (NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* obj = static_cast<MicaPStoreObj*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaPStoreObj)));
    if (!obj) {
        req.op = micant::abi::MICA_M121_OP_PSTORE_CLOSE;
        NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl   = &g_pstoreVtbl;
    obj->refCount = 1u;
    obj->flags    = dwFlags;
    obj->kHandle  = req.handle;
    *ppProvider   = obj;
    return 0;
}

__declspec(dllexport) int32_t __stdcall PStoreEnumProviders(uint32_t dwFlags, void** ppEnum) {
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic = micant::abi::MICA_M121_MAGIC;
    req.op    = micant::abi::MICA_M121_OP_PSTORE_NOTE;
    req.flags = dwFlags;
    NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
    if (ppEnum) *ppEnum = nullptr;
    return 0;
}

__declspec(dllexport) int32_t __stdcall DllCanUnloadNow() { return 0; }
__declspec(dllexport) int32_t __stdcall DllGetClassObject(const void*, const void*, void** ppv) {
    if (ppv) *ppv = nullptr;
    return static_cast<int32_t>(0x80040111u);
}
__declspec(dllexport) int32_t __stdcall DllRegisterServer() { return 0; }
__declspec(dllexport) int32_t __stdcall DllUnregisterServer() { return 0; }

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
