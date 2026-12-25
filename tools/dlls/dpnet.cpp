// ============================================================================
// MicaNT: Sovereign dpnet.dll (184th Known System32 DLL — Milestone 118)
// DirectPlay 8 Networking Runtime (COM IDirectPlay8Peer + 0xFF28 Ring-0 Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15C).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc41DpnetNtdsbWmiOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaDpNetObj;

struct MicaDpNetVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaDpNetObj* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaDpNetObj* self);
    uint32_t (__stdcall *Release)(MicaDpNetObj* self);
    int32_t  (__stdcall *Initialize)(MicaDpNetObj* self, void* pvUserCtx, void* pfnHandler, uint32_t dwFlags);
};

struct MicaDpNetObj {
    const MicaDpNetVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t initialized;
    uint64_t kHandle; // Ring-0 0xFF28 MICA_DPNET_HANDLE_TAG
};

int32_t __stdcall DpNet_QI(MicaDpNetObj* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall DpNet_AddRef(MicaDpNetObj* self) {
    return self ? ++self->refCount : 0u;
}

uint32_t __stdcall DpNet_Release(MicaDpNetObj* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
            req.magic  = micant::abi::MICA_M118_MAGIC;
            req.op     = micant::abi::MICA_M118_OP_DPNET_CLOSE;
            req.handle = self->kHandle;
            NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall DpNet_Initialize(MicaDpNetObj* self, void* /*pvUserCtx*/, void* /*pfnHandler*/, uint32_t dwFlags) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic  = micant::abi::MICA_M118_MAGIC;
    req.op     = micant::abi::MICA_M118_OP_DPNET_NOTE;
    req.flags  = dwFlags;
    req.handle = self->kHandle;
    NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req));
    self->initialized = 1u;
    return 0;
}

const MicaDpNetVtbl g_dpnetVtbl = {
    &DpNet_QI, &DpNet_AddRef, &DpNet_Release, &DpNet_Initialize
};

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall DirectPlay8Create(const void* /*pcIID*/, void** ppvInterface, void* pUnknown) {
    if (!ppvInterface || pUnknown != nullptr) return static_cast<int32_t>(0x80070057u);
    *ppvInterface = nullptr;

    micant::abi::MicaD3dc41DpnetNtdsbWmiOpReq req{};
    req.magic = micant::abi::MICA_M118_MAGIC;
    req.op    = micant::abi::MICA_M118_OP_DPNET_OPEN;
    req.val64 = 0x44504E38ULL; // 'DPN8'
    if (NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }

    auto* obj = static_cast<MicaDpNetObj*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaDpNetObj)));
    if (!obj) {
        req.op = micant::abi::MICA_M118_OP_DPNET_CLOSE;
        NtD3dc41DpnetNtdsbWmiOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl      = &g_dpnetVtbl;
    obj->refCount    = 1u;
    obj->initialized = 0u;
    obj->kHandle     = req.handle;
    *ppvInterface    = obj;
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
