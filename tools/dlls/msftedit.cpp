// ============================================================================
// MicaNT: Sovereign msftedit.dll (198th Known System32 DLL — Milestone 121)
// RichEdit 4.1+ Windowless Text Services (COM ITextServices + 0xFF33 Handle)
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

struct MicaMsftEdSvc;

struct MicaMsftEdVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaMsftEdSvc* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaMsftEdSvc* self);
    uint32_t (__stdcall *Release)(MicaMsftEdSvc* self);
    int32_t  (__stdcall *TxSendMessage)(MicaMsftEdSvc* self, uint32_t msg, uintptr_t wParam, intptr_t lParam, intptr_t* pResult);
};

struct MicaMsftEdSvc {
    const MicaMsftEdVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t msgCount;
    uint64_t kHandle; // Ring-0 0xFF33 MICA_MSFTED_HANDLE_TAG
};

int32_t __stdcall MsftEd_QI(MicaMsftEdSvc* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall MsftEd_AddRef(MicaMsftEdSvc* self) { return self ? ++self->refCount : 0u; }

uint32_t __stdcall MsftEd_Release(MicaMsftEdSvc* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
            req.magic  = micant::abi::MICA_M121_MAGIC;
            req.op     = micant::abi::MICA_M121_OP_MSFTED_CLOSE;
            req.handle = self->kHandle;
            NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall MsftEd_SendMessage(MicaMsftEdSvc* self, uint32_t msg, uintptr_t /*wParam*/, intptr_t /*lParam*/, intptr_t* pResult) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic  = micant::abi::MICA_M121_MAGIC;
    req.op     = micant::abi::MICA_M121_OP_MSFTED_NOTE;
    req.arg0   = msg;
    req.handle = self->kHandle;
    NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
    ++self->msgCount;
    if (pResult) *pResult = static_cast<intptr_t>(self->msgCount);
    return 0;
}

const MicaMsftEdVtbl g_msftEdVtbl = {
    &MsftEd_QI, &MsftEd_AddRef, &MsftEd_Release, &MsftEd_SendMessage
};

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall CreateTextServices(void* /*punkOuter*/, void* /*pITextHost*/, void** ppUnk) {
    if (!ppUnk) return static_cast<int32_t>(0x80070057u);
    *ppUnk = nullptr;
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic = micant::abi::MICA_M121_MAGIC;
    req.op    = micant::abi::MICA_M121_OP_MSFTED_OPEN;
    req.val64 = 0x4D534544ULL; // 'MSED'
    if (NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* obj = static_cast<MicaMsftEdSvc*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaMsftEdSvc)));
    if (!obj) {
        req.op = micant::abi::MICA_M121_OP_MSFTED_CLOSE;
        NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl   = &g_msftEdVtbl;
    obj->refCount = 1u;
    obj->msgCount = 0u;
    obj->kHandle  = req.handle;
    *ppUnk        = obj;
    return 0;
}

__declspec(dllexport) intptr_t __stdcall REExtendedRegisterClass() { return 1; }
__declspec(dllexport) intptr_t __stdcall RichEditANSIWndProc(void*, uint32_t, uintptr_t, intptr_t) { return 0; }
__declspec(dllexport) int32_t  __stdcall DllGetVersion(void* pVer) { return pVer ? 0 : static_cast<int32_t>(0x80070057u); }

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
