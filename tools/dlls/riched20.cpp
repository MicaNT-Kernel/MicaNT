// ============================================================================
// MicaNT: Sovereign riched20.dll (189th Known System32 DLL — Milestone 119)
// RichEdit 2.0/3.0 Windowless Text Services (COM ITextServices + 0xFF2C Handle)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15E).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc40DsuiRichBcpOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaTextSvc;

struct MicaTextSvcVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaTextSvc* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaTextSvc* self);
    uint32_t (__stdcall *Release)(MicaTextSvc* self);
    int32_t  (__stdcall *TxSendMessage)(MicaTextSvc* self, uint32_t msg, uintptr_t wParam, intptr_t lParam, intptr_t* pResult);
};

struct MicaTextSvc {
    const MicaTextSvcVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t msgCount;
    uint64_t kHandle; // Ring-0 0xFF2C MICA_RICHED_HANDLE_TAG
};

int32_t __stdcall TextSvc_QI(MicaTextSvc* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall TextSvc_AddRef(MicaTextSvc* self) {
    return self ? ++self->refCount : 0u;
}

uint32_t __stdcall TextSvc_Release(MicaTextSvc* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
            req.magic  = micant::abi::MICA_M119_MAGIC;
            req.op     = micant::abi::MICA_M119_OP_RICHED_CLOSE;
            req.handle = self->kHandle;
            NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t __stdcall TextSvc_SendMessage(MicaTextSvc* self, uint32_t msg, uintptr_t /*wParam*/, intptr_t /*lParam*/, intptr_t* pResult) {
    if (!self) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic  = micant::abi::MICA_M119_MAGIC;
    req.op     = micant::abi::MICA_M119_OP_RICHED_NOTE;
    req.arg0   = msg;
    req.handle = self->kHandle;
    NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req));
    ++self->msgCount;
    if (pResult) *pResult = static_cast<intptr_t>(self->msgCount);
    return 0;
}

const MicaTextSvcVtbl g_textSvcVtbl = {
    &TextSvc_QI, &TextSvc_AddRef, &TextSvc_Release, &TextSvc_SendMessage
};

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall CreateTextServices(void* /*punkOuter*/, void* /*pITextHost*/, void** ppUnk) {
    if (!ppUnk) return static_cast<int32_t>(0x80070057u);
    *ppUnk = nullptr;

    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_RICHED_OPEN;
    req.val64 = 0x52494348ULL; // 'RICH'
    if (NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }

    auto* obj = static_cast<MicaTextSvc*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaTextSvc)));
    if (!obj) {
        req.op = micant::abi::MICA_M119_OP_RICHED_CLOSE;
        NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl   = &g_textSvcVtbl;
    obj->refCount = 1u;
    obj->msgCount = 0u;
    obj->kHandle  = req.handle;
    *ppUnk        = obj;
    return 0;
}

__declspec(dllexport) intptr_t __stdcall REExtendedRegisterClass() { return 1; }
__declspec(dllexport) intptr_t __stdcall RichEdit10ANSIWndProc(void*, uint32_t, uintptr_t, intptr_t) { return 0; }
__declspec(dllexport) intptr_t __stdcall RichEditANSIWndProc(void*, uint32_t, uintptr_t, intptr_t) { return 0; }

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
