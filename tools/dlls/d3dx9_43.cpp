// ============================================================================
// MicaNT: Sovereign d3dx9_43.dll (196th Known System32 DLL — Milestone 121)
// Direct3D 9.0c Extensions (5-slot COM ID3DXBuffer + 0xFF31 Ring-0 Handle)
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

struct MicaD3dxBuf;

struct MicaD3dxBufVtbl {
    int32_t  (__stdcall *QueryInterface)(MicaD3dxBuf* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaD3dxBuf* self);
    uint32_t (__stdcall *Release)(MicaD3dxBuf* self);
    void*    (__stdcall *GetBufferPointer)(MicaD3dxBuf* self);
    uint32_t (__stdcall *GetBufferSize)(MicaD3dxBuf* self);
};

struct MicaD3dxBuf {
    const MicaD3dxBufVtbl* lpVtbl;
    uint32_t refCount;
    uint32_t size;
    uint64_t kHandle; // Ring-0 0xFF31 MICA_D3DX9_HANDLE_TAG
    uint8_t* data;
};

int32_t __stdcall D3dxBuf_QI(MicaD3dxBuf* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall D3dxBuf_AddRef(MicaD3dxBuf* self) { return self ? ++self->refCount : 0u; }

uint32_t __stdcall D3dxBuf_Release(MicaD3dxBuf* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
            req.magic  = micant::abi::MICA_M121_MAGIC;
            req.op     = micant::abi::MICA_M121_OP_D3DX9_CLOSE;
            req.handle = self->kHandle;
            NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
            self->kHandle = 0ULL;
        }
        void* h = GetProcessHeap();
        if (self->data) HeapFree(h, 0u, self->data);
        HeapFree(h, 0u, self);
    }
    return r;
}

void*    __stdcall D3dxBuf_GetPtr(MicaD3dxBuf* self)  { return self ? self->data : nullptr; }
uint32_t __stdcall D3dxBuf_GetSize(MicaD3dxBuf* self) { return self ? self->size : 0u; }

const MicaD3dxBufVtbl g_d3dxBufVtbl = {
    &D3dxBuf_QI, &D3dxBuf_AddRef, &D3dxBuf_Release, &D3dxBuf_GetPtr, &D3dxBuf_GetSize
};

void noteD3dx9(uint32_t code) {
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic = micant::abi::MICA_M121_MAGIC;
    req.op    = micant::abi::MICA_M121_OP_D3DX9_NOTE;
    req.arg0  = code;
    NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall D3DXCheckVersion(uint32_t /*d3dSdkVer*/, uint32_t /*d3dxSdkVer*/) {
    noteD3dx9(1u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) {
    if (numBytes == 0u || !ppBuffer) return static_cast<int32_t>(0x80070057u);
    *ppBuffer = nullptr;
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic = micant::abi::MICA_M121_MAGIC;
    req.op    = micant::abi::MICA_M121_OP_D3DX9_OPEN;
    req.arg0  = numBytes;
    req.val64 = 0x44335839ULL; // 'D3X9'
    if (NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req)) != 0u || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    void* h = GetProcessHeap();
    auto* obj = static_cast<MicaD3dxBuf*>(HeapAlloc(h, 0x08u, sizeof(MicaD3dxBuf)));
    auto* dat = obj ? static_cast<uint8_t*>(HeapAlloc(h, 0x08u, numBytes)) : nullptr;
    if (!obj || !dat) {
        if (obj) HeapFree(h, 0u, obj);
        req.op = micant::abi::MICA_M121_OP_D3DX9_CLOSE;
        NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    obj->lpVtbl   = &g_d3dxBufVtbl;
    obj->refCount = 1u;
    obj->size     = numBytes;
    obj->kHandle  = req.handle;
    obj->data     = dat;
    *ppBuffer     = obj;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DXAssembleShader(
    const char* pSrcData, uint32_t srcDataLen, const void* /*defines*/, void* /*inc*/,
    uint32_t /*flags*/, void** ppShader, void** ppErrorMsgs) {
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    if (!pSrcData || srcDataLen == 0u || !ppShader) return static_cast<int32_t>(0x80070057u);
    return D3DXCreateBuffer(64u, ppShader);
}

__declspec(dllexport) float* __stdcall D3DXMatrixIdentity(float* pOut) {
    noteD3dx9(2u);
    if (!pOut) return nullptr;
    for (int i = 0; i < 16; ++i) pOut[i] = 0.0f;
    pOut[0] = 1.0f; pOut[5] = 1.0f; pOut[10] = 1.0f; pOut[15] = 1.0f;
    return pOut;
}

__declspec(dllexport) int32_t __stdcall D3DXGetShaderVersion(const uint32_t* pFunction) {
    noteD3dx9(3u);
    return pFunction ? static_cast<int32_t>(*pFunction) : 0x00000300;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
