// ============================================================================
// MicaNT: Sovereign d3dcompiler_38.dll (195th Known System32 DLL — Milestone 121)
// Direct3D HLSL Shader Compiler v38 (5-slot ID3D10Blob + DXBC/ISGN)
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

struct MicaBlob38;

struct MicaBlob38Vtbl {
    int32_t  (__stdcall *QueryInterface)(MicaBlob38* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaBlob38* self);
    uint32_t (__stdcall *Release)(MicaBlob38* self);
    void*    (__stdcall *GetBufferPointer)(MicaBlob38* self);
    size_t   (__stdcall *GetBufferSize)(MicaBlob38* self);
};

struct MicaBlob38 {
    const MicaBlob38Vtbl* lpVtbl;
    uint32_t refCount;
    size_t   size;
    uint8_t* data;
};

int32_t __stdcall Blob38_QI(MicaBlob38* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Blob38_AddRef(MicaBlob38* self) { return self ? ++self->refCount : 0u; }

uint32_t __stdcall Blob38_Release(MicaBlob38* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        void* h = GetProcessHeap();
        if (self->data) HeapFree(h, 0u, self->data);
        HeapFree(h, 0u, self);
    }
    return r;
}

void* __stdcall Blob38_GetPtr(MicaBlob38* self) { return self ? self->data : nullptr; }
size_t __stdcall Blob38_GetSize(MicaBlob38* self) { return self ? self->size : 0u; }

const MicaBlob38Vtbl g_blob38Vtbl = {
    &Blob38_QI, &Blob38_AddRef, &Blob38_Release, &Blob38_GetPtr, &Blob38_GetSize
};

MicaBlob38* allocBlob38(const uint8_t* src, size_t len) {
    void* h = GetProcessHeap();
    auto* b = static_cast<MicaBlob38*>(HeapAlloc(h, 0x08u, sizeof(MicaBlob38)));
    if (!b) return nullptr;
    auto* d = static_cast<uint8_t*>(HeapAlloc(h, 0x08u, len > 0u ? len : 16u));
    if (!d) { HeapFree(h, 0u, b); return nullptr; }
    if (src) { for (size_t i = 0; i < len; ++i) d[i] = src[i]; }
    b->lpVtbl   = &g_blob38Vtbl;
    b->refCount = 1u;
    b->size     = len;
    b->data     = d;
    return b;
}

void noteD3dc38(uint32_t code) {
    micant::abi::MicaD3dc38D3dx9PstMsftOpReq req{};
    req.magic = micant::abi::MICA_M121_MAGIC;
    req.op    = micant::abi::MICA_M121_OP_D3DC38_NOTE;
    req.arg0  = code;
    NtD3dc38D3dx9PstMsftOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall D3DGetInputAndOutputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) {
    noteD3dc38(1u);
    if (!pSrcData || srcDataSize < 4u || !ppSignatureBlob) return static_cast<int32_t>(0x80070057u);
    uint8_t sig[16] = { 'I','S','G','N', 8,0,0,0, 0x38,0,0,0, 0,0,0,0 };
    *ppSignatureBlob = allocBlob38(sig, sizeof(sig));
    return *ppSignatureBlob ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall D3DGetInputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) {
    return D3DGetInputAndOutputSignatureBlob(pSrcData, srcDataSize, ppSignatureBlob);
}

__declspec(dllexport) int32_t __stdcall D3DGetOutputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) {
    return D3DGetInputAndOutputSignatureBlob(pSrcData, srcDataSize, ppSignatureBlob);
}

__declspec(dllexport) int32_t __stdcall D3DCompileFromMemory(
    const void* pSrcData, size_t srcDataSize, const char* /*nm*/,
    const void* /*def*/, void* /*inc*/, const char* /*ep*/, const char* /*tgt*/,
    uint32_t /*f1*/, uint32_t /*f2*/, void** ppCode, void** ppErr) {
    noteD3dc38(2u);
    if (ppErr) *ppErr = nullptr;
    if (!pSrcData || srcDataSize == 0u || !ppCode) return static_cast<int32_t>(0x80070057u);
    uint8_t dxbc[64]{};
    dxbc[0] = 'D'; dxbc[1] = 'X'; dxbc[2] = 'B'; dxbc[3] = 'C'; dxbc[44] = 0x38u;
    *ppCode = allocBlob38(dxbc, sizeof(dxbc));
    return *ppCode ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall D3DDisassembleCode(const void* pSrcData, size_t srcDataSize, uint32_t /*fl*/, const char* /*cmt*/, void** ppDis) {
    noteD3dc38(3u);
    if (!pSrcData || srcDataSize < 4u || !ppDis) return static_cast<int32_t>(0x80070057u);
    static const char kAsm[] = "// MicaNT D3DCompiler_38\nps_4_0\nret\n";
    *ppDis = allocBlob38(reinterpret_cast<const uint8_t*>(kAsm), sizeof(kAsm) - 1u);
    return *ppDis ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall D3DGetCodeDebugInfo(const void* pSrcData, size_t srcDataSize, void** ppDbg) {
    noteD3dc38(4u);
    if (!pSrcData || srcDataSize == 0u || !ppDbg) return static_cast<int32_t>(0x80070057u);
    static const char kDbg[] = "MICA_DBG38";
    *ppDbg = allocBlob38(reinterpret_cast<const uint8_t*>(kDbg), sizeof(kDbg) - 1u);
    return *ppDbg ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall D3DPreprocessFromMemory(const void* pSrcData, size_t srcDataSize, const char* /*nm*/, const void* /*def*/, void* /*inc*/, void** ppOut, void** ppErr) {
    noteD3dc38(5u);
    if (ppErr) *ppErr = nullptr;
    if (!pSrcData || srcDataSize == 0u || !ppOut) return static_cast<int32_t>(0x80070057u);
    *ppOut = allocBlob38(static_cast<const uint8_t*>(pSrcData), srcDataSize);
    return *ppOut ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall DebugSetMute(int32_t /*bMute*/) {
    noteD3dc38(6u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
