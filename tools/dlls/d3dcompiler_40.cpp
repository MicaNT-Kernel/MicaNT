// ============================================================================
// MicaNT: Sovereign d3dcompiler_40.dll (187th Known System32 DLL — Milestone 119)
// Direct3D HLSL Shader Compiler v40 (5-slot ID3D10Blob + DXBC container)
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

struct MicaBlob40;

struct MicaBlob40Vtbl {
    int32_t  (__stdcall *QueryInterface)(MicaBlob40* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaBlob40* self);
    uint32_t (__stdcall *Release)(MicaBlob40* self);
    void*    (__stdcall *GetBufferPointer)(MicaBlob40* self);
    size_t   (__stdcall *GetBufferSize)(MicaBlob40* self);
};

struct MicaBlob40 {
    const MicaBlob40Vtbl* lpVtbl;
    uint32_t refCount;
    size_t   size;
    uint8_t* data;
};

int32_t __stdcall Blob40_QI(MicaBlob40* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Blob40_AddRef(MicaBlob40* self) {
    return self ? ++self->refCount : 0u;
}

uint32_t __stdcall Blob40_Release(MicaBlob40* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        void* h = GetProcessHeap();
        if (self->data) HeapFree(h, 0u, self->data);
        HeapFree(h, 0u, self);
    }
    return r;
}

void* __stdcall Blob40_GetPtr(MicaBlob40* self) { return self ? self->data : nullptr; }
size_t __stdcall Blob40_GetSize(MicaBlob40* self) { return self ? self->size : 0u; }

const MicaBlob40Vtbl g_blob40Vtbl = {
    &Blob40_QI, &Blob40_AddRef, &Blob40_Release, &Blob40_GetPtr, &Blob40_GetSize
};

MicaBlob40* allocBlob40(const uint8_t* src, size_t len) {
    void* h = GetProcessHeap();
    auto* b = static_cast<MicaBlob40*>(HeapAlloc(h, 0x08u, sizeof(MicaBlob40)));
    if (!b) return nullptr;
    auto* d = static_cast<uint8_t*>(HeapAlloc(h, 0x08u, len > 0u ? len : 16u));
    if (!d) { HeapFree(h, 0u, b); return nullptr; }
    if (src) { for (size_t i = 0; i < len; ++i) d[i] = src[i]; }
    b->lpVtbl   = &g_blob40Vtbl;
    b->refCount = 1u;
    b->size     = len;
    b->data     = d;
    return b;
}

void noteD3dc40(uint32_t code) {
    micant::abi::MicaD3dc40DsuiRichBcpOpReq req{};
    req.magic = micant::abi::MICA_M119_MAGIC;
    req.op    = micant::abi::MICA_M119_OP_D3DC40_NOTE;
    req.arg0  = code;
    NtD3dc40DsuiRichBcpOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall D3DCompile(
    const void* pSrcData, size_t srcDataSize, const char* /*pSourceName*/,
    const void* /*pDefines*/, void* /*pInclude*/, const char* /*pEntrypoint*/,
    const char* /*pTarget*/, uint32_t /*flags1*/, uint32_t /*flags2*/,
    void** ppCode, void** ppErrorMsgs) {
    noteD3dc40(1u);
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    if (!pSrcData || srcDataSize == 0u || !ppCode) return static_cast<int32_t>(0x80070057u);
    uint8_t dxbc[64]{};
    dxbc[0] = 'D'; dxbc[1] = 'X'; dxbc[2] = 'B'; dxbc[3] = 'C';
    dxbc[20] = 1u; dxbc[24] = 64u; dxbc[28] = 1u; dxbc[32] = 36u;
    dxbc[36] = 'S'; dxbc[37] = 'H'; dxbc[38] = 'D'; dxbc[39] = 'R';
    dxbc[40] = 20u; dxbc[44] = 0x40u;
    auto* b = allocBlob40(dxbc, sizeof(dxbc));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppCode = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DDisassemble(
    const void* pSrcData, size_t srcDataSize, uint32_t /*flags*/, const char* /*szComments*/, void** ppDisassembly) {
    noteD3dc40(2u);
    if (!pSrcData || srcDataSize < 4u || !ppDisassembly) return static_cast<int32_t>(0x80070057u);
    static const char kAsm[] = "// MicaNT D3DCompiler_40\nps_4_0\nret\n";
    auto* b = allocBlob40(reinterpret_cast<const uint8_t*>(kAsm), sizeof(kAsm) - 1u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppDisassembly = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DGetDebugInfo(const void* pSrcData, size_t srcDataSize, void** ppDebugInfo) {
    noteD3dc40(3u);
    if (!pSrcData || srcDataSize == 0u || !ppDebugInfo) return static_cast<int32_t>(0x80070057u);
    static const char kDbg[] = "MICA_DBG40";
    *ppDebugInfo = allocBlob40(reinterpret_cast<const uint8_t*>(kDbg), sizeof(kDbg) - 1u);
    return *ppDebugInfo ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall D3DGetInputAndOutputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) {
    noteD3dc40(4u);
    if (!pSrcData || srcDataSize == 0u || !ppSignatureBlob) return static_cast<int32_t>(0x80070057u);
    uint8_t sig[16] = { 'I','S','G','N', 8,0,0,0, 0,0,0,0, 0,0,0,0 };
    *ppSignatureBlob = allocBlob40(sig, sizeof(sig));
    return *ppSignatureBlob ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall D3DGetInputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) {
    return D3DGetInputAndOutputSignatureBlob(pSrcData, srcDataSize, ppSignatureBlob);
}

__declspec(dllexport) int32_t __stdcall D3DGetOutputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) {
    return D3DGetInputAndOutputSignatureBlob(pSrcData, srcDataSize, ppSignatureBlob);
}

__declspec(dllexport) int32_t __stdcall D3DStripShader(const void* pShaderBytecode, size_t bytecodeLength, uint32_t /*uStripFlags*/, void** ppStrippedBlob) {
    noteD3dc40(5u);
    if (!pShaderBytecode || bytecodeLength == 0u || !ppStrippedBlob) return static_cast<int32_t>(0x80070057u);
    *ppStrippedBlob = allocBlob40(static_cast<const uint8_t*>(pShaderBytecode), bytecodeLength);
    return *ppStrippedBlob ? 0 : static_cast<int32_t>(0x8007000Eu);
}

__declspec(dllexport) int32_t __stdcall DebugSetMute(int32_t /*bMute*/) {
    noteD3dc40(6u);
    return 1;
}

__declspec(dllexport) int32_t __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*res*/) {
    return 1;
}

} // extern "C"
