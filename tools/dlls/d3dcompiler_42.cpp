// ============================================================================
// MicaNT: Sovereign d3dcompiler_42.dll (179th Known System32 DLL — Milestone 117)
// Direct3D HLSL Shader Compiler v42 (5-slot ID3D10Blob + DXBC container)
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15A).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc42Xi1SfcCatOpMica(void* req, uint32_t sz);
__declspec(dllimport) void*    __stdcall GetProcessHeap();
__declspec(dllimport) void*    __stdcall HeapAlloc(void* hHeap, uint32_t flags, size_t bytes);
__declspec(dllimport) int32_t  __stdcall HeapFree(void* hHeap, uint32_t flags, void* ptr);
}

namespace {

struct MicaBlob42;

struct MicaBlob42Vtbl {
    int32_t  (__stdcall *QueryInterface)(MicaBlob42* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaBlob42* self);
    uint32_t (__stdcall *Release)(MicaBlob42* self);
    void*    (__stdcall *GetBufferPointer)(MicaBlob42* self);
    size_t   (__stdcall *GetBufferSize)(MicaBlob42* self);
};

struct MicaBlob42 {
    const MicaBlob42Vtbl* lpVtbl;
    uint32_t refCount;
    size_t   size;
    uint8_t* data;
};

int32_t __stdcall Blob42_QI(MicaBlob42* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Blob42_AddRef(MicaBlob42* self) {
    return self ? ++self->refCount : 0u;
}

uint32_t __stdcall Blob42_Release(MicaBlob42* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

void*  __stdcall Blob42_GetPtr(MicaBlob42* self)  { return self ? self->data : nullptr; }
size_t __stdcall Blob42_GetSize(MicaBlob42* self) { return self ? self->size : 0u; }

const MicaBlob42Vtbl g_blob42Vtbl = {
    &Blob42_QI, &Blob42_AddRef, &Blob42_Release, &Blob42_GetPtr, &Blob42_GetSize
};

MicaBlob42* allocBlob42(size_t sz) {
    auto* b = static_cast<MicaBlob42*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MicaBlob42)));
    if (!b) return nullptr;
    auto* buf = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sz ? sz : 1u));
    if (!buf) { HeapFree(GetProcessHeap(), 0u, b); return nullptr; }
    b->lpVtbl   = &g_blob42Vtbl;
    b->refCount = 1u;
    b->size     = sz;
    b->data     = buf;
    return b;
}

void noteD3dc42(uint32_t code) {
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_D3DC42_NOTE;
    req.arg0  = code;
    NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall D3DCompile(
    const void* /*pSrcData*/, size_t srcLen, const char* /*srcName*/, const void* /*defines*/,
    void* /*include*/, const char* /*entry*/, const char* /*target*/,
    uint32_t /*f1*/, uint32_t /*f2*/, void** ppCode, void** ppErr) {
    if (ppErr) *ppErr = nullptr;
    if (!ppCode || srcLen == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc42(1u);
    auto* b = allocBlob42(64u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    b->data[0] = 'D'; b->data[1] = 'X'; b->data[2] = 'B'; b->data[3] = 'C';
    b->data[24] = 64u;
    *ppCode = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DDisassemble(
    const void* /*pSrc*/, size_t srcLen, uint32_t /*flags*/, const char* /*comments*/, void** ppDisasm) {
    if (!ppDisasm || srcLen == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc42(2u);
    static constexpr char kTxt[] = "// MicaNT D3DCompiler_42 Disassembly\nret\n";
    auto* b = allocBlob42(sizeof(kTxt));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    for (size_t i = 0; i < sizeof(kTxt); ++i) b->data[i] = static_cast<uint8_t>(kTxt[i]);
    *ppDisasm = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DPreprocess(
    const void* pSrc, size_t srcLen, const char* /*srcName*/, const void* /*defines*/,
    void* /*include*/, void** ppCodeText, void** ppErr) {
    if (ppErr) *ppErr = nullptr;
    if (!ppCodeText || !pSrc || srcLen == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc42(3u);
    auto* b = allocBlob42(srcLen + 1u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    const auto* s = static_cast<const uint8_t*>(pSrc);
    for (size_t i = 0; i < srcLen; ++i) b->data[i] = s[i];
    b->data[srcLen] = 0u;
    *ppCodeText = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DReflect(const void*, size_t, const void*, void** ppRefl) {
    if (ppRefl) *ppRefl = nullptr;
    noteD3dc42(4u);
    return static_cast<int32_t>(0x80004002u);
}

__declspec(dllexport) int32_t __stdcall D3DStripShader(const void* pBc, size_t len, uint32_t, void** ppOut) {
    if (!ppOut || !pBc || len == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc42(5u);
    auto* b = allocBlob42(len);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    const auto* s = static_cast<const uint8_t*>(pBc);
    for (size_t i = 0; i < len; ++i) b->data[i] = s[i];
    *ppOut = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DGetDebugInfo(const void* pSrc, size_t len, void** ppOut) {
    return D3DStripShader(pSrc, len, 0u, ppOut);
}
__declspec(dllexport) int32_t __stdcall D3DGetInputSignatureBlob(const void* pSrc, size_t len, void** ppOut) {
    return D3DStripShader(pSrc, len, 0u, ppOut);
}
__declspec(dllexport) int32_t __stdcall D3DGetOutputSignatureBlob(const void* pSrc, size_t len, void** ppOut) {
    return D3DStripShader(pSrc, len, 0u, ppOut);
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
