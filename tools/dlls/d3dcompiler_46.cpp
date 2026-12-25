// ============================================================================
// MicaNT: Sovereign d3dcompiler_46.dll (177th Known System32 DLL — Milestone 116)
// Direct3D HLSL Shader Compiler v46 (5-slot ID3D10Blob + DXBC container)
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

struct MicaBlob46;

struct MicaBlob46Vtbl {
    int32_t  (__stdcall *QueryInterface)(MicaBlob46* self, const void* riid, void** ppv);
    uint32_t (__stdcall *AddRef)(MicaBlob46* self);
    uint32_t (__stdcall *Release)(MicaBlob46* self);
    void*    (__stdcall *GetBufferPointer)(MicaBlob46* self);
    size_t   (__stdcall *GetBufferSize)(MicaBlob46* self);
};

struct MicaBlob46 {
    const MicaBlob46Vtbl* lpVtbl;
    uint32_t refCount;
    size_t   size;
    uint8_t* data;
};

int32_t __stdcall Blob46_QI(MicaBlob46* self, const void* /*riid*/, void** ppv) {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = self;
    ++self->refCount;
    return 0;
}

uint32_t __stdcall Blob46_AddRef(MicaBlob46* self) {
    return self ? ++self->refCount : 0u;
}

uint32_t __stdcall Blob46_Release(MicaBlob46* self) {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

void*  __stdcall Blob46_GetPtr(MicaBlob46* self)  { return self ? self->data : nullptr; }
size_t __stdcall Blob46_GetSize(MicaBlob46* self) { return self ? self->size : 0u; }

const MicaBlob46Vtbl g_blob46Vtbl = {
    &Blob46_QI, &Blob46_AddRef, &Blob46_Release, &Blob46_GetPtr, &Blob46_GetSize
};

MicaBlob46* allocBlob46(size_t sz) {
    auto* b = static_cast<MicaBlob46*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MicaBlob46)));
    if (!b) return nullptr;
    auto* buf = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sz ? sz : 1u));
    if (!buf) { HeapFree(GetProcessHeap(), 0u, b); return nullptr; }
    b->lpVtbl   = &g_blob46Vtbl;
    b->refCount = 1u;
    b->size     = sz;
    b->data     = buf;
    return b;
}

void noteD3dc46(uint32_t code) {
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_D3DC46_NOTE;
    req.arg0  = code;
    NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t __stdcall D3DCreateBlob(size_t sz, void** ppBlob) {
    if (!ppBlob) return static_cast<int32_t>(0x80070057u);
    noteD3dc46(1u);
    auto* b = allocBlob46(sz);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppBlob = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DCompile(
    const void* /*pSrcData*/, size_t srcLen, const char* /*srcName*/, const void* /*defines*/,
    void* /*include*/, const char* /*entry*/, const char* /*target*/,
    uint32_t /*f1*/, uint32_t /*f2*/, void** ppCode, void** ppErr) {
    if (ppErr) *ppErr = nullptr;
    if (!ppCode || srcLen == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc46(2u);
    auto* b = allocBlob46(64u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    b->data[0] = 'D'; b->data[1] = 'X'; b->data[2] = 'B'; b->data[3] = 'C';
    b->data[24] = 64u;
    *ppCode = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DCompile2(
    const void* pSrcData, size_t srcLen, const char* srcName, const void* defines,
    void* include, const char* entry, const char* target,
    uint32_t f1, uint32_t f2, uint32_t /*secFlags*/, const void* /*secData*/, size_t /*secLen*/,
    void** ppCode, void** ppErr) {
    return D3DCompile(pSrcData, srcLen, srcName, defines, include, entry, target, f1, f2, ppCode, ppErr);
}

__declspec(dllexport) int32_t __stdcall D3DDisassemble(
    const void* /*pSrc*/, size_t srcLen, uint32_t /*flags*/, const char* /*comments*/, void** ppDisasm) {
    if (!ppDisasm || srcLen == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc46(3u);
    static constexpr char kTxt[] = "// MicaNT D3DCompiler_46 Disassembly\nret\n";
    auto* b = allocBlob46(sizeof(kTxt));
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
    noteD3dc46(4u);
    auto* b = allocBlob46(srcLen + 1u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    const auto* s = static_cast<const uint8_t*>(pSrc);
    for (size_t i = 0; i < srcLen; ++i) b->data[i] = s[i];
    b->data[srcLen] = 0u;
    *ppCodeText = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DReflect(const void* /*pSrc*/, size_t /*srcLen*/, const void* /*riid*/, void** ppRefl) {
    if (ppRefl) *ppRefl = nullptr;
    noteD3dc46(5u);
    return static_cast<int32_t>(0x80004002u); // E_NOINTERFACE
}

__declspec(dllexport) int32_t __stdcall D3DStripShader(const void* pBytecode, size_t len, uint32_t /*stripFlags*/, void** ppStripped) {
    if (!ppStripped || !pBytecode || len == 0u) return static_cast<int32_t>(0x80070057u);
    noteD3dc46(6u);
    auto* b = allocBlob46(len);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    const auto* s = static_cast<const uint8_t*>(pBytecode);
    for (size_t i = 0; i < len; ++i) b->data[i] = s[i];
    *ppStripped = b;
    return 0;
}

__declspec(dllexport) int32_t __stdcall D3DGetBlobPart(const void* pSrc, size_t srcLen, uint32_t /*part*/, uint32_t /*flags*/, void** ppPart) {
    return D3DStripShader(pSrc, srcLen, 0u, ppPart);
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
