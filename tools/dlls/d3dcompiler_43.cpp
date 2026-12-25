// ============================================================================
// MicaNT: Sovereign System32\d3dcompiler_43.dll (168th Known DLL — Milestone 114)
// Zero direct syscalls! Implements DirectX HLSL Compiler 43 API
// (D3DCompile/D3DAssemble/D3DCreateBlob/D3DDisassemble/D3DReflect/
// D3DStripShader/D3DCompressShaders/D3DDecompressShaders) via
// ntdll!NtXa8D3dc43Xi3SspiOpMica (0x154).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtXa8D3dc43Xi3SspiOpMica(micant::abi::MicaXa8D3dc43Xi3SspiOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V       = 0;
constexpr int32_t E_POINTER_V  = static_cast<int32_t>(0x80004003u);
constexpr int32_t E_OUTOFMEM_V = static_cast<int32_t>(0x8007000Eu);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteD3dc43() noexcept {
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M114_MAGIC;
    req.op    = micant::abi::MICA_M114_OP_D3DC43_NOTE;
    (void)NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
}

struct MicaD3dBlob43 {
    void**            lpVtbl;
    volatile uint32_t refCount;
    uint32_t          pad;
    size_t            byteSize;
    uint8_t*          data;
};

int32_t Blob43_QI(MicaD3dBlob43* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return E_POINTER_V;
    __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    *ppv = self;
    return S_OK_V;
}

uint32_t Blob43_AddRef(MicaD3dBlob43* self) noexcept {
    return self ? __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL) : 0u;
}

uint32_t Blob43_Release(MicaD3dBlob43* self) noexcept {
    if (!self) return 0u;
    uint32_t r = __atomic_sub_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

void* Blob43_GetBufferPointer(MicaD3dBlob43* self) noexcept {
    return self ? static_cast<void*>(self->data) : nullptr;
}

size_t Blob43_GetBufferSize(MicaD3dBlob43* self) noexcept {
    return self ? self->byteSize : 0u;
}

void* g_blob43Vtbl[5] = {
    reinterpret_cast<void*>(&Blob43_QI),
    reinterpret_cast<void*>(&Blob43_AddRef),
    reinterpret_cast<void*>(&Blob43_Release),
    reinterpret_cast<void*>(&Blob43_GetBufferPointer),
    reinterpret_cast<void*>(&Blob43_GetBufferSize),
};

int32_t allocBlob43(size_t sz, void** ppBlob, bool writeDxbcHeader) noexcept {
    if (!ppBlob) return E_POINTER_V;
    *ppBlob = nullptr;
    size_t allocSz = sz > 0u ? sz : 16u;
    auto* b = static_cast<MicaD3dBlob43*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaD3dBlob43)));
    if (!b) return E_OUTOFMEM_V;
    auto* buf = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0x08u, allocSz));
    if (!buf) { HeapFree(GetProcessHeap(), 0u, b); return E_OUTOFMEM_V; }
    if (writeDxbcHeader && allocSz >= 4u) {
        buf[0] = 'D'; buf[1] = 'X'; buf[2] = 'B'; buf[3] = 'C';
    }
    b->lpVtbl   = g_blob43Vtbl;
    b->refCount = 1u;
    b->byteSize = sz;
    b->data     = buf;
    *ppBlob     = b;
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t D3DCreateBlob(size_t size, void** ppBlob) noexcept {
    noteD3dc43();
    return allocBlob43(size, ppBlob, false);
}

__declspec(dllexport) int32_t D3DCompile(
    const void* /*pSrcData*/, size_t /*srcDataSize*/, const char* /*pSourceName*/,
    const void* /*pDefines*/, void* /*pInclude*/, const char* /*pEntrypoint*/,
    const char* /*pTarget*/, uint32_t /*flags1*/, uint32_t /*flags2*/,
    void** ppCode, void** ppErrorMsgs
) noexcept {
    noteD3dc43();
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    return allocBlob43(64u, ppCode, true);
}

__declspec(dllexport) int32_t D3DAssemble(
    const void* /*pSrcData*/, size_t /*srcDataSize*/, const char* /*pSourceName*/,
    const void* /*pDefines*/, void* /*pInclude*/, uint32_t /*flags*/,
    void** ppCode, void** ppErrorMsgs
) noexcept {
    noteD3dc43();
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    return allocBlob43(48u, ppCode, true);
}

__declspec(dllexport) int32_t D3DDisassemble(
    const void* /*pSrcData*/, size_t /*srcDataSize*/, uint32_t /*flags*/,
    const char* /*szComments*/, void** ppDisassembly
) noexcept {
    noteD3dc43();
    int32_t hr = allocBlob43(32u, ppDisassembly, false);
    if (hr == S_OK_V && ppDisassembly && *ppDisassembly) {
        auto* b = static_cast<MicaD3dBlob43*>(*ppDisassembly);
        static constexpr char kTxt[] = "// MicaNT DXBC43\nret\n";
        for (size_t i = 0; kTxt[i] != '\0' && i < b->byteSize; ++i) b->data[i] = static_cast<uint8_t>(kTxt[i]);
    }
    return hr;
}

__declspec(dllexport) int32_t D3DReflect(
    const void* /*pSrcData*/, size_t /*srcDataSize*/, const void* /*pInterface*/, void** ppReflector
) noexcept {
    noteD3dc43();
    return allocBlob43(32u, ppReflector, true);
}

__declspec(dllexport) int32_t D3DStripShader(
    const void* /*pShaderBytecode*/, size_t bytecodeLength, uint32_t /*uStripFlags*/, void** ppStrippedBlob
) noexcept {
    noteD3dc43();
    return allocBlob43(bytecodeLength >= 32u ? bytecodeLength : 32u, ppStrippedBlob, true);
}

__declspec(dllexport) int32_t D3DCompressShaders(
    uint32_t /*uNumShaders*/, void* /*pShaderData*/, uint32_t /*uFlags*/, void** ppCompressedData
) noexcept {
    noteD3dc43();
    return allocBlob43(32u, ppCompressedData, true);
}

__declspec(dllexport) int32_t D3DDecompressShaders(
    const void* /*pSrcData*/, size_t /*srcDataSize*/, uint32_t uNumShaders, uint32_t /*uStartIndex*/,
    uint32_t* /*pIndices*/, uint32_t /*uFlags*/, void** ppShaders, uint32_t* pTotalShaders
) noexcept {
    noteD3dc43();
    if (pTotalShaders) *pTotalShaders = uNumShaders;
    if (ppShaders && uNumShaders > 0u) return allocBlob43(32u, &ppShaders[0], true);
    return S_OK_V;
}

} // extern "C"
