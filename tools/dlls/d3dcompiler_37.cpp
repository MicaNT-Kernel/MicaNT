// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\d3dcompiler_37.dll (199th Known DLL!)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtD3dc37Dx942HcsHcnOpMica(micant::abi::MicaD3dc37Dx942HcsHcnOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct D3dc37Blob {
    void**   lpVtbl;
    uint32_t refCount;
    uint32_t sizeBytes;
    uint8_t  data[128];
};

static int32_t Blob_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* b = static_cast<D3dc37Blob*>(self);
    __atomic_add_fetch(&b->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Blob_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* b = static_cast<D3dc37Blob*>(self);
    return __atomic_add_fetch(&b->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Blob_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* b = static_cast<D3dc37Blob*>(self);
    uint32_t rem = __atomic_sub_fetch(&b->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) HeapFree(GetProcessHeap(), 0u, b);
    return rem;
}

static void* Blob_GetPtr(void* self) noexcept {
    if (!self) return nullptr;
    return static_cast<D3dc37Blob*>(self)->data;
}

static size_t Blob_GetSize(void* self) noexcept {
    if (!self) return 0u;
    return static_cast<D3dc37Blob*>(self)->sizeBytes;
}

static void* g_blobVtbl[5] = {
    reinterpret_cast<void*>(&Blob_QI),
    reinterpret_cast<void*>(&Blob_AddRef),
    reinterpret_cast<void*>(&Blob_Release),
    reinterpret_cast<void*>(&Blob_GetPtr),
    reinterpret_cast<void*>(&Blob_GetSize),
};

static void noteD3dc37(uint32_t arg0) noexcept {
    micant::abi::MicaD3dc37Dx942HcsHcnOpReq req{};
    req.magic = micant::abi::MICA_M122_MAGIC;
    req.op    = micant::abi::MICA_M122_OP_D3DC37_NOTE;
    req.arg0  = arg0;
    (void)NtD3dc37Dx942HcsHcnOpMica(&req, sizeof(req));
}

static D3dc37Blob* allocBlob(const void* payload, uint32_t len) noexcept {
    auto* b = static_cast<D3dc37Blob*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(D3dc37Blob)));
    if (!b) return nullptr;
    b->lpVtbl = g_blobVtbl;
    b->refCount = 1u;
    if (len > sizeof(b->data)) len = sizeof(b->data);
    b->sizeBytes = len;
    const auto* src = static_cast<const uint8_t*>(payload);
    for (uint32_t i = 0; i < len; ++i) b->data[i] = src ? src[i] : 0u;
    return b;
}

} // namespace

__declspec(dllexport) int32_t D3DCompileFromMemory(
    const void* pSrcData, size_t srcDataSize, const char* /*pSourceName*/,
    const void* /*pDefines*/, void* /*pInclude*/, const char* /*pEntrypoint*/,
    const char* /*pTarget*/, uint32_t /*flags1*/, uint32_t /*flags2*/,
    void** ppCode, void** ppErrorMsgs
) noexcept {
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    if (!pSrcData || srcDataSize == 0u || !ppCode) return static_cast<int32_t>(0x80070057u);
    noteD3dc37(1u);
    uint8_t dxbc[64]{};
    dxbc[0] = 'D'; dxbc[1] = 'X'; dxbc[2] = 'B'; dxbc[3] = 'C';
    dxbc[20] = 1u; dxbc[24] = 64u; dxbc[28] = 1u; dxbc[32] = 36u;
    dxbc[36] = 'S'; dxbc[37] = 'H'; dxbc[38] = 'D'; dxbc[39] = 'R';
    dxbc[40] = 16u;
    auto* b = allocBlob(dxbc, sizeof(dxbc));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppCode = b;
    return 0;
}

__declspec(dllexport) int32_t D3DDisassembleCode(
    const void* pSrcData, size_t srcDataSize, uint32_t /*flags*/, const char* /*szComments*/, void** ppDisassembly
) noexcept {
    if (!pSrcData || srcDataSize < 4u || !ppDisassembly) return static_cast<int32_t>(0x80070057u);
    noteD3dc37(2u);
    static const char kAsm[] = "// MicaNT d3dcompiler_37 ps_4_0\nret\n";
    auto* b = allocBlob(kAsm, sizeof(kAsm) - 1u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppDisassembly = b;
    return 0;
}

__declspec(dllexport) int32_t D3DDisassembleEffect(void* /*pEffect*/, int32_t /*enableColor*/, void** ppDisassembly) noexcept {
    if (!ppDisassembly) return static_cast<int32_t>(0x80070057u);
    noteD3dc37(3u);
    static const char kFx[] = "// MicaNT fx_4_0\n";
    auto* b = allocBlob(kFx, sizeof(kFx) - 1u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppDisassembly = b;
    return 0;
}

__declspec(dllexport) int32_t D3DGetInputAndOutputSignatureBlob(
    const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob
) noexcept {
    if (!pSrcData || srcDataSize < 4u || !ppSignatureBlob) return static_cast<int32_t>(0x80070057u);
    noteD3dc37(4u);
    static const uint8_t kSig[24] = { 'I','S','G','N', 16,0,0,0, 1,0,0,0, 8,0,0,0, 'O','S','G','N', 0,0,0,0 };
    auto* b = allocBlob(kSig, sizeof(kSig));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppSignatureBlob = b;
    return 0;
}

__declspec(dllexport) int32_t D3DGetInputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) noexcept {
    return D3DGetInputAndOutputSignatureBlob(pSrcData, srcDataSize, ppSignatureBlob);
}

__declspec(dllexport) int32_t D3DGetOutputSignatureBlob(const void* pSrcData, size_t srcDataSize, void** ppSignatureBlob) noexcept {
    return D3DGetInputAndOutputSignatureBlob(pSrcData, srcDataSize, ppSignatureBlob);
}

__declspec(dllexport) int32_t D3DGetCodeDebugInfo(const void* pSrcData, size_t srcDataSize, void** ppDebugInfo) noexcept {
    if (!pSrcData || srcDataSize < 4u || !ppDebugInfo) return static_cast<int32_t>(0x80070057u);
    noteD3dc37(5u);
    static const char kDbg[] = "MICA_PDB_37";
    auto* b = allocBlob(kDbg, sizeof(kDbg) - 1u);
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppDebugInfo = b;
    return 0;
}

__declspec(dllexport) int32_t D3DPreprocessFromMemory(
    const void* pSrcData, size_t srcDataSize, const char* /*pSourceName*/,
    const void* /*pDefines*/, void* /*pInclude*/, void** ppCodeText, void** ppErrorMsgs
) noexcept {
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    if (!pSrcData || srcDataSize == 0u || !ppCodeText) return static_cast<int32_t>(0x80070057u);
    noteD3dc37(6u);
    auto* b = allocBlob(pSrcData, static_cast<uint32_t>(srcDataSize > 128u ? 128u : srcDataSize));
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppCodeText = b;
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
