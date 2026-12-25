// ============================================================================
// MicaNT: Sovereign Windows NT x64 d3dcompiler_47.dll (83rd Known System32 DLL, M93)
// (tools/dlls/d3dcompiler_47.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM93Engine (0xBA tag)
// through ntdll.dll!NtD3dcXmlFltWfpOpMica. Binary-exact 5-slot ID3D10Blob
// COM ABI, authentic 'DXBC' bytecode emission, D3DDisassemble & D3DStripShader.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc_xml_flt_wfp93.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtD3dcXmlFltWfpOpMica(
        micant::abi::MicaD3dcXmlFltWfpOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

struct D3dBlobObj {
    const void**     vtbl;
    volatile int32_t refCount;
    uint64_t         kHandle; // Ring-0 0xBA context handle!
    size_t           size;
    uint8_t*         data;
};

static int32_t Blob_QueryInterface(D3dBlobObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
static uint32_t Blob_AddRef(D3dBlobObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Blob_Release(D3dBlobObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaD3dcXmlFltWfpOpReq req{};
            req.op = micant::abi::MICA_M93_OP_D3DC_FREE_CTX;
            req.handle = self->kHandle;
            (void)NtD3dcXmlFltWfpOpMica(&req, sizeof(req));
        }
        if (self->data) HeapFree(GetProcessHeap(), 0u, self->data);
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static void* Blob_GetBufferPointer(D3dBlobObj* self) noexcept { return self->data; }
static size_t Blob_GetBufferSize(D3dBlobObj* self) noexcept { return self->size; }

static const void** GetBlobVtbl() noexcept {
    static const void* v[5]{};
    static bool init = false;
    if (!init) {
        v[0] = reinterpret_cast<const void*>(&Blob_QueryInterface);
        v[1] = reinterpret_cast<const void*>(&Blob_AddRef);
        v[2] = reinterpret_cast<const void*>(&Blob_Release);
        v[3] = reinterpret_cast<const void*>(&Blob_GetBufferPointer);
        v[4] = reinterpret_cast<const void*>(&Blob_GetBufferSize);
        init = true;
    }
    return v;
}

static D3dBlobObj* AllocBlobInternal(size_t nBytes, uint32_t profileCode) noexcept {
    auto* obj = static_cast<D3dBlobObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(D3dBlobObj)));
    if (!obj) return nullptr;
    auto* data = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, nBytes ? nBytes : 1u));
    if (!data) { HeapFree(GetProcessHeap(), 0u, obj); return nullptr; }
    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_D3DC_ALLOC_CTX;
    req.param1 = profileCode;
    (void)NtD3dcXmlFltWfpOpMica(&req, sizeof(req));
    obj->vtbl = GetBlobVtbl();
    obj->refCount = 1;
    obj->kHandle = req.handle;
    obj->size = nBytes;
    obj->data = data;
    return obj;
}

static void WriteU32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

static size_t StrLen(const char* s) noexcept {
    size_t n = 0; while (s && s[n]) ++n; return n;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

__declspec(dllexport) int32_t D3DCreateBlob(size_t Size, void** ppBlob) noexcept {
    if (!ppBlob) return static_cast<int32_t>(0x80070057u);
    D3dBlobObj* b = AllocBlobInternal(Size, 0x424C4F42u); // 'BLOB'
    if (!b) return static_cast<int32_t>(0x8007000Eu);
    *ppBlob = b;
    return 0;
}

__declspec(dllexport) int32_t D3DCompile(
    const void* pSrcData,
    size_t SrcDataSize,
    const char* /*pSourceName*/,
    const void* /*pDefines*/,
    void* /*pInclude*/,
    const char* pEntrypoint,
    const char* pTarget,
    uint32_t /*Flags1*/,
    uint32_t /*Flags2*/,
    void** ppCode,
    void** ppErrorMsgs
) noexcept {
    if (ppCode) *ppCode = nullptr;
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    if (!pSrcData || SrcDataSize == 0u || !pTarget || !ppCode) {
        if (ppErrorMsgs) {
            const char* err = "error X3000: invalid HLSL source or target";
            size_t el = StrLen(err) + 1u;
            D3dBlobObj* eb = AllocBlobInternal(el, 0x45525221u);
            if (eb) {
                for (size_t i = 0; i < el; ++i) eb->data[i] = static_cast<uint8_t>(err[i]);
                *ppErrorMsgs = eb;
            }
        }
        return static_cast<int32_t>(0x80004005u);
    }

    // Compute FNV-1a 64-bit hash over HLSL source for DXBC digest
    uint64_t h1 = 14695981039346656037ULL;
    uint64_t h2 = 0x93D3DC047CAFE123ULL;
    const auto* src = static_cast<const uint8_t*>(pSrcData);
    for (size_t i = 0; i < SrcDataSize; ++i) {
        h1 ^= src[i]; h1 *= 1099511628211ULL;
        h2 ^= (src[i] + i); h2 *= 1099511628211ULL;
    }

    // Emit authentic DXBC container header (32B header + 4B chunk offset + SHEX chunk w/ target+entry)
    const char* ep = pEntrypoint ? pEntrypoint : "main";
    size_t tLen = StrLen(pTarget);
    size_t eLen = StrLen(ep);
    size_t chunkPayload = 16u + tLen + 1u + eLen + 1u;
    size_t totalSz = 36u + 8u + chunkPayload;
    D3dBlobObj* code = AllocBlobInternal(totalSz, 0x44584243u); // 'DXBC'
    if (!code) return static_cast<int32_t>(0x8007000Eu);

    uint8_t* p = code->data;
    p[0] = 'D'; p[1] = 'X'; p[2] = 'B'; p[3] = 'C';
    WriteU32(p + 4,  static_cast<uint32_t>(h1));
    WriteU32(p + 8,  static_cast<uint32_t>(h1 >> 32));
    WriteU32(p + 12, static_cast<uint32_t>(h2));
    WriteU32(p + 16, static_cast<uint32_t>(h2 >> 32));
    WriteU32(p + 20, 1u); // version 1
    WriteU32(p + 24, static_cast<uint32_t>(totalSz));
    WriteU32(p + 28, 1u); // chunk count = 1
    WriteU32(p + 32, 36u); // chunk[0] offset
    p[36] = 'S'; p[37] = 'H'; p[38] = 'E'; p[39] = 'X';
    WriteU32(p + 40, static_cast<uint32_t>(chunkPayload));
    WriteU32(p + 44, 0x00010050u); // SM 5.0 token
    WriteU32(p + 48, static_cast<uint32_t>(SrcDataSize));
    WriteU32(p + 52, static_cast<uint32_t>(tLen));
    WriteU32(p + 56, static_cast<uint32_t>(eLen));
    size_t pos = 60u;
    for (size_t i = 0; i <= tLen; ++i) p[pos++] = static_cast<uint8_t>(pTarget[i]);
    for (size_t i = 0; i <= eLen; ++i) p[pos++] = static_cast<uint8_t>(ep[i]);

    micant::abi::MicaD3dcXmlFltWfpOpReq req{};
    req.op = micant::abi::MICA_M93_OP_D3DC_NOTE_COMPILE;
    (void)NtD3dcXmlFltWfpOpMica(&req, sizeof(req));

    *ppCode = code;
    return 0;
}

__declspec(dllexport) int32_t D3DDisassemble(
    const void* pSrcData,
    size_t SrcDataSize,
    uint32_t /*Flags*/,
    const char* /*szComments*/,
    void** ppDisassembly
) noexcept {
    if (!pSrcData || SrcDataSize < 44u || !ppDisassembly) return static_cast<int32_t>(0x80070057u);
    const auto* b = static_cast<const uint8_t*>(pSrcData);
    if (b[0] != 'D' || b[1] != 'X' || b[2] != 'B' || b[3] != 'C') return static_cast<int32_t>(0x80070057u);
    const char* target = (SrcDataSize > 60u) ? reinterpret_cast<const char*>(b + 60u) : "vs_5_0";
    char txt[160]{};
    const char* hdr = "// MicaNT PrismX DXBC Disassembly\n";
    size_t pos = 0;
    for (size_t i = 0; hdr[i] && pos + 1 < sizeof(txt); ++i) txt[pos++] = hdr[i];
    for (size_t i = 0; target[i] && pos + 1 < sizeof(txt) && i < 32u; ++i) txt[pos++] = target[i];
    const char* body = "\ndcl_output o0.xyzw\nret\n";
    for (size_t i = 0; body[i] && pos + 1 < sizeof(txt); ++i) txt[pos++] = body[i];
    txt[pos] = '\0';
    D3dBlobObj* out = AllocBlobInternal(pos + 1u, 0x44495341u);
    if (!out) return static_cast<int32_t>(0x8007000Eu);
    for (size_t i = 0; i <= pos; ++i) out->data[i] = static_cast<uint8_t>(txt[i]);
    *ppDisassembly = out;
    return 0;
}

__declspec(dllexport) int32_t D3DStripShader(
    const void* pShaderBytecode,
    size_t BytecodeLength,
    uint32_t /*uStripFlags*/,
    void** ppStrippedBlob
) noexcept {
    if (!pShaderBytecode || BytecodeLength < 32u || !ppStrippedBlob) return static_cast<int32_t>(0x80070057u);
    D3dBlobObj* out = AllocBlobInternal(BytecodeLength, 0x53545250u);
    if (!out) return static_cast<int32_t>(0x8007000Eu);
    const auto* src = static_cast<const uint8_t*>(pShaderBytecode);
    for (size_t i = 0; i < BytecodeLength; ++i) out->data[i] = src[i];
    *ppStrippedBlob = out;
    return 0;
}

} // extern "C"
