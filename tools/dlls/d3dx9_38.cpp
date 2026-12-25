// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\d3dx9_38.dll (215th Known DLL!)
// Disjoint Extended 16-Bit Handle Tag: 0xFF400000ULL (MICA_D3DX938_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx938MfpBcprimXiuapOpMica(micant::abi::MicaDx938MfpBcprimXiuapOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct D3dx938BufferObj {
    void**   lpVtbl;
    uint64_t kHandle;
    uint32_t refCount;
    uint32_t numBytes;
    uint8_t  data[128];
};

static int32_t Buf_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* b = static_cast<D3dx938BufferObj*>(self);
    __atomic_add_fetch(&b->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Buf_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* b = static_cast<D3dx938BufferObj*>(self);
    return __atomic_add_fetch(&b->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Buf_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* b = static_cast<D3dx938BufferObj*>(self);
    uint32_t rem = __atomic_sub_fetch(&b->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        if (b->kHandle != 0ULL) {
            micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
            req.magic  = micant::abi::MICA_M126_MAGIC;
            req.op     = micant::abi::MICA_M126_OP_DX938_CLOSE;
            req.handle = b->kHandle;
            (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
            b->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, b);
    }
    return rem;
}

static void* Buf_GetPtr(void* self) noexcept {
    if (!self) return nullptr;
    return static_cast<D3dx938BufferObj*>(self)->data;
}

static uint32_t Buf_GetSize(void* self) noexcept {
    if (!self) return 0u;
    return static_cast<D3dx938BufferObj*>(self)->numBytes;
}

static void* g_bufVtbl[5] = {
    reinterpret_cast<void*>(&Buf_QI),
    reinterpret_cast<void*>(&Buf_AddRef),
    reinterpret_cast<void*>(&Buf_Release),
    reinterpret_cast<void*>(&Buf_GetPtr),
    reinterpret_cast<void*>(&Buf_GetSize),
};

} // namespace

__declspec(dllexport) int32_t D3DXCheckVersion(uint32_t d3dSdkVer, uint32_t d3dxSdkVer) noexcept {
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_DX938_NOTE;
    req.arg0  = d3dSdkVer ^ d3dxSdkVer;
    (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    return (d3dSdkVer != 0u && d3dxSdkVer != 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept {
    if (!ppBuffer || numBytes == 0u) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_DX938_OPEN;
    req.val64 = numBytes;
    uint64_t st = NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* b = static_cast<D3dx938BufferObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(D3dx938BufferObj)));
    if (!b) {
        req.op = micant::abi::MICA_M126_OP_DX938_CLOSE;
        (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    b->lpVtbl   = g_bufVtbl;
    b->kHandle  = req.handle;
    b->refCount = 1u;
    b->numBytes = numBytes;
    *ppBuffer   = b;
    return 0;
}

__declspec(dllexport) int32_t D3DXAssembleShader(
    const char* pSrcData, uint32_t srcDataLen, const void* /*pDefines*/,
    void* /*pInclude*/, uint32_t /*flags*/, void** ppShader, void** ppErrorMsgs
) noexcept {
    if (ppErrorMsgs) *ppErrorMsgs = nullptr;
    if (!pSrcData || srcDataLen == 0u || !ppShader) return static_cast<int32_t>(0x80070057u);
    return D3DXCreateBuffer(32u, ppShader);
}

__declspec(dllexport) uint32_t D3DXGetShaderVersion(const uint32_t* pFunction) noexcept {
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_DX938_NOTE;
    (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    return pFunction ? *pFunction : 0xFFFF0300u;
}

__declspec(dllexport) int32_t D3DXDisassembleShader(
    const uint32_t* pShader, int32_t /*enableColor*/, const char* /*pComments*/, void** ppDisassembly
) noexcept {
    if (!pShader || !ppDisassembly) return static_cast<int32_t>(0x80070057u);
    return D3DXCreateBuffer(24u, ppDisassembly);
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
