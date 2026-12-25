// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\d3dx9_41.dll (203rd Known DLL!)
// Disjoint Extended 16-Bit Handle Tag: 0xFF370000ULL (MICA_D3DX941_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx941_hcsst_whp_webauthn123.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx941HcsStWhpWebAuthnOpMica(micant::abi::MicaDx941HcsStWhpWebAuthnOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct D3dx941BufferObj {
    void**   lpVtbl;
    uint64_t kHandle;
    uint32_t refCount;
    uint32_t numBytes;
    uint8_t  data[128];
};

static int32_t Buf_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* b = static_cast<D3dx941BufferObj*>(self);
    __atomic_add_fetch(&b->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Buf_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* b = static_cast<D3dx941BufferObj*>(self);
    return __atomic_add_fetch(&b->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Buf_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* b = static_cast<D3dx941BufferObj*>(self);
    uint32_t rem = __atomic_sub_fetch(&b->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        if (b->kHandle != 0ULL) {
            micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
            req.magic  = micant::abi::MICA_M123_MAGIC;
            req.op     = micant::abi::MICA_M123_OP_DX941_CLOSE;
            req.handle = b->kHandle;
            (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
            b->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, b);
    }
    return rem;
}

static void* Buf_GetPtr(void* self) noexcept {
    if (!self) return nullptr;
    return static_cast<D3dx941BufferObj*>(self)->data;
}

static uint32_t Buf_GetSize(void* self) noexcept {
    if (!self) return 0u;
    return static_cast<D3dx941BufferObj*>(self)->numBytes;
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
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_DX941_NOTE;
    req.arg0  = d3dSdkVer ^ d3dxSdkVer;
    (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
    return (d3dSdkVer != 0u && d3dxSdkVer != 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept {
    if (!ppBuffer || numBytes == 0u) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_DX941_OPEN;
    req.val64 = numBytes;
    uint64_t st = NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* b = static_cast<D3dx941BufferObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(D3dx941BufferObj)));
    if (!b) {
        req.op = micant::abi::MICA_M123_OP_DX941_CLOSE;
        (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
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
    micant::abi::MicaDx941HcsStWhpWebAuthnOpReq req{};
    req.magic = micant::abi::MICA_M123_MAGIC;
    req.op    = micant::abi::MICA_M123_OP_DX941_NOTE;
    (void)NtDx941HcsStWhpWebAuthnOpMica(&req, sizeof(req));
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
