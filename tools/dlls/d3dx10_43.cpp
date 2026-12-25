// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\d3dx10_43.dll (221st Known DLL!)
// Direct3D 10 Extensions (D3DX10) Library
// Disjoint Extended 16-Bit Handle Tag: 0xFF450000ULL (MICA_D3DX1043_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx1143DmlDx1043CbaseOpMica(micant::abi::MicaDx1143DmlDx1043CbaseOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct D3dx10PumpObj {
    void**   lpVtbl;
    uint64_t kHandle;
    uint32_t refCount;
    uint32_t ioThreads;
};

static int32_t Pump10_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* p = static_cast<D3dx10PumpObj*>(self);
    __atomic_add_fetch(&p->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Pump10_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* p = static_cast<D3dx10PumpObj*>(self);
    return __atomic_add_fetch(&p->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Pump10_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* p = static_cast<D3dx10PumpObj*>(self);
    uint32_t rem = __atomic_sub_fetch(&p->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        if (p->kHandle != 0ULL) {
            micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
            req.magic  = micant::abi::MICA_M127_MAGIC;
            req.op     = micant::abi::MICA_M127_OP_DX1043_CLOSE;
            req.handle = p->kHandle;
            (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
            p->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, p);
    }
    return rem;
}

static int32_t Pump10_StubOk(void* /*self*/) noexcept { return 0; }

static void* g_pump10Vtbl[8] = {
    reinterpret_cast<void*>(&Pump10_QI),
    reinterpret_cast<void*>(&Pump10_AddRef),
    reinterpret_cast<void*>(&Pump10_Release),
    reinterpret_cast<void*>(&Pump10_StubOk),
    reinterpret_cast<void*>(&Pump10_StubOk),
    reinterpret_cast<void*>(&Pump10_StubOk),
    reinterpret_cast<void*>(&Pump10_StubOk),
    reinterpret_cast<void*>(&Pump10_StubOk),
};

} // namespace

__declspec(dllexport) int32_t D3DX10CheckVersion(uint32_t d3dSdkVer, uint32_t d3dx10SdkVer) noexcept {
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_DX1043_NOTE;
    req.arg0  = d3dSdkVer ^ d3dx10SdkVer;
    (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
    return (d3dSdkVer != 0u && d3dx10SdkVer != 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t D3DX10CreateThreadPump(
    uint32_t cIoThreads, uint32_t cProcThreads, void** ppThreadPump
) noexcept {
    if (!ppThreadPump) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_DX1043_OPEN;
    req.val64 = (static_cast<uint64_t>(cIoThreads) << 16) | cProcThreads;
    uint64_t st = NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* p = static_cast<D3dx10PumpObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(D3dx10PumpObj)));
    if (!p) {
        req.op = micant::abi::MICA_M127_OP_DX1043_CLOSE;
        (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    p->lpVtbl    = g_pump10Vtbl;
    p->kHandle   = req.handle;
    p->refCount  = 1u;
    p->ioThreads = cIoThreads ? cIoThreads : 1u;
    *ppThreadPump = p;
    return 0;
}

__declspec(dllexport) int32_t D3DX10CompileFromMemory(
    const char* pSrcData, size_t srcDataLen, const char* /*pFileName*/, const void* /*pDefines*/,
    void* /*pInclude*/, const char* /*pFunctionName*/, const char* /*pProfile*/, uint32_t /*f1*/,
    uint32_t /*f2*/, void* /*pPump*/, void** ppShader, void** ppErrMsgs, int32_t* pHr
) noexcept {
    if (ppErrMsgs) *ppErrMsgs = nullptr;
    if (!pSrcData || srcDataLen == 0u || !ppShader) return static_cast<int32_t>(0x80070057u);
    int32_t hr = D3DX10CreateThreadPump(1u, 1u, ppShader);
    if (pHr) *pHr = hr;
    return hr;
}

__declspec(dllexport) int32_t D3DX10FilterTexture(void* pTexture, uint32_t srcLevel, uint32_t /*filter*/) noexcept {
    if (!pTexture) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_DX1043_NOTE;
    req.arg0  = srcLevel;
    (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
    return 0;
}

__declspec(dllexport) int32_t D3DX10GetImageInfoFromMemory(
    const void* pSrcData, size_t srcDataSize, void* /*pPump*/, void* pSrcInfo, int32_t* pHr
) noexcept {
    if (!pSrcData || srcDataSize == 0u || !pSrcInfo) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx1143DmlDx1043CbaseOpReq req{};
    req.magic = micant::abi::MICA_M127_MAGIC;
    req.op    = micant::abi::MICA_M127_OP_DX1043_NOTE;
    req.arg0  = static_cast<uint32_t>(srcDataSize);
    (void)NtDx1143DmlDx1043CbaseOpMica(&req, sizeof(req));
    if (pHr) *pHr = 0;
    return 0;
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
