// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\xapofx1_5.dll (213th Known DLL!)
// DirectX XAPOFX 1.5 Cross-Platform Audio Effects DSP COM Factory
// Disjoint Extended 16-Bit Handle Tag: 0xFF3F0000ULL (MICA_XAPOFX_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx939WslXapoX3dOpMica(micant::abi::MicaDx939WslXapoX3dOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct XapoFxObj {
    void**   lpVtbl;
    uint64_t kHandle;
    uint32_t refCount;
    uint32_t clsidData1;
};

static int32_t Fx_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* f = static_cast<XapoFxObj*>(self);
    __atomic_add_fetch(&f->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Fx_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* f = static_cast<XapoFxObj*>(self);
    return __atomic_add_fetch(&f->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Fx_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* f = static_cast<XapoFxObj*>(self);
    uint32_t rem = __atomic_sub_fetch(&f->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        if (f->kHandle != 0ULL) {
            micant::abi::MicaDx939WslXapoX3dOpReq req{};
            req.magic  = micant::abi::MICA_M125_MAGIC;
            req.op     = micant::abi::MICA_M125_OP_XAPO_CLOSE;
            req.handle = f->kHandle;
            (void)NtDx939WslXapoX3dOpMica(&req, sizeof(req));
            f->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, f);
    }
    return rem;
}

static void* g_fxVtbl[3] = {
    reinterpret_cast<void*>(&Fx_QI),
    reinterpret_cast<void*>(&Fx_AddRef),
    reinterpret_cast<void*>(&Fx_Release),
};

} // namespace

__declspec(dllexport) int32_t CreateFX(const void* clsid, void** pEffect) noexcept {
    if (!clsid || !pEffect) return static_cast<int32_t>(0x80070057u);
    uint32_t d1 = *static_cast<const uint32_t*>(clsid);
    micant::abi::MicaDx939WslXapoX3dOpReq req{};
    req.magic = micant::abi::MICA_M125_MAGIC;
    req.op    = micant::abi::MICA_M125_OP_XAPO_OPEN;
    req.val64 = d1;
    uint64_t st = NtDx939WslXapoX3dOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* f = static_cast<XapoFxObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(XapoFxObj)));
    if (!f) {
        req.op = micant::abi::MICA_M125_OP_XAPO_CLOSE;
        (void)NtDx939WslXapoX3dOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    f->lpVtbl     = g_fxVtbl;
    f->kHandle    = req.handle;
    f->refCount   = 1u;
    f->clsidData1 = d1;
    *pEffect      = f;
    return 0;
}

__declspec(dllexport) int32_t CreateFXWithCustomAllocatorEXT(
    const void* clsid, void** pEffect, const void* /*pInitData*/, uint32_t /*initDataSize*/,
    void* /*pAlloc*/, void* /*pFree*/
) noexcept {
    return CreateFX(clsid, pEffect);
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
