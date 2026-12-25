// ============================================================================
// MicaNT: Sovereign System32\avifil32.dll (161st Known DLL — Milestone 112)
// Zero direct syscalls! Implements Video for Windows AVIFile API
// (AVIFileInit/AVIFileExit/AVIFileOpenW/A/AVIFileAddRef/AVIFileRelease/
// AVIFileInfoW/A) routed through ntdll!NtKsDbgAviRnsOpMica (SSN 0x150).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtKsDbgAviRnsOpMica(micant::abi::MicaKsDbgAviRnsOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);

volatile uint32_t g_aviInitRef = 0u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteAvi() noexcept {
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M112_MAGIC;
    req.op    = micant::abi::MICA_M112_OP_AVI_NOTE;
    (void)NtKsDbgAviRnsOpMica(&req, sizeof(req));
}

struct AviFileObj {
    void*             vtbl;
    volatile uint32_t refCount;
    uint32_t          mode;
};

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) void AVIFileInit() noexcept {
    noteAvi();
    __atomic_add_fetch(&g_aviInitRef, 1u, __ATOMIC_RELAXED);
}

__declspec(dllexport) void AVIFileExit() noexcept {
    noteAvi();
    uint32_t cur = __atomic_load_n(&g_aviInitRef, __ATOMIC_RELAXED);
    if (cur > 0u) __atomic_sub_fetch(&g_aviInitRef, 1u, __ATOMIC_RELAXED);
}

__declspec(dllexport) int32_t AVIFileOpenW(void** ppfile, const uint16_t* szFile, uint32_t uMode, void* /*lpHandler*/) noexcept {
    noteAvi();
    if (!ppfile || !szFile) return E_INVALIDARG_V;
    auto* o = static_cast<AviFileObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(AviFileObj)));
    if (!o) { *ppfile = nullptr; return E_OUTOFMEMORY_V; }
    o->vtbl = nullptr;
    o->refCount = 1u;
    o->mode = uMode;
    *ppfile = o;
    return S_OK_V;
}

__declspec(dllexport) int32_t AVIFileOpenA(void** ppfile, const char* szFile, uint32_t uMode, void* /*lpHandler*/) noexcept {
    noteAvi();
    if (!ppfile || !szFile) return E_INVALIDARG_V;
    auto* o = static_cast<AviFileObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(AviFileObj)));
    if (!o) { *ppfile = nullptr; return E_OUTOFMEMORY_V; }
    o->vtbl = nullptr;
    o->refCount = 1u;
    o->mode = uMode;
    *ppfile = o;
    return S_OK_V;
}

__declspec(dllexport) uint32_t AVIFileAddRef(void* pfile) noexcept {
    noteAvi();
    if (!pfile) return 0u;
    return __atomic_add_fetch(&static_cast<AviFileObj*>(pfile)->refCount, 1u, __ATOMIC_RELAXED);
}

__declspec(dllexport) uint32_t AVIFileRelease(void* pfile) noexcept {
    noteAvi();
    if (!pfile) return 0u;
    auto* o = static_cast<AviFileObj*>(pfile);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) (void)HeapFree(GetProcessHeap(), 0u, o);
    return r;
}

__declspec(dllexport) int32_t AVIFileInfoW(void* pfile, void* pfi, int32_t lSize) noexcept {
    noteAvi();
    if (!pfile || !pfi || lSize <= 0) return E_INVALIDARG_V;
    zeroMem(pfi, static_cast<size_t>(lSize));
    return S_OK_V;
}

__declspec(dllexport) int32_t AVIFileInfoA(void* pfile, void* pfi, int32_t lSize) noexcept {
    noteAvi();
    if (!pfile || !pfi || lSize <= 0) return E_INVALIDARG_V;
    zeroMem(pfi, static_cast<size_t>(lSize));
    return S_OK_V;
}

} // extern "C"
