// ============================================================================
// MicaNT: Sovereign System32\sti.dll (153rd Known DLL — Milestone 110)
// Zero direct syscalls! Implements Still Image (STI) COM factory entry points
// (StiCreateInstanceW/A) routed through ntdll!NtMfLanStiSamOpMica (SSN 0x14C).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtMfLanStiSamOpMica(micant::abi::MicaMfLanStiSamOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);
constexpr int32_t E_NOTIMPL_V     = static_cast<int32_t>(0x80004001u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteSti() noexcept {
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_STI_NOTE;
    (void)NtMfLanStiSamOpMica(&req, sizeof(req));
}

struct StiVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*Initialize)(void*, void*, uint32_t) noexcept;
    int32_t  (*GetDeviceList)(void*, uint32_t, uint32_t, uint32_t*, void**) noexcept;
    int32_t  (*GetDeviceInfo)(void*, void*, void**) noexcept;
};

struct StiObj {
    const StiVtbl*    vtbl;
    volatile uint32_t refCount;
    uint32_t          version;
};

int32_t StiQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv || !riid) return E_INVALIDARG_V;
    __atomic_add_fetch(&static_cast<StiObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_V;
}
uint32_t StiAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<StiObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
}
uint32_t StiRelease(void* self) noexcept {
    auto* o = static_cast<StiObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) (void)HeapFree(GetProcessHeap(), 0u, o);
    return r;
}
int32_t StiInit(void*, void*, uint32_t) noexcept { noteSti(); return S_OK_V; }
int32_t StiGetDevList(void*, uint32_t, uint32_t, uint32_t* cnt, void** buf) noexcept {
    noteSti();
    if (cnt) *cnt = 0u;
    if (buf) *buf = nullptr;
    return S_OK_V;
}
int32_t StiGetDevInfo(void*, void*, void**) noexcept { return E_NOTIMPL_V; }

const StiVtbl g_stiVtbl = { &StiQI, &StiAddRef, &StiRelease, &StiInit, &StiGetDevList, &StiGetDevInfo };

int32_t createSti(uint32_t ver, void** ppSti) noexcept {
    noteSti();
    if (!ppSti || ver == 0u) return E_INVALIDARG_V;
    auto* o = static_cast<StiObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(StiObj)));
    if (!o) { *ppSti = nullptr; return E_OUTOFMEMORY_V; }
    o->vtbl = &g_stiVtbl;
    o->refCount = 1u;
    o->version = ver;
    *ppSti = o;
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t StiCreateInstanceW(void* /*hinst*/, uint32_t dwVer, void** ppSti, void* /*outer*/) noexcept {
    return createSti(dwVer, ppSti);
}

__declspec(dllexport) int32_t StiCreateInstanceA(void* /*hinst*/, uint32_t dwVer, void** ppSti, void* /*outer*/) noexcept {
    return createSti(dwVer, ppSti);
}

__declspec(dllexport) int32_t StiCreateInstance(void* /*hinst*/, uint32_t dwVer, void** ppSti, void* /*outer*/) noexcept {
    return createSti(dwVer, ppSti);
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept { return S_OK_V; }

} // extern "C"
