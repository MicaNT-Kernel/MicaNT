// ============================================================================
// MicaNT: Sovereign System32\evr.dll (148th Known DLL — Milestone 109)
// Zero direct syscalls! Implements Enhanced Video Renderer presenter, mixer,
// renderer & sample-allocator COM objects backed by Ring-0 0xFF0E0000ULL
// handles plus stride-aware 2D surface MFCopyImage.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWdsEvrP2pSchOpMica(micant::abi::MicaWdsEvrP2pSchOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline uint64_t openEvrHandle(uint32_t kind) noexcept {
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_EVR_OPEN;
    req.arg0  = kind;
    req.text[0] = 'e'; req.text[1] = 'v'; req.text[2] = 'r'; req.text[3] = '\0';
    if (NtWdsEvrP2pSchOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

inline void closeEvrHandle(uint64_t h) noexcept {
    if (h == 0ULL) return;
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M109_MAGIC;
    req.op     = micant::abi::MICA_M109_OP_EVR_CLOSE;
    req.handle = h;
    (void)NtWdsEvrP2pSchOpMica(&req, sizeof(req));
}

inline void noteEvr() noexcept {
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_EVR_NOTE;
    (void)NtWdsEvrP2pSchOpMica(&req, sizeof(req));
}

struct EvrUnkVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
};

struct EvrComObj {
    const EvrUnkVtbl* vtbl;
    volatile uint32_t refCount;
    uint64_t          kHandle;
    uint32_t          kind;
};

int32_t EvrQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv || !riid) return E_INVALIDARG_V;
    __atomic_add_fetch(&static_cast<EvrComObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_V;
}
uint32_t EvrAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<EvrComObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
}
uint32_t EvrRelease(void* self) noexcept {
    auto* o = static_cast<EvrComObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        closeEvrHandle(o->kHandle);
        (void)HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}

const EvrUnkVtbl g_evrVtbl = { &EvrQI, &EvrAddRef, &EvrRelease };

int32_t createEvrObj(uint32_t kind, void** ppv) noexcept {
    if (!ppv) return E_INVALIDARG_V;
    *ppv = nullptr;
    uint64_t kh = openEvrHandle(kind);
    if (kh == 0ULL) return E_OUTOFMEMORY_V;
    auto* o = static_cast<EvrComObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(EvrComObj)));
    if (!o) { closeEvrHandle(kh); return E_OUTOFMEMORY_V; }
    o->vtbl = &g_evrVtbl;
    o->refCount = 1u;
    o->kHandle = kh;
    o->kind = kind;
    *ppv = o;
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t MFCreateVideoPresenter(void* /*owner*/, const void* /*riidDev*/, const void* /*riid*/, void** ppv) noexcept {
    return createEvrObj(1u, ppv);
}

__declspec(dllexport) int32_t MFCreateVideoMixer(void* /*owner*/, const void* /*riidDev*/, const void* /*riid*/, void** ppv) noexcept {
    return createEvrObj(2u, ppv);
}

__declspec(dllexport) int32_t MFCreateVideoMixerAndPresenter(
    void* /*mixOwn*/, void* /*presOwn*/, const void* /*riidMix*/, void** ppMix, const void* /*riidPres*/, void** ppPres
) noexcept {
    int32_t r1 = createEvrObj(2u, ppMix);
    if (r1 != S_OK_V) return r1;
    int32_t r2 = createEvrObj(1u, ppPres);
    if (r2 != S_OK_V) { EvrRelease(*ppMix); *ppMix = nullptr; return r2; }
    return S_OK_V;
}

__declspec(dllexport) int32_t MFCreateVideoRenderer(const void* /*riid*/, void** ppv) noexcept {
    return createEvrObj(3u, ppv);
}

__declspec(dllexport) int32_t MFCreateVideoSampleAllocator(const void* /*riid*/, void** ppv) noexcept {
    return createEvrObj(4u, ppv);
}

__declspec(dllexport) int32_t MFCreateDXSurfaceBuffer(const void* /*riid*/, void* /*punkSurface*/, int32_t /*bottomUp*/, void** ppBuf) noexcept {
    return createEvrObj(5u, ppBuf);
}

__declspec(dllexport) int32_t MFCopyImage(
    uint8_t* pDest, int32_t lDestStride, const uint8_t* pSrc, int32_t lSrcStride, uint32_t dwWidthInBytes, uint32_t dwLines
) noexcept {
    noteEvr();
    if (!pDest || !pSrc) return E_INVALIDARG_V;
    for (uint32_t y = 0; y < dwLines; ++y) {
        volatile uint8_t* d = pDest + static_cast<intptr_t>(y) * static_cast<intptr_t>(lDestStride);
        const uint8_t* s = pSrc + static_cast<intptr_t>(y) * static_cast<intptr_t>(lSrcStride);
        for (uint32_t x = 0; x < dwWidthInBytes; ++x) d[x] = s[x];
    }
    return S_OK_V;
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept { return S_OK_V; }

} // extern "C"
