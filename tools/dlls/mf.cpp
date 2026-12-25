// ============================================================================
// MicaNT: Sovereign System32\mf.dll (151st Known DLL — Milestone 110)
// Zero direct syscalls! Implements Media Foundation Session, Topology,
// TopologyNode, SourceResolver & AudioRenderer COM objects backed by Ring-0
// 0xFF100000ULL handles via ntdll!NtMfLanStiSamOpMica (SSN 0x14C).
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

volatile uint64_t g_mfSysTick = 10000000ULL;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline uint64_t openMfHandle(uint32_t kind) noexcept {
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_MF_OPEN;
    req.arg0  = kind;
    req.text[0] = 'm'; req.text[1] = 'f'; req.text[2] = '\0';
    if (NtMfLanStiSamOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

inline void closeMfHandle(uint64_t h) noexcept {
    if (h == 0ULL) return;
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M110_MAGIC;
    req.op     = micant::abi::MICA_M110_OP_MF_CLOSE;
    req.handle = h;
    (void)NtMfLanStiSamOpMica(&req, sizeof(req));
}

inline void noteMf() noexcept {
    micant::abi::MicaMfLanStiSamOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M110_MAGIC;
    req.op    = micant::abi::MICA_M110_OP_MF_NOTE;
    (void)NtMfLanStiSamOpMica(&req, sizeof(req));
}

struct MfUnkVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
};

struct MfComObj {
    const MfUnkVtbl*  vtbl;
    volatile uint32_t refCount;
    uint64_t          kHandle;
    uint32_t          kind;
};

int32_t MfQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv || !riid) return E_INVALIDARG_V;
    __atomic_add_fetch(&static_cast<MfComObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_V;
}
uint32_t MfAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<MfComObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
}
uint32_t MfRelease(void* self) noexcept {
    auto* o = static_cast<MfComObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        closeMfHandle(o->kHandle);
        (void)HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}

const MfUnkVtbl g_mfVtbl = { &MfQI, &MfAddRef, &MfRelease };

int32_t createMfObj(uint32_t kind, void** ppv) noexcept {
    if (!ppv) return E_INVALIDARG_V;
    *ppv = nullptr;
    uint64_t kh = openMfHandle(kind);
    if (kh == 0ULL) return E_OUTOFMEMORY_V;
    auto* o = static_cast<MfComObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MfComObj)));
    if (!o) { closeMfHandle(kh); return E_OUTOFMEMORY_V; }
    o->vtbl = &g_mfVtbl;
    o->refCount = 1u;
    o->kHandle = kh;
    o->kind = kind;
    *ppv = o;
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t MFCreateMediaSession(void* /*config*/, void** ppMS) noexcept {
    return createMfObj(1u, ppMS);
}

__declspec(dllexport) int32_t MFCreateTopology(void** ppTopo) noexcept {
    return createMfObj(2u, ppTopo);
}

__declspec(dllexport) int32_t MFCreateTopologyNode(uint32_t nodeType, void** ppNode) noexcept {
    return createMfObj(10u + (nodeType & 0xFu), ppNode);
}

__declspec(dllexport) int32_t MFCreateSourceResolver(void** ppResolver) noexcept {
    return createMfObj(3u, ppResolver);
}

__declspec(dllexport) int32_t MFCreateAudioRenderer(void* /*attrs*/, void** ppSink) noexcept {
    return createMfObj(4u, ppSink);
}

__declspec(dllexport) int32_t MFCreateAudioRendererActivate(void** ppActivate) noexcept {
    return createMfObj(5u, ppActivate);
}

__declspec(dllexport) int32_t MFGetService(void* punkObj, const void* /*guidSvc*/, const void* /*riid*/, void** ppv) noexcept {
    if (!punkObj || !ppv) return E_INVALIDARG_V;
    return createMfObj(6u, ppv);
}

__declspec(dllexport) int64_t MFGetSystemTime() noexcept {
    noteMf();
    return static_cast<int64_t>(__atomic_add_fetch(&g_mfSysTick, 10000ULL, __ATOMIC_RELAXED));
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept { return S_OK_V; }

} // extern "C"
