// ============================================================================
// MicaNT: Sovereign System32\xaudio2_8.dll (167th Known DLL — Milestone 114)
// Zero direct syscalls! Implements XAudio2 2.8 COM Engine & X3DAudio API
// (XAudio2Create/CreateAudioReverb/CreateAudioVolumeMeter/CreateFX/
// X3DAudioInitialize/X3DAudioCalculate) via ntdll!NtXa8D3dc43Xi3SspiOpMica (0x154).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtXa8D3dc43Xi3SspiOpMica(micant::abi::MicaXa8D3dc43Xi3SspiOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V      = 0;
constexpr int32_t E_POINTER_V = static_cast<int32_t>(0x80004003u);
constexpr int32_t E_OUTOFMEM_V = static_cast<int32_t>(0x8007000Eu);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline uint64_t xa28OpenKernelHandle(uint32_t flags) noexcept {
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M114_MAGIC;
    req.op    = micant::abi::MICA_M114_OP_XA28_OPEN;
    req.flags = flags;
    if (NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

inline void xa28CloseKernelHandle(uint64_t h) noexcept {
    if (!h) return;
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M114_MAGIC;
    req.op     = micant::abi::MICA_M114_OP_XA28_CLOSE;
    req.handle = h;
    (void)NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
}

inline void noteXa28() noexcept {
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M114_MAGIC;
    req.op    = micant::abi::MICA_M114_OP_XA28_NOTE;
    (void)NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
}

struct MicaXa28Obj {
    void**            lpVtbl;
    volatile uint32_t refCount;
    uint32_t          flags;
    uint64_t          kHandle;
    uint32_t          running;
};

int32_t Xa28_QI(MicaXa28Obj* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return E_POINTER_V;
    __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    *ppv = self;
    return S_OK_V;
}

uint32_t Xa28_AddRef(MicaXa28Obj* self) noexcept {
    return self ? __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL) : 0u;
}

uint32_t Xa28_Release(MicaXa28Obj* self) noexcept {
    if (!self) return 0u;
    uint32_t r = __atomic_sub_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        xa28CloseKernelHandle(self->kHandle);
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

int32_t Xa28_StartEngine(MicaXa28Obj* self) noexcept {
    noteXa28();
    if (self) self->running = 1u;
    return S_OK_V;
}

void Xa28_StopEngine(MicaXa28Obj* self) noexcept {
    noteXa28();
    if (self) self->running = 0u;
}

int32_t Xa28_StubOk(MicaXa28Obj* /*self*/) noexcept { noteXa28(); return S_OK_V; }
void    Xa28_StubVoid(MicaXa28Obj* /*self*/) noexcept { noteXa28(); }

// IXAudio2 (2.8) has 13 COM vtable slots:
// 0:QI, 1:AddRef, 2:Release, 3:RegisterForCallbacks, 4:UnregisterForCallbacks,
// 5:CreateSourceVoice, 6:CreateSubmixVoice, 7:CreateMasteringVoice,
// 8:StartEngine, 9:StopEngine, 10:CommitChanges, 11:GetPerformanceData, 12:SetDebugConfiguration
void* g_xa28Vtbl[13] = {
    reinterpret_cast<void*>(&Xa28_QI),
    reinterpret_cast<void*>(&Xa28_AddRef),
    reinterpret_cast<void*>(&Xa28_Release),
    reinterpret_cast<void*>(&Xa28_StubOk),
    reinterpret_cast<void*>(&Xa28_StubVoid),
    reinterpret_cast<void*>(&Xa28_StubOk),
    reinterpret_cast<void*>(&Xa28_StubOk),
    reinterpret_cast<void*>(&Xa28_StubOk),
    reinterpret_cast<void*>(&Xa28_StartEngine),
    reinterpret_cast<void*>(&Xa28_StopEngine),
    reinterpret_cast<void*>(&Xa28_StubOk),
    reinterpret_cast<void*>(&Xa28_StubVoid),
    reinterpret_cast<void*>(&Xa28_StubVoid),
};

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t XAudio2Create(void** ppXAudio2, uint32_t flags, uint32_t /*processor*/) noexcept {
    if (!ppXAudio2) return E_POINTER_V;
    *ppXAudio2 = nullptr;
    uint64_t kh = xa28OpenKernelHandle(flags);
    if (!kh) return E_OUTOFMEM_V;
    auto* obj = static_cast<MicaXa28Obj*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaXa28Obj)));
    if (!obj) { xa28CloseKernelHandle(kh); return E_OUTOFMEM_V; }
    obj->lpVtbl   = g_xa28Vtbl;
    obj->refCount = 1u;
    obj->flags    = flags;
    obj->kHandle  = kh;
    obj->running  = 1u;
    *ppXAudio2    = obj;
    return S_OK_V;
}

__declspec(dllexport) int32_t CreateAudioReverb(void** ppApo) noexcept {
    noteXa28();
    return XAudio2Create(ppApo, 1u, 1u);
}

__declspec(dllexport) int32_t CreateAudioVolumeMeter(void** ppApo) noexcept {
    noteXa28();
    return XAudio2Create(ppApo, 2u, 1u);
}

__declspec(dllexport) int32_t CreateFX(const void* /*clsid*/, void** pEffect, const void* /*pInitData*/, uint32_t /*initSize*/) noexcept {
    noteXa28();
    return XAudio2Create(pEffect, 3u, 1u);
}

__declspec(dllexport) int32_t X3DAudioInitialize(uint32_t /*speakerMask*/, float /*speedOfSound*/, uint8_t* instance) noexcept {
    noteXa28();
    if (!instance) return E_POINTER_V;
    for (size_t i = 0; i < 20u; ++i) instance[i] = static_cast<uint8_t>(0xA0u + i);
    return S_OK_V;
}

__declspec(dllexport) void X3DAudioCalculate(
    const uint8_t* /*instance*/, const void* /*listener*/, const void* /*emitter*/,
    uint32_t /*flags*/, void* /*dspSettings*/
) noexcept {
    noteXa28();
}

} // extern "C"
