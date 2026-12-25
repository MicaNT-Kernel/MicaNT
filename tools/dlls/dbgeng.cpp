// ============================================================================
// MicaNT: Sovereign System32\dbgeng.dll (#160 LANDMARK Known DLL — Milestone 112!)
// Zero direct syscalls! Implements Windows Debugger Engine COM factory
// (DebugCreate/DebugCreateEx/DebugConnect/DebugConnectWide) backed by
// Ring-0 0xFF170000ULL handles via ntdll!NtKsDbgAviRnsOpMica (SSN 0x150).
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

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline uint64_t openDbgHandle(uint32_t kind) noexcept {
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M112_MAGIC;
    req.op    = micant::abi::MICA_M112_OP_DBG_OPEN;
    req.arg0  = kind;
    req.text[0] = 'd'; req.text[1] = 'b'; req.text[2] = 'g'; req.text[3] = '\0';
    if (NtKsDbgAviRnsOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

inline void closeDbgHandle(uint64_t h) noexcept {
    if (h == 0ULL) return;
    micant::abi::MicaKsDbgAviRnsOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M112_MAGIC;
    req.op     = micant::abi::MICA_M112_OP_DBG_CLOSE;
    req.handle = h;
    (void)NtKsDbgAviRnsOpMica(&req, sizeof(req));
}

struct DbgClientVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
};

struct DbgClientObj {
    const DbgClientVtbl* vtbl;
    volatile uint32_t    refCount;
    uint64_t             kHandle;
    uint32_t             kind;
};

int32_t DbgQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv || !riid) return E_INVALIDARG_V;
    __atomic_add_fetch(&static_cast<DbgClientObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_V;
}
uint32_t DbgAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<DbgClientObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
}
uint32_t DbgRelease(void* self) noexcept {
    auto* o = static_cast<DbgClientObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        closeDbgHandle(o->kHandle);
        (void)HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}

const DbgClientVtbl g_dbgVtbl = { &DbgQI, &DbgAddRef, &DbgRelease };

int32_t createDbgClient(uint32_t kind, void** ppClient) noexcept {
    if (!ppClient) return E_INVALIDARG_V;
    *ppClient = nullptr;
    uint64_t kh = openDbgHandle(kind);
    if (kh == 0ULL) return E_OUTOFMEMORY_V;
    auto* o = static_cast<DbgClientObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(DbgClientObj)));
    if (!o) { closeDbgHandle(kh); return E_OUTOFMEMORY_V; }
    o->vtbl = &g_dbgVtbl;
    o->refCount = 1u;
    o->kHandle = kh;
    o->kind = kind;
    *ppClient = o;
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t DebugCreate(const void* /*riid*/, void** ppClient) noexcept {
    return createDbgClient(1u, ppClient);
}

__declspec(dllexport) int32_t DebugCreateEx(const void* /*riid*/, uint32_t /*dbgengOpts*/, void** ppClient) noexcept {
    return createDbgClient(2u, ppClient);
}

__declspec(dllexport) int32_t DebugConnect(const char* /*remoteOpts*/, const void* /*riid*/, void** ppClient) noexcept {
    return createDbgClient(3u, ppClient);
}

__declspec(dllexport) int32_t DebugConnectWide(const uint16_t* /*remoteOpts*/, const void* /*riid*/, void** ppClient) noexcept {
    return createDbgClient(4u, ppClient);
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept { return S_OK_V; }

} // extern "C"
