// ============================================================================
// MicaNT: Sovereign System32\webservices.dll (143rd Known DLL — Milestone 108)
// Zero direct syscalls! Routes Windows Web Services Heap/Error/Message/Channel
// handles (0xFF0A0000ULL) through ntdll.dll!NtWsCpsWskMfrwOpMica (SSN 0x148).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWsCpsWskMfrwOpMica(micant::abi::MicaWsCpsWskMfrwOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);

struct WsAllocRec {
    uint64_t ownerHeap;
    void*    ptr;
};
constexpr size_t MAX_WS_ALLOCS = 64u;
WsAllocRec g_wsAllocs[MAX_WS_ALLOCS]{};

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline int32_t openWsObj(uint32_t kind, uint32_t flags, void** outH) noexcept {
    if (!outH) return E_INVALIDARG_V;
    *outH = nullptr;
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_WS_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    req.text[0] = 'w'; req.text[1] = 's'; req.text[2] = '\0';
    if (NtWsCpsWskMfrwOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return E_OUTOFMEMORY_V;
    *outH = reinterpret_cast<void*>(req.handle);
    return S_OK_V;
}

inline void closeWsObj(void* h) noexcept {
    if (!h) return;
    uint64_t hv = reinterpret_cast<uint64_t>(h);
    for (size_t i = 0; i < MAX_WS_ALLOCS; ++i) {
        if (g_wsAllocs[i].ownerHeap == hv && g_wsAllocs[i].ptr) {
            (void)HeapFree(GetProcessHeap(), 0u, g_wsAllocs[i].ptr);
            g_wsAllocs[i].ownerHeap = 0ULL;
            g_wsAllocs[i].ptr = nullptr;
        }
    }
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M108_MAGIC;
    req.op     = micant::abi::MICA_M108_OP_WS_CLOSE;
    req.handle = hv;
    (void)NtWsCpsWskMfrwOpMica(&req, sizeof(req));
}

inline void noteWs() noexcept {
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_WS_NOTE;
    (void)NtWsCpsWskMfrwOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t WsCreateHeap(
    size_t maxSize, size_t /*trimSize*/, const void* /*props*/, uint32_t /*propCount*/, void** heap, void* /*err*/
) noexcept {
    if (maxSize == 0u) return E_INVALIDARG_V;
    return openWsObj(1u, static_cast<uint32_t>(maxSize > 0xFFFFFFFFu ? 0xFFFFFFFFu : maxSize), heap);
}

__declspec(dllexport) void WsFreeHeap(void* heap) noexcept {
    closeWsObj(heap);
}

__declspec(dllexport) int32_t WsResetHeap(void* heap, void* /*err*/) noexcept {
    noteWs();
    if (!heap) return E_INVALIDARG_V;
    uint64_t hv = reinterpret_cast<uint64_t>(heap);
    for (size_t i = 0; i < MAX_WS_ALLOCS; ++i) {
        if (g_wsAllocs[i].ownerHeap == hv && g_wsAllocs[i].ptr) {
            (void)HeapFree(GetProcessHeap(), 0u, g_wsAllocs[i].ptr);
            g_wsAllocs[i].ownerHeap = 0ULL;
            g_wsAllocs[i].ptr = nullptr;
        }
    }
    return S_OK_V;
}

__declspec(dllexport) int32_t WsAlloc(void* heap, size_t size, void** ptr, void* /*err*/) noexcept {
    noteWs();
    if (!heap || !ptr) return E_INVALIDARG_V;
    *ptr = nullptr;
    void* mem = HeapAlloc(GetProcessHeap(), 0x00000008u, size ? size : 1u);
    if (!mem) return E_OUTOFMEMORY_V;
    uint64_t hv = reinterpret_cast<uint64_t>(heap);
    for (size_t i = 0; i < MAX_WS_ALLOCS; ++i) {
        if (g_wsAllocs[i].ptr == nullptr) {
            g_wsAllocs[i].ownerHeap = hv;
            g_wsAllocs[i].ptr = mem;
            break;
        }
    }
    *ptr = mem;
    return S_OK_V;
}

__declspec(dllexport) int32_t WsCreateError(const void* /*props*/, uint32_t /*propCount*/, void** err) noexcept {
    return openWsObj(2u, 0u, err);
}

__declspec(dllexport) void WsFreeError(void* err) noexcept {
    closeWsObj(err);
}

__declspec(dllexport) int32_t WsCreateMessage(
    uint32_t envVer, uint32_t addrVer, const void* /*props*/, uint32_t /*propCount*/, void** msg, void* /*err*/
) noexcept {
    return openWsObj(3u, (envVer << 8) | (addrVer & 0xFFu), msg);
}

__declspec(dllexport) void WsFreeMessage(void* msg) noexcept {
    closeWsObj(msg);
}

__declspec(dllexport) int32_t WsCreateChannel(
    uint32_t chType, uint32_t chBind, const void* /*props*/, uint32_t /*propCount*/,
    const void* /*secDesc*/, void** ch, void* /*err*/
) noexcept {
    return openWsObj(4u, (chType << 8) | (chBind & 0xFFu), ch);
}

__declspec(dllexport) void WsFreeChannel(void* ch) noexcept {
    closeWsObj(ch);
}

} // extern "C"
