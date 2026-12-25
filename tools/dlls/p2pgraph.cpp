// ============================================================================
// MicaNT: Sovereign System32\p2pgraph.dll (155th Known DLL — Milestone 111)
// Zero direct syscalls! Implements Windows Peer-to-Peer Graphing API
// (PeerGraphStartup/Shutdown/Create/Open/Close/GetStatus/FreeData) backed by
// Ring-0 0xFF130000ULL handles via ntdll!NtP2pgMprDpDh6OpMica (SSN 0x14E).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtP2pgMprDpDh6OpMica(micant::abi::MicaP2pgMprDpDh6OpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_HANDLE_V      = static_cast<int32_t>(0x80070006u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteP2pg() noexcept {
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_P2PG_NOTE;
    (void)NtP2pgMprDpDh6OpMica(&req, sizeof(req));
}

inline int32_t openGraph(uint32_t kind, void** phGraph) noexcept {
    if (!phGraph) return E_INVALIDARG_V;
    *phGraph = nullptr;
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_P2PG_OPEN;
    req.arg0  = kind;
    req.text[0] = 'p'; req.text[1] = 'g'; req.text[2] = '\0';
    if (NtP2pgMprDpDh6OpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return E_OUTOFMEMORY_V;
    *phGraph = reinterpret_cast<void*>(req.handle);
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t PeerGraphStartup(uint16_t wVersionRequested, void* pVersionData) noexcept {
    noteP2pg();
    if (!pVersionData) return E_INVALIDARG_V;
    auto* v = static_cast<uint16_t*>(pVersionData);
    v[0] = (wVersionRequested != 0u) ? wVersionRequested : 0x0001u;
    v[1] = 0x0001u;
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGraphShutdown() noexcept {
    noteP2pg();
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGraphCreate(
    void* /*pGraphProperties*/, const uint16_t* /*pwzDatabaseName*/, void* /*pSecurityInterface*/, void** phGraph
) noexcept {
    return openGraph(1u, phGraph);
}

__declspec(dllexport) int32_t PeerGraphOpen(
    const uint16_t* /*pwzGraphId*/, const uint16_t* /*pwzPeerId*/, const uint16_t* /*pwzDatabaseName*/,
    void* /*pSecurityInterface*/, uint32_t /*cRecordTypeSyncPrecedence*/, const void* /*pRecordTypeSyncPrecedence*/,
    void** phGraph
) noexcept {
    return openGraph(2u, phGraph);
}

__declspec(dllexport) int32_t PeerGraphClose(void* hGraph) noexcept {
    if (!hGraph) return E_HANDLE_V;
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M111_MAGIC;
    req.op     = micant::abi::MICA_M111_OP_P2PG_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hGraph);
    return (NtP2pgMprDpDh6OpMica(&req, sizeof(req)) == 0ULL) ? S_OK_V : E_HANDLE_V;
}

__declspec(dllexport) int32_t PeerGraphGetStatus(void* hGraph, uint32_t* pdwStatus) noexcept {
    noteP2pg();
    if (!hGraph || !pdwStatus) return E_INVALIDARG_V;
    *pdwStatus = 0x00000003u; // PEER_GRAPH_STATUS_LISTENING | PEER_GRAPH_STATUS_HAS_CONNECTIONS
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGraphListen(void* hGraph, uint32_t /*dwScope*/, uint32_t /*dwScopeId*/, uint16_t /*wPort*/) noexcept {
    noteP2pg();
    return hGraph ? S_OK_V : E_HANDLE_V;
}

__declspec(dllexport) void PeerGraphFreeData(void* pvData) noexcept {
    noteP2pg();
    if (pvData) (void)HeapFree(GetProcessHeap(), 0u, pvData);
}

} // extern "C"
