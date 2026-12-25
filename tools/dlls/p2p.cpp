// ============================================================================
// MicaNT: Sovereign System32\p2p.dll (149th Known DLL — Milestone 109)
// Zero direct syscalls! Routes Windows Peer-to-Peer Graphing/Grouping/PNRP
// handles (0xFF0F0000ULL) through ntdll!NtWdsEvrP2pSchOpMica (SSN 0x14A).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWdsEvrP2pSchOpMica(micant::abi::MicaWdsEvrP2pSchOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_HANDLE_V      = static_cast<int32_t>(0x80070006u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);

struct PeerVersionData {
    uint16_t wVersion;
    uint16_t wHighestVersion;
};
static_assert(sizeof(PeerVersionData) == 4u, "PEER_VERSION_DATA must be 4 bytes");

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteP2p() noexcept {
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_P2P_NOTE;
    (void)NtWdsEvrP2pSchOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t PeerGraphStartup(uint16_t wVersionRequested, PeerVersionData* pVersionData) noexcept {
    noteP2p();
    if (!pVersionData) return E_INVALIDARG_V;
    pVersionData->wVersion        = wVersionRequested ? wVersionRequested : 0x0001u;
    pVersionData->wHighestVersion = 0x0001u;
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGraphShutdown() noexcept {
    noteP2p();
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGraphCreate(
    void* /*props*/, const uint16_t* /*dbName*/, void* /*sec*/, void** phGraph
) noexcept {
    if (!phGraph) return E_INVALIDARG_V;
    *phGraph = nullptr;
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M109_MAGIC;
    req.op    = micant::abi::MICA_M109_OP_P2P_OPEN;
    req.arg0  = 1u;
    req.text[0] = 'g'; req.text[1] = 'r'; req.text[2] = 'p'; req.text[3] = '\0';
    if (NtWdsEvrP2pSchOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return E_OUTOFMEMORY_V;
    *phGraph = reinterpret_cast<void*>(req.handle);
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGraphClose(void* hGraph) noexcept {
    if (!hGraph) return E_HANDLE_V;
    micant::abi::MicaWdsEvrP2pSchOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M109_MAGIC;
    req.op     = micant::abi::MICA_M109_OP_P2P_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hGraph);
    return (NtWdsEvrP2pSchOpMica(&req, sizeof(req)) == 0ULL) ? S_OK_V : E_HANDLE_V;
}

__declspec(dllexport) int32_t PeerGraphGetStatus(void* hGraph, uint32_t* pdwStatus) noexcept {
    noteP2p();
    if (!hGraph || !pdwStatus) return E_INVALIDARG_V;
    *pdwStatus = 0x00000003u; // PEER_GRAPH_STATUS_LISTENING | HAS_CONNECTIONS
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerGroupStartup(uint16_t wVersionRequested, PeerVersionData* pVersionData) noexcept {
    return PeerGraphStartup(wVersionRequested, pVersionData);
}

__declspec(dllexport) int32_t PeerGroupShutdown() noexcept {
    return PeerGraphShutdown();
}

__declspec(dllexport) int32_t PeerGroupCreate(void* pProperties, void** phGroup) noexcept {
    return PeerGraphCreate(pProperties, nullptr, nullptr, phGroup);
}

__declspec(dllexport) int32_t PeerGroupClose(void* hGroup) noexcept {
    return PeerGraphClose(hGroup);
}

__declspec(dllexport) int32_t PeerGroupGetStatus(void* hGroup, uint32_t* pdwStatus) noexcept {
    return PeerGraphGetStatus(hGroup, pdwStatus);
}

__declspec(dllexport) int32_t PeerPnrpStartup(uint16_t /*wVersionRequested*/) noexcept {
    noteP2p();
    return S_OK_V;
}

__declspec(dllexport) int32_t PeerPnrpShutdown() noexcept {
    noteP2p();
    return S_OK_V;
}

__declspec(dllexport) void PeerFreeData(const void* /*pvData*/) noexcept {
    noteP2p();
}

} // extern "C"
