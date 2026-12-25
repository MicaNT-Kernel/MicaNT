// ============================================================================
// MicaNT: Sovereign System32\mprapi.dll (156th Known DLL — Milestone 111)
// Zero direct syscalls! Implements Windows Routing & Remote Access Admin/Config
// API (MprAdminServerConnect/Disconnect/IsServiceRunning/ServerGetInfo +
// MprConfigServerConnect/Disconnect) backed by Ring-0 0xFF14/0xFF15 handles
// via ntdll!NtP2pgMprDpDh6OpMica (SSN 0x14E).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtP2pgMprDpDh6OpMica(micant::abi::MicaP2pgMprDpDh6OpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr uint32_t NO_ERROR_V          = 0u;
constexpr uint32_t ERROR_INVALID_PARAM = 87u;
constexpr uint32_t ERROR_INVALID_HDL   = 6u;
constexpr uint32_t ERROR_OUTOFMEMORY_V = 14u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteMpr() noexcept {
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_MPR_NOTE;
    (void)NtP2pgMprDpDh6OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t MprAdminServerConnect(uint16_t* /*lpwsServerName*/, void** phMprServer) noexcept {
    if (!phMprServer) return ERROR_INVALID_PARAM;
    *phMprServer = nullptr;
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_MPRA_OPEN;
    req.arg0  = 1u;
    req.text[0] = 'm'; req.text[1] = 'a'; req.text[2] = '\0';
    if (NtP2pgMprDpDh6OpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return ERROR_OUTOFMEMORY_V;
    *phMprServer = reinterpret_cast<void*>(req.handle);
    return NO_ERROR_V;
}

__declspec(dllexport) void MprAdminServerDisconnect(void* hMprServer) noexcept {
    if (!hMprServer) return;
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M111_MAGIC;
    req.op     = micant::abi::MICA_M111_OP_MPRA_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hMprServer);
    (void)NtP2pgMprDpDh6OpMica(&req, sizeof(req));
}

__declspec(dllexport) int32_t MprAdminIsServiceRunning(uint16_t* /*lpwsServerName*/) noexcept {
    noteMpr();
    return 1; // TRUE (RRAS Router service online)
}

__declspec(dllexport) uint32_t MprAdminServerGetInfo(void* hMprServer, uint32_t dwLevel, uint8_t** lplpbBuffer) noexcept {
    noteMpr();
    if (!hMprServer) return ERROR_INVALID_HDL;
    if (!lplpbBuffer) return ERROR_INVALID_PARAM;
    auto* mem = static_cast<uint32_t*>(HeapAlloc(GetProcessHeap(), 0x00000008u, 32u));
    if (!mem) return ERROR_OUTOFMEMORY_V;
    // MPR_SERVER_0: fLanOnlyMode=0, dwUpTime=1024, dwTotalPorts=4, dwPortsInUse=1
    mem[0] = 0u;
    mem[1] = 1024u + dwLevel;
    mem[2] = 4u;
    mem[3] = 1u;
    *lplpbBuffer = reinterpret_cast<uint8_t*>(mem);
    return NO_ERROR_V;
}

__declspec(dllexport) uint32_t MprAdminBufferFree(void* pBuffer) noexcept {
    noteMpr();
    if (pBuffer) (void)HeapFree(GetProcessHeap(), 0u, pBuffer);
    return NO_ERROR_V;
}

__declspec(dllexport) uint32_t MprConfigServerConnect(uint16_t* /*lpwsServerName*/, void** phMprConfig) noexcept {
    if (!phMprConfig) return ERROR_INVALID_PARAM;
    *phMprConfig = nullptr;
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_MPRC_OPEN;
    req.arg0  = 2u;
    req.text[0] = 'm'; req.text[1] = 'c'; req.text[2] = '\0';
    if (NtP2pgMprDpDh6OpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return ERROR_OUTOFMEMORY_V;
    *phMprConfig = reinterpret_cast<void*>(req.handle);
    return NO_ERROR_V;
}

__declspec(dllexport) void MprConfigServerDisconnect(void* hMprConfig) noexcept {
    if (!hMprConfig) return;
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M111_MAGIC;
    req.op     = micant::abi::MICA_M111_OP_MPRC_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hMprConfig);
    (void)NtP2pgMprDpDh6OpMica(&req, sizeof(req));
}

__declspec(dllexport) uint32_t MprConfigBufferFree(void* pBuffer) noexcept {
    noteMpr();
    if (pBuffer) (void)HeapFree(GetProcessHeap(), 0u, pBuffer);
    return NO_ERROR_V;
}

} // extern "C"
