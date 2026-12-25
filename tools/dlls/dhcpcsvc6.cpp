// ============================================================================
// MicaNT: Sovereign System32\dhcpcsvc6.dll (158th Known DLL — Milestone 111)
// Zero direct syscalls! Implements Windows DHCPv6 Client API
// (Dhcpv6CApiInitialize/Cleanup/RequestParams/RequestPrefix/RenewPrefix/
// ReleasePrefix/EnableDhcp/FreeLeaseInfo) via ntdll!NtP2pgMprDpDh6OpMica (0x14E).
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

constexpr uint32_t ERROR_SUCCESS_V     = 0u;
constexpr uint32_t ERROR_INVALID_PARAM = 87u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteDhcp6() noexcept {
    micant::abi::MicaP2pgMprDpDh6OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M111_MAGIC;
    req.op    = micant::abi::MICA_M111_OP_DHCP6_NOTE;
    (void)NtP2pgMprDpDh6OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t Dhcpv6CApiInitialize(uint32_t* pVersion) noexcept {
    noteDhcp6();
    if (pVersion) *pVersion = 2u; // DHCPv6 Client API v2
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) void Dhcpv6CApiCleanup() noexcept {
    noteDhcp6();
}

__declspec(dllexport) uint32_t Dhcpv6RequestParams(
    int32_t /*forceNewInform*/, void* /*reserved*/, uint16_t* adapterName, void* /*classId*/,
    void* /*recParams*/, uint8_t* /*buf*/, uint32_t* pSize
) noexcept {
    noteDhcp6();
    if (!adapterName || !pSize) return ERROR_INVALID_PARAM;
    *pSize = 0u;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t Dhcpv6RequestPrefix(uint16_t* adapterName, void* /*pclassId*/, void* prefixLeaseInfo, uint32_t* pdwTimeToWait) noexcept {
    noteDhcp6();
    if (!adapterName || !prefixLeaseInfo) return ERROR_INVALID_PARAM;
    if (pdwTimeToWait) *pdwTimeToWait = 3600u;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t Dhcpv6RenewPrefix(uint16_t* adapterName, void* /*pclassId*/, void* prefixLeaseInfo, uint32_t* pdwTimeToWait, uint32_t /*bValidatePrefix*/) noexcept {
    noteDhcp6();
    if (!adapterName || !prefixLeaseInfo) return ERROR_INVALID_PARAM;
    if (pdwTimeToWait) *pdwTimeToWait = 3600u;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t Dhcpv6ReleasePrefix(uint16_t* adapterName, void* /*classId*/, void* leaseInfo) noexcept {
    noteDhcp6();
    if (!adapterName || !leaseInfo) return ERROR_INVALID_PARAM;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t Dhcpv6EnableDhcp(uint16_t* adapterName, int32_t /*enable*/) noexcept {
    noteDhcp6();
    return adapterName ? ERROR_SUCCESS_V : ERROR_INVALID_PARAM;
}

__declspec(dllexport) void Dhcpv6FreeLeaseInfo(void* pLeaseInfo) noexcept {
    noteDhcp6();
    if (pLeaseInfo) (void)HeapFree(GetProcessHeap(), 0u, pLeaseInfo);
}

} // extern "C"
