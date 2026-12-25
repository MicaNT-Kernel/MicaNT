/**
 * @file dhcpcsvc.cpp
 * @brief Sovereign Windows DHCP Client Service DLL
 *        (C:\Windows\System32\dhcpcsvc.dll, 64th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll only.
 *
 * Exports (6):
 *   DhcpCApiInitialize, DhcpCApiCleanup, DhcpRequestParams,
 *   DhcpRegisterParamChange, DhcpDeRegisterParamChange, DhcpUndoRequestParams
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_wlan_bth88.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtNetWlanBthOpMica(micant::abi::MicaNetWlanBthOpReq* req, uint32_t reqLen) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

struct MicaDhcpParams {
    uint32_t flags;
    uint32_t optionId;
    int32_t  isVendor;
    uint32_t pad0;
    uint8_t* data;
    uint32_t nBytesData;
    uint32_t pad1;
};
static_assert(sizeof(MicaDhcpParams) == 32, "DHCPCAPI_PARAMS must be 32 bytes");

struct MicaDhcpParamsArray {
    uint32_t        nParams;
    uint32_t        pad0;
    MicaDhcpParams* params;
};
static_assert(sizeof(MicaDhcpParamsArray) == 16, "DHCPCAPI_PARAMS_ARRAY must be 16 bytes");

namespace {

static void WideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            uint16_t c = static_cast<uint16_t>(src[i]);
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

} // namespace

__declspec(dllexport) uint32_t DhcpCApiInitialize(uint32_t* Version) noexcept {
    if (Version) *Version = 2u; // DHCPCAPI_VERSION_2
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op = micant::abi::MICA_M88_OP_DHCP_INIT;
    (void)NtNetWlanBthOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) void DhcpCApiCleanup() noexcept {
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op = micant::abi::MICA_M88_OP_DHCP_CLEANUP;
    (void)NtNetWlanBthOpMica(&req, sizeof(req));
}

__declspec(dllexport) uint32_t DhcpRequestParams(
    uint32_t /*Flags*/,
    void* /*Reserved*/,
    wchar_t* AdapterName,
    void* /*ClassId*/,
    MicaDhcpParamsArray /*SendParams*/,
    MicaDhcpParamsArray RecdParams,
    uint8_t* Buffer,
    uint32_t* pSize,
    wchar_t* /*RequestIdStr*/
) noexcept {
    if (!AdapterName || !pSize) return 87u; // ERROR_INVALID_PARAMETER
    uint32_t cap = *pSize;
    uint32_t needed = 0u;
    uint32_t cursor = 0u;
    bool overflow = false;

    for (uint32_t i = 0u; i < RecdParams.nParams && RecdParams.params; ++i) {
        auto& p = RecdParams.params[i];
        p.data       = nullptr;
        p.nBytesData = 0u;

        uint8_t tmp[64]{};
        micant::abi::MicaNetWlanBthOpReq req{};
        req.op          = micant::abi::MICA_M88_OP_DHCP_REQUEST_PARAM;
        req.param1      = p.optionId;
        req.outBufVa    = reinterpret_cast<uint64_t>(tmp);
        req.outBufBytes = sizeof(tmp);
        WideToAscii(AdapterName, req.textA, sizeof(req.textA));

        if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) continue;
        uint32_t len = req.outLen;
        if (len > sizeof(tmp)) len = sizeof(tmp);
        needed += len;
        if (!Buffer || cursor + len > cap) {
            overflow = true;
            continue;
        }
        for (uint32_t k = 0u; k < len; ++k) Buffer[cursor + k] = tmp[k];
        p.data       = Buffer + cursor;
        p.nBytesData = len;
        cursor += len;
    }

    if (overflow) {
        *pSize = needed;
        return 234u; // ERROR_MORE_DATA
    }
    *pSize = cursor;
    return 0u;
}

__declspec(dllexport) uint32_t DhcpRegisterParamChange(
    uint32_t Flags,
    void* /*Reserved*/,
    wchar_t* AdapterName,
    void* /*ClassId*/,
    MicaDhcpParamsArray /*Params*/,
    void* Handle
) noexcept {
    if (!Handle) return 87u;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op    = micant::abi::MICA_M88_OP_DHCP_REG_CHANGE;
    req.flags = Flags;
    WideToAscii(AdapterName, req.textA, sizeof(req.textA));
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return req.status ? req.status : 8u;
    }
    *reinterpret_cast<void**>(Handle) = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t DhcpDeRegisterParamChange(
    uint32_t /*Flags*/,
    void* /*Reserved*/,
    void* Event
) noexcept {
    if (!Event) return 87u;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_DHCP_DEREG_CHANGE;
    req.handle = reinterpret_cast<uint64_t>(Event);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t DhcpUndoRequestParams(
    uint32_t Flags,
    void* /*Reserved*/,
    wchar_t* AdapterName,
    wchar_t* /*RequestIdStr*/
) noexcept {
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op    = micant::abi::MICA_M88_OP_DHCP_UNDO_PARAMS;
    req.flags = Flags;
    WideToAscii(AdapterName, req.textA, sizeof(req.textA));
    (void)NtNetWlanBthOpMica(&req, sizeof(req));
    return 0u;
}

} // extern "C"
