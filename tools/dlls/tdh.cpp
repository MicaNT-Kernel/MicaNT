// ============================================================================
// MicaNT: Sovereign System32 Known DLL #104 — tdh.dll
// (ETW Trace Data Helper, tools/dlls/tdh.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtEseTdhDxvaWicOpMica).
// Exact Win64 ABI parity with <tdh.h> (PROVIDER_ENUMERATION_INFO=32B,
// TRACE_PROVIDER_INFO=24B, NumberOfProviders@0, TraceProviderInfoArray@8).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtEseTdhDxvaWicOpMica(
    micant::abi::MicaEseTdhDxvaWicOpReq* req,
    uint32_t reqLen
) noexcept;

struct TDH_GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

struct TRACE_PROVIDER_INFO_ABI {
    TDH_GUID ProviderGuid;
    uint32_t SchemaSource;
    uint32_t ProviderNameOffset;
};
static_assert(sizeof(TRACE_PROVIDER_INFO_ABI) == 24u, "TRACE_PROVIDER_INFO must be 24 bytes");

struct PROVIDER_ENUMERATION_INFO_ABI {
    uint32_t                NumberOfProviders;
    uint32_t                Reserved;
    TRACE_PROVIDER_INFO_ABI TraceProviderInfoArray[1];
};
static_assert(sizeof(PROVIDER_ENUMERATION_INFO_ABI) == 32u, "PROVIDER_ENUMERATION_INFO must be 32 bytes");

namespace {

size_t copyAsciiToWide(const char* src, uint16_t* dst) noexcept {
    size_t i = 0;
    while (src[i]) { dst[i] = static_cast<uint8_t>(src[i]); ++i; }
    dst[i] = 0u;
    return (i + 1u) * 2u;
}

} // namespace

__declspec(dllexport) uint32_t TdhEnumerateProviders(
    PROVIDER_ENUMERATION_INFO_ABI* pBuffer,
    uint32_t*                      pBufferSize
) noexcept {
    if (!pBufferSize) return 87u; // ERROR_INVALID_PARAMETER
    micant::abi::MicaEseTdhDxvaWicOpReq req{};
    req.op = micant::abi::MICA_M98_OP_TDH_ENUM;
    (void)NtEseTdhDxvaWicOpMica(&req, sizeof(req));

    static constexpr char kProv0[] = "MicaNT-Kernel-Executive";
    static constexpr char kProv1[] = "MicaNT-Storage-NTFS";
    const uint32_t hdrBytes = 8u + 2u * static_cast<uint32_t>(sizeof(TRACE_PROVIDER_INFO_ABI)); // 56 B
    const uint32_t s0Bytes  = static_cast<uint32_t>(sizeof(kProv0)) * 2u; // 48 B
    const uint32_t s1Bytes  = static_cast<uint32_t>(sizeof(kProv1)) * 2u; // 40 B
    const uint32_t need     = hdrBytes + s0Bytes + s1Bytes;

    if (!pBuffer || *pBufferSize < need) {
        *pBufferSize = need;
        return 122u; // ERROR_INSUFFICIENT_BUFFER
    }

    auto* raw = reinterpret_cast<uint8_t*>(pBuffer);
    for (uint32_t i = 0; i < need; ++i) raw[i] = 0u;

    pBuffer->NumberOfProviders = 2u;
    pBuffer->Reserved          = 0u;

    pBuffer->TraceProviderInfoArray[0].ProviderGuid = {
        0x4D494341u, 0x0098u, 0x4E54u, { 0x01u, 0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x01u }
    };
    pBuffer->TraceProviderInfoArray[0].SchemaSource       = 0u;
    pBuffer->TraceProviderInfoArray[0].ProviderNameOffset = hdrBytes;

    pBuffer->TraceProviderInfoArray[1].ProviderGuid = {
        0x4D494341u, 0x0098u, 0x4E54u, { 0x01u, 0x06u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x02u }
    };
    pBuffer->TraceProviderInfoArray[1].SchemaSource       = 0u;
    pBuffer->TraceProviderInfoArray[1].ProviderNameOffset = hdrBytes + s0Bytes;

    copyAsciiToWide(kProv0, reinterpret_cast<uint16_t*>(raw + hdrBytes));
    copyAsciiToWide(kProv1, reinterpret_cast<uint16_t*>(raw + hdrBytes + s0Bytes));

    *pBufferSize = need;
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t TdhGetEventInformation(
    void* /*pEvent*/, uint32_t /*ctxCnt*/, void* /*pCtx*/, void* /*pBuf*/, uint32_t* pBufSize
) noexcept {
    if (!pBufSize) return 87u;
    return 1168u; // ERROR_NOT_FOUND
}

__declspec(dllexport) uint32_t TdhGetEventMapInformation(
    void* /*pEvent*/, uint16_t* /*pMapName*/, void* /*pBuf*/, uint32_t* pBufSize
) noexcept {
    if (!pBufSize) return 87u;
    return 1168u;
}

__declspec(dllexport) uint32_t TdhGetPropertySize(
    void* /*pEvent*/, uint32_t /*ctxCnt*/, void* /*pCtx*/, uint32_t /*pdCnt*/, void* /*pPd*/, uint32_t* pPropSz
) noexcept {
    if (!pPropSz) return 87u;
    *pPropSz = 4u;
    return 0u;
}

__declspec(dllexport) uint32_t TdhGetProperty(
    void* /*pEvent*/, uint32_t /*ctxCnt*/, void* /*pCtx*/, uint32_t /*pdCnt*/, void* /*pPd*/, uint32_t bufSz, uint8_t* pBuf
) noexcept {
    if (!pBuf || bufSz < 4u) return 122u;
    pBuf[0] = 0x98u; pBuf[1] = 0x01u; pBuf[2] = 0x00u; pBuf[3] = 0x00u;
    return 0u;
}

__declspec(dllexport) uint32_t TdhQueryProviderFieldInformation(
    TDH_GUID* /*pGuid*/, uint64_t /*val*/, uint32_t /*ft*/, void* /*pBuf*/, uint32_t* pBufSize
) noexcept {
    if (!pBufSize) return 87u;
    return 1168u;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept { return 1; }

} // extern "C"
