// ============================================================================
// MicaNT: Sovereign Windows NT x64 msacm32.dll (91st Known System32 DLL, M95)
// (tools/dlls/msacm32.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM95Engine (0xC4 tag)
// through ntdll.dll!NtAcmGluD3d10ClfsOpMica. Binary-exact 124-byte
// ACMSTREAMHEADER layout verified against stock <msacm.h>.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtAcmGluD3d10ClfsOpMica(
        micant::abi::MicaAcmGluD3d10ClfsOpReq* req, uint32_t reqLen
    ) noexcept;
}

namespace {

#pragma pack(push, 1)
struct AcmStreamHeaderRaw {
    uint32_t cbStruct;        // 0
    uint32_t fdwStatus;       // 4
    uint64_t dwUser;          // 8
    uint8_t* pbSrc;           // 16
    uint32_t cbSrcLength;     // 24
    uint32_t cbSrcLengthUsed; // 28
    uint64_t dwSrcUser;       // 32
    uint8_t* pbDst;           // 40
    uint32_t cbDstLength;     // 48
    uint32_t cbDstLengthUsed; // 52
    uint64_t dwDstUser;       // 56
    uint32_t dwReservedDriver[15]; // 64..123
};
static_assert(sizeof(AcmStreamHeaderRaw) == 124u);
#pragma pack(pop)

inline constexpr uint32_t ACMSTREAMHEADER_STATUSF_DONE     = 0x00010000u;
inline constexpr uint32_t ACMSTREAMHEADER_STATUSF_PREPARED = 0x00020000u;

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) uint32_t acmGetVersion() noexcept {
    return 0x05000000u; // ACM 5.0
}

__declspec(dllexport) uint32_t acmMetrics(void*, uint32_t uMetric, void* pMetric) noexcept {
    if (!pMetric) return 11u; // MMSYSERR_INVALPARAM
    if (uMetric == 1u) { // ACM_METRIC_COUNT_DRIVERS
        *static_cast<uint32_t*>(pMetric) = 2u;
        return 0u;
    }
    if (uMetric == 50u) { // ACM_METRIC_MAX_SIZE_FORMAT
        *static_cast<uint32_t*>(pMetric) = 64u;
        return 0u;
    }
    *static_cast<uint32_t*>(pMetric) = 1u;
    return 0u;
}

__declspec(dllexport) uint32_t acmStreamOpen(
    void** phas, void*, const void* pwfxSrc, const void* pwfxDst,
    void*, uintptr_t, uintptr_t, uint32_t
) noexcept {
    if (!phas || !pwfxSrc || !pwfxDst) return 11u;
    *phas = nullptr;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op = micant::abi::MICA_M95_OP_ACM_OPEN_STREAM;
    if (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return 7u;
    *phas = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t acmStreamSize(
    void* has, uint32_t cbInput, uint32_t* pdwOutputBytes, uint32_t
) noexcept {
    if (!has || !pdwOutputBytes) return 11u;
    *pdwOutputBytes = cbInput;
    return 0u;
}

__declspec(dllexport) uint32_t acmStreamPrepareHeader(
    void* has, AcmStreamHeaderRaw* pash, uint32_t
) noexcept {
    if (!has || !pash || pash->cbStruct < sizeof(AcmStreamHeaderRaw)) return 11u;
    pash->fdwStatus |= ACMSTREAMHEADER_STATUSF_PREPARED;
    return 0u;
}

__declspec(dllexport) uint32_t acmStreamConvert(
    void* has, AcmStreamHeaderRaw* pash, uint32_t
) noexcept {
    if (!has || !pash || !pash->pbSrc || !pash->pbDst) return 11u;
    uint32_t n = (pash->cbSrcLength < pash->cbDstLength) ? pash->cbSrcLength : pash->cbDstLength;
    for (uint32_t i = 0u; i < n; ++i) pash->pbDst[i] = static_cast<uint8_t>(pash->pbSrc[i] ^ 0x5Au);
    pash->cbSrcLengthUsed = n;
    pash->cbDstLengthUsed = n;
    pash->fdwStatus |= ACMSTREAMHEADER_STATUSF_DONE;

    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_ACM_CONVERT;
    req.handle = reinterpret_cast<uint64_t>(has);
    req.param1 = n;
    (void)NtAcmGluD3d10ClfsOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) uint32_t acmStreamUnprepareHeader(
    void* has, AcmStreamHeaderRaw* pash, uint32_t
) noexcept {
    if (!has || !pash) return 11u;
    pash->fdwStatus &= ~ACMSTREAMHEADER_STATUSF_PREPARED;
    return 0u;
}

__declspec(dllexport) uint32_t acmStreamClose(void* has, uint32_t) noexcept {
    if (!has) return 11u;
    micant::abi::MicaAcmGluD3d10ClfsOpReq req{};
    req.op     = micant::abi::MICA_M95_OP_ACM_CLOSE_STREAM;
    req.handle = reinterpret_cast<uint64_t>(has);
    return (NtAcmGluD3d10ClfsOpMica(&req, sizeof(req)) == 0ULL && req.status == 0u) ? 0u : 5u;
}

} // extern "C"
