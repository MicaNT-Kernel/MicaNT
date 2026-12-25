// ============================================================================
// MicaNT: Sovereign System32 Known DLL #102 — sensapi.dll
// (System Event Notification Service, tools/dlls/sensapi.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtRmSlcSfcSensOpMica).
// Exact Win64 ABI parity with <sensapi.h> (QOCINFO=16B, NETWORK_ALIVE_LAN=1).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtRmSlcSfcSensOpMica(
    micant::abi::MicaRmSlcSfcSensOpReq* req,
    size_t reqLen
) noexcept;

struct SENS_QOCINFO {
    uint32_t dwSize;
    uint32_t dwFlags;
    uint32_t dwInSpeed;
    uint32_t dwOutSpeed;
};
static_assert(sizeof(SENS_QOCINFO) == 16u, "QOCINFO must be 16 bytes");

namespace {

void wideToAscii(const uint16_t* w, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (w) {
        while (i + 1u < cap && w[i] != 0u) {
            dst[i] = (w[i] < 128u) ? static_cast<char>(w[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

} // namespace

__declspec(dllexport) int32_t IsNetworkAlive(uint32_t* lpdwFlags) noexcept {
    if (!lpdwFlags) return 0;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SENS_PROBE;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.outVal1 == 0u) {
        *lpdwFlags = 0u;
        return 0;
    }
    *lpdwFlags = req.outVal1; // NETWORK_ALIVE_LAN (0x1)
    return 1;
}

__declspec(dllexport) int32_t IsDestinationReachableW(
    const uint16_t* lpszDestination,
    SENS_QOCINFO*   lpQOCInfo
) noexcept {
    if (!lpszDestination || lpszDestination[0] == 0u) return 0;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SENS_PROBE;
    wideToAscii(lpszDestination, req.text, sizeof(req.text));
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.outVal1 == 0u) {
        return 0;
    }
    if (lpQOCInfo && lpQOCInfo->dwSize >= sizeof(SENS_QOCINFO)) {
        lpQOCInfo->dwFlags    = req.outVal1;
        lpQOCInfo->dwInSpeed  = req.outVal2;
        lpQOCInfo->dwOutSpeed = req.outVal2;
    }
    return 1;
}

__declspec(dllexport) int32_t IsDestinationReachableA(
    const char*   lpszDestination,
    SENS_QOCINFO* lpQOCInfo
) noexcept {
    if (!lpszDestination || lpszDestination[0] == '\0') return 0;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SENS_PROBE;
    size_t i = 0;
    while (i + 1u < sizeof(req.text) && lpszDestination[i] != '\0') {
        req.text[i] = lpszDestination[i];
        ++i;
    }
    req.text[i] = '\0';
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.outVal1 == 0u) {
        return 0;
    }
    if (lpQOCInfo && lpQOCInfo->dwSize >= sizeof(SENS_QOCINFO)) {
        lpQOCInfo->dwFlags    = req.outVal1;
        lpQOCInfo->dwInSpeed  = req.outVal2;
        lpQOCInfo->dwOutSpeed = req.outVal2;
    }
    return 1;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept {
    return 1;
}

} // extern "C"
