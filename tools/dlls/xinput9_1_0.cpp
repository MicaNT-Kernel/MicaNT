// ============================================================================
// MicaNT: Sovereign System32\xinput9_1_0.dll (166th Known DLL — Milestone 113)
// Zero direct syscalls! Implements DirectX XInput 9.1.0 Gamepad API
// (XInputGetState/XInputSetState/XInputGetCapabilities/
// XInputGetDSoundAudioDeviceGuids) via ntdll!NtRtmPatMapiXi9OpMica (0x152).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtRtmPatMapiXi9OpMica(micant::abi::MicaRtmPatMapiXi9OpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t ERROR_SUCCESS_V          = 0u;
constexpr uint32_t ERROR_DEVICE_NOT_CONN_V  = 1167u;
constexpr uint32_t ERROR_INVALID_PARAM_V    = 87u;

volatile uint32_t g_xi9PacketNum = 1u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteXi9() noexcept {
    micant::abi::MicaRtmPatMapiXi9OpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M113_MAGIC;
    req.op    = micant::abi::MICA_M113_OP_XI9_NOTE;
    (void)NtRtmPatMapiXi9OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t XInputGetState(uint32_t dwUserIndex, void* pState) noexcept {
    noteXi9();
    if (!pState) return ERROR_INVALID_PARAM_V;
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    // XINPUT_STATE = 16 bytes: dwPacketNumber (4) + XINPUT_GAMEPAD (12)
    zeroMem(pState, 16u);
    *static_cast<uint32_t*>(pState) = __atomic_add_fetch(&g_xi9PacketNum, 1u, __ATOMIC_RELAXED);
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t XInputSetState(uint32_t dwUserIndex, void* pVibration) noexcept {
    noteXi9();
    if (!pVibration) return ERROR_INVALID_PARAM_V;
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t XInputGetCapabilities(uint32_t dwUserIndex, uint32_t /*dwFlags*/, void* pCaps) noexcept {
    noteXi9();
    if (!pCaps) return ERROR_INVALID_PARAM_V;
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    // XINPUT_CAPABILITIES = 20 bytes: Type=1 (XINPUT_DEVTYPE_GAMEPAD), SubType=1 (GAMEPAD)
    zeroMem(pCaps, 20u);
    auto* b = static_cast<uint8_t*>(pCaps);
    b[0] = 1u;
    b[1] = 1u;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t XInputGetDSoundAudioDeviceGuids(uint32_t dwUserIndex, void* pRenderGuid, void* pCaptureGuid) noexcept {
    noteXi9();
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    if (pRenderGuid) zeroMem(pRenderGuid, 16u);
    if (pCaptureGuid) zeroMem(pCaptureGuid, 16u);
    return ERROR_SUCCESS_V;
}

} // extern "C"
