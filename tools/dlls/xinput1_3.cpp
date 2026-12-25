// ============================================================================
// MicaNT: Sovereign System32\xinput1_3.dll (169th Known DLL — Milestone 114)
// Zero direct syscalls! Implements DirectX XInput 1.3 Gamepad API
// (XInputGetState/XInputSetState/XInputGetCapabilities/XInputEnable/
// XInputGetDSoundAudioDeviceGuids) via ntdll!NtXa8D3dc43Xi3SspiOpMica (0x154).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtXa8D3dc43Xi3SspiOpMica(micant::abi::MicaXa8D3dc43Xi3SspiOpReq* req, uint32_t len) noexcept;
}

namespace {

constexpr uint32_t ERROR_SUCCESS_V         = 0u;
constexpr uint32_t ERROR_DEVICE_NOT_CONN_V = 1167u;
constexpr uint32_t ERROR_INVALID_PARAM_V   = 87u;

volatile uint32_t g_xi3PacketNum = 10u;
volatile uint32_t g_xi3Enabled   = 1u;

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteXi3() noexcept {
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M114_MAGIC;
    req.op    = micant::abi::MICA_M114_OP_XI3_NOTE;
    (void)NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) uint32_t XInputGetState(uint32_t dwUserIndex, void* pState) noexcept {
    noteXi3();
    if (!pState) return ERROR_INVALID_PARAM_V;
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    zeroMem(pState, 16u);
    *static_cast<uint32_t*>(pState) = __atomic_add_fetch(&g_xi3PacketNum, 1u, __ATOMIC_RELAXED);
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t XInputSetState(uint32_t dwUserIndex, void* pVibration) noexcept {
    noteXi3();
    if (!pVibration) return ERROR_INVALID_PARAM_V;
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) uint32_t XInputGetCapabilities(uint32_t dwUserIndex, uint32_t /*dwFlags*/, void* pCaps) noexcept {
    noteXi3();
    if (!pCaps) return ERROR_INVALID_PARAM_V;
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    zeroMem(pCaps, 20u);
    auto* b = static_cast<uint8_t*>(pCaps);
    b[0] = 1u;
    b[1] = 1u;
    return ERROR_SUCCESS_V;
}

__declspec(dllexport) void XInputEnable(int32_t enable) noexcept {
    noteXi3();
    __atomic_store_n(&g_xi3Enabled, enable ? 1u : 0u, __ATOMIC_RELEASE);
}

__declspec(dllexport) uint32_t XInputGetDSoundAudioDeviceGuids(uint32_t dwUserIndex, void* pRenderGuid, void* pCaptureGuid) noexcept {
    noteXi3();
    if (dwUserIndex >= 4u) return ERROR_DEVICE_NOT_CONN_V;
    if (pRenderGuid) zeroMem(pRenderGuid, 16u);
    if (pCaptureGuid) zeroMem(pCaptureGuid, 16u);
    return ERROR_SUCCESS_V;
}

} // extern "C"
