// ============================================================================
// MicaNT: Sovereign xinput1_2.dll (178th Known System32 DLL — Milestone 116)
// DirectX XInput 1.2 Gamepad Runtime
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x158).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtDxofCspD3dc46Xi2OpMica(void* req, uint32_t sz);
}

namespace {

uint32_t g_xi2Packet = 1u;
int32_t  g_xi2Enabled = 1;

void noteXi2(uint32_t code) {
    micant::abi::MicaDxofCspD3dc46Xi2OpReq req{};
    req.magic = micant::abi::MICA_M116_MAGIC;
    req.op    = micant::abi::MICA_M116_OP_XI2_NOTE;
    req.arg0  = code;
    NtDxofCspD3dc46Xi2OpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) uint32_t __stdcall XInputGetState(uint32_t dwUserIndex, void* pState) {
    noteXi2(1u);
    if (!pState) return 87u;
    if (dwUserIndex >= 4u) return 1167u; // ERROR_DEVICE_NOT_CONNECTED
    auto* bytes = static_cast<uint8_t*>(pState);
    for (size_t i = 0; i < 16u; ++i) bytes[i] = 0u;
    uint32_t pkt = g_xi2Enabled ? ++g_xi2Packet : g_xi2Packet;
    auto* words = static_cast<uint32_t*>(pState);
    words[0] = pkt;
    return 0u;
}

__declspec(dllexport) uint32_t __stdcall XInputSetState(uint32_t dwUserIndex, void* pVibration) {
    noteXi2(2u);
    if (!pVibration) return 87u;
    return (dwUserIndex < 4u) ? 0u : 1167u;
}

__declspec(dllexport) uint32_t __stdcall XInputGetCapabilities(uint32_t dwUserIndex, uint32_t /*flags*/, void* pCaps) {
    noteXi2(3u);
    if (!pCaps) return 87u;
    if (dwUserIndex >= 4u) return 1167u;
    auto* b = static_cast<uint8_t*>(pCaps);
    for (size_t i = 0; i < 20u; ++i) b[i] = 0u;
    b[0] = 1u; // XINPUT_DEVTYPE_GAMEPAD
    b[1] = 1u; // XINPUT_DEVSUBTYPE_GAMEPAD
    return 0u;
}

__declspec(dllexport) uint32_t __stdcall XInputGetDSoundAudioDeviceGuids(uint32_t dwUserIndex, void* pRender, void* pCapture) {
    noteXi2(4u);
    if (dwUserIndex >= 4u) return 1167u;
    if (pRender)  { auto* b = static_cast<uint8_t*>(pRender);  for (size_t i = 0; i < 16u; ++i) b[i] = 0u; }
    if (pCapture) { auto* b = static_cast<uint8_t*>(pCapture); for (size_t i = 0; i < 16u; ++i) b[i] = 0u; }
    return 0u;
}

__declspec(dllexport) void __stdcall XInputEnable(int32_t enable) {
    noteXi2(5u);
    g_xi2Enabled = enable ? 1 : 0;
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
