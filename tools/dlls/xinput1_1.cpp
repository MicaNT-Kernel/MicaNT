// ============================================================================
// MicaNT: Sovereign xinput1_1.dll (#180 LANDMARK Known DLL — Milestone 117)
// DirectX XInput 1.1 Gamepad Runtime
// Clean-Room ISO C++23, 0 direct syscalls (routes via ntdll.dll SSN 0x15A).
// ============================================================================
#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"

extern "C" {
__declspec(dllimport) uint32_t __stdcall NtD3dc42Xi1SfcCatOpMica(void* req, uint32_t sz);
}

namespace {

uint32_t g_xi1Packet = 1u;
int32_t  g_xi1Enabled = 1;

void noteXi1(uint32_t code) {
    micant::abi::MicaD3dc42Xi1SfcCatOpReq req{};
    req.magic = micant::abi::MICA_M117_MAGIC;
    req.op    = micant::abi::MICA_M117_OP_XI1_NOTE;
    req.arg0  = code;
    NtD3dc42Xi1SfcCatOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

__declspec(dllexport) uint32_t __stdcall XInputGetState(uint32_t dwUserIndex, void* pState) {
    noteXi1(1u);
    if (!pState) return 87u;
    if (dwUserIndex >= 4u) return 1167u;
    auto* bytes = static_cast<uint8_t*>(pState);
    for (size_t i = 0; i < 16u; ++i) bytes[i] = 0u;
    uint32_t pkt = g_xi1Enabled ? ++g_xi1Packet : g_xi1Packet;
    static_cast<uint32_t*>(pState)[0] = pkt;
    return 0u;
}

__declspec(dllexport) uint32_t __stdcall XInputSetState(uint32_t dwUserIndex, void* pVibration) {
    noteXi1(2u);
    if (!pVibration) return 87u;
    return (dwUserIndex < 4u) ? 0u : 1167u;
}

__declspec(dllexport) uint32_t __stdcall XInputGetCapabilities(uint32_t dwUserIndex, uint32_t /*flags*/, void* pCaps) {
    noteXi1(3u);
    if (!pCaps) return 87u;
    if (dwUserIndex >= 4u) return 1167u;
    auto* b = static_cast<uint8_t*>(pCaps);
    for (size_t i = 0; i < 20u; ++i) b[i] = 0u;
    b[0] = 1u;
    b[1] = 1u;
    return 0u;
}

__declspec(dllexport) uint32_t __stdcall XInputGetDSoundAudioDeviceGuids(uint32_t dwUserIndex, void* pRender, void* pCapture) {
    noteXi1(4u);
    if (dwUserIndex >= 4u) return 1167u;
    if (pRender)  { auto* b = static_cast<uint8_t*>(pRender);  for (size_t i = 0; i < 16u; ++i) b[i] = 0u; }
    if (pCapture) { auto* b = static_cast<uint8_t*>(pCapture); for (size_t i = 0; i < 16u; ++i) b[i] = 0u; }
    return 0u;
}

__declspec(dllexport) void __stdcall XInputEnable(int32_t enable) {
    noteXi1(5u);
    g_xi1Enabled = enable ? 1 : 0;
}

int __stdcall DllMain(void* /*hInst*/, uint32_t /*reason*/, void* /*reserved*/) {
    return 1;
}

} // extern "C"
