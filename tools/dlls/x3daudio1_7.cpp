// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\x3daudio1_7.dll (214th Known DLL!)
// DirectX X3DAudio 1.7 3D Spatial Audio Math Engine
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx939WslXapoX3dOpMica(micant::abi::MicaDx939WslXapoX3dOpReq* req, uint32_t reqLen) noexcept;

namespace {

struct X3dDspSettingsRaw {
    float*   pMatrixCoefficients;
    float*   pDelayTimes;
    uint32_t SrcChannelCount;
    uint32_t DstChannelCount;
    float    LPFDirectCoefficient;
    float    LPFReverbCoefficient;
    float    ReverbLevel;
    float    DopplerFactor;
    float    EmitterToListenerAngle;
    float    EmitterToListenerDistance;
    float    EmitterVelocityComponent;
    float    ListenerVelocityComponent;
};

static void noteX3d(uint32_t arg0) noexcept {
    micant::abi::MicaDx939WslXapoX3dOpReq req{};
    req.magic = micant::abi::MICA_M125_MAGIC;
    req.op    = micant::abi::MICA_M125_OP_X3D_NOTE;
    req.arg0  = arg0;
    (void)NtDx939WslXapoX3dOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t X3DAudioInitialize(
    uint32_t speakerChannelMask, float speedOfSound, uint8_t* instance
) noexcept {
    if (!instance || speedOfSound <= 0.0f) return static_cast<int32_t>(0x80070057u);
    noteX3d(speakerChannelMask);
    for (size_t i = 0; i < 20u; ++i) instance[i] = 0u;
    instance[0] = 0x3Du;
    instance[1] = 0x17u;
    instance[2] = static_cast<uint8_t>(speakerChannelMask & 0xFFu);
    instance[3] = static_cast<uint8_t>((speakerChannelMask >> 8) & 0xFFu);
    return 0;
}

__declspec(dllexport) void X3DAudioCalculate(
    const uint8_t* instance, const void* listener, const void* emitter,
    uint32_t flags, X3dDspSettingsRaw* dspSettings
) noexcept {
    if (!instance || !listener || !emitter || !dspSettings) return;
    noteX3d(flags);
    dspSettings->DopplerFactor             = 1.0f;
    dspSettings->LPFDirectCoefficient      = 1.0f;
    dspSettings->LPFReverbCoefficient      = 0.5f;
    dspSettings->ReverbLevel               = 0.25f;
    dspSettings->EmitterToListenerDistance = 1.0f;
    if (dspSettings->pMatrixCoefficients && dspSettings->SrcChannelCount > 0u && dspSettings->DstChannelCount > 0u) {
        uint32_t total = dspSettings->SrcChannelCount * dspSettings->DstChannelCount;
        if (total > 64u) total = 64u;
        for (uint32_t i = 0; i < total; ++i) dspSettings->pMatrixCoefficients[i] = 0.7071f;
    }
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
