/**
 * @file xinput1_4.cpp
 * @brief Sovereign Windows NT x64 XInput 1.4 Gamepad Controller DLL
 *        (C:\Windows\System32\xinput1_4.dll, 57th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <xinput.h> APIs directly into Ring-0 BareMetalM86Engine (SSN 0x11C).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCabMprXInputDsoundOpMica(micant::abi::MicaCabMprXInputDsoundOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

struct MicaXInputGamepad {
    uint16_t wButtons;
    uint8_t  bLeftTrigger;
    uint8_t  bRightTrigger;
    int16_t  sThumbLX;
    int16_t  sThumbLY;
    int16_t  sThumbRX;
    int16_t  sThumbRY;
};
static_assert(sizeof(MicaXInputGamepad) == 12, "XINPUT_GAMEPAD must be 12 bytes");

struct MicaXInputState {
    uint32_t          dwPacketNumber;
    MicaXInputGamepad Gamepad;
};
static_assert(sizeof(MicaXInputState) == 16, "XINPUT_STATE must be 16 bytes");

struct MicaXInputVibration {
    uint16_t wLeftMotorSpeed;
    uint16_t wRightMotorSpeed;
};
static_assert(sizeof(MicaXInputVibration) == 4, "XINPUT_VIBRATION must be 4 bytes");

struct MicaXInputCapabilities {
    uint8_t             Type;
    uint8_t             SubType;
    uint16_t            Flags;
    MicaXInputGamepad   Gamepad;
    MicaXInputVibration Vibration;
};
static_assert(sizeof(MicaXInputCapabilities) == 20, "XINPUT_CAPABILITIES must be 20 bytes");

struct MicaXInputBatteryInfo {
    uint8_t BatteryType;
    uint8_t BatteryLevel;
};
static_assert(sizeof(MicaXInputBatteryInfo) == 2, "XINPUT_BATTERY_INFORMATION must be 2 bytes");

struct MicaXInputKeystroke {
    uint16_t VirtualKey;
    uint16_t Unicode;
    uint16_t Flags;
    uint8_t  UserIndex;
    uint8_t  HidCode;
};
static_assert(sizeof(MicaXInputKeystroke) == 8, "XINPUT_KEYSTROKE must be 8 bytes");

} // namespace

__declspec(dllexport) uint32_t XInputGetState(
    uint32_t dwUserIndex,
    MicaXInputState* pState
) noexcept {
    if (!pState) { SetLastError(87u); return 87u; }
    memset(pState, 0, sizeof(*pState));
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_XINPUT_GET_STATE;
    req.param1 = dwUserIndex;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    if (req.status != 0u) { SetLastError(req.status); return req.status; }
    pState->dwPacketNumber        = req.param2;
    pState->Gamepad.wButtons      = static_cast<uint16_t>(req.param3 & 0xFFFFu);
    pState->Gamepad.bLeftTrigger  = static_cast<uint8_t>((req.param3 >> 16) & 0xFFu);
    pState->Gamepad.bRightTrigger = static_cast<uint8_t>((req.param3 >> 24) & 0xFFu);
    pState->Gamepad.sThumbLX      = static_cast<int16_t>(req.handle2 & 0xFFFFULL);
    pState->Gamepad.sThumbLY      = static_cast<int16_t>((req.handle2 >> 16) & 0xFFFFULL);
    pState->Gamepad.sThumbRX      = static_cast<int16_t>((req.handle2 >> 32) & 0xFFFFULL);
    pState->Gamepad.sThumbRY      = static_cast<int16_t>((req.handle2 >> 48) & 0xFFFFULL);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t XInputSetState(
    uint32_t dwUserIndex,
    const MicaXInputVibration* pVibration
) noexcept {
    if (!pVibration) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_XINPUT_SET_STATE;
    req.param1 = dwUserIndex;
    req.param2 = static_cast<uint32_t>(pVibration->wLeftMotorSpeed) |
                 (static_cast<uint32_t>(pVibration->wRightMotorSpeed) << 16);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    SetLastError(req.status);
    return req.status;
}

__declspec(dllexport) uint32_t XInputGetCapabilities(
    uint32_t dwUserIndex,
    uint32_t dwFlags,
    MicaXInputCapabilities* pCapabilities
) noexcept {
    if (!pCapabilities) { SetLastError(87u); return 87u; }
    memset(pCapabilities, 0, sizeof(*pCapabilities));
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_XINPUT_GET_CAPS;
    req.param1 = dwUserIndex;
    req.flags  = dwFlags;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    if (req.status != 0u) { SetLastError(req.status); return req.status; }
    pCapabilities->Type    = static_cast<uint8_t>(req.param2 & 0xFFu);
    pCapabilities->SubType = static_cast<uint8_t>((req.param2 >> 8) & 0xFFu);
    pCapabilities->Flags   = static_cast<uint16_t>((req.param2 >> 16) & 0xFFFFu);
    pCapabilities->Gamepad.wButtons      = 0xF3FFu;
    pCapabilities->Gamepad.bLeftTrigger  = 0xFFu;
    pCapabilities->Gamepad.bRightTrigger = 0xFFu;
    pCapabilities->Gamepad.sThumbLX      = static_cast<int16_t>(0xFFC0);
    pCapabilities->Gamepad.sThumbLY      = static_cast<int16_t>(0xFFC0);
    pCapabilities->Gamepad.sThumbRX      = static_cast<int16_t>(0xFFC0);
    pCapabilities->Gamepad.sThumbRY      = static_cast<int16_t>(0xFFC0);
    pCapabilities->Vibration.wLeftMotorSpeed  = static_cast<uint16_t>(req.param3 & 0xFFFFu);
    pCapabilities->Vibration.wRightMotorSpeed = static_cast<uint16_t>((req.param3 >> 16) & 0xFFFFu);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t XInputGetBatteryInformation(
    uint32_t dwUserIndex,
    uint8_t devType,
    MicaXInputBatteryInfo* pBatteryInformation
) noexcept {
    if (!pBatteryInformation) { SetLastError(87u); return 87u; }
    memset(pBatteryInformation, 0, sizeof(*pBatteryInformation));
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_XINPUT_GET_BATT;
    req.param1 = dwUserIndex;
    req.flags  = devType;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    if (req.status != 0u) { SetLastError(req.status); return req.status; }
    pBatteryInformation->BatteryType  = static_cast<uint8_t>(req.param2 & 0xFFu);
    pBatteryInformation->BatteryLevel = static_cast<uint8_t>((req.param2 >> 8) & 0xFFu);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) void XInputEnable(int32_t enable) noexcept {
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_XINPUT_ENABLE;
    req.param1 = enable ? 1u : 0u;
    (void)NtCabMprXInputDsoundOpMica(&req, sizeof(req));
}

__declspec(dllexport) uint32_t XInputGetKeystroke(
    uint32_t dwUserIndex,
    uint32_t /*dwReserved*/,
    MicaXInputKeystroke* pKeystroke
) noexcept {
    if (!pKeystroke) { SetLastError(87u); return 87u; }
    memset(pKeystroke, 0, sizeof(*pKeystroke));
    if (dwUserIndex >= 1u && dwUserIndex != 0xFFu) {
        SetLastError(1167u);
        return 1167u; // ERROR_DEVICE_NOT_CONNECTED
    }
    SetLastError(4306u);
    return 4306u; // ERROR_EMPTY
}

} // extern "C"
