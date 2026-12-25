// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\xinputuap.dll (218th Known DLL!)
// Windows 10/11 Universal App Platform (UWP/UAP) XInput Gamepad API
// Zero direct syscalls (routes via ntdll.dll IAT). -Wall -Wextra -Werror clean.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx938MfpBcprimXiuapOpMica(micant::abi::MicaDx938MfpBcprimXiuapOpReq* req, uint32_t reqLen) noexcept;

namespace {

struct XInputGamepadRaw {
    uint16_t wButtons;
    uint8_t  bLeftTrigger;
    uint8_t  bRightTrigger;
    int16_t  sThumbLX;
    int16_t  sThumbLY;
    int16_t  sThumbRX;
    int16_t  sThumbRY;
};

struct XInputStateRaw {
    uint32_t         dwPacketNumber;
    XInputGamepadRaw Gamepad;
};

struct XInputVibrationRaw {
    uint16_t wLeftMotorSpeed;
    uint16_t wRightMotorSpeed;
};

struct XInputCapsRaw {
    uint8_t            Type;
    uint8_t            SubType;
    uint16_t           Flags;
    XInputGamepadRaw   Gamepad;
    XInputVibrationRaw Vibration;
};

struct XInputBatteryRaw {
    uint8_t BatteryType;
    uint8_t BatteryLevel;
};

static volatile uint32_t g_xiPacketSeq = 1u;

static void noteXi(uint32_t arg0) noexcept {
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_XIUAP_NOTE;
    req.arg0  = arg0;
    (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) uint32_t XInputGetState(uint32_t dwUserIndex, XInputStateRaw* pState) noexcept {
    if (!pState) return 87u;
    noteXi(0x10u | (dwUserIndex & 0xFu));
    if (dwUserIndex >= 4u) return 1167u; // ERROR_DEVICE_NOT_CONNECTED
    pState->dwPacketNumber = __atomic_add_fetch(&g_xiPacketSeq, 1u, __ATOMIC_RELAXED);
    pState->Gamepad = XInputGamepadRaw{};
    return 0u; // ERROR_SUCCESS
}

__declspec(dllexport) uint32_t XInputSetState(uint32_t dwUserIndex, const XInputVibrationRaw* pVib) noexcept {
    if (!pVib) return 87u;
    noteXi(0x20u | (dwUserIndex & 0xFu));
    if (dwUserIndex >= 4u) return 1167u;
    return 0u;
}

__declspec(dllexport) uint32_t XInputGetCapabilities(
    uint32_t dwUserIndex, uint32_t /*dwFlags*/, XInputCapsRaw* pCaps
) noexcept {
    if (!pCaps) return 87u;
    noteXi(0x30u | (dwUserIndex & 0xFu));
    if (dwUserIndex >= 4u) return 1167u;
    *pCaps = XInputCapsRaw{};
    pCaps->Type    = 1u; // XINPUT_DEVTYPE_GAMEPAD
    pCaps->SubType = 1u; // XINPUT_DEVSUBTYPE_GAMEPAD
    return 0u;
}

__declspec(dllexport) uint32_t XInputGetBatteryInformation(
    uint32_t dwUserIndex, uint8_t /*devType*/, XInputBatteryRaw* pBatt
) noexcept {
    if (!pBatt) return 87u;
    noteXi(0x40u | (dwUserIndex & 0xFu));
    if (dwUserIndex >= 4u) return 1167u;
    pBatt->BatteryType  = 1u; // BATTERY_TYPE_WIRED
    pBatt->BatteryLevel = 3u; // BATTERY_LEVEL_FULL
    return 0u;
}

__declspec(dllexport) uint32_t XInputGetKeystroke(
    uint32_t dwUserIndex, uint32_t /*dwReserved*/, void* pKeystroke
) noexcept {
    if (!pKeystroke) return 87u;
    noteXi(0x50u | (dwUserIndex & 0xFu));
    return 4306u; // ERROR_EMPTY (no pending keystroke)
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
