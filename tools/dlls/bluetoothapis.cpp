/**
 * @file bluetoothapis.cpp
 * @brief Sovereign Windows Bluetooth Radios & Devices API DLL
 *        (C:\Windows\System32\bluetoothapis.dll, 66th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll & kernel32.dll.
 *
 * Binary-exact Win64 Bluetooth structs verified against llvm-mingw <bluetoothapis.h>:
 *   - BLUETOOTH_FIND_RADIO_PARAMS (4 B): dwSize@0
 *   - BLUETOOTH_RADIO_INFO (520 B): dwSize@0, address@8, szName[248]@16,
 *                                   ulClassofDevice@512, lmpSubversion@516, manufacturer@518
 *   - BLUETOOTH_DEVICE_SEARCH_PARAMS (40 B): dwSize@0
 *   - BLUETOOTH_DEVICE_INFO (560 B): dwSize@0, Address@8, ulClassofDevice@16,
 *                                    fConnected@20, fRemembered@24, fAuthenticated@28,
 *                                    stLastSeen(16B)@32, stLastUsed(16B)@48, szName[248]@64
 *
 * Exports (10):
 *   BluetoothFindFirstRadio, BluetoothFindNextRadio, BluetoothFindRadioClose,
 *   BluetoothGetRadioInfo, BluetoothFindFirstDevice, BluetoothFindNextDevice,
 *   BluetoothFindDeviceClose, BluetoothIsDiscoverable, BluetoothIsConnectable,
 *   BluetoothEnableDiscovery
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_wlan_bth88.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtNetWlanBthOpMica(micant::abi::MicaNetWlanBthOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

namespace {

struct MicaBthFindRadioParams {
    uint32_t dwSize;
};
static_assert(sizeof(MicaBthFindRadioParams) == 4, "BLUETOOTH_FIND_RADIO_PARAMS must be 4 bytes");

struct MicaBthRadioInfo {
    uint32_t dwSize;
    uint32_t pad0;
    uint64_t address;
    wchar_t  szName[248];
    uint32_t ulClassofDevice;
    uint16_t lmpSubversion;
    uint16_t manufacturer;
};
static_assert(sizeof(MicaBthRadioInfo) == 520, "BLUETOOTH_RADIO_INFO must be 520 bytes");
static_assert(offsetof(MicaBthRadioInfo, address) == 8, "address offset");
static_assert(offsetof(MicaBthRadioInfo, szName) == 16, "szName offset");
static_assert(offsetof(MicaBthRadioInfo, ulClassofDevice) == 512, "ulClassofDevice offset");
static_assert(offsetof(MicaBthRadioInfo, manufacturer) == 518, "manufacturer offset");

struct MicaBthDeviceInfo {
    uint32_t dwSize;
    uint32_t pad0;
    uint64_t address;
    uint32_t ulClassofDevice;
    int32_t  fConnected;
    int32_t  fRemembered;
    int32_t  fAuthenticated;
    uint16_t stLastSeen[8];
    uint16_t stLastUsed[8];
    wchar_t  szName[248];
};
static_assert(sizeof(MicaBthDeviceInfo) == 560, "BLUETOOTH_DEVICE_INFO must be 560 bytes");
static_assert(offsetof(MicaBthDeviceInfo, ulClassofDevice) == 16, "ulClassofDevice offset");
static_assert(offsetof(MicaBthDeviceInfo, fConnected) == 20, "fConnected offset");
static_assert(offsetof(MicaBthDeviceInfo, szName) == 64, "szName offset");

static void AsciiToWide(const char* src, wchar_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = 0;
}

static void FillDevStruct(MicaBthDeviceInfo* dst, const micant::abi::MicaNetWlanBthOpReq& req) noexcept {
    uint32_t savedSize = dst->dwSize;
    memset(dst, 0, sizeof(*dst));
    dst->dwSize          = savedSize;
    dst->address         = req.val64;
    dst->ulClassofDevice = req.param2;
    dst->fConnected      = (req.param3 & 1u) ? 1 : 0;
    dst->fRemembered     = (req.param3 & 2u) ? 1 : 0;
    dst->fAuthenticated  = (req.param3 & 4u) ? 1 : 0;
    dst->stLastSeen[0]   = 2026u; dst->stLastSeen[1] = 12u; dst->stLastSeen[3] = 24u;
    dst->stLastUsed[0]   = 2026u; dst->stLastUsed[1] = 12u; dst->stLastUsed[3] = 24u;
    AsciiToWide(req.textA, dst->szName, 248u);
}

} // namespace

__declspec(dllexport) void* BluetoothFindFirstRadio(
    const MicaBthFindRadioParams* pbtfrp,
    void** phRadio
) noexcept {
    if (!pbtfrp || pbtfrp->dwSize != sizeof(MicaBthFindRadioParams) || !phRadio) {
        SetLastError(87u);
        return nullptr;
    }
    *phRadio = nullptr;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op = micant::abi::MICA_M88_OP_BTH_FIND_FIRST_RAD;
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        SetLastError(req.status ? req.status : 8u);
        return nullptr;
    }
    *phRadio = reinterpret_cast<void*>(req.handle2);
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t BluetoothFindNextRadio(void* hFind, void** phRadio) noexcept {
    if (!hFind || !phRadio) { SetLastError(87u); return 0; }
    *phRadio = nullptr;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_FIND_NEXT_RAD;
    req.handle = reinterpret_cast<uint64_t>(hFind);
    (void)NtNetWlanBthOpMica(&req, sizeof(req));
    SetLastError(req.status ? req.status : 259u);
    return 0;
}

__declspec(dllexport) int32_t BluetoothFindRadioClose(void* hFind) noexcept {
    if (!hFind) { SetLastError(6u); return 0; }
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_FIND_CLOSE_RAD;
    req.handle = reinterpret_cast<uint64_t>(hFind);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) uint32_t BluetoothGetRadioInfo(void* hRadio, MicaBthRadioInfo* pRadioInfo) noexcept {
    if (!hRadio || !pRadioInfo || pRadioInfo->dwSize != sizeof(MicaBthRadioInfo)) return 87u;
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_GET_RAD_INFO;
    req.handle = reinterpret_cast<uint64_t>(hRadio);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    pRadioInfo->address         = req.val64;
    AsciiToWide(req.textA, pRadioInfo->szName, 248u);
    pRadioInfo->ulClassofDevice = req.param2;
    pRadioInfo->lmpSubversion   = static_cast<uint16_t>(req.param3 & 0xFFFFu);
    pRadioInfo->manufacturer    = static_cast<uint16_t>((req.param3 >> 16) & 0xFFFFu);
    return 0u;
}

__declspec(dllexport) void* BluetoothFindFirstDevice(
    const void* pbtsp,
    MicaBthDeviceInfo* pbtdi
) noexcept {
    if (!pbtsp || !pbtdi || pbtdi->dwSize != sizeof(MicaBthDeviceInfo)) {
        SetLastError(87u);
        return nullptr;
    }
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op = micant::abi::MICA_M88_OP_BTH_FIND_FIRST_DEV;
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        SetLastError(req.status ? req.status : 8u);
        return nullptr;
    }
    FillDevStruct(pbtdi, req);
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) int32_t BluetoothFindNextDevice(void* hFind, MicaBthDeviceInfo* pbtdi) noexcept {
    if (!hFind || !pbtdi || pbtdi->dwSize != sizeof(MicaBthDeviceInfo)) {
        SetLastError(87u);
        return 0;
    }
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_FIND_NEXT_DEV;
    req.handle = reinterpret_cast<uint64_t>(hFind);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 259u);
        return 0;
    }
    FillDevStruct(pbtdi, req);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t BluetoothFindDeviceClose(void* hFind) noexcept {
    if (!hFind) { SetLastError(6u); return 0; }
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_FIND_CLOSE_DEV;
    req.handle = reinterpret_cast<uint64_t>(hFind);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t BluetoothIsDiscoverable(void* hRadio) noexcept {
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_IS_DISCOVERABLE;
    req.handle = reinterpret_cast<uint64_t>(hRadio);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0;
    return req.param2 ? 1 : 0;
}

__declspec(dllexport) int32_t BluetoothIsConnectable(void* hRadio) noexcept {
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_IS_CONNECTABLE;
    req.handle = reinterpret_cast<uint64_t>(hRadio);
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0;
    return req.param2 ? 1 : 0;
}

__declspec(dllexport) int32_t BluetoothEnableDiscovery(void* hRadio, int32_t fEnabled) noexcept {
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = micant::abi::MICA_M88_OP_BTH_ENABLE_DISCOVERY;
    req.handle = reinterpret_cast<uint64_t>(hRadio);
    req.param1 = fEnabled ? 1u : 0u;
    if (NtNetWlanBthOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0;
    return req.param2 ? 1 : 0;
}

} // extern "C"
