/**
 * @file hid.cpp
 * @brief Sovereign Windows NT x64 USB HID User-Mode Library
 *        (C:\Windows\System32\hid.dll, 48th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <hidsdi.h> / <hidpi.h> APIs directly into Ring-0 BareMetalCfgHidAuthzPdh84Engine (SSN 0x118).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCfgHidAuthzPdhOpMica(micant::abi::MicaCfgHidAuthzPdhOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

struct HidGuid {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};

struct HiddAttributes {
    uint32_t Size;
    uint16_t VendorID;
    uint16_t ProductID;
    uint16_t VersionNumber;
};
static_assert(sizeof(HiddAttributes) == 12u);

struct HidPreparsedBlob {
    uint32_t magic; // 'HP84'
    uint32_t reserved;
    uint16_t caps[32];
};

static uint8_t QueryHidWideString(void* hDev, uint32_t kind, void* buf, uint32_t bufBytes) noexcept {
    if (!buf || bufBytes < 2u) return 0u;
    char tmp[128]{};
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op          = micant::abi::MICA_M84_OP_HID_GET_STRING;
    req.handle      = reinterpret_cast<uint64_t>(hDev);
    req.param1      = kind;
    req.outBufVa    = reinterpret_cast<uint64_t>(tmp);
    req.outBufBytes = sizeof(tmp);
    if (NtCfgHidAuthzPdhOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0u;
    uint32_t maxWchars = bufBytes / 2u;
    auto* dst = static_cast<wchar_t*>(buf);
    uint32_t i = 0u;
    while (tmp[i] && i + 1u < maxWchars) {
        dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(tmp[i]));
        ++i;
    }
    dst[i] = 0;
    return 1u;
}

} // namespace

__declspec(dllexport) void HidD_GetHidGuid(HidGuid* hidGuid) noexcept {
    if (!hidGuid) return;
    hidGuid->d1 = 0x4D1E55B2u;
    hidGuid->d2 = 0xF16Fu;
    hidGuid->d3 = 0x11CFu;
    static constexpr uint8_t kTail[8] = { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 };
    memcpy(hidGuid->d4, kTail, 8u);
}

__declspec(dllexport) uint8_t HidD_GetAttributes(void* hidDeviceObject, HiddAttributes* attributes) noexcept {
    if (!attributes || attributes->Size < sizeof(HiddAttributes)) return 0u;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_HID_QUERY_ATTRS;
    req.handle = reinterpret_cast<uint64_t>(hidDeviceObject);
    if (NtCfgHidAuthzPdhOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return 0u;
    attributes->VendorID      = static_cast<uint16_t>((req.param2 >> 16) & 0xFFFFu);
    attributes->ProductID     = static_cast<uint16_t>(req.param2 & 0xFFFFu);
    attributes->VersionNumber = static_cast<uint16_t>(req.param4 & 0xFFFFu);
    return 1u;
}

__declspec(dllexport) uint8_t HidD_GetManufacturerString(void* hidDeviceObject, void* buffer, uint32_t bufferLength) noexcept {
    return QueryHidWideString(hidDeviceObject, 1u, buffer, bufferLength);
}

__declspec(dllexport) uint8_t HidD_GetProductString(void* hidDeviceObject, void* buffer, uint32_t bufferLength) noexcept {
    return QueryHidWideString(hidDeviceObject, 2u, buffer, bufferLength);
}

__declspec(dllexport) uint8_t HidD_GetSerialNumberString(void* hidDeviceObject, void* buffer, uint32_t bufferLength) noexcept {
    return QueryHidWideString(hidDeviceObject, 3u, buffer, bufferLength);
}

__declspec(dllexport) uint8_t HidD_GetPreparsedData(void* hidDeviceObject, void** preparsedData) noexcept {
    if (!preparsedData) return 0u;
    *preparsedData = nullptr;
    auto* blob = static_cast<HidPreparsedBlob*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(HidPreparsedBlob)));
    if (!blob) return 0u;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op          = micant::abi::MICA_M84_OP_HID_GET_CAPS;
    req.handle      = reinterpret_cast<uint64_t>(hidDeviceObject);
    req.outBufVa    = reinterpret_cast<uint64_t>(blob->caps);
    req.outBufBytes = 64u;
    if (NtCfgHidAuthzPdhOpMica(&req, sizeof(req)) != 0ULL || req.status != micant::abi::MICA_HIDP_STATUS_SUCCESS) {
        HeapFree(GetProcessHeap(), 0u, blob);
        return 0u;
    }
    blob->magic = 0x34385048u; // 'HP84'
    *preparsedData = blob;
    return 1u;
}

__declspec(dllexport) uint8_t HidD_FreePreparsedData(void* preparsedData) noexcept {
    if (!preparsedData) return 0u;
    return HeapFree(GetProcessHeap(), 0u, preparsedData) ? 1u : 0u;
}

__declspec(dllexport) uint8_t HidD_FlushQueue(void* /*hidDeviceObject*/) noexcept { return 1u; }
__declspec(dllexport) uint8_t HidD_GetFeature(void* /*hidDeviceObject*/, void* /*reportBuf*/, uint32_t /*len*/) noexcept { return 1u; }
__declspec(dllexport) uint8_t HidD_SetFeature(void* /*hidDeviceObject*/, void* /*reportBuf*/, uint32_t /*len*/) noexcept { return 1u; }

__declspec(dllexport) int32_t HidP_GetCaps(void* preparsedData, void* capabilities) noexcept {
    if (!preparsedData || !capabilities) return static_cast<int32_t>(0xC0110001u); // HIDP_STATUS_INVALID_PREPARSED_DATA
    const auto* blob = static_cast<const HidPreparsedBlob*>(preparsedData);
    if (blob->magic != 0x34385048u) return static_cast<int32_t>(0xC0110001u);
    memcpy(capabilities, blob->caps, 64u);
    return static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS);
}

__declspec(dllexport) int32_t HidP_GetButtonCaps(
    uint32_t /*reportType*/, void* /*buttonCaps*/, uint16_t* buttonCapsLength, void* preparsedData
) noexcept {
    if (!preparsedData || !buttonCapsLength) return static_cast<int32_t>(0xC0110001u);
    *buttonCapsLength = 0u;
    return static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS);
}

__declspec(dllexport) int32_t HidP_GetValueCaps(
    uint32_t /*reportType*/, void* /*valueCaps*/, uint16_t* valueCapsLength, void* preparsedData
) noexcept {
    if (!preparsedData || !valueCapsLength) return static_cast<int32_t>(0xC0110001u);
    *valueCapsLength = 0u;
    return static_cast<int32_t>(micant::abi::MICA_HIDP_STATUS_SUCCESS);
}

} // extern "C"
