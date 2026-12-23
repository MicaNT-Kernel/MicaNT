/**
 * @file setupapi.cpp
 * @brief Sovereign Windows NT x64 SetupAPI DLL (C:\Windows\System32\setupapi.dll, 31st Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0
 * BareMetalPnpPower76Engine (SSN 0x108) & live hardware PCIe ECAM + ACPI DevNodes.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/pnp_power76.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtPnpPowerOpMica(micant::abi::MicaPnpPwrOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t err) noexcept;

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

// ============================================================================
// Binary-Exact Win64 SetupAPI ABI Structs (Verified Against Windows x64 setupapi.h)
// ============================================================================

struct Win64SpDevinfoData {
    uint32_t               cbSize;
    micant::abi::MicaGuid16 ClassGuid;
    uint32_t               DevInst;
    uintptr_t              Reserved;
};
static_assert(sizeof(Win64SpDevinfoData) == 32);

struct Win64SpDeviceInterfaceData {
    uint32_t               cbSize;
    micant::abi::MicaGuid16 InterfaceClassGuid;
    uint32_t               Flags;
    uintptr_t              Reserved;
};
static_assert(sizeof(Win64SpDeviceInterfaceData) == 32);

struct Win64SpDeviceInterfaceDetailDataW {
    uint32_t cbSize;
    wchar_t  DevicePath[1];
};

struct Win64SpDeviceInterfaceDetailDataA {
    uint32_t cbSize;
    char     DevicePath[1];
};

namespace {

static constexpr uint32_t ERR_INVALID_HANDLE      = 6u;
static constexpr uint32_t ERR_INVALID_PARAMETER   = 87u;
static constexpr uint32_t ERR_INSUFFICIENT_BUFFER = 122u;
static constexpr uint32_t ERR_NO_MORE_ITEMS       = 259u;
static constexpr uint32_t ERR_INVALID_DATA        = 13u;

static constexpr uint32_t REG_SZ_TYPE       = 1u;
static constexpr uint32_t REG_MULTI_SZ_TYPE = 7u;

static void* InvalidHandleValue() noexcept {
    return reinterpret_cast<void*>(~static_cast<uintptr_t>(0u));
}

static size_t StrLenA(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static bool GuidEq(const micant::abi::MicaGuid16& a, const micant::abi::MicaGuid16& b) noexcept {
    const auto* pa = reinterpret_cast<const uint8_t*>(&a);
    const auto* pb = reinterpret_cast<const uint8_t*>(&b);
    for (size_t i = 0u; i < 16u; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

static bool StrEqCIW(const wchar_t* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0u;
    while (a[i] && b[i]) {
        uint32_t ca = static_cast<uint32_t>(a[i]);
        uint32_t cb = static_cast<uint8_t>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca += 32u;
        if (cb >= 'A' && cb <= 'Z') cb += 32u;
        if (ca != cb) return false;
        ++i;
    }
    return a[i] == 0 && b[i] == '\0';
}

static void AppendHex(char* dst, size_t& pos, size_t cap, uint32_t val, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (uint32_t i = 0u; i < digits && pos + 1u < cap; ++i) {
        dst[pos++] = kHex[(val >> ((digits - 1u - i) * 4u)) & 0xFu];
    }
}

static void AppendDec(char* dst, size_t& pos, size_t cap, uint32_t val) noexcept {
    char tmp[16]{};
    size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (val % 10u)); val /= 10u; } while (val > 0u && n < sizeof(tmp));
    while (n > 0u && pos + 1u < cap) dst[pos++] = tmp[--n];
}

static void AppendStr(char* dst, size_t& pos, size_t cap, const char* s) noexcept {
    while (s && *s && pos + 1u < cap) dst[pos++] = *s++;
}

static void FormatGuidAscii(const micant::abi::MicaGuid16& g, char* out, size_t cap) noexcept {
    size_t pos = 0u;
    if (pos + 1u < cap) out[pos++] = '{';
    AppendHex(out, pos, cap, g.data1, 8u);
    if (pos + 1u < cap) out[pos++] = '-';
    AppendHex(out, pos, cap, g.data2, 4u);
    if (pos + 1u < cap) out[pos++] = '-';
    AppendHex(out, pos, cap, g.data3, 4u);
    if (pos + 1u < cap) out[pos++] = '-';
    AppendHex(out, pos, cap, g.data4[0], 2u);
    AppendHex(out, pos, cap, g.data4[1], 2u);
    if (pos + 1u < cap) out[pos++] = '-';
    for (int i = 2; i < 8; ++i) AppendHex(out, pos, cap, g.data4[i], 2u);
    if (pos + 1u < cap) out[pos++] = '}';
    if (pos < cap) out[pos] = '\0';
}

static bool CallRing0(micant::abi::MicaPnpPwrOpReq& req) noexcept {
    uint64_t st = NtPnpPowerOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) { SetLastError(ERR_INVALID_PARAMETER); return false; }
    if (req.status != 0u) { SetLastError(req.status); return false; }
    SetLastError(0u);
    return true;
}

struct ClassNameMap {
    micant::abi::MicaGuid16 guid;
    const char* name;
};

static constexpr ClassNameMap kClassNames[] = {
    { {0x4D36E97Du, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}}, "System"    },
    { {0x4D36E967u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}}, "DiskDrive" },
    { {0x4D36E96Au, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}}, "HDC"       },
    { {0x4D36E972u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}}, "Net"       },
    { {0x4D36E968u, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}}, "Display"   },
    { {0x4D36E96Cu, 0xE325u, 0x11CEu, {0xBF,0xC1,0x08,0x00,0x2B,0xE1,0x03,0x18}}, "MEDIA"     },
    { {0x36FC9E60u, 0xC465u, 0x11CFu, {0x80,0x56,0x44,0x45,0x53,0x54,0x00,0x00}}, "USB"       },
};

static bool FindDevRecord(void* hDevInfo, uint32_t devInst, micant::abi::MicaPnpDeviceRecord& outRec) noexcept {
    micant::abi::MicaPnpDeviceRecord recs[16]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_DEVICES;
    req.handle      = reinterpret_cast<uint64_t>(hDevInfo);
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return false;
    for (uint32_t i = 0u; i < req.outCount; ++i) {
        if (recs[i].devNodeId == devInst) {
            outRec = recs[i];
            return true;
        }
    }
    SetLastError(ERR_INVALID_DATA);
    return false;
}

static bool FormatDevPropertyAscii(
    const micant::abi::MicaPnpDeviceRecord& rec,
    uint32_t property,
    char* outBuf, size_t outCap,
    uint32_t& outRegType,
    bool& outMultiSz
) noexcept {
    outRegType = REG_SZ_TYPE;
    outMultiSz = false;
    size_t pos = 0u;
    switch (property) {
        case 0u:  // SPDRP_DEVICEDESC
        case 12u: // SPDRP_FRIENDLYNAME
            AppendStr(outBuf, pos, outCap, rec.deviceDesc);
            break;
        case 1u:  // SPDRP_HARDWAREID (REG_MULTI_SZ)
            outRegType = REG_MULTI_SZ_TYPE;
            outMultiSz = true;
            AppendStr(outBuf, pos, outCap, rec.hardwareId);
            break;
        case 4u:  // SPDRP_SERVICE
            AppendStr(outBuf, pos, outCap, rec.serviceName);
            break;
        case 7u:  // SPDRP_CLASS
            AppendStr(outBuf, pos, outCap, rec.className);
            break;
        case 8u:  // SPDRP_CLASSGUID
            FormatGuidAscii(rec.classGuid, outBuf, outCap);
            return true;
        case 11u: // SPDRP_MFG
            AppendStr(outBuf, pos, outCap, rec.manufacturer);
            break;
        case 13u: // SPDRP_LOCATION_INFORMATION
            if (rec.isPci) {
                AppendStr(outBuf, pos, outCap, "PCI bus ");
                AppendDec(outBuf, pos, outCap, rec.bus);
                AppendStr(outBuf, pos, outCap, ", device ");
                AppendDec(outBuf, pos, outCap, rec.dev);
                AppendStr(outBuf, pos, outCap, ", function ");
                AppendDec(outBuf, pos, outCap, rec.func);
            } else {
                AppendStr(outBuf, pos, outCap, "ACPI Root Bus");
            }
            break;
        default:
            SetLastError(ERR_INVALID_DATA);
            return false;
    }
    if (pos < outCap) outBuf[pos] = '\0';
    return true;
}

} // namespace

// ============================================================================
// 1. Device Info Set Lifecycle (SetupDiGetClassDevs*, SetupDiDestroyDeviceInfoList)
// ============================================================================

__declspec(dllexport) void* SetupDiGetClassDevsW(
    const micant::abi::MicaGuid16* classGuid,
    const wchar_t* /*enumerator*/,
    void* /*hwndParent*/,
    uint32_t flags
) noexcept {
    micant::abi::MicaPnpPwrOpReq req{};
    req.op    = micant::abi::MICA_PP_OP_OPEN_DEVINFO_SET;
    req.flags = flags;
    if (classGuid) req.guid1 = *classGuid;
    if (!CallRing0(req)) return InvalidHandleValue();
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* SetupDiGetClassDevsA(
    const micant::abi::MicaGuid16* classGuid,
    const char* /*enumerator*/,
    void* hwndParent,
    uint32_t flags
) noexcept {
    return SetupDiGetClassDevsW(classGuid, nullptr, hwndParent, flags);
}

__declspec(dllexport) void* SetupDiGetClassDevsExW(
    const micant::abi::MicaGuid16* classGuid,
    const wchar_t* enumerator,
    void* hwndParent,
    uint32_t flags,
    void* /*deviceInfoSet*/,
    const wchar_t* /*machineName*/,
    void* /*reserved*/
) noexcept {
    return SetupDiGetClassDevsW(classGuid, enumerator, hwndParent, flags);
}

__declspec(dllexport) void* SetupDiGetClassDevsExA(
    const micant::abi::MicaGuid16* classGuid,
    const char* enumerator,
    void* hwndParent,
    uint32_t flags,
    void* /*deviceInfoSet*/,
    const char* /*machineName*/,
    void* /*reserved*/
) noexcept {
    return SetupDiGetClassDevsA(classGuid, enumerator, hwndParent, flags);
}

__declspec(dllexport) int32_t SetupDiDestroyDeviceInfoList(void* deviceInfoSet) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue()) {
        SetLastError(ERR_INVALID_HANDLE);
        return 0;
    }
    micant::abi::MicaPnpPwrOpReq req{};
    req.op     = micant::abi::MICA_PP_OP_CLOSE_DEVINFO_SET;
    req.handle = reinterpret_cast<uint64_t>(deviceInfoSet);
    return CallRing0(req) ? 1 : 0;
}

// ============================================================================
// 2. Device Enumeration & Properties
// ============================================================================

__declspec(dllexport) int32_t SetupDiEnumDeviceInfo(
    void* deviceInfoSet,
    uint32_t memberIndex,
    Win64SpDevinfoData* deviceInfoData
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInfoData ||
        deviceInfoData->cbSize < sizeof(Win64SpDevinfoData)) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaPnpDeviceRecord recs[16]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_DEVICES;
    req.handle      = reinterpret_cast<uint64_t>(deviceInfoSet);
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return 0;
    if (memberIndex >= req.outCount) {
        SetLastError(ERR_NO_MORE_ITEMS);
        return 0;
    }
    deviceInfoData->ClassGuid = recs[memberIndex].classGuid;
    deviceInfoData->DevInst   = recs[memberIndex].devNodeId;
    deviceInfoData->Reserved  = static_cast<uintptr_t>(memberIndex);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiGetDeviceRegistryPropertyW(
    void* deviceInfoSet,
    const Win64SpDevinfoData* deviceInfoData,
    uint32_t property,
    uint32_t* propertyRegDataType,
    uint8_t* propertyBuffer,
    uint32_t propertyBufferSize,
    uint32_t* requiredSize
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInfoData) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaPnpDeviceRecord rec{};
    if (!FindDevRecord(deviceInfoSet, deviceInfoData->DevInst, rec)) return 0;

    char valAscii[96]{};
    uint32_t regType = REG_SZ_TYPE;
    bool multiSz = false;
    if (!FormatDevPropertyAscii(rec, property, valAscii, sizeof(valAscii), regType, multiSz)) return 0;

    size_t len = StrLenA(valAscii);
    uint32_t needBytes = static_cast<uint32_t>((len + (multiSz ? 2u : 1u)) * sizeof(wchar_t));
    if (propertyRegDataType) *propertyRegDataType = regType;
    if (requiredSize) *requiredSize = needBytes;
    if (!propertyBuffer || propertyBufferSize < needBytes) {
        SetLastError(ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    auto* dst = reinterpret_cast<wchar_t*>(propertyBuffer);
    for (size_t i = 0u; i < len; ++i) dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(valAscii[i]));
    dst[len] = L'\0';
    if (multiSz) dst[len + 1u] = L'\0';
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiGetDeviceRegistryPropertyA(
    void* deviceInfoSet,
    const Win64SpDevinfoData* deviceInfoData,
    uint32_t property,
    uint32_t* propertyRegDataType,
    uint8_t* propertyBuffer,
    uint32_t propertyBufferSize,
    uint32_t* requiredSize
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInfoData) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaPnpDeviceRecord rec{};
    if (!FindDevRecord(deviceInfoSet, deviceInfoData->DevInst, rec)) return 0;

    char valAscii[96]{};
    uint32_t regType = REG_SZ_TYPE;
    bool multiSz = false;
    if (!FormatDevPropertyAscii(rec, property, valAscii, sizeof(valAscii), regType, multiSz)) return 0;

    size_t len = StrLenA(valAscii);
    uint32_t needBytes = static_cast<uint32_t>(len + (multiSz ? 2u : 1u));
    if (propertyRegDataType) *propertyRegDataType = regType;
    if (requiredSize) *requiredSize = needBytes;
    if (!propertyBuffer || propertyBufferSize < needBytes) {
        SetLastError(ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (size_t i = 0u; i < len; ++i) propertyBuffer[i] = static_cast<uint8_t>(valAscii[i]);
    propertyBuffer[len] = 0u;
    if (multiSz) propertyBuffer[len + 1u] = 0u;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiGetDeviceInstanceIdW(
    void* deviceInfoSet,
    const Win64SpDevinfoData* deviceInfoData,
    wchar_t* deviceInstanceId,
    uint32_t deviceInstanceIdSize,
    uint32_t* requiredSize
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInfoData) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaPnpDeviceRecord rec{};
    if (!FindDevRecord(deviceInfoSet, deviceInfoData->DevInst, rec)) return 0;

    size_t len = StrLenA(rec.instanceId);
    uint32_t needChars = static_cast<uint32_t>(len + 1u);
    if (requiredSize) *requiredSize = needChars;
    if (!deviceInstanceId || deviceInstanceIdSize < needChars) {
        SetLastError(ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (size_t i = 0u; i < len; ++i) deviceInstanceId[i] = static_cast<wchar_t>(static_cast<uint8_t>(rec.instanceId[i]));
    deviceInstanceId[len] = L'\0';
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiGetDeviceInstanceIdA(
    void* deviceInfoSet,
    const Win64SpDevinfoData* deviceInfoData,
    char* deviceInstanceId,
    uint32_t deviceInstanceIdSize,
    uint32_t* requiredSize
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInfoData) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaPnpDeviceRecord rec{};
    if (!FindDevRecord(deviceInfoSet, deviceInfoData->DevInst, rec)) return 0;

    size_t len = StrLenA(rec.instanceId);
    uint32_t needChars = static_cast<uint32_t>(len + 1u);
    if (requiredSize) *requiredSize = needChars;
    if (!deviceInstanceId || deviceInstanceIdSize < needChars) {
        SetLastError(ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (size_t i = 0u; i < len; ++i) deviceInstanceId[i] = rec.instanceId[i];
    deviceInstanceId[len] = '\0';
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 3. Device Interface Enumeration & Detail Queries
// ============================================================================

__declspec(dllexport) int32_t SetupDiEnumDeviceInterfaces(
    void* deviceInfoSet,
    const Win64SpDevinfoData* /*deviceInfoData*/,
    const micant::abi::MicaGuid16* interfaceClassGuid,
    uint32_t memberIndex,
    Win64SpDeviceInterfaceData* deviceInterfaceData
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !interfaceClassGuid ||
        !deviceInterfaceData || deviceInterfaceData->cbSize < sizeof(Win64SpDeviceInterfaceData)) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaDeviceInterfaceRecord recs[16]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_INTERFACES;
    req.handle      = reinterpret_cast<uint64_t>(deviceInfoSet);
    req.guid1       = *interfaceClassGuid;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return 0;
    if (memberIndex >= req.outCount) {
        SetLastError(ERR_NO_MORE_ITEMS);
        return 0;
    }
    deviceInterfaceData->InterfaceClassGuid = recs[memberIndex].interfaceGuid;
    deviceInterfaceData->Flags              = recs[memberIndex].flags;
    deviceInterfaceData->Reserved           = static_cast<uintptr_t>(memberIndex);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiGetDeviceInterfaceDetailW(
    void* deviceInfoSet,
    const Win64SpDeviceInterfaceData* deviceInterfaceData,
    Win64SpDeviceInterfaceDetailDataW* detailData,
    uint32_t detailDataSize,
    uint32_t* requiredSize,
    Win64SpDevinfoData* deviceInfoData
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInterfaceData) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaDeviceInterfaceRecord recs[16]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_INTERFACES;
    req.handle      = reinterpret_cast<uint64_t>(deviceInfoSet);
    req.guid1       = deviceInterfaceData->InterfaceClassGuid;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return 0;

    uint32_t idx = static_cast<uint32_t>(deviceInterfaceData->Reserved);
    if (idx >= req.outCount) {
        SetLastError(ERR_NO_MORE_ITEMS);
        return 0;
    }
    size_t len = StrLenA(recs[idx].symbolicLink);
    uint32_t needBytes = static_cast<uint32_t>(4u + (len + 1u) * sizeof(wchar_t));
    if (requiredSize) *requiredSize = needBytes;
    if (!detailData || detailDataSize < needBytes) {
        SetLastError(ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (size_t i = 0u; i < len; ++i) {
        detailData->DevicePath[i] = static_cast<wchar_t>(static_cast<uint8_t>(recs[idx].symbolicLink[i]));
    }
    detailData->DevicePath[len] = L'\0';
    if (deviceInfoData && deviceInfoData->cbSize >= sizeof(Win64SpDevinfoData)) {
        deviceInfoData->DevInst = recs[idx].devNodeId;
        deviceInfoData->ClassGuid = recs[idx].interfaceGuid;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiGetDeviceInterfaceDetailA(
    void* deviceInfoSet,
    const Win64SpDeviceInterfaceData* deviceInterfaceData,
    Win64SpDeviceInterfaceDetailDataA* detailData,
    uint32_t detailDataSize,
    uint32_t* requiredSize,
    Win64SpDevinfoData* deviceInfoData
) noexcept {
    if (!deviceInfoSet || deviceInfoSet == InvalidHandleValue() || !deviceInterfaceData) {
        SetLastError(ERR_INVALID_PARAMETER);
        return 0;
    }
    micant::abi::MicaDeviceInterfaceRecord recs[16]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_INTERFACES;
    req.handle      = reinterpret_cast<uint64_t>(deviceInfoSet);
    req.guid1       = deviceInterfaceData->InterfaceClassGuid;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (!CallRing0(req)) return 0;

    uint32_t idx = static_cast<uint32_t>(deviceInterfaceData->Reserved);
    if (idx >= req.outCount) {
        SetLastError(ERR_NO_MORE_ITEMS);
        return 0;
    }
    size_t len = StrLenA(recs[idx].symbolicLink);
    uint32_t needBytes = static_cast<uint32_t>(4u + (len + 1u));
    if (requiredSize) *requiredSize = needBytes;
    if (!detailData || detailDataSize < needBytes) {
        SetLastError(ERR_INSUFFICIENT_BUFFER);
        return 0;
    }
    for (size_t i = 0u; i < len; ++i) detailData->DevicePath[i] = recs[idx].symbolicLink[i];
    detailData->DevicePath[len] = '\0';
    if (deviceInfoData && deviceInfoData->cbSize >= sizeof(Win64SpDevinfoData)) {
        deviceInfoData->DevInst = recs[idx].devNodeId;
        deviceInfoData->ClassGuid = recs[idx].interfaceGuid;
    }
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 4. Device Setup Class Name / GUID Lookups
// ============================================================================

__declspec(dllexport) int32_t SetupDiClassNameFromGuidW(
    const micant::abi::MicaGuid16* classGuid,
    wchar_t* className,
    uint32_t classNameSize,
    uint32_t* requiredSize
) noexcept {
    if (!classGuid) { SetLastError(ERR_INVALID_PARAMETER); return 0; }
    const char* found = nullptr;
    for (size_t i = 0u; i < sizeof(kClassNames) / sizeof(kClassNames[0]); ++i) {
        if (GuidEq(*classGuid, kClassNames[i].guid)) { found = kClassNames[i].name; break; }
    }
    if (!found) { SetLastError(ERR_INVALID_DATA); return 0; }
    size_t len = StrLenA(found);
    uint32_t needChars = static_cast<uint32_t>(len + 1u);
    if (requiredSize) *requiredSize = needChars;
    if (!className || classNameSize < needChars) { SetLastError(ERR_INSUFFICIENT_BUFFER); return 0; }
    for (size_t i = 0u; i < len; ++i) className[i] = static_cast<wchar_t>(static_cast<uint8_t>(found[i]));
    className[len] = L'\0';
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiClassNameFromGuidA(
    const micant::abi::MicaGuid16* classGuid,
    char* className,
    uint32_t classNameSize,
    uint32_t* requiredSize
) noexcept {
    if (!classGuid) { SetLastError(ERR_INVALID_PARAMETER); return 0; }
    const char* found = nullptr;
    for (size_t i = 0u; i < sizeof(kClassNames) / sizeof(kClassNames[0]); ++i) {
        if (GuidEq(*classGuid, kClassNames[i].guid)) { found = kClassNames[i].name; break; }
    }
    if (!found) { SetLastError(ERR_INVALID_DATA); return 0; }
    size_t len = StrLenA(found);
    uint32_t needChars = static_cast<uint32_t>(len + 1u);
    if (requiredSize) *requiredSize = needChars;
    if (!className || classNameSize < needChars) { SetLastError(ERR_INSUFFICIENT_BUFFER); return 0; }
    for (size_t i = 0u; i < len; ++i) className[i] = found[i];
    className[len] = '\0';
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t SetupDiClassGuidsFromNameW(
    const wchar_t* className,
    micant::abi::MicaGuid16* classGuidList,
    uint32_t classGuidListSize,
    uint32_t* requiredSize
) noexcept {
    if (!className || !requiredSize) { SetLastError(ERR_INVALID_PARAMETER); return 0; }
    uint32_t found = 0u;
    for (size_t i = 0u; i < sizeof(kClassNames) / sizeof(kClassNames[0]); ++i) {
        if (StrEqCIW(className, kClassNames[i].name)) {
            if (classGuidList && found < classGuidListSize) classGuidList[found] = kClassNames[i].guid;
            ++found;
        }
    }
    *requiredSize = found;
    if (found > classGuidListSize) { SetLastError(ERR_INSUFFICIENT_BUFFER); return 0; }
    SetLastError(0u);
    return 1;
}

} // extern "C"
