/**
 * @file powrprof.cpp
 * @brief Sovereign Windows NT x64 Power Profile DLL (C:\Windows\System32\powrprof.dll, 32nd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0
 * BareMetalPnpPower76Engine (SSN 0x108), ACPI Power Manager, and live 4-core SMP telemetry.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/pnp_power76.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtPnpPowerOpMica(micant::abi::MicaPnpPwrOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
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
// Binary-Exact Win64 Power ABI Structs (Verified Against Windows x64 powrprof.h)
// ============================================================================

struct Win64SystemPowerCapabilities {
    uint8_t  PowerButtonPresent;          // +0
    uint8_t  SleepButtonPresent;          // +1
    uint8_t  LidPresent;                  // +2
    uint8_t  SystemS1;                    // +3
    uint8_t  SystemS2;                    // +4
    uint8_t  SystemS3;                    // +5
    uint8_t  SystemS4;                    // +6
    uint8_t  SystemS5;                    // +7
    uint8_t  HiberFilePresent;            // +8
    uint8_t  FullWake;                    // +9
    uint8_t  VideoDimPresent;             // +10
    uint8_t  ApmPresent;                  // +11
    uint8_t  UpsPresent;                  // +12
    uint8_t  ThermalControl;              // +13
    uint8_t  ProcessorThrottle;           // +14
    uint8_t  ProcessorMinThrottle;        // +15
    uint8_t  ProcessorMaxThrottle;        // +16
    uint8_t  FastSystemS4;                // +17
    uint8_t  Hiberboot;                   // +18
    uint8_t  WakeAlarmPresent;            // +19
    uint8_t  AoAc;                        // +20
    uint8_t  DiskSpinDown;                // +21
    uint8_t  HiberFileType;               // +22
    uint8_t  AoAcConnectivitySupported;   // +23
    uint8_t  spare3[6];                   // +24..29
    uint8_t  SystemBatteriesPresent;      // +30
    uint8_t  BatteriesAreShortTerm;       // +31
    uint8_t  BatteryScale[24];            // +32..55 (3 * 8 B)
    uint32_t AcOnLineWake;                // +56
    uint32_t SoftLidWake;                 // +60
    uint32_t RtcWake;                     // +64
    uint32_t MinDeviceWakeState;          // +68
    uint32_t DefaultLowLatencyWake;       // +72
};
static_assert(sizeof(Win64SystemPowerCapabilities) == 76);

struct Win64SystemBatteryState {
    uint8_t  AcOnLine;           // +0
    uint8_t  BatteryPresent;     // +1
    uint8_t  Charging;           // +2
    uint8_t  Discharging;        // +3
    uint8_t  Spare1[3];          // +4..6
    uint8_t  Tag;                // +7
    uint32_t MaxCapacity;        // +8
    uint32_t RemainingCapacity;  // +12
    uint32_t Rate;               // +16
    uint32_t EstimatedTime;      // +20
    uint32_t DefaultAlert1;      // +24
    uint32_t DefaultAlert2;      // +28
};
static_assert(sizeof(Win64SystemBatteryState) == 32);

struct Win64ProcessorPowerInformation {
    uint32_t Number;
    uint32_t MaxMhz;
    uint32_t CurrentMhz;
    uint32_t MhzLimit;
    uint32_t MaxIdleState;
    uint32_t CurrentIdleState;
};
static_assert(sizeof(Win64ProcessorPowerInformation) == 24);

struct Win64SystemPowerInformation {
    uint32_t MaxIdlenessAllowed;
    uint32_t Idleness;
    uint32_t TimeRemaining;
    uint8_t  CoolingMode;
    uint8_t  pad[3];
};
static_assert(sizeof(Win64SystemPowerInformation) == 16);

namespace {

static constexpr uint32_t LPTR_FLAGS              = 0x0040u;
static constexpr uint32_t ERR_INVALID_PARAMETER   = 87u;
static constexpr uint32_t ERR_MORE_DATA           = 234u;
static constexpr uint32_t ERR_NO_MORE_ITEMS       = 259u;
static constexpr uint32_t ERR_NOT_ENOUGH_MEMORY   = 8u;

static constexpr micant::abi::MicaGuid16 kGuidProcMinThrottle =
    {0x893DEE8Eu, 0x2BEFu, 0x41E0u, {0x89,0xC6,0xB5,0x5D,0x09,0x29,0x96,0x4C}};
static constexpr micant::abi::MicaGuid16 kGuidProcMaxThrottle =
    {0xBC5038F7u, 0x23E0u, 0x4960u, {0x96,0xDA,0x33,0xAB,0xAF,0x59,0x35,0xEC}};
static constexpr micant::abi::MicaGuid16 kGuidVideoIdleTimeout =
    {0x3C0BC021u, 0xC8A8u, 0x4E07u, {0xA9,0x73,0x6B,0x14,0xCB,0xCB,0x2B,0x7E}};

static bool GuidEq(const micant::abi::MicaGuid16& a, const micant::abi::MicaGuid16& b) noexcept {
    const auto* pa = reinterpret_cast<const uint8_t*>(&a);
    const auto* pb = reinterpret_cast<const uint8_t*>(&b);
    for (size_t i = 0u; i < 16u; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

static size_t StrLenA(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static uint32_t CallRing0Status(micant::abi::MicaPnpPwrOpReq& req) noexcept {
    uint64_t st = NtPnpPowerOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return ERR_INVALID_PARAMETER;
    return req.status;
}

static bool FetchPowerCaps(micant::abi::MicaPowerCapsRecord& caps) noexcept {
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_QUERY_POWER_CAPS;
    req.outBufVa    = reinterpret_cast<uint64_t>(&caps);
    req.outBufBytes = sizeof(caps);
    return CallRing0Status(req) == 0u;
}

static uint32_t MapSettingKey(const micant::abi::MicaGuid16* settingGuid, bool isAc) noexcept {
    if (!settingGuid) return 0u;
    if (GuidEq(*settingGuid, kGuidProcMinThrottle)) {
        return isAc ? micant::abi::MICA_PWR_VAL_AC_MIN_THROTTLE : micant::abi::MICA_PWR_VAL_DC_MIN_THROTTLE;
    }
    if (GuidEq(*settingGuid, kGuidProcMaxThrottle)) {
        return isAc ? micant::abi::MICA_PWR_VAL_AC_MAX_THROTTLE : micant::abi::MICA_PWR_VAL_DC_MAX_THROTTLE;
    }
    if (GuidEq(*settingGuid, kGuidVideoIdleTimeout)) {
        return isAc ? micant::abi::MICA_PWR_VAL_AC_DISPLAY_IDLE : micant::abi::MICA_PWR_VAL_DC_DISPLAY_IDLE;
    }
    return 0u;
}

} // namespace

// ============================================================================
// 1. CallNtPowerInformation & Capability Queries
// ============================================================================

__declspec(dllexport) int32_t CallNtPowerInformation(
    uint32_t informationLevel,
    void* /*inputBuffer*/,
    uint32_t /*inputBufferLength*/,
    void* outputBuffer,
    uint32_t outputBufferLength
) noexcept {
    micant::abi::MicaPowerCapsRecord caps{};
    if (!FetchPowerCaps(caps)) return static_cast<int32_t>(0xC0000001u);

    switch (informationLevel) {
        case 4u: { // SystemPowerCapabilities
            if (!outputBuffer || outputBufferLength < sizeof(Win64SystemPowerCapabilities)) {
                return static_cast<int32_t>(0xC0000023u); // STATUS_BUFFER_TOO_SMALL
            }
            Win64SystemPowerCapabilities spc{};
            spc.PowerButtonPresent     = caps.powerButtonPresent;
            spc.SleepButtonPresent     = caps.sleepButtonPresent;
            spc.LidPresent             = caps.lidPresent;
            spc.SystemS1               = caps.systemS1;
            spc.SystemS2               = caps.systemS2;
            spc.SystemS3               = caps.systemS3;
            spc.SystemS4               = caps.systemS4;
            spc.SystemS5               = caps.systemS5;
            spc.ThermalControl         = caps.thermalControl;
            spc.ProcessorThrottle      = caps.processorThrottle;
            spc.ProcessorMinThrottle   = 5u;
            spc.ProcessorMaxThrottle   = 100u;
            spc.SystemBatteriesPresent = caps.batteriesPresent;
            spc.AcOnLineWake           = 1u;
            spc.RtcWake                = caps.systemS3 ? 4u : 1u;
            spc.MinDeviceWakeState     = 1u;
            spc.DefaultLowLatencyWake  = 1u;
            memcpy(outputBuffer, &spc, sizeof(spc));
            return 0;
        }
        case 5u: { // SystemBatteryState
            if (!outputBuffer || outputBufferLength < sizeof(Win64SystemBatteryState)) {
                return static_cast<int32_t>(0xC0000023u);
            }
            Win64SystemBatteryState sbs{};
            sbs.AcOnLine          = caps.acOnLine;
            sbs.BatteryPresent    = caps.batteriesPresent;
            sbs.Charging          = caps.charging;
            sbs.Discharging       = caps.discharging;
            sbs.MaxCapacity       = caps.maxCapacity;
            sbs.RemainingCapacity = caps.remainingCapacity;
            sbs.Rate              = caps.batteryRate;
            sbs.EstimatedTime     = caps.estimatedTime;
            memcpy(outputBuffer, &sbs, sizeof(sbs));
            return 0;
        }
        case 11u: { // ProcessorInformation (array of N * 24-byte PROCESSOR_POWER_INFORMATION)
            uint32_t nCpus = caps.cpuCount ? caps.cpuCount : 1u;
            uint32_t needBytes = nCpus * static_cast<uint32_t>(sizeof(Win64ProcessorPowerInformation));
            if (!outputBuffer || outputBufferLength < needBytes) {
                return static_cast<int32_t>(0xC0000023u);
            }
            auto* arr = static_cast<Win64ProcessorPowerInformation*>(outputBuffer);
            for (uint32_t i = 0u; i < nCpus; ++i) {
                arr[i].Number           = i;
                arr[i].MaxMhz           = caps.nominalMhz;
                arr[i].CurrentMhz       = caps.currentMhz;
                arr[i].MhzLimit         = caps.limitMhz;
                arr[i].MaxIdleState     = 2u;
                arr[i].CurrentIdleState = 1u;
            }
            return 0;
        }
        case 12u: { // SystemPowerInformation
            if (!outputBuffer || outputBufferLength < sizeof(Win64SystemPowerInformation)) {
                return static_cast<int32_t>(0xC0000023u);
            }
            Win64SystemPowerInformation spi{};
            spi.MaxIdlenessAllowed = 50u;
            spi.Idleness           = 0u;
            spi.TimeRemaining      = 0u;
            spi.CoolingMode        = 0u; // Active cooling
            memcpy(outputBuffer, &spi, sizeof(spi));
            return 0;
        }
        default:
            return static_cast<int32_t>(0xC000000Du);
    }
}

__declspec(dllexport) uint8_t GetPwrCapabilities(Win64SystemPowerCapabilities* lpspc) noexcept {
    if (!lpspc) { SetLastError(ERR_INVALID_PARAMETER); return 0u; }
    int32_t st = CallNtPowerInformation(4u, nullptr, 0u, lpspc, sizeof(*lpspc));
    SetLastError((st == 0) ? 0u : ERR_INVALID_PARAMETER);
    return (st == 0) ? 1u : 0u;
}

__declspec(dllexport) uint8_t IsPwrSuspendAllowed() noexcept {
    micant::abi::MicaPowerCapsRecord caps{};
    return (FetchPowerCaps(caps) && caps.systemS3) ? 1u : 0u;
}

__declspec(dllexport) uint8_t IsPwrHibernateAllowed() noexcept {
    micant::abi::MicaPowerCapsRecord caps{};
    return (FetchPowerCaps(caps) && caps.systemS4) ? 1u : 0u;
}

__declspec(dllexport) uint8_t IsPwrShutdownAllowed() noexcept {
    micant::abi::MicaPowerCapsRecord caps{};
    return (FetchPowerCaps(caps) && caps.systemS5) ? 1u : 0u;
}

__declspec(dllexport) uint32_t PowerDeterminePlatformRole() noexcept {
    micant::abi::MicaPowerCapsRecord caps{};
    return FetchPowerCaps(caps) ? caps.platformRole : 3u;
}

__declspec(dllexport) uint32_t PowerDeterminePlatformRoleEx(uint32_t /*version*/) noexcept {
    return PowerDeterminePlatformRole();
}

// ============================================================================
// 2. Power Schemes (PowerGetActiveScheme, PowerSetActiveScheme, PowerEnumerate,
//    PowerReadFriendlyName, PowerRead/Write AC/DC ValueIndex)
// ============================================================================

__declspec(dllexport) uint32_t PowerGetActiveScheme(
    void* /*userRootPowerKey*/,
    micant::abi::MicaGuid16** activePolicyGuid
) noexcept {
    if (!activePolicyGuid) return ERR_INVALID_PARAMETER;
    *activePolicyGuid = nullptr;
    micant::abi::MicaPnpPwrOpReq req{};
    req.op = micant::abi::MICA_PP_OP_GET_ACTIVE_SCHEME;
    uint32_t err = CallRing0Status(req);
    if (err != 0u) return err;

    auto* g = static_cast<micant::abi::MicaGuid16*>(LocalAlloc(LPTR_FLAGS, sizeof(micant::abi::MicaGuid16)));
    if (!g) return ERR_NOT_ENOUGH_MEMORY;
    *g = req.guid1;
    *activePolicyGuid = g;
    return 0u;
}

__declspec(dllexport) uint32_t PowerSetActiveScheme(
    void* /*userRootPowerKey*/,
    const micant::abi::MicaGuid16* schemeGuid
) noexcept {
    if (!schemeGuid) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPnpPwrOpReq req{};
    req.op    = micant::abi::MICA_PP_OP_SET_ACTIVE_SCHEME;
    req.guid1 = *schemeGuid;
    return CallRing0Status(req);
}

__declspec(dllexport) uint32_t PowerEnumerate(
    void* /*rootPowerKey*/,
    const micant::abi::MicaGuid16* /*schemeGuid*/,
    const micant::abi::MicaGuid16* /*subGroupGuid*/,
    uint32_t accessFlags,
    uint32_t index,
    uint8_t* buffer,
    uint32_t* bufferSize
) noexcept {
    if (!bufferSize || accessFlags != 16u /*ACCESS_SCHEME*/) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPowerSchemeRecord recs[8]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_SCHEMES;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    uint32_t err = CallRing0Status(req);
    if (err != 0u) return err;
    if (index >= req.outCount) return ERR_NO_MORE_ITEMS;

    uint32_t need = static_cast<uint32_t>(sizeof(micant::abi::MicaGuid16));
    if (!buffer || *bufferSize < need) {
        *bufferSize = need;
        return ERR_MORE_DATA;
    }
    memcpy(buffer, &recs[index].schemeGuid, need);
    *bufferSize = need;
    return 0u;
}

__declspec(dllexport) uint32_t PowerReadFriendlyName(
    void* /*rootPowerKey*/,
    const micant::abi::MicaGuid16* schemeGuid,
    const micant::abi::MicaGuid16* /*subGroupGuid*/,
    const micant::abi::MicaGuid16* /*settingGuid*/,
    uint8_t* buffer,
    uint32_t* bufferSize
) noexcept {
    if (!bufferSize || !schemeGuid) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPowerSchemeRecord recs[8]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_SCHEMES;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    uint32_t err = CallRing0Status(req);
    if (err != 0u) return err;

    for (uint32_t i = 0u; i < req.outCount; ++i) {
        if (GuidEq(recs[i].schemeGuid, *schemeGuid)) {
            size_t len = StrLenA(recs[i].friendlyName);
            uint32_t needBytes = static_cast<uint32_t>((len + 1u) * sizeof(wchar_t));
            if (!buffer || *bufferSize < needBytes) {
                *bufferSize = needBytes;
                return ERR_MORE_DATA;
            }
            auto* dst = reinterpret_cast<wchar_t*>(buffer);
            for (size_t j = 0u; j < len; ++j) dst[j] = static_cast<wchar_t>(static_cast<uint8_t>(recs[i].friendlyName[j]));
            dst[len] = L'\0';
            *bufferSize = needBytes;
            return 0u;
        }
    }
    return 2u; // ERROR_FILE_NOT_FOUND
}

__declspec(dllexport) uint32_t PowerReadACValueIndex(
    void* /*rootPowerKey*/,
    const micant::abi::MicaGuid16* schemeGuid,
    const micant::abi::MicaGuid16* /*subGroupGuid*/,
    const micant::abi::MicaGuid16* settingGuid,
    uint32_t* acValueIndex
) noexcept {
    if (!acValueIndex) return ERR_INVALID_PARAMETER;
    uint32_t key = MapSettingKey(settingGuid, true);
    if (key == 0u) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPnpPwrOpReq req{};
    req.op     = micant::abi::MICA_PP_OP_READ_SCHEME_VALUE;
    req.param1 = key;
    if (schemeGuid) req.guid1 = *schemeGuid;
    uint32_t err = CallRing0Status(req);
    if (err == 0u) *acValueIndex = req.param2;
    return err;
}

__declspec(dllexport) uint32_t PowerWriteACValueIndex(
    void* /*rootPowerKey*/,
    const micant::abi::MicaGuid16* schemeGuid,
    const micant::abi::MicaGuid16* /*subGroupGuid*/,
    const micant::abi::MicaGuid16* settingGuid,
    uint32_t acValueIndex
) noexcept {
    uint32_t key = MapSettingKey(settingGuid, true);
    if (key == 0u) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPnpPwrOpReq req{};
    req.op     = micant::abi::MICA_PP_OP_WRITE_SCHEME_VALUE;
    req.param1 = key;
    req.param2 = acValueIndex;
    if (schemeGuid) req.guid1 = *schemeGuid;
    return CallRing0Status(req);
}

__declspec(dllexport) uint32_t PowerReadDCValueIndex(
    void* /*rootPowerKey*/,
    const micant::abi::MicaGuid16* schemeGuid,
    const micant::abi::MicaGuid16* /*subGroupGuid*/,
    const micant::abi::MicaGuid16* settingGuid,
    uint32_t* dcValueIndex
) noexcept {
    if (!dcValueIndex) return ERR_INVALID_PARAMETER;
    uint32_t key = MapSettingKey(settingGuid, false);
    if (key == 0u) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPnpPwrOpReq req{};
    req.op     = micant::abi::MICA_PP_OP_READ_SCHEME_VALUE;
    req.param1 = key;
    if (schemeGuid) req.guid1 = *schemeGuid;
    uint32_t err = CallRing0Status(req);
    if (err == 0u) *dcValueIndex = req.param2;
    return err;
}

__declspec(dllexport) uint32_t PowerWriteDCValueIndex(
    void* /*rootPowerKey*/,
    const micant::abi::MicaGuid16* schemeGuid,
    const micant::abi::MicaGuid16* /*subGroupGuid*/,
    const micant::abi::MicaGuid16* settingGuid,
    uint32_t dcValueIndex
) noexcept {
    uint32_t key = MapSettingKey(settingGuid, false);
    if (key == 0u) return ERR_INVALID_PARAMETER;
    micant::abi::MicaPnpPwrOpReq req{};
    req.op     = micant::abi::MICA_PP_OP_WRITE_SCHEME_VALUE;
    req.param1 = key;
    req.param2 = dcValueIndex;
    if (schemeGuid) req.guid1 = *schemeGuid;
    return CallRing0Status(req);
}

__declspec(dllexport) uint8_t GetActivePwrScheme(uint32_t* puiID) noexcept {
    if (!puiID) { SetLastError(ERR_INVALID_PARAMETER); return 0u; }
    micant::abi::MicaPowerSchemeRecord recs[8]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_SCHEMES;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (CallRing0Status(req) != 0u) return 0u;
    for (uint32_t i = 0u; i < req.outCount; ++i) {
        if (recs[i].isActive) { *puiID = i; SetLastError(0u); return 1u; }
    }
    *puiID = 0u;
    SetLastError(0u);
    return 1u;
}

__declspec(dllexport) uint8_t SetActivePwrScheme(uint32_t uiID, void* /*pGlobalPowerPolicy*/, void* /*pPowerPolicy*/) noexcept {
    micant::abi::MicaPowerSchemeRecord recs[8]{};
    micant::abi::MicaPnpPwrOpReq req{};
    req.op          = micant::abi::MICA_PP_OP_ENUM_SCHEMES;
    req.outBufVa    = reinterpret_cast<uint64_t>(recs);
    req.outBufBytes = sizeof(recs);
    if (CallRing0Status(req) != 0u || uiID >= req.outCount) { SetLastError(ERR_INVALID_PARAMETER); return 0u; }
    uint32_t err = PowerSetActiveScheme(nullptr, &recs[uiID].schemeGuid);
    SetLastError(err);
    return (err == 0u) ? 1u : 0u;
}

} // extern "C"
