// ============================================================================
// MicaNT: LANDMARK #100 Sovereign System32 Known DLL — slc.dll
// (Windows Software Licensing Client, tools/dlls/slc.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtRmSlcSfcSensOpMica
// & kernel32.dll LocalAlloc for caller-freed policy buffers).
// Exact Win64 ABI parity with <slpublic.h>.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtRmSlcSfcSensOpMica(
    micant::abi::MicaRmSlcSfcSensOpReq* req,
    size_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;

struct SLC_GUID {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

namespace {

void wideToAscii(const uint16_t* w, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (w) {
        while (i + 1u < cap && w[i] != 0u) {
            dst[i] = (w[i] < 128u) ? static_cast<char>(w[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

} // namespace

__declspec(dllexport) int32_t SLOpen(void** phSLC) noexcept {
    if (!phSLC) return static_cast<int32_t>(0x80070057u); // E_INVALIDARG
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SLC_OPEN;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu); // E_OUTOFMEMORY
    }
    *phSLC = reinterpret_cast<void*>(req.handle);
    return 0; // S_OK
}

__declspec(dllexport) int32_t SLClose(void* hSLC) noexcept {
    if (!hSLC) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_SLC_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hSLC);
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) {
        return static_cast<int32_t>(0x80070006u); // E_HANDLE
    }
    return 0;
}

__declspec(dllexport) int32_t SLGetWindowsInformation(
    const uint16_t* pwszValueName,
    uint32_t*       peDataType,
    uint32_t*       pcbValue,
    uint8_t**       ppbValue
) noexcept {
    if (!pwszValueName || !pcbValue || !ppbValue) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SLC_QUERY;
    wideToAscii(pwszValueName, req.text, sizeof(req.text));
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) {
        return static_cast<int32_t>(0xC004F012u); // SL_E_VALUE_NOT_FOUND
    }
    uint32_t len = req.outVal2;
    if (len == 0u || len > 96u) return static_cast<int32_t>(0xC004F012u);
    auto* buf = static_cast<uint8_t*>(LocalAlloc(0x0040u /*LPTR*/, len));
    if (!buf) return static_cast<int32_t>(0x8007000Eu);
    for (uint32_t i = 0; i < len; ++i) buf[i] = req.payload[i];
    if (peDataType) *peDataType = req.outVal1;
    *pcbValue = len;
    *ppbValue = buf;
    return 0;
}

__declspec(dllexport) int32_t SLGetWindowsInformationDWORD(
    const uint16_t* pwszValueName,
    uint32_t*       pdwValue
) noexcept {
    if (!pwszValueName || !pdwValue) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SLC_QUERY;
    wideToAscii(pwszValueName, req.text, sizeof(req.text));
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) {
        return static_cast<int32_t>(0xC004F012u);
    }
    if (req.outVal1 != 4u || req.outVal2 < 4u) {
        return static_cast<int32_t>(0xC004F015u); // SL_E_DATATYPE_MISMATCHED
    }
    *pdwValue = static_cast<uint32_t>(req.payload[0]) |
                (static_cast<uint32_t>(req.payload[1]) << 8) |
                (static_cast<uint32_t>(req.payload[2]) << 16) |
                (static_cast<uint32_t>(req.payload[3]) << 24);
    return 0;
}

__declspec(dllexport) int32_t SLGetGenuineInformation(
    const SLC_GUID* /*pAppId*/,
    const uint16_t* pwszValueName,
    uint32_t*       peDataType,
    uint32_t*       pcbValue,
    uint8_t**       ppbValue
) noexcept {
    return SLGetWindowsInformation(pwszValueName, peDataType, pcbValue, ppbValue);
}

__declspec(dllexport) int32_t SLSetGenuineInformation(
    const SLC_GUID* /*pAppId*/,
    const uint16_t* pwszValueName,
    uint32_t        eDataType,
    uint32_t        cbValue,
    const uint8_t*  pbValue
) noexcept {
    if (!pwszValueName || !pbValue || cbValue == 0u || cbValue > 64u) {
        return static_cast<int32_t>(0x80070057u);
    }
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_SLC_SET;
    req.param1 = eDataType;
    req.param2 = cbValue;
    wideToAscii(pwszValueName, req.text, sizeof(req.text));
    for (uint32_t i = 0; i < cbValue; ++i) req.payload[i] = pbValue[i];
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    return 0;
}

__declspec(dllexport) int32_t SLGetPolicyInformation(
    void*           /*hSLC*/,
    const uint16_t* pwszValueName,
    uint32_t*       peDataType,
    uint32_t*       pcbValue,
    uint8_t**       ppbValue
) noexcept {
    return SLGetWindowsInformation(pwszValueName, peDataType, pcbValue, ppbValue);
}

__declspec(dllexport) int32_t SLGetPolicyInformationDWORD(
    void*           /*hSLC*/,
    const uint16_t* pwszValueName,
    uint32_t*       pdwValue
) noexcept {
    return SLGetWindowsInformationDWORD(pwszValueName, pdwValue);
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept {
    return 1;
}

} // extern "C"
