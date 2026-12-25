/**
 * @file cfgmgr32.cpp
 * @brief Sovereign Windows NT x64 PnP Configuration Manager DLL
 *        (C:\Windows\System32\cfgmgr32.dll, 47th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll via PE32+ IAT, bridging genuine Win64 <cfgmgr32.h> APIs
 * directly into Ring-0 BareMetalCfgHidAuthzPdh84Engine (SSN 0x118).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCfgHidAuthzPdhOpMica(micant::abi::MicaCfgHidAuthzPdhOpReq* req, uint32_t reqLen) noexcept;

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

static void WideToAscii(const wchar_t* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) {
            uint16_t c = static_cast<uint16_t>(src[i]);
            dst[i] = (c < 128u) ? static_cast<char>(c) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

static void AsciiToWideN(const char* src, size_t len, wchar_t* dst) noexcept {
    for (size_t i = 0u; i < len; ++i) dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
}

static uint32_t Call84(micant::abi::MicaCfgHidAuthzPdhOpReq& req) noexcept {
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL) return micant::abi::MICA_CR_INVALID_POINTER;
    return req.status;
}

} // namespace

__declspec(dllexport) uint16_t CM_Get_Version() noexcept { return 0x0400u; }

__declspec(dllexport) uint32_t CM_Locate_DevNodeA(uint32_t* pdnDevInst, const char* pDeviceID, uint32_t ulFlags) noexcept {
    if (!pdnDevInst) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op    = micant::abi::MICA_M84_OP_CM_LOCATE;
    req.flags = ulFlags;
    if (pDeviceID) {
        size_t i = 0u;
        while (pDeviceID[i] && i + 1u < sizeof(req.pathA)) { req.pathA[i] = pDeviceID[i]; ++i; }
        req.pathA[i] = '\0';
    }
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) *pdnDevInst = req.param2;
    return cr;
}

__declspec(dllexport) uint32_t CM_Locate_DevNodeW(uint32_t* pdnDevInst, const wchar_t* pDeviceID, uint32_t ulFlags) noexcept {
    char idA[96]{};
    if (pDeviceID) WideToAscii(pDeviceID, idA, sizeof(idA));
    return CM_Locate_DevNodeA(pdnDevInst, pDeviceID ? idA : nullptr, ulFlags);
}

__declspec(dllexport) uint32_t CM_Get_Child(uint32_t* pdnDevInst, uint32_t dnDevInst, uint32_t ulFlags) noexcept {
    if (!pdnDevInst) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_CM_GET_CHILD;
    req.flags  = ulFlags;
    req.param1 = dnDevInst;
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) *pdnDevInst = req.param2;
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_Sibling(uint32_t* pdnDevInst, uint32_t dnDevInst, uint32_t ulFlags) noexcept {
    if (!pdnDevInst) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_CM_GET_SIBLING;
    req.flags  = ulFlags;
    req.param1 = dnDevInst;
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) *pdnDevInst = req.param2;
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_Parent(uint32_t* pdnDevInst, uint32_t dnDevInst, uint32_t ulFlags) noexcept {
    if (!pdnDevInst) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_CM_GET_PARENT;
    req.flags  = ulFlags;
    req.param1 = dnDevInst;
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) *pdnDevInst = req.param2;
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_DevNode_Status(
    uint32_t* pulStatus, uint32_t* pulProblemNumber, uint32_t dnDevInst, uint32_t ulFlags
) noexcept {
    if (!pulStatus || !pulProblemNumber) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_CM_GET_STATUS;
    req.flags  = ulFlags;
    req.param1 = dnDevInst;
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) {
        *pulStatus        = req.param2;
        *pulProblemNumber = req.param3;
    }
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_Device_ID_Size(uint32_t* pulLen, uint32_t dnDevInst, uint32_t ulFlags) noexcept {
    if (!pulLen) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_CM_GET_DEV_ID;
    req.flags  = ulFlags;
    req.param1 = dnDevInst;
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) *pulLen = req.outLen;
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_Device_IDA(uint32_t dnDevInst, char* buffer, uint32_t bufferLen, uint32_t ulFlags) noexcept {
    if (!buffer || bufferLen == 0u) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op          = micant::abi::MICA_M84_OP_CM_GET_DEV_ID;
    req.flags       = ulFlags;
    req.param1      = dnDevInst;
    req.outBufVa    = reinterpret_cast<uint64_t>(buffer);
    req.outBufBytes = bufferLen;
    return Call84(req);
}

__declspec(dllexport) uint32_t CM_Get_Device_IDW(uint32_t dnDevInst, wchar_t* buffer, uint32_t bufferLenChars, uint32_t ulFlags) noexcept {
    if (!buffer || bufferLenChars == 0u) return micant::abi::MICA_CR_INVALID_POINTER;
    char tmp[128]{};
    uint32_t cr = CM_Get_Device_IDA(dnDevInst, tmp, sizeof(tmp), ulFlags);
    if (cr != micant::abi::MICA_CR_SUCCESS) return cr;
    size_t len = 0u;
    while (tmp[len]) ++len;
    if (len + 1u > bufferLenChars) return micant::abi::MICA_CR_BUFFER_SMALL;
    AsciiToWideN(tmp, len + 1u, buffer);
    return micant::abi::MICA_CR_SUCCESS;
}

__declspec(dllexport) uint32_t CM_Get_Device_ID_List_SizeA(uint32_t* pulLen, const char* pszFilter, uint32_t ulFlags) noexcept {
    if (!pulLen) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op    = micant::abi::MICA_M84_OP_CM_GET_ID_LIST;
    req.flags = ulFlags;
    if (pszFilter) {
        size_t i = 0u;
        while (pszFilter[i] && i + 1u < sizeof(req.pathA)) { req.pathA[i] = pszFilter[i]; ++i; }
        req.pathA[i] = '\0';
    }
    uint32_t cr = Call84(req);
    if (cr == micant::abi::MICA_CR_SUCCESS) *pulLen = req.outLen;
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_Device_ID_List_SizeW(uint32_t* pulLen, const wchar_t* pszFilter, uint32_t ulFlags) noexcept {
    char fA[96]{};
    if (pszFilter) WideToAscii(pszFilter, fA, sizeof(fA));
    return CM_Get_Device_ID_List_SizeA(pulLen, pszFilter ? fA : nullptr, ulFlags);
}

__declspec(dllexport) uint32_t CM_Get_Device_ID_ListA(const char* pszFilter, char* buffer, uint32_t bufferLen, uint32_t ulFlags) noexcept {
    if (!buffer || bufferLen == 0u) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op          = micant::abi::MICA_M84_OP_CM_GET_ID_LIST;
    req.flags       = ulFlags;
    req.outBufVa    = reinterpret_cast<uint64_t>(buffer);
    req.outBufBytes = bufferLen;
    if (pszFilter) {
        size_t i = 0u;
        while (pszFilter[i] && i + 1u < sizeof(req.pathA)) { req.pathA[i] = pszFilter[i]; ++i; }
        req.pathA[i] = '\0';
    }
    return Call84(req);
}

__declspec(dllexport) uint32_t CM_Get_Device_ID_ListW(const wchar_t* pszFilter, wchar_t* buffer, uint32_t bufferLenChars, uint32_t ulFlags) noexcept {
    if (!buffer || bufferLenChars == 0u) return micant::abi::MICA_CR_INVALID_POINTER;
    char tmp[512]{};
    char fA[96]{};
    if (pszFilter) WideToAscii(pszFilter, fA, sizeof(fA));
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op          = micant::abi::MICA_M84_OP_CM_GET_ID_LIST;
    req.flags       = ulFlags;
    req.outBufVa    = reinterpret_cast<uint64_t>(tmp);
    req.outBufBytes = sizeof(tmp);
    if (pszFilter) {
        size_t i = 0u;
        while (fA[i] && i + 1u < sizeof(req.pathA)) { req.pathA[i] = fA[i]; ++i; }
        req.pathA[i] = '\0';
    }
    uint32_t cr = Call84(req);
    if (cr != micant::abi::MICA_CR_SUCCESS) return cr;
    if (req.outLen > bufferLenChars) return micant::abi::MICA_CR_BUFFER_SMALL;
    AsciiToWideN(tmp, req.outLen, buffer);
    return micant::abi::MICA_CR_SUCCESS;
}

__declspec(dllexport) uint32_t CM_Get_DevNode_Registry_PropertyA(
    uint32_t dnDevInst, uint32_t ulProperty, uint32_t* pulRegDataType,
    void* buffer, uint32_t* pulLength, uint32_t ulFlags
) noexcept {
    if (!pulLength) return micant::abi::MICA_CR_INVALID_POINTER;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op          = micant::abi::MICA_M84_OP_CM_GET_PROP;
    req.flags       = ulFlags;
    req.param1      = dnDevInst;
    req.param3      = ulProperty;
    req.outBufVa    = reinterpret_cast<uint64_t>(buffer);
    req.outBufBytes = buffer ? *pulLength : 0u;
    uint32_t cr = Call84(req);
    *pulLength = req.outLen;
    if (pulRegDataType) *pulRegDataType = 1u; // REG_SZ
    return cr;
}

__declspec(dllexport) uint32_t CM_Get_DevNode_Registry_PropertyW(
    uint32_t dnDevInst, uint32_t ulProperty, uint32_t* pulRegDataType,
    void* buffer, uint32_t* pulLengthBytes, uint32_t ulFlags
) noexcept {
    if (!pulLengthBytes) return micant::abi::MICA_CR_INVALID_POINTER;
    char tmp[128]{};
    uint32_t aLen = sizeof(tmp);
    uint32_t cr = CM_Get_DevNode_Registry_PropertyA(dnDevInst, ulProperty, pulRegDataType, tmp, &aLen, ulFlags);
    if (cr != micant::abi::MICA_CR_SUCCESS) return cr;
    uint32_t needBytes = aLen * 2u;
    if (!buffer || *pulLengthBytes < needBytes) {
        *pulLengthBytes = needBytes;
        return micant::abi::MICA_CR_BUFFER_SMALL;
    }
    AsciiToWideN(tmp, aLen, static_cast<wchar_t*>(buffer));
    *pulLengthBytes = needBytes;
    return micant::abi::MICA_CR_SUCCESS;
}

} // extern "C"
