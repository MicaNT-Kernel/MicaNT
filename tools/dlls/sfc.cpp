// ============================================================================
// MicaNT: Sovereign System32 Known DLL #101 — sfc.dll (System File Checker)
// (tools/dlls/sfc.cpp)
//
// Zero direct syscalls (routes 100% through ntdll.dll NtRmSlcSfcSensOpMica).
// Exact Win64 ABI parity with <sfc.h> (PROTECTED_FILE_DATA=524B).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtRmSlcSfcSensOpMica(
    micant::abi::MicaRmSlcSfcSensOpReq* req,
    size_t reqLen
) noexcept;

struct PROTECTED_FILE_DATA {
    uint16_t FileName[260];
    uint32_t FileNumber;
};
static_assert(sizeof(PROTECTED_FILE_DATA) == 524u, "PROTECTED_FILE_DATA must be 524 bytes");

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

void asciiToWide(const char* a, uint16_t* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (a) {
        while (i + 1u < cap && a[i] != '\0') {
            dst[i] = static_cast<uint8_t>(a[i]);
            ++i;
        }
    }
    dst[i] = 0u;
}

} // namespace

__declspec(dllexport) int32_t SfcIsFileProtected(
    void*           /*RpcHandle*/,
    const uint16_t* ProtFileName
) noexcept {
    if (!ProtFileName || ProtFileName[0] == 0u) return 0;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SFC_CHECK_FILE;
    wideToAscii(ProtFileName, req.text, sizeof(req.text));
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL) return 0;
    return (req.outVal1 != 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t SfcGetNextProtectedFile(
    void*                /*RpcHandle*/,
    PROTECTED_FILE_DATA* ProtFileData
) noexcept {
    if (!ProtFileData) return 0;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op     = micant::abi::MICA_M97_OP_SFC_ENUM_NEXT;
    req.param1 = ProtFileData->FileNumber;
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.outVal1 == 0u) {
        return 0; // ERROR_NO_MORE_FILES
    }
    asciiToWide(req.text, ProtFileData->FileName, 260u);
    ProtFileData->FileNumber = req.outVal2;
    return 1;
}

__declspec(dllexport) int32_t SfpVerifyFile(
    const char* pszFileName,
    char*       pszError,
    uint32_t    dwErrSize
) noexcept {
    if (!pszFileName || pszFileName[0] == '\0') return 0;
    micant::abi::MicaRmSlcSfcSensOpReq req{};
    req.op = micant::abi::MICA_M97_OP_SFC_CHECK_FILE;
    size_t i = 0;
    while (i + 1u < sizeof(req.text) && pszFileName[i] != '\0') {
        req.text[i] = pszFileName[i];
        ++i;
    }
    req.text[i] = '\0';
    if (NtRmSlcSfcSensOpMica(&req, sizeof(req)) != 0ULL || req.outVal1 == 0u) {
        if (pszError && dwErrSize > 0u) pszError[0] = '\0';
        return 0;
    }
    if (pszError && dwErrSize > 0u) pszError[0] = '\0';
    return 1;
}

__declspec(dllexport) int32_t SfcIsKeyProtected(
    void*           /*hKey*/,
    const uint16_t* lpSubKey,
    uint32_t        /*samDesired*/
) noexcept {
    if (!lpSubKey || lpSubKey[0] == 0u) return 0;
    return 1;
}

int32_t DllMain(void* /*hinstDLL*/, uint32_t /*fdwReason*/, void* /*lpvReserved*/) noexcept {
    return 1;
}

} // extern "C"
