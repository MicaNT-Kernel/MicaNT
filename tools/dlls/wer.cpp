/**
 * @file wer.cpp
 * @brief Sovereign Windows NT x64 Windows Error Reporting (WER) DLL
 *        (C:\Windows\System32\wer.dll, 60th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <werapi.h> APIs directly into Ring-0 BareMetalM87Engine (handle tag 0x94, SSN 0x11E).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtPropWerCryptAccOpMica(micant::abi::MicaPropWerCryptAccOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

inline constexpr int32_t S_OK_HR         = 0;
inline constexpr int32_t E_INVALIDARG_HR = static_cast<int32_t>(0x80070057u);
inline constexpr int32_t E_HANDLE_HR     = static_cast<int32_t>(0x80070006u);
inline constexpr int32_t E_FAIL_HR       = static_cast<int32_t>(0x80004005u);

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

} // namespace

__declspec(dllexport) int32_t WerReportCreate(
    const wchar_t* pwzEventType,
    uint32_t repType,
    const void* /*pReportInformation*/,
    void** phReportHandle
) noexcept {
    if (!pwzEventType || !pwzEventType[0] || !phReportHandle) return E_INVALIDARG_HR;
    *phReportHandle = nullptr;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_WER_CREATE;
    req.param1 = repType;
    WideToAscii(pwzEventType, req.textA, sizeof(req.textA));
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return E_FAIL_HR;
    }
    *phReportHandle = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return S_OK_HR;
}

__declspec(dllexport) int32_t WerReportSetParameter(
    void* hReportHandle,
    uint32_t dwParamID,
    const wchar_t* pwzName,
    const wchar_t* pwzValue
) noexcept {
    if (!hReportHandle || dwParamID >= 10u || !pwzValue) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_WER_SET_PARAM;
    req.handle = reinterpret_cast<uint64_t>(hReportHandle);
    req.param1 = dwParamID;
    WideToAscii(pwzName, req.textA, sizeof(req.textA));
    WideToAscii(pwzValue, req.textB, sizeof(req.textB));
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return (req.status == 6u) ? E_HANDLE_HR : E_INVALIDARG_HR;
    }
    return S_OK_HR;
}

__declspec(dllexport) int32_t WerReportAddDump(
    void* hReportHandle,
    void* /*hProcess*/,
    void* /*hThread*/,
    uint32_t dumpType,
    void* /*pExceptionParam*/,
    void* /*pDumpCustomOptions*/,
    uint32_t dwFlags
) noexcept {
    if (!hReportHandle) return E_HANDLE_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_WER_ADD_DUMP;
    req.handle = reinterpret_cast<uint64_t>(hReportHandle);
    req.param1 = dumpType;
    req.flags  = dwFlags;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_HANDLE_HR;
    return S_OK_HR;
}

__declspec(dllexport) int32_t WerReportSubmit(
    void* hReportHandle,
    uint32_t consent,
    uint32_t dwFlags,
    uint32_t* pSubmitResult
) noexcept {
    if (!hReportHandle) return E_HANDLE_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_WER_SUBMIT;
    req.handle = reinterpret_cast<uint64_t>(hReportHandle);
    req.param1 = consent;
    req.flags  = dwFlags;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_HANDLE_HR;
    if (pSubmitResult) *pSubmitResult = req.param2;
    return S_OK_HR;
}

__declspec(dllexport) int32_t WerReportCloseHandle(void* hReportHandle) noexcept {
    if (!hReportHandle) return E_HANDLE_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_WER_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hReportHandle);
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_HANDLE_HR;
    return S_OK_HR;
}

__declspec(dllexport) int32_t WerReportSetUIOption(
    void* hReportHandle,
    uint32_t /*repUITypeID*/,
    const wchar_t* /*pwzValue*/
) noexcept {
    return hReportHandle ? S_OK_HR : E_HANDLE_HR;
}

__declspec(dllexport) int32_t WerReportAddFile(
    void* hReportHandle,
    const wchar_t* pwzPath,
    uint32_t /*repFileType*/,
    uint32_t /*dwFileFlags*/
) noexcept {
    if (!hReportHandle || !pwzPath || !pwzPath[0]) return E_INVALIDARG_HR;
    return S_OK_HR;
}

} // extern "C"
