// ============================================================================
// MicaNT: Sovereign System32 prntvpt.dll (122nd Sovereign Known System32 DLL!)
// Zero direct syscalls: routes XPS Print Ticket / Capabilities provider handles
// via ntdll!NtNdevLperfOdbccPtOpMica and memory via kernel32!LocalFree.
// Binary-exact <prntvpt.h> ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtNdevLperfOdbccPtOpMica(
    micant::abi::MicaNdevLperfOdbccPtOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;
}

namespace {

void copyWideToAscii(char* dst, size_t cap, const uint16_t* src) noexcept {
    size_t i = 0;
    if (src) { while (i + 1u < cap && src[i] != 0u) { dst[i] = (src[i] < 128u) ? static_cast<char>(src[i]) : '?'; ++i; } }
    dst[i] = '\0';
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t PTQuerySchemaVersionSupport(const uint16_t* pszPrinterName, uint32_t* pMaxVersion) noexcept {
    if (!pszPrinterName || !pMaxVersion) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_PT_QUERY;
    copyWideToAscii(req.text, sizeof(req.text), pszPrinterName);
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
    *pMaxVersion = 1u;
    return 0; // S_OK
}

__declspec(dllexport) int32_t PTOpenProvider(
    const uint16_t* pszPrinterName,
    uint32_t dwVersion,
    void** phProvider
) noexcept {
    if (!pszPrinterName || !phProvider || dwVersion == 0u) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic = micant::abi::MICA_M102_MAGIC;
    req.op    = micant::abi::MICA_M102_OP_PT_OPEN;
    req.arg0  = dwVersion;
    copyWideToAscii(req.text, sizeof(req.text), pszPrinterName);
    if (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    *phProvider = reinterpret_cast<void*>(req.handle);
    return 0;
}

__declspec(dllexport) int32_t PTOpenProviderEx(
    const uint16_t* pszPrinterName,
    uint32_t dwMaxVersion,
    uint32_t dwPrefVersion,
    void** phProvider,
    uint32_t* pUsedVersion
) noexcept {
    uint32_t chosen = (dwPrefVersion != 0u && dwPrefVersion <= dwMaxVersion) ? dwPrefVersion : 1u;
    int32_t hr = PTOpenProvider(pszPrinterName, chosen, phProvider);
    if (hr == 0 && pUsedVersion) *pUsedVersion = chosen;
    return hr;
}

__declspec(dllexport) int32_t PTCloseProvider(void* hProvider) noexcept {
    if (!hProvider) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic  = micant::abi::MICA_M102_MAGIC;
    req.op     = micant::abi::MICA_M102_OP_PT_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hProvider);
    return (NtNdevLperfOdbccPtOpMica(&req, sizeof(req)) == 0ULL) ? 0 : static_cast<int32_t>(0x80070006u);
}

__declspec(dllexport) int32_t PTGetPrintCapabilities(
    void* hProvider,
    void* /*pPrintTicket*/,
    void* /*pCapabilities*/,
    void** pbstrErrorMessage
) noexcept {
    if (!hProvider) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaNdevLperfOdbccPtOpReq req{};
    req.magic  = micant::abi::MICA_M102_MAGIC;
    req.op     = micant::abi::MICA_M102_OP_PT_QUERY;
    req.handle = reinterpret_cast<uint64_t>(hProvider);
    (void)NtNdevLperfOdbccPtOpMica(&req, sizeof(req));
    if (pbstrErrorMessage) *pbstrErrorMessage = nullptr;
    return 0;
}

__declspec(dllexport) int32_t PTReleaseMemory(void* pBuffer) noexcept {
    if (pBuffer) LocalFree(pBuffer);
    return 0;
}

} // extern "C"
