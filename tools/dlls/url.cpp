// ============================================================================
// MicaNT: Sovereign System32\url.dll (133rd Known DLL — Milestone 105)
// Zero direct syscalls! Uses kernel32!LocalAlloc for TranslateURL outputs per
// Windows <intshcut.h> ABI and routes URL/MIME sessions (0xFF020000ULL) via
// ntdll.dll!NtAviShfUrlRasOpMica (SSN 0x142).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAviShfUrlRasOpMica(micant::abi::MicaAviShfUrlRasOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
}

namespace {

constexpr int32_t HR_S_OK       = 0;
constexpr int32_t HR_S_FALSE    = 1;
constexpr int32_t HR_E_INVALID  = static_cast<int32_t>(0x80070057u);
constexpr int32_t HR_E_OUTOFMEM = static_cast<int32_t>(0x8007000Eu);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteUrlOp() noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = micant::abi::MICA_M105_OP_URL_NOTE;
    (void)NtAviShfUrlRasOpMica(&req, sizeof(req));
}

inline void scopedUrlSession(uint32_t kind) noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = micant::abi::MICA_M105_OP_URL_OPEN;
    req.arg0  = kind;
    req.text[0] = 'u'; req.text[1] = 'r'; req.text[2] = 'l'; req.text[3] = '\0';
    if (NtAviShfUrlRasOpMica(&req, sizeof(req)) == 0ULL && req.handle != 0ULL) {
        req.op = micant::abi::MICA_M105_OP_URL_CLOSE;
        (void)NtAviShfUrlRasOpMica(&req, sizeof(req));
    }
}

inline void copyAsciiToWide(const char* src, uint16_t* dst, uint32_t cap) noexcept {
    if (!dst || cap == 0u) return;
    uint32_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = static_cast<uint8_t>(src[i]); ++i; }
    dst[i] = 0u;
}

inline void copyAscii(const char* src, char* dst, uint32_t cap) noexcept {
    if (!dst || cap == 0u) return;
    uint32_t i = 0;
    while (src && src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t TranslateURLW(const uint16_t* pcszURL, uint32_t dwInFlags, uint16_t** ppszTranslatedURL) noexcept {
    noteUrlOp();
    if (!pcszURL || !ppszTranslatedURL) return HR_E_INVALID;
    *ppszTranslatedURL = nullptr;
    size_t n = 0;
    while (pcszURL[n] != 0u) ++n;
    bool hasScheme = false;
    for (size_t i = 0; i + 2u < n; ++i) {
        if (pcszURL[i] == ':' && pcszURL[i + 1u] == '/' && pcszURL[i + 2u] == '/') { hasScheme = true; break; }
    }
    if (hasScheme || (dwInFlags & 3u) == 0u) return HR_S_FALSE;
    static constexpr uint16_t kHttp[7] = { 'h','t','t','p',':','/','/' };
    auto* out = static_cast<uint16_t*>(LocalAlloc(0u, (n + 8u) * sizeof(uint16_t)));
    if (!out) return HR_E_OUTOFMEM;
    for (size_t i = 0; i < 7u; ++i) out[i] = kHttp[i];
    for (size_t i = 0; i < n; ++i) out[7u + i] = pcszURL[i];
    out[7u + n] = 0u;
    *ppszTranslatedURL = out;
    return HR_S_OK;
}

__declspec(dllexport) int32_t TranslateURLA(const char* pcszURL, uint32_t dwInFlags, char** ppszTranslatedURL) noexcept {
    noteUrlOp();
    if (!pcszURL || !ppszTranslatedURL) return HR_E_INVALID;
    *ppszTranslatedURL = nullptr;
    size_t n = 0;
    while (pcszURL[n] != '\0') ++n;
    bool hasScheme = false;
    for (size_t i = 0; i + 2u < n; ++i) {
        if (pcszURL[i] == ':' && pcszURL[i + 1u] == '/' && pcszURL[i + 2u] == '/') { hasScheme = true; break; }
    }
    if (hasScheme || (dwInFlags & 3u) == 0u) return HR_S_FALSE;
    static constexpr char kHttp[7] = { 'h','t','t','p',':','/','/' };
    auto* out = static_cast<char*>(LocalAlloc(0u, n + 8u));
    if (!out) return HR_E_OUTOFMEM;
    for (size_t i = 0; i < 7u; ++i) out[i] = kHttp[i];
    for (size_t i = 0; i < n; ++i) out[7u + i] = pcszURL[i];
    out[7u + n] = '\0';
    *ppszTranslatedURL = out;
    return HR_S_OK;
}

__declspec(dllexport) int32_t InetIsOffline(uint32_t /*dwFlags*/) noexcept {
    noteUrlOp();
    return 0; // FALSE = online!
}

__declspec(dllexport) int32_t URLAssociationDialogW(
    void* /*hwnd*/, uint32_t /*flags*/, const uint16_t* /*file*/, const uint16_t* /*url*/,
    uint16_t* pszAppBuf, uint32_t ucAppBufLen
) noexcept {
    scopedUrlSession(1u);
    copyAsciiToWide("C:\\Windows\\System32\\cmd.exe", pszAppBuf, ucAppBufLen);
    return HR_S_OK;
}

__declspec(dllexport) int32_t URLAssociationDialogA(
    void* /*hwnd*/, uint32_t /*flags*/, const char* /*file*/, const char* /*url*/,
    char* pszAppBuf, uint32_t ucAppBufLen
) noexcept {
    scopedUrlSession(2u);
    copyAscii("C:\\Windows\\System32\\cmd.exe", pszAppBuf, ucAppBufLen);
    return HR_S_OK;
}

__declspec(dllexport) int32_t MIMEAssociationDialogW(
    void* /*hwnd*/, uint32_t /*flags*/, const uint16_t* /*file*/, const uint16_t* /*mime*/,
    uint16_t* pszAppBuf, uint32_t ucAppBufLen
) noexcept {
    scopedUrlSession(3u);
    copyAsciiToWide("C:\\Windows\\System32\\notepad.exe", pszAppBuf, ucAppBufLen);
    return HR_S_OK;
}

__declspec(dllexport) int32_t MIMEAssociationDialogA(
    void* /*hwnd*/, uint32_t /*flags*/, const char* /*file*/, const char* /*mime*/,
    char* pszAppBuf, uint32_t ucAppBufLen
) noexcept {
    scopedUrlSession(4u);
    copyAscii("C:\\Windows\\System32\\notepad.exe", pszAppBuf, ucAppBufLen);
    return HR_S_OK;
}

__declspec(dllexport) int32_t AddMIMEFileTypesPS(void* /*lpfnAddPage*/, intptr_t /*lparam*/) noexcept {
    noteUrlOp();
    return HR_S_OK;
}

} // extern "C"
