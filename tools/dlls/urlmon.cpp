/**
 * @file urlmon.cpp
 * @brief Sovereign Windows URL Monikers & MIME Detection DLL
 *        (C:\Windows\System32\urlmon.dll, 68th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll & ole32.dll.
 *
 * Exports (6):
 *   FindMimeFromData, IsValidURL, CoInternetCombineUrl,
 *   ObtainUserAgentString, UrlMkSetSessionOption, UrlMkGetSessionOption
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/http_url_cred_scard89.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtHttpUrlCredScardOpMica(micant::abi::MicaHttpUrlCredScardOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    CoTaskMemAlloc(size_t cb) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

namespace {

static constexpr int32_t S_OK_HR        = 0;
static constexpr int32_t S_FALSE_HR     = 1;
static constexpr int32_t E_INVALIDARG_H = static_cast<int32_t>(0x80070057u);
static constexpr int32_t E_OUTOFMEM_H   = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t E_FAIL_HR      = static_cast<int32_t>(0x80004005u);

static wchar_t ToLowerW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

static size_t StrLenW(const wchar_t* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static bool StartsWithICaseW(const wchar_t* s, const wchar_t* prefix) noexcept {
    if (!s || !prefix) return false;
    while (*prefix) {
        if (!*s || ToLowerW(*s) != ToLowerW(*prefix)) return false;
        ++s; ++prefix;
    }
    return true;
}

static bool EndsWithICaseW(const wchar_t* s, const wchar_t* suffix) noexcept {
    if (!s || !suffix) return false;
    size_t sl = StrLenW(s), xl = StrLenW(suffix);
    if (xl > sl) return false;
    for (size_t i = 0u; i < xl; ++i) {
        if (ToLowerW(s[sl - xl + i]) != ToLowerW(suffix[i])) return false;
    }
    return true;
}

static wchar_t* AllocCoWide(const wchar_t* src) noexcept {
    size_t n = StrLenW(src);
    auto* p = static_cast<wchar_t*>(CoTaskMemAlloc((n + 1u) * sizeof(wchar_t)));
    if (!p) return nullptr;
    for (size_t i = 0u; i < n; ++i) p[i] = src[i];
    p[n] = 0;
    return p;
}

} // namespace

__declspec(dllexport) int32_t FindMimeFromData(
    void* /*pBC*/,
    const wchar_t* pwzUrl,
    const void* pBuffer,
    uint32_t cbSize,
    const wchar_t* pwzMimeProposed,
    uint32_t /*dwMimeFlags*/,
    wchar_t** ppwzMimeOut,
    uint32_t /*dwReserved*/
) noexcept {
    if (!ppwzMimeOut) return E_INVALIDARG_H;
    *ppwzMimeOut = nullptr;

    const wchar_t* mime = L"application/octet-stream";
    if (pBuffer && cbSize >= 4u) {
        const auto* b = static_cast<const uint8_t*>(pBuffer);
        if (b[0] == 0x89u && b[1] == 'P' && b[2] == 'N' && b[3] == 'G') mime = L"image/png";
        else if (b[0] == 0xFFu && b[1] == 0xD8u && b[2] == 0xFFu)      mime = L"image/jpeg";
        else if (b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F') mime = L"application/pdf";
        else if (b[0] == '<' && (b[1] == '!' || b[1] == 'h' || b[1] == 'H')) mime = L"text/html";
        else if (b[0] == '{' || b[0] == '[')                           mime = L"application/json";
    } else if (pwzUrl && pwzUrl[0]) {
        if (EndsWithICaseW(pwzUrl, L".json"))      mime = L"application/json";
        else if (EndsWithICaseW(pwzUrl, L".html") || EndsWithICaseW(pwzUrl, L".htm")) mime = L"text/html";
        else if (EndsWithICaseW(pwzUrl, L".xml"))  mime = L"text/xml";
        else if (EndsWithICaseW(pwzUrl, L".png"))  mime = L"image/png";
        else if (EndsWithICaseW(pwzUrl, L".jpg") || EndsWithICaseW(pwzUrl, L".jpeg")) mime = L"image/jpeg";
        else if (EndsWithICaseW(pwzUrl, L".txt"))  mime = L"text/plain";
        else if (EndsWithICaseW(pwzUrl, L".css"))  mime = L"text/css";
        else if (EndsWithICaseW(pwzUrl, L".js"))   mime = L"application/javascript";
    } else if (pwzMimeProposed && pwzMimeProposed[0]) {
        mime = pwzMimeProposed;
    }

    wchar_t* out = AllocCoWide(mime);
    if (!out) return E_OUTOFMEM_H;
    *ppwzMimeOut = out;

    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op = micant::abi::MICA_M89_OP_URLMON_NOTE_SNIFF;
    (void)NtHttpUrlCredScardOpMica(&req, sizeof(req));
    return S_OK_HR;
}

__declspec(dllexport) int32_t IsValidURL(void* /*pBC*/, const wchar_t* szURL, uint32_t /*dwReserved*/) noexcept {
    if (!szURL || !szURL[0]) return E_INVALIDARG_H;
    if (StartsWithICaseW(szURL, L"http://") || StartsWithICaseW(szURL, L"https://") ||
        StartsWithICaseW(szURL, L"file://") || StartsWithICaseW(szURL, L"ftp://")) {
        return S_OK_HR;
    }
    return S_FALSE_HR;
}

__declspec(dllexport) int32_t CoInternetCombineUrl(
    const wchar_t* pwzBaseUrl,
    const wchar_t* pwzRelativeUrl,
    uint32_t /*dwCombineFlags*/,
    wchar_t* pszResult,
    uint32_t cchResult,
    uint32_t* pcchResult,
    uint32_t /*dwReserved*/
) noexcept {
    if (!pwzBaseUrl || !pwzRelativeUrl || !pszResult || cchResult == 0u) return E_INVALIDARG_H;
    if (IsValidURL(nullptr, pwzRelativeUrl, 0u) == S_OK_HR) {
        size_t n = StrLenW(pwzRelativeUrl);
        if (n + 1u > cchResult) return E_OUTOFMEM_H;
        for (size_t i = 0u; i <= n; ++i) pszResult[i] = pwzRelativeUrl[i];
        if (pcchResult) *pcchResult = static_cast<uint32_t>(n);
        return S_OK_HR;
    }
    // Strip filename after last '/' in base URL (preserving scheme://host/)
    size_t bLen = StrLenW(pwzBaseUrl);
    size_t cut  = bLen;
    size_t schemeEnd = 0u;
    for (size_t i = 0u; i + 2u < bLen; ++i) {
        if (pwzBaseUrl[i] == L':' && pwzBaseUrl[i + 1] == L'/' && pwzBaseUrl[i + 2] == L'/') {
            schemeEnd = i + 3u; break;
        }
    }
    for (size_t i = bLen; i > schemeEnd; --i) {
        if (pwzBaseUrl[i - 1] == L'/') { cut = i; break; }
    }
    if (pwzRelativeUrl[0] == L'/') {
        size_t hostEnd = bLen;
        for (size_t i = schemeEnd; i < bLen; ++i) {
            if (pwzBaseUrl[i] == L'/') { hostEnd = i; break; }
        }
        cut = hostEnd;
    }
    size_t rLen = StrLenW(pwzRelativeUrl);
    size_t need = cut + rLen + ((cut == bLen && pwzRelativeUrl[0] != L'/') ? 1u : 0u);
    if (need + 1u > cchResult) return E_OUTOFMEM_H;
    size_t pos = 0u;
    for (size_t i = 0u; i < cut; ++i) pszResult[pos++] = pwzBaseUrl[i];
    if (cut == bLen && pwzRelativeUrl[0] != L'/') pszResult[pos++] = L'/';
    for (size_t i = 0u; i < rLen; ++i) pszResult[pos++] = pwzRelativeUrl[i];
    pszResult[pos] = 0;
    if (pcchResult) *pcchResult = static_cast<uint32_t>(pos);
    return S_OK_HR;
}

__declspec(dllexport) int32_t UrlMkSetSessionOption(
    uint32_t dwOption,
    void* pBuffer,
    uint32_t dwBufferLength,
    uint32_t /*dwReserved*/
) noexcept {
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_URLMON_SET_OPT;
    req.param1 = dwOption;
    if (pBuffer && dwBufferLength > 0u) {
        const auto* src = static_cast<const char*>(pBuffer);
        size_t n = (dwBufferLength < sizeof(req.textA) - 1u) ? dwBufferLength : (sizeof(req.textA) - 1u);
        for (size_t i = 0u; i < n && src[i]; ++i) req.textA[i] = src[i];
    }
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    return S_OK_HR;
}

__declspec(dllexport) int32_t UrlMkGetSessionOption(
    uint32_t dwOption,
    void* pBuffer,
    uint32_t dwBufferLength,
    uint32_t* pdwBufferLengthOut,
    uint32_t /*dwReserved*/
) noexcept {
    if (!pdwBufferLengthOut) return E_INVALIDARG_H;
    *pdwBufferLengthOut = 0u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op          = micant::abi::MICA_M89_OP_URLMON_GET_OPT;
    req.param1      = dwOption;
    req.outBufVa    = reinterpret_cast<uint64_t>(pBuffer);
    req.outBufBytes = dwBufferLength;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL) return E_FAIL_HR;
    *pdwBufferLengthOut = req.outLen;
    return (req.status == 0u) ? S_OK_HR : E_OUTOFMEM_H;
}

__declspec(dllexport) int32_t ObtainUserAgentString(
    uint32_t /*dwOption*/,
    char* pszUAOut,
    uint32_t* cbSize
) noexcept {
    if (!pszUAOut || !cbSize) return E_INVALIDARG_H;
    uint32_t got = 0u;
    int32_t hr = UrlMkGetSessionOption(0x10000001u, pszUAOut, *cbSize, &got, 0u);
    *cbSize = got;
    return hr;
}

} // extern "C"
