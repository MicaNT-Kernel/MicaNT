/**
 * @file wininet.cpp
 * @brief Sovereign Windows NT x64 WinInet Internet/HTTP/Cookie DLL
 *        (C:\Windows\System32\wininet.dll, 51st Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <wininet.h> APIs directly into Ring-0 BareMetalM85Engine (handle tag 0x86, SSN 0x11A).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtWinInetAvrtImmMsImgOpMica(micant::abi::MicaWinInetAvrtImmMsImgOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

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

struct UrlComponentsW {
    uint32_t dwStructSize;
    uint32_t pad0;
    wchar_t* lpszScheme;
    uint32_t dwSchemeLength;
    int32_t  nScheme;
    wchar_t* lpszHostName;
    uint32_t dwHostNameLength;
    uint16_t nPort;
    uint16_t pad1;
    wchar_t* lpszUserName;
    uint32_t dwUserNameLength;
    uint32_t pad2;
    wchar_t* lpszPassword;
    uint32_t dwPasswordLength;
    uint32_t pad3;
    wchar_t* lpszUrlPath;
    uint32_t dwUrlPathLength;
    uint32_t pad4;
    wchar_t* lpszExtraInfo;
    uint32_t dwExtraInfoLength;
    uint32_t pad5;
};
static_assert(sizeof(UrlComponentsW) == 104u);
static_assert(offsetof(UrlComponentsW, lpszHostName) == 24u);
static_assert(offsetof(UrlComponentsW, nPort) == 36u);
static_assert(offsetof(UrlComponentsW, lpszUrlPath) == 72u);

struct UrlComponentsA {
    uint32_t dwStructSize;
    uint32_t pad0;
    char*    lpszScheme;
    uint32_t dwSchemeLength;
    int32_t  nScheme;
    char*    lpszHostName;
    uint32_t dwHostNameLength;
    uint16_t nPort;
    uint16_t pad1;
    char*    lpszUserName;
    uint32_t dwUserNameLength;
    uint32_t pad2;
    char*    lpszPassword;
    uint32_t dwPasswordLength;
    uint32_t pad3;
    char*    lpszUrlPath;
    uint32_t dwUrlPathLength;
    uint32_t pad4;
    char*    lpszExtraInfo;
    uint32_t dwExtraInfoLength;
    uint32_t pad5;
};
static_assert(sizeof(UrlComponentsA) == 104u);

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

static void CopyAscii(const char* src, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static char ToLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
}

} // namespace

__declspec(dllexport) int32_t InternetGetConnectedState(uint32_t* lpdwFlags, uint32_t /*dwReserved*/) noexcept {
    if (lpdwFlags) *lpdwFlags = 0x00000002u; // INTERNET_CONNECTION_LAN
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetCheckConnectionW(const wchar_t* /*lpszUrl*/, uint32_t /*dwFlags*/, uint32_t /*dwReserved*/) noexcept {
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) void* InternetOpenA(
    const char* lpszAgent, uint32_t dwAccessType, const char* /*lpszProxy*/,
    const char* /*lpszProxyBypass*/, uint32_t dwFlags
) noexcept {
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_INET_OPEN;
    req.flags  = dwFlags;
    req.param1 = dwAccessType;
    CopyAscii(lpszAgent, req.textA, sizeof(req.textA));
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* InternetOpenW(
    const wchar_t* lpszAgent, uint32_t dwAccessType, const wchar_t* /*lpszProxy*/,
    const wchar_t* /*lpszProxyBypass*/, uint32_t dwFlags
) noexcept {
    char ag[96]{};
    if (lpszAgent) WideToAscii(lpszAgent, ag, sizeof(ag));
    return InternetOpenA(lpszAgent ? ag : nullptr, dwAccessType, nullptr, nullptr, dwFlags);
}

__declspec(dllexport) void* InternetConnectA(
    void* hInternet, const char* lpszServerName, uint16_t nServerPort,
    const char* /*lpszUser*/, const char* /*lpszPass*/, uint32_t dwService, uint32_t dwFlags, uintptr_t /*dwContext*/
) noexcept {
    if (!hInternet || !lpszServerName) { SetLastError(87u); return nullptr; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op      = micant::abi::MICA_M85_OP_INET_CONNECT;
    req.handle2 = reinterpret_cast<uint64_t>(hInternet);
    req.param1  = nServerPort;
    req.param2  = dwService;
    req.flags   = dwFlags;
    CopyAscii(lpszServerName, req.textA, sizeof(req.textA));
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* InternetConnectW(
    void* hInternet, const wchar_t* lpszServerName, uint16_t nServerPort,
    const wchar_t* /*lpszUser*/, const wchar_t* /*lpszPass*/, uint32_t dwService, uint32_t dwFlags, uintptr_t dwContext
) noexcept {
    if (!lpszServerName) { SetLastError(87u); return nullptr; }
    char host[96]{};
    WideToAscii(lpszServerName, host, sizeof(host));
    return InternetConnectA(hInternet, host, nServerPort, nullptr, nullptr, dwService, dwFlags, dwContext);
}

__declspec(dllexport) void* HttpOpenRequestA(
    void* hConnect, const char* lpszVerb, const char* lpszObjectName,
    const char* /*lpszVersion*/, const char* /*lpszReferer*/, const char** /*lplpszAcceptTypes*/,
    uint32_t dwFlags, uintptr_t /*dwContext*/
) noexcept {
    if (!hConnect) { SetLastError(6u); return nullptr; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op      = micant::abi::MICA_M85_OP_INET_OPEN_REQ;
    req.handle2 = reinterpret_cast<uint64_t>(hConnect);
    req.flags   = dwFlags;
    CopyAscii(lpszObjectName ? lpszObjectName : "/", req.textA, sizeof(req.textA));
    CopyAscii(lpszVerb ? lpszVerb : "GET", req.textB, sizeof(req.textB));
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return nullptr;
    }
    SetLastError(0u);
    return reinterpret_cast<void*>(req.handle);
}

__declspec(dllexport) void* HttpOpenRequestW(
    void* hConnect, const wchar_t* lpszVerb, const wchar_t* lpszObjectName,
    const wchar_t* /*lpszVersion*/, const wchar_t* /*lpszReferer*/, const wchar_t** /*lplpszAcceptTypes*/,
    uint32_t dwFlags, uintptr_t dwContext
) noexcept {
    char verb[32]{};
    char path[96]{};
    if (lpszVerb) WideToAscii(lpszVerb, verb, sizeof(verb));
    if (lpszObjectName) WideToAscii(lpszObjectName, path, sizeof(path));
    return HttpOpenRequestA(hConnect, lpszVerb ? verb : nullptr, lpszObjectName ? path : nullptr, nullptr, nullptr, nullptr, dwFlags, dwContext);
}

__declspec(dllexport) int32_t HttpSendRequestA(
    void* hRequest, const char* /*lpszHeaders*/, uint32_t /*dwHeadersLength*/,
    void* /*lpOptional*/, uint32_t /*dwOptionalLength*/
) noexcept {
    if (!hRequest) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_INET_SEND_REQ;
    req.handle = reinterpret_cast<uint64_t>(hRequest);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t HttpSendRequestW(
    void* hRequest, const wchar_t* /*lpszHeaders*/, uint32_t dwHeadersLength,
    void* lpOptional, uint32_t dwOptionalLength
) noexcept {
    return HttpSendRequestA(hRequest, nullptr, dwHeadersLength, lpOptional, dwOptionalLength);
}

__declspec(dllexport) int32_t HttpQueryInfoA(
    void* hRequest, uint32_t dwInfoLevel, void* lpBuffer, uint32_t* lpdwBufferLength, uint32_t* lpdwIndex
) noexcept {
    if (!hRequest || !lpdwBufferLength) { SetLastError(87u); return 0; }
    char tmp[128]{};
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op          = micant::abi::MICA_M85_OP_INET_QUERY_INFO;
    req.handle      = reinterpret_cast<uint64_t>(hRequest);
    req.param2      = dwInfoLevel;
    req.outBufVa    = reinterpret_cast<uint64_t>(tmp);
    req.outBufBytes = sizeof(tmp);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    if ((dwInfoLevel & 0x20000000u) != 0u) { // HTTP_QUERY_FLAG_NUMBER
        if (!lpBuffer || *lpdwBufferLength < 4u) { *lpdwBufferLength = 4u; SetLastError(122u); return 0; }
        *static_cast<uint32_t*>(lpBuffer) = req.param3;
        *lpdwBufferLength = 4u;
    } else {
        uint32_t strLen = (req.outLen > 0u) ? (req.outLen - 1u) : 0u;
        if (!lpBuffer || *lpdwBufferLength < req.outLen) { *lpdwBufferLength = req.outLen; SetLastError(122u); return 0; }
        memcpy(lpBuffer, tmp, req.outLen);
        *lpdwBufferLength = strLen;
    }
    if (lpdwIndex) *lpdwIndex = 0u;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t HttpQueryInfoW(
    void* hRequest, uint32_t dwInfoLevel, void* lpBuffer, uint32_t* lpdwBufferLength, uint32_t* lpdwIndex
) noexcept {
    if (!hRequest || !lpdwBufferLength) { SetLastError(87u); return 0; }
    if ((dwInfoLevel & 0x20000000u) != 0u) {
        return HttpQueryInfoA(hRequest, dwInfoLevel, lpBuffer, lpdwBufferLength, lpdwIndex);
    }
    char tmp[128]{};
    uint32_t aLen = sizeof(tmp);
    if (!HttpQueryInfoA(hRequest, dwInfoLevel, tmp, &aLen, lpdwIndex)) return 0;
    uint32_t needBytes = (aLen + 1u) * 2u;
    if (!lpBuffer || *lpdwBufferLength < needBytes) { *lpdwBufferLength = needBytes; SetLastError(122u); return 0; }
    auto* dst = static_cast<wchar_t*>(lpBuffer);
    for (uint32_t i = 0u; i <= aLen; ++i) dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(tmp[i]));
    *lpdwBufferLength = aLen * 2u;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetReadFile(
    void* hFile, void* lpBuffer, uint32_t dwNumberOfBytesToRead, uint32_t* lpdwNumberOfBytesRead
) noexcept {
    if (!hFile || !lpdwNumberOfBytesRead) { SetLastError(87u); return 0; }
    *lpdwNumberOfBytesRead = 0u;
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op          = micant::abi::MICA_M85_OP_INET_READ;
    req.handle      = reinterpret_cast<uint64_t>(hFile);
    req.outBufVa    = reinterpret_cast<uint64_t>(lpBuffer);
    req.outBufBytes = dwNumberOfBytesToRead;
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    *lpdwNumberOfBytesRead = req.outLen;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetCloseHandle(void* hInternet) noexcept {
    if (!hInternet) { SetLastError(6u); return 0; }
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op     = micant::abi::MICA_M85_OP_INET_CLOSE;
    req.handle = reinterpret_cast<uint64_t>(hInternet);
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetCrackUrlA(
    const char* lpszUrl, uint32_t dwUrlLength, uint32_t /*dwFlags*/, UrlComponentsA* lpUrlComponents
) noexcept {
    if (!lpszUrl || !lpUrlComponents || lpUrlComponents->dwStructSize < sizeof(UrlComponentsA)) {
        SetLastError(87u);
        return 0;
    }
    uint32_t len = dwUrlLength;
    if (len == 0u) while (lpszUrl[len]) ++len;

    uint32_t pos = 0u;
    uint32_t schEnd = 0u;
    for (uint32_t i = 0u; i + 2u < len; ++i) {
        if (lpszUrl[i] == ':' && lpszUrl[i + 1u] == '/' && lpszUrl[i + 2u] == '/') { schEnd = i; break; }
    }
    if (schEnd == 0u) { SetLastError(12005u); return 0; } // ERROR_INTERNET_INVALID_URL

    bool isHttps = (schEnd == 5u && ToLower(lpszUrl[0]) == 'h' && ToLower(lpszUrl[4]) == 's');
    lpUrlComponents->nScheme = isHttps ? 4 : 3; // INTERNET_SCHEME_HTTPS / HTTP
    uint16_t port = isHttps ? 443u : 80u;
    if (lpUrlComponents->lpszScheme && lpUrlComponents->dwSchemeLength > schEnd) {
        memcpy(lpUrlComponents->lpszScheme, lpszUrl, schEnd);
        lpUrlComponents->lpszScheme[schEnd] = '\0';
        lpUrlComponents->dwSchemeLength = schEnd;
    }
    pos = schEnd + 3u;

    uint32_t hostStart = pos;
    uint32_t hostEnd = pos;
    while (hostEnd < len && lpszUrl[hostEnd] != ':' && lpszUrl[hostEnd] != '/' && lpszUrl[hostEnd] != '?') ++hostEnd;
    uint32_t hostLen = hostEnd - hostStart;
    pos = hostEnd;
    if (pos < len && lpszUrl[pos] == ':') {
        ++pos;
        uint32_t parsed = 0u;
        while (pos < len && lpszUrl[pos] >= '0' && lpszUrl[pos] <= '9') {
            parsed = parsed * 10u + static_cast<uint32_t>(lpszUrl[pos] - '0');
            ++pos;
        }
        if (parsed > 0u && parsed <= 65535u) port = static_cast<uint16_t>(parsed);
    }
    lpUrlComponents->nPort = port;
    if (lpUrlComponents->lpszHostName && lpUrlComponents->dwHostNameLength > hostLen) {
        memcpy(lpUrlComponents->lpszHostName, lpszUrl + hostStart, hostLen);
        lpUrlComponents->lpszHostName[hostLen] = '\0';
        lpUrlComponents->dwHostNameLength = hostLen;
    }
    uint32_t pathStart = pos;
    uint32_t pathLen = (pathStart < len) ? (len - pathStart) : 0u;
    if (lpUrlComponents->lpszUrlPath && lpUrlComponents->dwUrlPathLength > (pathLen ? pathLen : 1u)) {
        if (pathLen > 0u) {
            memcpy(lpUrlComponents->lpszUrlPath, lpszUrl + pathStart, pathLen);
            lpUrlComponents->lpszUrlPath[pathLen] = '\0';
            lpUrlComponents->dwUrlPathLength = pathLen;
        } else {
            lpUrlComponents->lpszUrlPath[0] = '/';
            lpUrlComponents->lpszUrlPath[1] = '\0';
            lpUrlComponents->dwUrlPathLength = 1u;
        }
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetCrackUrlW(
    const wchar_t* lpszUrl, uint32_t dwUrlLength, uint32_t dwFlags, UrlComponentsW* lpUrlComponents
) noexcept {
    if (!lpszUrl || !lpUrlComponents || lpUrlComponents->dwStructSize < sizeof(UrlComponentsW)) {
        SetLastError(87u);
        return 0;
    }
    char urlA[256]{};
    uint32_t i = 0u;
    uint32_t lim = dwUrlLength ? dwUrlLength : 255u;
    while (lpszUrl[i] && i < lim && i + 1u < sizeof(urlA)) {
        uint16_t c = static_cast<uint16_t>(lpszUrl[i]);
        urlA[i] = (c < 128u) ? static_cast<char>(c) : '?';
        ++i;
    }
    urlA[i] = '\0';

    char schA[32]{}, hostA[128]{}, pathA[128]{};
    UrlComponentsA ucA{};
    ucA.dwStructSize     = sizeof(ucA);
    ucA.lpszScheme       = schA;  ucA.dwSchemeLength   = sizeof(schA);
    ucA.lpszHostName     = hostA; ucA.dwHostNameLength = sizeof(hostA);
    ucA.lpszUrlPath      = pathA; ucA.dwUrlPathLength  = sizeof(pathA);
    if (!InternetCrackUrlA(urlA, i, dwFlags, &ucA)) return 0;

    lpUrlComponents->nScheme = ucA.nScheme;
    lpUrlComponents->nPort   = ucA.nPort;
    auto copyW = [](const char* src, uint32_t slen, wchar_t* dst, uint32_t& dcap) {
        if (!dst || dcap == 0u) return;
        uint32_t n = (slen < dcap - 1u) ? slen : (dcap - 1u);
        for (uint32_t k = 0u; k < n; ++k) dst[k] = static_cast<wchar_t>(static_cast<uint8_t>(src[k]));
        dst[n] = 0;
        dcap = n;
    };
    copyW(schA,  ucA.dwSchemeLength,   lpUrlComponents->lpszScheme,   lpUrlComponents->dwSchemeLength);
    copyW(hostA, ucA.dwHostNameLength, lpUrlComponents->lpszHostName, lpUrlComponents->dwHostNameLength);
    copyW(pathA, ucA.dwUrlPathLength,  lpUrlComponents->lpszUrlPath,  lpUrlComponents->dwUrlPathLength);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetSetCookieA(const char* lpszUrl, const char* lpszCookieName, const char* lpszCookieData) noexcept {
    if (!lpszUrl || !lpszCookieData) { SetLastError(87u); return 0; }
    uint32_t dlen = 0u;
    while (lpszCookieData[dlen] && dlen < 63u) ++dlen;
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op         = micant::abi::MICA_M85_OP_INET_SET_COOKIE;
    req.inBufVa    = reinterpret_cast<uint64_t>(lpszCookieData);
    req.inBufBytes = dlen;
    CopyAscii(lpszUrl, req.textA, sizeof(req.textA));
    CopyAscii(lpszCookieName ? lpszCookieName : "default", req.textB, sizeof(req.textB));
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetSetCookieW(const wchar_t* lpszUrl, const wchar_t* lpszCookieName, const wchar_t* lpszCookieData) noexcept {
    if (!lpszUrl || !lpszCookieData) { SetLastError(87u); return 0; }
    char uA[96]{}, nA[64]{}, dA[64]{};
    WideToAscii(lpszUrl, uA, sizeof(uA));
    if (lpszCookieName) WideToAscii(lpszCookieName, nA, sizeof(nA));
    WideToAscii(lpszCookieData, dA, sizeof(dA));
    return InternetSetCookieA(uA, lpszCookieName ? nA : nullptr, dA);
}

__declspec(dllexport) int32_t InternetGetCookieA(const char* lpszUrl, const char* lpszCookieName, char* lpszCookieData, uint32_t* lpdwSize) noexcept {
    if (!lpszUrl || !lpdwSize) { SetLastError(87u); return 0; }
    char tmp[128]{};
    micant::abi::MicaWinInetAvrtImmMsImgOpReq req{};
    req.op          = micant::abi::MICA_M85_OP_INET_GET_COOKIE;
    req.outBufVa    = reinterpret_cast<uint64_t>(tmp);
    req.outBufBytes = sizeof(tmp);
    CopyAscii(lpszUrl, req.textA, sizeof(req.textA));
    if (lpszCookieName) CopyAscii(lpszCookieName, req.textB, sizeof(req.textB));
    if (NtWinInetAvrtImmMsImgOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 259u);
        return 0;
    }
    if (!lpszCookieData || *lpdwSize < req.outLen) { *lpdwSize = req.outLen; SetLastError(122u); return 0; }
    memcpy(lpszCookieData, tmp, req.outLen);
    *lpdwSize = req.outLen;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t InternetGetCookieW(const wchar_t* lpszUrl, const wchar_t* lpszCookieName, wchar_t* lpszCookieData, uint32_t* lpdwSizeChars) noexcept {
    if (!lpszUrl || !lpdwSizeChars) { SetLastError(87u); return 0; }
    char uA[96]{}, nA[64]{}, tmp[128]{};
    WideToAscii(lpszUrl, uA, sizeof(uA));
    if (lpszCookieName) WideToAscii(lpszCookieName, nA, sizeof(nA));
    uint32_t aLen = sizeof(tmp);
    if (!InternetGetCookieA(uA, lpszCookieName ? nA : nullptr, tmp, &aLen)) return 0;
    if (!lpszCookieData || *lpdwSizeChars < aLen) { *lpdwSizeChars = aLen; SetLastError(122u); return 0; }
    for (uint32_t i = 0u; i < aLen; ++i) lpszCookieData[i] = static_cast<wchar_t>(static_cast<uint8_t>(tmp[i]));
    *lpdwSizeChars = aLen;
    SetLastError(0u);
    return 1;
}

} // extern "C"
