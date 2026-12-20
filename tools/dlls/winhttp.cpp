/**
 * @file winhttp.cpp
 * @brief Sovereign WinHTTP 5.1 Client DLL (C:\Windows\System32\winhttp.dll) for MicaNT.
 *
 * Milestone 68 — Clean-Room Windows NT x64 Multi-Core Network Ecosystem.
 * Freestanding ISO C++23. ZERO direct `syscall` instructions!
 * Dynamically imports heap/error APIs from kernel32.dll and Winsock 2.2
 * (`WSAStartup`/`getaddrinfo`/`socket`/`connect`/`send`/`recv`/`closesocket`)
 * from ws2_32.dll via real PE32+ IAT chaining:
 *   App -> winhttp.dll (IAT) -> ws2_32.dll + kernel32.dll -> ntdll.dll -> Ring-0 AFD!
 *
 * Exports authentic WinHTTP 5.1 APIs:
 *   WinHttpOpen, WinHttpConnect, WinHttpOpenRequest, WinHttpAddRequestHeaders,
 *   WinHttpSetTimeouts, WinHttpSendRequest, WinHttpWriteData,
 *   WinHttpReceiveResponse, WinHttpQueryHeaders, WinHttpQueryDataAvailable,
 *   WinHttpReadData, WinHttpCloseHandle, WinHttpCrackUrl.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_stack.hpp"

extern "C" {

// Dynamic PE32+ IAT imports strictly from kernel32.dll & ws2_32.dll (ZERO syscalls!)
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

struct WsaDataMin { uint8_t bytes[408]; };
struct WsaAddrInfoA {
    int32_t       ai_flags;
    int32_t       ai_family;
    int32_t       ai_socktype;
    int32_t       ai_protocol;
    size_t        ai_addrlen;
    char*         ai_canonname;
    void*         ai_addr;
    WsaAddrInfoA* ai_next;
};

__declspec(dllimport) int32_t  WSAStartup(uint16_t wVersionRequested, void* lpWSAData) noexcept;
__declspec(dllimport) int32_t  WSACleanup() noexcept;
__declspec(dllimport) int32_t  getaddrinfo(const char* node, const char* service, const WsaAddrInfoA* hints, WsaAddrInfoA** res) noexcept;
__declspec(dllimport) void     freeaddrinfo(WsaAddrInfoA* ai) noexcept;
__declspec(dllimport) uint64_t socket(int32_t af, int32_t type, int32_t protocol) noexcept;
__declspec(dllimport) int32_t  connect(uint64_t s, const void* name, int32_t namelen) noexcept;
__declspec(dllimport) int32_t  send(uint64_t s, const char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  recv(uint64_t s, char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  setsockopt(uint64_t s, int32_t level, int32_t optname, const char* optval, int32_t optlen) noexcept;
__declspec(dllimport) int32_t  closesocket(uint64_t s) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

// ============================================================================
// Binary-Exact Win64 WinHTTP Structures & Constants
// ============================================================================
static constexpr uint32_t WINHTTP_SCHEME_HTTP             = 1u;
static constexpr uint32_t WINHTTP_SCHEME_HTTPS            = 2u;

static constexpr uint32_t WINHTTP_QUERY_CONTENT_TYPE_V    = 1u;
static constexpr uint32_t WINHTTP_QUERY_CONTENT_LENGTH_V  = 5u;
static constexpr uint32_t WINHTTP_QUERY_STATUS_CODE_V     = 19u;
static constexpr uint32_t WINHTTP_QUERY_RAW_HEADERS_CRLF_V = 22u;
static constexpr uint32_t WINHTTP_QUERY_CUSTOM_V          = 65535u;
static constexpr uint32_t WINHTTP_QUERY_FLAG_NUMBER_V     = 0x20000000u;

static constexpr uint32_t ERROR_INVALID_HANDLE_V          = 6u;
static constexpr uint32_t ERROR_INVALID_PARAMETER_V       = 87u;
static constexpr uint32_t ERROR_INSUFFICIENT_BUFFER_V     = 122u;
static constexpr uint32_t ERROR_WINHTTP_CANNOT_CONNECT_V  = 12029u;
static constexpr uint32_t ERROR_WINHTTP_HEADER_NOT_FOUND_V = 12150u;
static constexpr uint64_t INVALID_SOCK_V                  = ~0ULL;

struct UrlComponentsW {
    uint32_t dwStructSize;      // 0
    uint32_t pad0;              // 4
    wchar_t* lpszScheme;        // 8
    uint32_t dwSchemeLength;    // 16
    uint32_t nScheme;           // 20
    wchar_t* lpszHostName;      // 24
    uint32_t dwHostNameLength;  // 32
    uint16_t nPort;             // 36
    uint16_t pad1;              // 38
    wchar_t* lpszUserName;      // 40
    uint32_t dwUserNameLength;  // 48
    uint32_t pad2;              // 52
    wchar_t* lpszPassword;      // 56
    uint32_t dwPasswordLength;  // 64
    uint32_t pad3;              // 68
    wchar_t* lpszUrlPath;       // 72
    uint32_t dwUrlPathLength;   // 80
    uint32_t pad4;              // 84
    wchar_t* lpszExtraInfo;     // 88
    uint32_t dwExtraInfoLength; // 96
    uint32_t pad5;              // 100
};
static_assert(sizeof(UrlComponentsW) == 104);
static_assert(offsetof(UrlComponentsW, lpszHostName) == 24);
static_assert(offsetof(UrlComponentsW, nPort) == 36);
static_assert(offsetof(UrlComponentsW, lpszUrlPath) == 72);
static_assert(offsetof(UrlComponentsW, lpszExtraInfo) == 88);

enum class WinHttpKind : uint32_t {
    Session    = 0x57485331u, // 'WHS1'
    Connection = 0x57484332u, // 'WHC2'
    Request    = 0x57485233u, // 'WHR3'
};

struct WinHttpHandleHdr {
    WinHttpKind kind;
    uint32_t    flags;
};

struct WinHttpSession {
    WinHttpHandleHdr hdr;
    char             userAgent[128];
    int32_t          resolveTimeoutMs;
    int32_t          connectTimeoutMs;
    int32_t          sendTimeoutMs;
    int32_t          recvTimeoutMs;
};

struct WinHttpConnection {
    WinHttpHandleHdr hdr;
    WinHttpSession*  session;
    char             host[128];
    uint16_t         port;
    uint16_t         pad0;
};

struct WinHttpRequest {
    WinHttpHandleHdr   hdr;
    WinHttpConnection* conn;
    char               verb[16];
    char               path[256];
    char               extraHeaders[512];
    uint32_t           extraHeadersLen;
    int32_t            recvTimeoutMs;
    uint64_t           sock;
    // Response buffer (heap-allocated on ReceiveResponse, freed on CloseHandle)
    char*              respBuf;
    uint32_t           respLen;
    uint32_t           respHeaderEnd;
    uint32_t           respBodyOffset;
    uint32_t           respReadPos;
    uint32_t           statusCode;
    int32_t            contentLength;
    bool               responseReceived;
};

static int32_t s_wsaRefCount = 0;

static void* whAlloc(size_t sz) noexcept {
    return HeapAlloc(GetProcessHeap(), 0x00000008u /*HEAP_ZERO_MEMORY*/, sz);
}

static void whFree(void* p) noexcept {
    if (p) (void)HeapFree(GetProcessHeap(), 0u, p);
}

static size_t wlen(const wchar_t* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) ++n;
    return n;
}

static size_t alen(const char* s) noexcept {
    if (!s) return 0u;
    size_t n = 0u;
    while (s[n]) ++n;
    return n;
}

static size_t wideToAscii(char* dst, size_t cap, const wchar_t* src, size_t maxSrc = ~size_t(0)) noexcept {
    if (!dst || cap == 0u) return 0u;
    size_t i = 0u;
    if (src) {
        while (i < maxSrc && src[i] != L'\0' && i + 1u < cap) {
            dst[i] = static_cast<char>(src[i] & 0x7Fu);
            ++i;
        }
    }
    dst[i] = '\0';
    return i;
}

static char toLowerA(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static bool startsWithIgnoreCase(const char* s, size_t sLen, const char* prefix) noexcept {
    size_t pLen = alen(prefix);
    if (sLen < pLen) return false;
    for (size_t i = 0u; i < pLen; ++i) {
        if (toLowerA(s[i]) != toLowerA(prefix[i])) return false;
    }
    return true;
}

static uint32_t parseUintDec(const char* s, size_t len) noexcept {
    uint32_t v = 0u;
    size_t i = 0u;
    while (i < len && (s[i] == ' ' || s[i] == '\t')) ++i;
    while (i < len && s[i] >= '0' && s[i] <= '9') {
        v = v * 10u + static_cast<uint32_t>(s[i] - '0');
        ++i;
    }
    return v;
}

static size_t appendStr(char* dst, size_t pos, size_t cap, const char* s) noexcept {
    if (!s) return pos;
    while (*s && pos + 1u < cap) dst[pos++] = *s++;
    dst[pos] = '\0';
    return pos;
}

static size_t appendDec(char* dst, size_t pos, size_t cap, uint32_t v) noexcept {
    char tmp[16]{};
    size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && n < sizeof(tmp));
    while (n > 0u && pos + 1u < cap) dst[pos++] = tmp[--n];
    dst[pos] = '\0';
    return pos;
}

static bool findHeaderValue(const WinHttpRequest* req, const char* headerName, const char*& outVal, size_t& outLen) noexcept {
    if (!req || !req->respBuf || req->respHeaderEnd == 0u || !headerName) return false;
    const size_t nameLen = alen(headerName);
    size_t pos = 0u;
    // Skip status line
    while (pos < req->respHeaderEnd && req->respBuf[pos] != '\n') ++pos;
    if (pos < req->respHeaderEnd) ++pos;

    while (pos < req->respHeaderEnd) {
        size_t lineStart = pos;
        while (pos < req->respHeaderEnd && req->respBuf[pos] != '\r' && req->respBuf[pos] != '\n') ++pos;
        size_t lineEnd = pos;
        while (pos < req->respHeaderEnd && (req->respBuf[pos] == '\r' || req->respBuf[pos] == '\n')) ++pos;
        if (lineEnd == lineStart) break;
        if (lineEnd - lineStart > nameLen + 1u &&
            startsWithIgnoreCase(req->respBuf + lineStart, lineEnd - lineStart, headerName) &&
            req->respBuf[lineStart + nameLen] == ':') {
            size_t vStart = lineStart + nameLen + 1u;
            while (vStart < lineEnd && (req->respBuf[vStart] == ' ' || req->respBuf[vStart] == '\t')) ++vStart;
            size_t vEnd = lineEnd;
            while (vEnd > vStart && (req->respBuf[vEnd - 1u] == ' ' || req->respBuf[vEnd - 1u] == '\t')) --vEnd;
            outVal = req->respBuf + vStart;
            outLen = vEnd - vStart;
            return true;
        }
    }
    return false;
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

// ============================================================================
// 1. WinHttpCrackUrl
// ============================================================================
__declspec(dllexport) int32_t WinHttpCrackUrl(
    const wchar_t* pwszUrl,
    uint32_t dwUrlLength,
    uint32_t /*dwFlags*/,
    UrlComponentsW* lpUrlComponents
) noexcept {
    if (!pwszUrl || !lpUrlComponents || lpUrlComponents->dwStructSize < sizeof(UrlComponentsW)) {
        SetLastError(ERROR_INVALID_PARAMETER_V);
        return 0;
    }
    const size_t totalLen = dwUrlLength ? dwUrlLength : wlen(pwszUrl);

    // Find "://"
    size_t schemeEnd = 0u;
    bool foundScheme = false;
    for (size_t i = 0u; i + 2u < totalLen; ++i) {
        if (pwszUrl[i] == L':' && pwszUrl[i + 1u] == L'/' && pwszUrl[i + 2u] == L'/') {
            schemeEnd = i;
            foundScheme = true;
            break;
        }
    }
    if (!foundScheme || schemeEnd == 0u) {
        SetLastError(ERROR_INVALID_PARAMETER_V);
        return 0;
    }

    char schemeA[16]{};
    wideToAscii(schemeA, sizeof(schemeA), pwszUrl, schemeEnd);
    uint32_t nScheme = 0u;
    uint16_t defPort = 80u;
    if (startsWithIgnoreCase(schemeA, alen(schemeA), "https") && schemeEnd == 5u) {
        nScheme = WINHTTP_SCHEME_HTTPS;
        defPort = 443u;
    } else if (startsWithIgnoreCase(schemeA, alen(schemeA), "http") && schemeEnd == 4u) {
        nScheme = WINHTTP_SCHEME_HTTP;
        defPort = 80u;
    } else {
        SetLastError(ERROR_INVALID_PARAMETER_V);
        return 0;
    }

    size_t pos = schemeEnd + 3u;
    size_t hostStart = pos;
    size_t hostEnd = pos;
    uint16_t port = defPort;

    if (pos < totalLen && pwszUrl[pos] == L'[') {
        // IPv6 literal [::1]
        ++pos;
        hostStart = pos;
        while (pos < totalLen && pwszUrl[pos] != L']') ++pos;
        hostEnd = pos;
        if (pos < totalLen && pwszUrl[pos] == L']') ++pos;
    } else {
        while (pos < totalLen && pwszUrl[pos] != L':' && pwszUrl[pos] != L'/' && pwszUrl[pos] != L'?') ++pos;
        hostEnd = pos;
    }

    if (pos < totalLen && pwszUrl[pos] == L':') {
        ++pos;
        uint32_t pv = 0u;
        while (pos < totalLen && pwszUrl[pos] >= L'0' && pwszUrl[pos] <= L'9') {
            pv = pv * 10u + static_cast<uint32_t>(pwszUrl[pos] - L'0');
            ++pos;
        }
        if (pv > 0u && pv <= 65535u) port = static_cast<uint16_t>(pv);
    }

    size_t pathStart = pos;
    size_t pathEnd   = totalLen;
    size_t extraStart = totalLen;
    size_t extraEnd   = totalLen;
    for (size_t i = pos; i < totalLen; ++i) {
        if (pwszUrl[i] == L'?') {
            pathEnd = i;
            extraStart = i;
            break;
        }
    }

    auto assignField = [](wchar_t*& dstPtr, uint32_t& dstLen, const wchar_t* src, size_t srcLen) noexcept {
        if (dstLen == 0u) return;
        if (dstPtr != nullptr) {
            size_t n = (srcLen + 1u <= dstLen) ? srcLen : (dstLen - 1u);
            for (size_t i = 0u; i < n; ++i) dstPtr[i] = src[i];
            dstPtr[n] = L'\0';
            dstLen = static_cast<uint32_t>(n);
        } else {
            dstPtr = const_cast<wchar_t*>(src);
            dstLen = static_cast<uint32_t>(srcLen);
        }
    };

    lpUrlComponents->nScheme = nScheme;
    lpUrlComponents->nPort   = port;
    assignField(lpUrlComponents->lpszScheme, lpUrlComponents->dwSchemeLength, pwszUrl, schemeEnd);
    assignField(lpUrlComponents->lpszHostName, lpUrlComponents->dwHostNameLength, pwszUrl + hostStart, hostEnd - hostStart);
    if (pathStart == pathEnd) {
        static constexpr wchar_t kSlash[] = L"/";
        assignField(lpUrlComponents->lpszUrlPath, lpUrlComponents->dwUrlPathLength, kSlash, 1u);
    } else {
        assignField(lpUrlComponents->lpszUrlPath, lpUrlComponents->dwUrlPathLength, pwszUrl + pathStart, pathEnd - pathStart);
    }
    assignField(lpUrlComponents->lpszExtraInfo, lpUrlComponents->dwExtraInfoLength, pwszUrl + extraStart, extraEnd - extraStart);

    SetLastError(0u);
    return 1;
}

// ============================================================================
// 2. WinHttpOpen / WinHttpConnect / WinHttpOpenRequest / SetTimeouts / AddHeaders
// ============================================================================
__declspec(dllexport) void* WinHttpOpen(
    const wchar_t* pszAgentW,
    uint32_t /*dwAccessType*/,
    const wchar_t* /*pszProxyW*/,
    const wchar_t* /*pszProxyBypassW*/,
    uint32_t dwFlags
) noexcept {
    if (s_wsaRefCount == 0) {
        WsaDataMin wd{};
        if (WSAStartup(0x0202u, &wd) != 0) {
            SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
            return nullptr;
        }
    }
    ++s_wsaRefCount;

    auto* sess = static_cast<WinHttpSession*>(whAlloc(sizeof(WinHttpSession)));
    if (!sess) {
        --s_wsaRefCount;
        SetLastError(8u);
        return nullptr;
    }
    sess->hdr.kind         = WinHttpKind::Session;
    sess->hdr.flags        = dwFlags;
    sess->resolveTimeoutMs = 5000;
    sess->connectTimeoutMs = 5000;
    sess->sendTimeoutMs    = 5000;
    sess->recvTimeoutMs    = 5000;
    if (pszAgentW && pszAgentW[0]) {
        wideToAscii(sess->userAgent, sizeof(sess->userAgent), pszAgentW);
    } else {
        appendStr(sess->userAgent, 0u, sizeof(sess->userAgent), "MicaNT-WinHTTP/5.1");
    }
    SetLastError(0u);
    return sess;
}

__declspec(dllexport) void* WinHttpConnect(
    void* hSession,
    const wchar_t* pswzServerName,
    uint16_t nServerPort,
    uint32_t /*dwReserved*/
) noexcept {
    auto* sess = static_cast<WinHttpSession*>(hSession);
    if (!sess || sess->hdr.kind != WinHttpKind::Session || !pswzServerName || !pswzServerName[0]) {
        SetLastError(ERROR_INVALID_PARAMETER_V);
        return nullptr;
    }
    auto* conn = static_cast<WinHttpConnection*>(whAlloc(sizeof(WinHttpConnection)));
    if (!conn) { SetLastError(8u); return nullptr; }
    conn->hdr.kind = WinHttpKind::Connection;
    conn->session  = sess;
    // Strip optional brackets for IPv6 literals like "[::1]"
    size_t len = wlen(pswzServerName);
    if (len >= 2u && pswzServerName[0] == L'[' && pswzServerName[len - 1u] == L']') {
        wideToAscii(conn->host, sizeof(conn->host), pswzServerName + 1u, len - 2u);
    } else {
        wideToAscii(conn->host, sizeof(conn->host), pswzServerName);
    }
    conn->port = nServerPort ? nServerPort : 80u;
    SetLastError(0u);
    return conn;
}

__declspec(dllexport) void* WinHttpOpenRequest(
    void* hConnect,
    const wchar_t* pwszVerb,
    const wchar_t* pwszObjectName,
    const wchar_t* /*pwszVersion*/,
    const wchar_t* /*pwszReferrer*/,
    const wchar_t** /*ppwszAcceptTypes*/,
    uint32_t dwFlags
) noexcept {
    auto* conn = static_cast<WinHttpConnection*>(hConnect);
    if (!conn || conn->hdr.kind != WinHttpKind::Connection) {
        SetLastError(ERROR_INVALID_HANDLE_V);
        return nullptr;
    }
    auto* req = static_cast<WinHttpRequest*>(whAlloc(sizeof(WinHttpRequest)));
    if (!req) { SetLastError(8u); return nullptr; }
    req->hdr.kind      = WinHttpKind::Request;
    req->hdr.flags     = dwFlags;
    req->conn          = conn;
    req->recvTimeoutMs = conn->session ? conn->session->recvTimeoutMs : 5000;
    req->sock          = INVALID_SOCK_V;
    req->contentLength = -1;
    if (pwszVerb && pwszVerb[0]) wideToAscii(req->verb, sizeof(req->verb), pwszVerb);
    else appendStr(req->verb, 0u, sizeof(req->verb), "GET");
    if (pwszObjectName && pwszObjectName[0]) wideToAscii(req->path, sizeof(req->path), pwszObjectName);
    else appendStr(req->path, 0u, sizeof(req->path), "/");
    SetLastError(0u);
    return req;
}

__declspec(dllexport) int32_t WinHttpSetTimeouts(
    void* hInternet,
    int32_t nResolveTimeout,
    int32_t nConnectTimeout,
    int32_t nSendTimeout,
    int32_t nReceiveTimeout
) noexcept {
    auto* hdr = static_cast<WinHttpHandleHdr*>(hInternet);
    if (!hdr) { SetLastError(ERROR_INVALID_HANDLE_V); return 0; }
    if (hdr->kind == WinHttpKind::Session) {
        auto* s = static_cast<WinHttpSession*>(hInternet);
        s->resolveTimeoutMs = nResolveTimeout;
        s->connectTimeoutMs = nConnectTimeout;
        s->sendTimeoutMs    = nSendTimeout;
        s->recvTimeoutMs    = nReceiveTimeout;
        return 1;
    }
    if (hdr->kind == WinHttpKind::Request) {
        auto* r = static_cast<WinHttpRequest*>(hInternet);
        r->recvTimeoutMs = nReceiveTimeout > 0 ? nReceiveTimeout : 5000;
        return 1;
    }
    SetLastError(ERROR_INVALID_HANDLE_V);
    return 0;
}

__declspec(dllexport) int32_t WinHttpAddRequestHeaders(
    void* hRequest,
    const wchar_t* lpszHeaders,
    uint32_t dwHeadersLength,
    uint32_t /*dwModifiers*/
) noexcept {
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || !lpszHeaders) {
        SetLastError(ERROR_INVALID_PARAMETER_V);
        return 0;
    }
    size_t len = (dwHeadersLength == 0xFFFFFFFFu || dwHeadersLength == 0u) ? wlen(lpszHeaders) : dwHeadersLength;
    char tmp[256]{};
    size_t n = wideToAscii(tmp, sizeof(tmp), lpszHeaders, len);
    if (n == 0u) return 1;
    if (req->extraHeadersLen + n + 3u >= sizeof(req->extraHeaders)) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER_V);
        return 0;
    }
    memcpy(req->extraHeaders + req->extraHeadersLen, tmp, n);
    req->extraHeadersLen += static_cast<uint32_t>(n);
    if (req->extraHeadersLen < 2u ||
        req->extraHeaders[req->extraHeadersLen - 2u] != '\r' ||
        req->extraHeaders[req->extraHeadersLen - 1u] != '\n') {
        req->extraHeaders[req->extraHeadersLen++] = '\r';
        req->extraHeaders[req->extraHeadersLen++] = '\n';
    }
    req->extraHeaders[req->extraHeadersLen] = '\0';
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 3. WinHttpSendRequest / WinHttpWriteData / WinHttpReceiveResponse
// ============================================================================
__declspec(dllexport) int32_t WinHttpSendRequest(
    void* hRequest,
    const wchar_t* lpszHeaders,
    uint32_t dwHeadersLength,
    void* lpOptional,
    uint32_t dwOptionalLength,
    uint32_t dwTotalLength,
    uintptr_t /*dwContext*/
) noexcept {
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || !req->conn) {
        SetLastError(ERROR_INVALID_HANDLE_V);
        return 0;
    }
    if (lpszHeaders && lpszHeaders[0]) {
        (void)WinHttpAddRequestHeaders(hRequest, lpszHeaders, dwHeadersLength, 0u);
    }

    char portStr[16]{};
    appendDec(portStr, 0u, sizeof(portStr), req->conn->port);

    WsaAddrInfoA hints{};
    hints.ai_family   = 0; // AF_UNSPEC (supports both IPv4 & IPv6 ::1!)
    hints.ai_socktype = static_cast<int32_t>(micant::abi::MICA_SOCK_STREAM);
    hints.ai_protocol = static_cast<int32_t>(micant::abi::MICA_IPPROTO_TCP);

    WsaAddrInfoA* ai = nullptr;
    if (getaddrinfo(req->conn->host, portStr, &hints, &ai) != 0 || !ai) {
        SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
        return 0;
    }

    uint64_t s = INVALID_SOCK_V;
    for (WsaAddrInfoA* p = ai; p; p = p->ai_next) {
        uint64_t cand = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (cand == INVALID_SOCK_V) continue;
        uint32_t rto = req->recvTimeoutMs > 0 ? static_cast<uint32_t>(req->recvTimeoutMs) : 5000u;
        (void)setsockopt(cand, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET),
                         static_cast<int32_t>(micant::abi::MICA_SO_RCVTIMEO),
                         reinterpret_cast<const char*>(&rto), sizeof(rto));
        if (connect(cand, p->ai_addr, static_cast<int32_t>(p->ai_addrlen)) == 0) {
            s = cand;
            break;
        }
        closesocket(cand);
    }
    freeaddrinfo(ai);

    if (s == INVALID_SOCK_V) {
        SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
        return 0;
    }
    req->sock = s;

    // Build RFC 9112 HTTP/1.1 request headers
    char hdrBuf[1536]{};
    size_t pos = 0u;
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), req->verb);
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), " ");
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), req->path);
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), " HTTP/1.1\r\nHost: ");
    // Bracket IPv6 literals in Host header
    bool isV6Host = false;
    for (size_t i = 0u; req->conn->host[i]; ++i) if (req->conn->host[i] == ':') { isV6Host = true; break; }
    if (isV6Host) pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "[");
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), req->conn->host);
    if (isV6Host) pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "]");
    if (req->conn->port != 80u) {
        pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), ":");
        pos = appendDec(hdrBuf, pos, sizeof(hdrBuf), req->conn->port);
    }
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "\r\nUser-Agent: ");
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), req->conn->session ? req->conn->session->userAgent : "MicaNT-WinHTTP/5.1");
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "\r\n");
    if (req->extraHeadersLen > 0u) {
        pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), req->extraHeaders);
    }
    if (dwTotalLength > 0u || dwOptionalLength > 0u) {
        uint32_t cl = dwTotalLength ? dwTotalLength : dwOptionalLength;
        pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "Content-Length: ");
        pos = appendDec(hdrBuf, pos, sizeof(hdrBuf), cl);
        pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "\r\n");
    }
    pos = appendStr(hdrBuf, pos, sizeof(hdrBuf), "Connection: close\r\n\r\n");

    int32_t sent = send(req->sock, hdrBuf, static_cast<int32_t>(pos), 0);
    if (sent < 0) {
        closesocket(req->sock);
        req->sock = INVALID_SOCK_V;
        SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
        return 0;
    }
    if (lpOptional && dwOptionalLength > 0u) {
        int32_t bsent = send(req->sock, static_cast<const char*>(lpOptional), static_cast<int32_t>(dwOptionalLength), 0);
        if (bsent < 0) {
            closesocket(req->sock);
            req->sock = INVALID_SOCK_V;
            SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
            return 0;
        }
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WinHttpWriteData(
    void* hRequest,
    const void* lpBuffer,
    uint32_t dwNumberOfBytesToWrite,
    uint32_t* lpdwNumberOfBytesWritten
) noexcept {
    if (lpdwNumberOfBytesWritten) *lpdwNumberOfBytesWritten = 0u;
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || req->sock == INVALID_SOCK_V || !lpBuffer) {
        SetLastError(ERROR_INVALID_HANDLE_V);
        return 0;
    }
    int32_t n = send(req->sock, static_cast<const char*>(lpBuffer), static_cast<int32_t>(dwNumberOfBytesToWrite), 0);
    if (n < 0) {
        SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
        return 0;
    }
    if (lpdwNumberOfBytesWritten) *lpdwNumberOfBytesWritten = static_cast<uint32_t>(n);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WinHttpReceiveResponse(void* hRequest, void* /*lpReserved*/) noexcept {
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || req->sock == INVALID_SOCK_V) {
        SetLastError(ERROR_INVALID_HANDLE_V);
        return 0;
    }

    static constexpr uint32_t kRespCap = 16384u;
    req->respBuf = static_cast<char*>(whAlloc(kRespCap));
    if (!req->respBuf) {
        closesocket(req->sock);
        req->sock = INVALID_SOCK_V;
        SetLastError(8u);
        return 0;
    }

    uint32_t total = 0u;
    bool hdrParsed = false;
    int32_t expectedCl = -1;

    while (total + 1u < kRespCap) {
        int32_t n = recv(req->sock, req->respBuf + total, static_cast<int32_t>(kRespCap - 1u - total), 0);
        if (n <= 0) break;
        total += static_cast<uint32_t>(n);
        req->respBuf[total] = '\0';

        if (!hdrParsed) {
            for (uint32_t i = 0u; i + 3u < total; ++i) {
                if (req->respBuf[i] == '\r' && req->respBuf[i + 1u] == '\n' &&
                    req->respBuf[i + 2u] == '\r' && req->respBuf[i + 3u] == '\n') {
                    req->respHeaderEnd  = i + 2u;
                    req->respBodyOffset = i + 4u;
                    hdrParsed = true;
                    // Parse status code from "HTTP/1.x NNN ..."
                    uint32_t sp = 0u;
                    while (sp < req->respHeaderEnd && req->respBuf[sp] != ' ') ++sp;
                    if (sp < req->respHeaderEnd) {
                        req->statusCode = parseUintDec(req->respBuf + sp + 1u, req->respHeaderEnd - sp - 1u);
                    }
                    const char* clVal = nullptr;
                    size_t clLen = 0u;
                    if (findHeaderValue(req, "Content-Length", clVal, clLen)) {
                        expectedCl = static_cast<int32_t>(parseUintDec(clVal, clLen));
                        req->contentLength = expectedCl;
                    }
                    break;
                }
            }
        }
        if (hdrParsed && expectedCl >= 0 && total >= req->respBodyOffset + static_cast<uint32_t>(expectedCl)) {
            break;
        }
    }

    // Close live socket right away so zero sockets linger in AFD!
    closesocket(req->sock);
    req->sock = INVALID_SOCK_V;

    req->respLen = total;
    if (!hdrParsed || req->statusCode == 0u) {
        SetLastError(ERROR_WINHTTP_CANNOT_CONNECT_V);
        return 0;
    }
    if (req->contentLength < 0) {
        req->contentLength = static_cast<int32_t>(req->respLen - req->respBodyOffset);
    }
    req->respReadPos      = req->respBodyOffset;
    req->responseReceived = true;
    SetLastError(0u);
    return 1;
}

// ============================================================================
// 4. WinHttpQueryHeaders / WinHttpQueryDataAvailable / WinHttpReadData / Close
// ============================================================================
__declspec(dllexport) int32_t WinHttpQueryHeaders(
    void* hRequest,
    uint32_t dwInfoLevel,
    const wchar_t* pwszName,
    void* lpBuffer,
    uint32_t* lpdwBufferLength,
    uint32_t* /*lpdwIndex*/
) noexcept {
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || !req->responseReceived || !lpdwBufferLength) {
        SetLastError(ERROR_INVALID_PARAMETER_V);
        return 0;
    }
    const bool wantNumber = (dwInfoLevel & WINHTTP_QUERY_FLAG_NUMBER_V) != 0u;
    const uint32_t baseLevel = dwInfoLevel & 0xFFFFu;

    if (wantNumber) {
        uint32_t numVal = 0u;
        if (baseLevel == WINHTTP_QUERY_STATUS_CODE_V) {
            numVal = req->statusCode;
        } else if (baseLevel == WINHTTP_QUERY_CONTENT_LENGTH_V) {
            numVal = (req->contentLength >= 0) ? static_cast<uint32_t>(req->contentLength) : 0u;
        } else {
            SetLastError(ERROR_WINHTTP_HEADER_NOT_FOUND_V);
            return 0;
        }
        if (!lpBuffer || *lpdwBufferLength < sizeof(uint32_t)) {
            *lpdwBufferLength = sizeof(uint32_t);
            SetLastError(ERROR_INSUFFICIENT_BUFFER_V);
            return 0;
        }
        *static_cast<uint32_t*>(lpBuffer) = numVal;
        *lpdwBufferLength = sizeof(uint32_t);
        SetLastError(0u);
        return 1;
    }

    char scratch[32]{};
    const char* srcStr = nullptr;
    size_t srcLen = 0u;

    if (baseLevel == WINHTTP_QUERY_STATUS_CODE_V) {
        srcLen = appendDec(scratch, 0u, sizeof(scratch), req->statusCode);
        srcStr = scratch;
    } else if (baseLevel == WINHTTP_QUERY_CONTENT_LENGTH_V) {
        srcLen = appendDec(scratch, 0u, sizeof(scratch), (req->contentLength >= 0) ? static_cast<uint32_t>(req->contentLength) : 0u);
        srcStr = scratch;
    } else if (baseLevel == WINHTTP_QUERY_CONTENT_TYPE_V) {
        if (!findHeaderValue(req, "Content-Type", srcStr, srcLen)) {
            SetLastError(ERROR_WINHTTP_HEADER_NOT_FOUND_V);
            return 0;
        }
    } else if (baseLevel == WINHTTP_QUERY_RAW_HEADERS_CRLF_V) {
        srcStr = req->respBuf;
        srcLen = req->respBodyOffset;
    } else if (baseLevel == WINHTTP_QUERY_CUSTOM_V && pwszName) {
        char hdrNameA[64]{};
        wideToAscii(hdrNameA, sizeof(hdrNameA), pwszName);
        if (!findHeaderValue(req, hdrNameA, srcStr, srcLen)) {
            SetLastError(ERROR_WINHTTP_HEADER_NOT_FOUND_V);
            return 0;
        }
    } else {
        SetLastError(ERROR_WINHTTP_HEADER_NOT_FOUND_V);
        return 0;
    }

    uint32_t neededBytes = static_cast<uint32_t>((srcLen + 1u) * sizeof(wchar_t));
    if (!lpBuffer || *lpdwBufferLength < neededBytes) {
        *lpdwBufferLength = neededBytes;
        SetLastError(ERROR_INSUFFICIENT_BUFFER_V);
        return 0;
    }
    auto* wdst = static_cast<wchar_t*>(lpBuffer);
    for (size_t i = 0u; i < srcLen; ++i) wdst[i] = static_cast<wchar_t>(static_cast<uint8_t>(srcStr[i]));
    wdst[srcLen] = L'\0';
    *lpdwBufferLength = static_cast<uint32_t>(srcLen * sizeof(wchar_t));
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WinHttpQueryDataAvailable(void* hRequest, uint32_t* lpdwNumberOfBytesAvailable) noexcept {
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || !req->responseReceived || !lpdwNumberOfBytesAvailable) {
        SetLastError(ERROR_INVALID_HANDLE_V);
        return 0;
    }
    uint32_t avail = (req->respLen > req->respReadPos) ? (req->respLen - req->respReadPos) : 0u;
    if (req->contentLength >= 0) {
        uint32_t endPos = req->respBodyOffset + static_cast<uint32_t>(req->contentLength);
        if (endPos < req->respLen) {
            avail = (endPos > req->respReadPos) ? (endPos - req->respReadPos) : 0u;
        }
    }
    *lpdwNumberOfBytesAvailable = avail;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WinHttpReadData(
    void* hRequest,
    void* lpBuffer,
    uint32_t dwNumberOfBytesToRead,
    uint32_t* lpdwNumberOfBytesRead
) noexcept {
    if (lpdwNumberOfBytesRead) *lpdwNumberOfBytesRead = 0u;
    auto* req = static_cast<WinHttpRequest*>(hRequest);
    if (!req || req->hdr.kind != WinHttpKind::Request || !req->responseReceived || !lpBuffer) {
        SetLastError(ERROR_INVALID_HANDLE_V);
        return 0;
    }
    uint32_t avail = 0u;
    (void)WinHttpQueryDataAvailable(hRequest, &avail);
    uint32_t toCopy = (dwNumberOfBytesToRead < avail) ? dwNumberOfBytesToRead : avail;
    if (toCopy > 0u) {
        memcpy(lpBuffer, req->respBuf + req->respReadPos, toCopy);
        req->respReadPos += toCopy;
    }
    if (lpdwNumberOfBytesRead) *lpdwNumberOfBytesRead = toCopy;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t WinHttpCloseHandle(void* hInternet) noexcept {
    auto* hdr = static_cast<WinHttpHandleHdr*>(hInternet);
    if (!hdr) { SetLastError(ERROR_INVALID_HANDLE_V); return 0; }
    if (hdr->kind == WinHttpKind::Request) {
        auto* r = static_cast<WinHttpRequest*>(hInternet);
        if (r->sock != INVALID_SOCK_V) { closesocket(r->sock); r->sock = INVALID_SOCK_V; }
        if (r->respBuf) { whFree(r->respBuf); r->respBuf = nullptr; }
        r->hdr.kind = static_cast<WinHttpKind>(0u);
        whFree(r);
        SetLastError(0u);
        return 1;
    }
    if (hdr->kind == WinHttpKind::Connection) {
        auto* c = static_cast<WinHttpConnection*>(hInternet);
        c->hdr.kind = static_cast<WinHttpKind>(0u);
        whFree(c);
        SetLastError(0u);
        return 1;
    }
    if (hdr->kind == WinHttpKind::Session) {
        auto* s = static_cast<WinHttpSession*>(hInternet);
        s->hdr.kind = static_cast<WinHttpKind>(0u);
        whFree(s);
        if (s_wsaRefCount > 0 && --s_wsaRefCount == 0) {
            (void)WSACleanup();
        }
        SetLastError(0u);
        return 1;
    }
    SetLastError(ERROR_INVALID_HANDLE_V);
    return 0;
}

} // extern "C"
