/**
 * @file httpapi.cpp
 * @brief Sovereign Windows HTTP Server API DLL (HTTP.SYS v2.0 User-Mode Interface)
 *        (C:\Windows\System32\httpapi.dll, 67th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll only.
 *
 * Exports (10):
 *   HttpInitialize, HttpTerminate, HttpCreateServerSession, HttpCloseServerSession,
 *   HttpCreateUrlGroup, HttpCloseUrlGroup, HttpAddUrlToUrlGroup,
 *   HttpRemoveUrlFromUrlGroup, HttpCreateRequestQueue, HttpCloseRequestQueue
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/http_url_cred_scard89.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtHttpUrlCredScardOpMica(micant::abi::MicaHttpUrlCredScardOpReq* req, uint32_t reqLen) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

struct MicaHttpApiVersion {
    uint16_t majorVersion;
    uint16_t minorVersion;
};
static_assert(sizeof(MicaHttpApiVersion) == 4, "HTTPAPI_VERSION must be 4 bytes");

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

} // namespace

__declspec(dllexport) uint32_t HttpInitialize(
    MicaHttpApiVersion Version,
    uint32_t Flags,
    void* pReserved
) noexcept {
    if (pReserved != nullptr || Version.majorVersion == 0u || Version.majorVersion > 2u) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_INIT;
    req.flags  = Flags;
    req.param1 = Version.majorVersion;
    req.param2 = Version.minorVersion;
    (void)NtHttpUrlCredScardOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) uint32_t HttpTerminate(uint32_t Flags, void* pReserved) noexcept {
    if (pReserved != nullptr) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op    = micant::abi::MICA_M89_OP_HTTP_TERM;
    req.flags = Flags;
    (void)NtHttpUrlCredScardOpMica(&req, sizeof(req));
    return 0u;
}

__declspec(dllexport) uint32_t HttpCreateServerSession(
    MicaHttpApiVersion Version,
    uint64_t* ServerSessionId,
    uint32_t Reserved
) noexcept {
    if (!ServerSessionId || Reserved != 0u || Version.majorVersion < 2u) return 87u;
    *ServerSessionId = 0ULL;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_CREATE_SESS;
    req.param1 = Version.majorVersion;
    req.param2 = Version.minorVersion;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return req.status ? req.status : 8u;
    }
    *ServerSessionId = req.handle;
    return 0u;
}

__declspec(dllexport) uint32_t HttpCloseServerSession(uint64_t ServerSessionId) noexcept {
    if (ServerSessionId == 0ULL) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_CLOSE_SESS;
    req.handle = ServerSessionId;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t HttpCreateUrlGroup(
    uint64_t ServerSessionId,
    uint64_t* pUrlGroupId,
    uint32_t Reserved
) noexcept {
    if (ServerSessionId == 0ULL || !pUrlGroupId || Reserved != 0u) return 87u;
    *pUrlGroupId = 0ULL;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_CREATE_UG;
    req.handle = ServerSessionId;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle2 == 0ULL) {
        return req.status ? req.status : 6u;
    }
    *pUrlGroupId = req.handle2;
    return 0u;
}

__declspec(dllexport) uint32_t HttpCloseUrlGroup(uint64_t UrlGroupId) noexcept {
    if (UrlGroupId == 0ULL) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_CLOSE_UG;
    req.handle = UrlGroupId;
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t HttpAddUrlToUrlGroup(
    uint64_t UrlGroupId,
    const wchar_t* pFullyQualifiedUrl,
    uint64_t /*UrlContext*/,
    uint32_t Reserved
) noexcept {
    if (UrlGroupId == 0ULL || !pFullyQualifiedUrl || !pFullyQualifiedUrl[0] || Reserved != 0u) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_ADD_URL;
    req.handle = UrlGroupId;
    WideToAscii(pFullyQualifiedUrl, req.textA, sizeof(req.textA));
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t HttpRemoveUrlFromUrlGroup(
    uint64_t UrlGroupId,
    const wchar_t* pFullyQualifiedUrl,
    uint32_t Flags
) noexcept {
    if (UrlGroupId == 0ULL) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_REM_URL;
    req.handle = UrlGroupId;
    req.flags  = Flags;
    if (pFullyQualifiedUrl) WideToAscii(pFullyQualifiedUrl, req.textA, sizeof(req.textA));
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

__declspec(dllexport) uint32_t HttpCreateRequestQueue(
    MicaHttpApiVersion Version,
    const wchar_t* Name,
    void* /*SecurityAttributes*/,
    uint32_t Flags,
    void** RequestQueueHandle
) noexcept {
    if (Version.majorVersion < 2u || !RequestQueueHandle) return 87u;
    *RequestQueueHandle = nullptr;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op    = micant::abi::MICA_M89_OP_HTTP_CREATE_QUEUE;
    req.flags = Flags;
    if (Name) WideToAscii(Name, req.textA, sizeof(req.textA));
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return req.status ? req.status : 8u;
    }
    *RequestQueueHandle = reinterpret_cast<void*>(req.handle);
    return 0u;
}

__declspec(dllexport) uint32_t HttpCloseRequestQueue(void* RequestQueueHandle) noexcept {
    if (!RequestQueueHandle) return 87u;
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op     = micant::abi::MICA_M89_OP_HTTP_CLOSE_QUEUE;
    req.handle = reinterpret_cast<uint64_t>(RequestQueueHandle);
    if (NtHttpUrlCredScardOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        return req.status ? req.status : 6u;
    }
    return 0u;
}

} // extern "C"
