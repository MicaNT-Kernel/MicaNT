/**
 * @file authz.cpp
 * @brief Sovereign Windows NT x64 Authorization Framework DLL
 *        (C:\Windows\System32\authz.dll, 49th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <authz.h> APIs (AuthzInitializeResourceManager, AuthzInitializeContextFromSid/Token,
 * AuthzAccessCheck with live binary NT DACL evaluation, AuthzFreeContext/ResourceManager)
 * directly into Ring-0 BareMetalCfgHidAuthzPdh84Engine (handle tag 0x82, SSN 0x118).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cfg_hid_authz_pdh84.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCfgHidAuthzPdhOpMica(micant::abi::MicaCfgHidAuthzPdhOpReq* req, uint32_t reqLen) noexcept;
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

struct AuthzAccessRequestWin64 {
    uint32_t DesiredAccess;
    uint32_t Pad0;
    void*    PrincipalSelfSid;
    void*    ObjectTypeList;
    uint32_t ObjectTypeListLength;
    uint32_t Pad1;
    void*    OptionalArguments;
};
static_assert(sizeof(AuthzAccessRequestWin64) == 40u);

struct AuthzAccessReplyWin64 {
    uint32_t  ResultListLength;
    uint32_t  Pad0;
    uint32_t* GrantedAccessMask;
    uint32_t* SaclEvaluationResults;
    uint32_t* Error;
};
static_assert(sizeof(AuthzAccessReplyWin64) == 32u);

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

__declspec(dllexport) int32_t AuthzInitializeResourceManager(
    uint32_t flags,
    void* /*pfnDynamicAccessCheck*/,
    void* /*pfnComputeDynamicGroups*/,
    void* /*pfnFreeDynamicGroups*/,
    const wchar_t* szResourceManagerName,
    void** phAuthzResourceManager
) noexcept {
    if (!phAuthzResourceManager) { SetLastError(87u); return 0; }
    *phAuthzResourceManager = nullptr;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op    = micant::abi::MICA_M84_OP_AUTHZ_INIT_RM;
    req.flags = flags;
    if (szResourceManagerName) WideToAscii(szResourceManagerName, req.pathA, sizeof(req.pathA));
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    *phAuthzResourceManager = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AuthzFreeResourceManager(void* hAuthzResourceManager) noexcept {
    if (!hAuthzResourceManager) { SetLastError(6u); return 0; }
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_AUTHZ_FREE_RM;
    req.handle = reinterpret_cast<uint64_t>(hAuthzResourceManager);
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AuthzInitializeContextFromSid(
    uint32_t flags,
    const void* userSid,
    void* hAuthzResourceManager,
    const int64_t* /*pExpirationTime*/,
    uint64_t /*identifierLuid*/,
    void* /*dynamicGroupArgs*/,
    void** phAuthzClientContext
) noexcept {
    if (!userSid || !hAuthzResourceManager || !phAuthzClientContext) { SetLastError(87u); return 0; }
    *phAuthzClientContext = nullptr;
    const auto* sb = static_cast<const uint8_t*>(userSid);
    if (sb[0] != 1u || sb[1] > 15u) { SetLastError(1337u); return 0; }
    uint32_t sidLen = 8u + 4u * static_cast<uint32_t>(sb[1]);

    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op         = micant::abi::MICA_M84_OP_AUTHZ_INIT_CTX_SID;
    req.flags      = flags;
    req.handle2    = reinterpret_cast<uint64_t>(hAuthzResourceManager);
    req.inBufVa    = reinterpret_cast<uint64_t>(userSid);
    req.inBufBytes = sidLen;
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    *phAuthzClientContext = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AuthzInitializeContextFromToken(
    uint32_t flags,
    void* /*tokenHandle*/,
    void* hAuthzResourceManager,
    const int64_t* /*pExpirationTime*/,
    uint64_t /*identifierLuid*/,
    void* /*dynamicGroupArgs*/,
    void** phAuthzClientContext
) noexcept {
    if (!hAuthzResourceManager || !phAuthzClientContext) { SetLastError(87u); return 0; }
    *phAuthzClientContext = nullptr;
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op      = micant::abi::MICA_M84_OP_AUTHZ_INIT_CTX_TOK;
    req.flags   = flags;
    req.handle2 = reinterpret_cast<uint64_t>(hAuthzResourceManager);
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    *phAuthzClientContext = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AuthzFreeContext(void* hAuthzClientContext) noexcept {
    if (!hAuthzClientContext) { SetLastError(6u); return 0; }
    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_AUTHZ_FREE_CTX;
    req.handle = reinterpret_cast<uint64_t>(hAuthzClientContext);
    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 6u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AuthzAccessCheck(
    uint32_t /*flags*/,
    void* hAuthzClientContext,
    const AuthzAccessRequestWin64* pRequest,
    void* /*hAuditEvent*/,
    const void* pSecurityDescriptor,
    const void* const* /*optionalSdArray*/,
    uint32_t /*optionalSdCount*/,
    AuthzAccessReplyWin64* pReply,
    void** phAccessCheckResults
) noexcept {
    if (!hAuthzClientContext || !pRequest || !pReply || !pReply->GrantedAccessMask || !pReply->Error) {
        SetLastError(87u);
        return 0;
    }
    if (phAccessCheckResults) *phAccessCheckResults = nullptr;

    micant::abi::MicaCfgHidAuthzPdhOpReq req{};
    req.op     = micant::abi::MICA_M84_OP_AUTHZ_ACCESS_CHECK;
    req.handle = reinterpret_cast<uint64_t>(hAuthzClientContext);
    req.param1 = pRequest->DesiredAccess;
    req.flags  = 0u; // bit 0: daclPresent

    if (pSecurityDescriptor) {
        const auto* sd = static_cast<const micant::abi::MicaSecurityDescriptor64*>(pSecurityDescriptor);
        if (sd->revision != micant::abi::MICA_M84_SD_REVISION) { SetLastError(1338u); return 0; }
        if ((sd->control & micant::abi::MICA_M84_SE_DACL_PRESENT) != 0u && sd->dacl != nullptr) {
            const auto* acl = static_cast<const micant::abi::MicaAclHeader*>(sd->dacl);
            uint32_t sz = acl->aclSize;
            if (sz > 512u) sz = 512u;
            req.flags      = 1u;
            req.inBufVa    = reinterpret_cast<uint64_t>(sd->dacl);
            req.inBufBytes = sz;
        }
    }

    uint64_t nt = NtCfgHidAuthzPdhOpMica(&req, sizeof(req));
    if (nt != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    pReply->GrantedAccessMask[0] = req.param2;
    pReply->Error[0]             = req.param3;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t AuthzCachedAccessCheck(
    uint32_t flags, void* hAccessCheckResults, const AuthzAccessRequestWin64* pRequest,
    void* hAuditEvent, AuthzAccessReplyWin64* pReply
) noexcept {
    return AuthzAccessCheck(flags, hAccessCheckResults, pRequest, hAuditEvent, nullptr, nullptr, 0u, pReply, nullptr);
}

__declspec(dllexport) int32_t AuthzFreeHandle(void* /*hAccessCheckResults*/) noexcept {
    SetLastError(0u);
    return 1;
}

} // extern "C"
