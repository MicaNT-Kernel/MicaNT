/**
 * @file credui.cpp
 * @brief Sovereign Windows Credential UI Parsing & Auth Buffer Packing DLL
 *        (C:\Windows\System32\credui.dll, 69th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll & kernel32.dll.
 *
 * Exports (6):
 *   CredUIParseUserNameW, CredUIParseUserNameA, CredPackAuthenticationBufferW,
 *   CredUnPackAuthenticationBufferW, CredUIConfirmCredentialsW,
 *   CredUICmdLinePromptForCredentialsW
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/http_url_cred_scard89.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtHttpUrlCredScardOpMica(micant::abi::MicaHttpUrlCredScardOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

namespace {

static constexpr uint32_t kCredPackMagic = 0x43524438u; // 'CRD8'

struct MicaPackedAuthHdr {
    uint32_t magic;
    uint32_t flags;
    uint32_t userChars;
    uint32_t domChars;
    uint32_t passChars;
    uint32_t reserved;
};
static_assert(sizeof(MicaPackedAuthHdr) == 24, "MicaPackedAuthHdr must be 24 bytes");

static size_t StrLenW(const wchar_t* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static size_t StrLenA(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static void NoteCredUiRing0() noexcept {
    micant::abi::MicaHttpUrlCredScardOpReq req{};
    req.op = micant::abi::MICA_M89_OP_CREDUI_NOTE_OP;
    (void)NtHttpUrlCredScardOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) uint32_t CredUIParseUserNameW(
    const wchar_t* UserName,
    wchar_t* User,
    uint32_t UserBufferSize,
    wchar_t* Domain,
    uint32_t DomainBufferSize
) noexcept {
    if (!UserName || !UserName[0] || !User || UserBufferSize == 0u || !Domain || DomainBufferSize == 0u) {
        return 87u; // ERROR_INVALID_PARAMETER
    }
    size_t len = StrLenW(UserName);
    size_t slash = len, at = len;
    for (size_t i = 0u; i < len; ++i) {
        if (UserName[i] == L'\\' && slash == len) slash = i;
        if (UserName[i] == L'@'  && at == len)    at    = i;
    }

    const wchar_t* uPtr = UserName; size_t uLen = len;
    const wchar_t* dPtr = L"";      size_t dLen = 0u;
    if (slash < len) {
        dPtr = UserName; dLen = slash;
        uPtr = UserName + slash + 1u; uLen = len - slash - 1u;
    } else if (at < len) {
        uPtr = UserName; uLen = at;
        dPtr = UserName + at + 1u; dLen = len - at - 1u;
    }
    if (uLen == 0u) return 1326u; // ERROR_INVALID_ACCOUNT_NAME / LOGON_FAILURE
    if (uLen + 1u > UserBufferSize || dLen + 1u > DomainBufferSize) return 122u; // ERROR_INSUFFICIENT_BUFFER

    for (size_t i = 0u; i < uLen; ++i) User[i] = uPtr[i];
    User[uLen] = 0;
    for (size_t i = 0u; i < dLen; ++i) Domain[i] = dPtr[i];
    Domain[dLen] = 0;

    NoteCredUiRing0();
    return 0u;
}

__declspec(dllexport) uint32_t CredUIParseUserNameA(
    const char* UserName,
    char* User,
    uint32_t UserBufferSize,
    char* Domain,
    uint32_t DomainBufferSize
) noexcept {
    if (!UserName || !UserName[0] || !User || UserBufferSize == 0u || !Domain || DomainBufferSize == 0u) {
        return 87u;
    }
    size_t len = StrLenA(UserName);
    size_t slash = len, at = len;
    for (size_t i = 0u; i < len; ++i) {
        if (UserName[i] == '\\' && slash == len) slash = i;
        if (UserName[i] == '@'  && at == len)    at    = i;
    }
    const char* uPtr = UserName; size_t uLen = len;
    const char* dPtr = "";       size_t dLen = 0u;
    if (slash < len) {
        dPtr = UserName; dLen = slash;
        uPtr = UserName + slash + 1u; uLen = len - slash - 1u;
    } else if (at < len) {
        uPtr = UserName; uLen = at;
        dPtr = UserName + at + 1u; dLen = len - at - 1u;
    }
    if (uLen == 0u) return 1326u;
    if (uLen + 1u > UserBufferSize || dLen + 1u > DomainBufferSize) return 122u;

    for (size_t i = 0u; i < uLen; ++i) User[i] = uPtr[i];
    User[uLen] = '\0';
    for (size_t i = 0u; i < dLen; ++i) Domain[i] = dPtr[i];
    Domain[dLen] = '\0';

    NoteCredUiRing0();
    return 0u;
}

__declspec(dllexport) int32_t CredPackAuthenticationBufferW(
    uint32_t dwFlags,
    wchar_t* pszUserName,
    wchar_t* pszPassword,
    uint8_t* pPackedCredentials,
    uint32_t* pcbPackedCredentials
) noexcept {
    if (!pszUserName || !pcbPackedCredentials) { SetLastError(87u); return 0; }
    wchar_t userPart[128]{}, domPart[128]{};
    if (CredUIParseUserNameW(pszUserName, userPart, 128u, domPart, 128u) != 0u) {
        size_t n = StrLenW(pszUserName);
        if (n >= 128u) n = 127u;
        for (size_t i = 0u; i < n; ++i) userPart[i] = pszUserName[i];
        userPart[n] = 0;
        domPart[0]  = 0;
    }
    uint32_t uLen = static_cast<uint32_t>(StrLenW(userPart));
    uint32_t dLen = static_cast<uint32_t>(StrLenW(domPart));
    uint32_t pLen = pszPassword ? static_cast<uint32_t>(StrLenW(pszPassword)) : 0u;
    uint32_t need = static_cast<uint32_t>(sizeof(MicaPackedAuthHdr)) + (uLen + dLen + pLen + 3u) * 2u;

    if (!pPackedCredentials || *pcbPackedCredentials < need) {
        *pcbPackedCredentials = need;
        SetLastError(122u); // ERROR_INSUFFICIENT_BUFFER
        return 0;
    }

    auto* hdr = reinterpret_cast<MicaPackedAuthHdr*>(pPackedCredentials);
    hdr->magic     = kCredPackMagic;
    hdr->flags     = dwFlags;
    hdr->userChars = uLen;
    hdr->domChars  = dLen;
    hdr->passChars = pLen;
    hdr->reserved  = 0u;

    auto* wDst = reinterpret_cast<wchar_t*>(pPackedCredentials + sizeof(MicaPackedAuthHdr));
    for (uint32_t i = 0u; i < uLen; ++i) *wDst++ = userPart[i];
    *wDst++ = 0;
    for (uint32_t i = 0u; i < dLen; ++i) *wDst++ = domPart[i];
    *wDst++ = 0;
    for (uint32_t i = 0u; i < pLen; ++i) *wDst++ = pszPassword[i];
    *wDst++ = 0;

    *pcbPackedCredentials = need;
    NoteCredUiRing0();
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CredUnPackAuthenticationBufferW(
    uint32_t /*dwFlags*/,
    void* pAuthBuffer,
    uint32_t cbAuthBuffer,
    wchar_t* pszUserName,
    uint32_t* pcchMaxUserName,
    wchar_t* pszDomainName,
    uint32_t* pcchMaxDomainName,
    wchar_t* pszPassword,
    uint32_t* pcchMaxPassword
) noexcept {
    if (!pAuthBuffer || cbAuthBuffer < sizeof(MicaPackedAuthHdr)) { SetLastError(87u); return 0; }
    const auto* hdr = static_cast<const MicaPackedAuthHdr*>(pAuthBuffer);
    if (hdr->magic != kCredPackMagic) { SetLastError(87u); return 0; }
    uint32_t need = static_cast<uint32_t>(sizeof(MicaPackedAuthHdr)) + (hdr->userChars + hdr->domChars + hdr->passChars + 3u) * 2u;
    if (cbAuthBuffer < need) { SetLastError(87u); return 0; }

    const auto* wSrc = reinterpret_cast<const wchar_t*>(static_cast<const uint8_t*>(pAuthBuffer) + sizeof(MicaPackedAuthHdr));
    const wchar_t* uSrc = wSrc;
    const wchar_t* dSrc = uSrc + hdr->userChars + 1u;
    const wchar_t* pSrc = dSrc + hdr->domChars + 1u;

    bool tooSmall = false;
    if (pcchMaxUserName) {
        if (!pszUserName || *pcchMaxUserName < hdr->userChars + 1u) tooSmall = true;
        else { for (uint32_t i = 0u; i <= hdr->userChars; ++i) pszUserName[i] = uSrc[i]; }
        *pcchMaxUserName = hdr->userChars + 1u;
    }
    if (pcchMaxDomainName) {
        if (!pszDomainName || *pcchMaxDomainName < hdr->domChars + 1u) tooSmall = true;
        else { for (uint32_t i = 0u; i <= hdr->domChars; ++i) pszDomainName[i] = dSrc[i]; }
        *pcchMaxDomainName = hdr->domChars + 1u;
    }
    if (pcchMaxPassword) {
        if (!pszPassword || *pcchMaxPassword < hdr->passChars + 1u) tooSmall = true;
        else { for (uint32_t i = 0u; i <= hdr->passChars; ++i) pszPassword[i] = pSrc[i]; }
        *pcchMaxPassword = hdr->passChars + 1u;
    }
    if (tooSmall) { SetLastError(122u); return 0; }

    NoteCredUiRing0();
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) uint32_t CredUIConfirmCredentialsW(const wchar_t* pszTargetName, int32_t /*bConfirm*/) noexcept {
    if (!pszTargetName || !pszTargetName[0]) return 87u;
    NoteCredUiRing0();
    return 0u;
}

__declspec(dllexport) uint32_t CredUICmdLinePromptForCredentialsW(
    const wchar_t* /*pszTargetName*/,
    void* /*pContext*/,
    uint32_t /*dwAuthError*/,
    wchar_t* /*pszUserName*/,
    uint32_t /*ulUserNameMaxChars*/,
    wchar_t* /*pszPassword*/,
    uint32_t /*ulPasswordMaxChars*/,
    int32_t* /*pfSave*/,
    uint32_t /*dwFlags*/
) noexcept {
    NoteCredUiRing0();
    return 1223u; // ERROR_CANCELLED in non-interactive headless prompt
}

} // extern "C"
