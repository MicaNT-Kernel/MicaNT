/**
 * @file mpr.cpp
 * @brief Sovereign Windows NT x64 Multiple Provider Router (WNet) DLL
 *        (C:\Windows\System32\mpr.dll, 56th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <winnetwk.h> APIs directly into Ring-0 BareMetalM86Engine (handle tag 0x8E, SSN 0x11C).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCabMprXInputDsoundOpMica(micant::abi::MicaCabMprXInputDsoundOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

struct MicaNetResourceW {
    uint32_t dwScope;
    uint32_t dwType;
    uint32_t dwDisplayType;
    uint32_t dwUsage;
    wchar_t* lpLocalName;
    wchar_t* lpRemoteName;
    wchar_t* lpComment;
    wchar_t* lpProvider;
};
static_assert(sizeof(MicaNetResourceW) == 48, "NETRESOURCEW must be 48 bytes");

struct MicaNetResourceA {
    uint32_t dwScope;
    uint32_t dwType;
    uint32_t dwDisplayType;
    uint32_t dwUsage;
    char*    lpLocalName;
    char*    lpRemoteName;
    char*    lpComment;
    char*    lpProvider;
};
static_assert(sizeof(MicaNetResourceA) == 48, "NETRESOURCEA must be 48 bytes");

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

static size_t AsciiLen(const char* s) noexcept {
    size_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static void CopyAscii(char* dst, const char* src, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static void AsciiToWide(const char* src, wchar_t* dst, size_t capChars) noexcept {
    if (!dst || capChars == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < capChars) {
            dst[i] = static_cast<wchar_t>(static_cast<uint8_t>(src[i]));
            ++i;
        }
    }
    dst[i] = L'\0';
}

} // namespace

__declspec(dllexport) uint32_t WNetAddConnection2W(
    const MicaNetResourceW* lpNetResource,
    const wchar_t* /*lpPassword*/,
    const wchar_t* /*lpUserName*/,
    uint32_t dwFlags
) noexcept {
    if (!lpNetResource || !lpNetResource->lpRemoteName) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_MPR_ADD_CONN;
    req.flags  = dwFlags;
    req.param1 = lpNetResource->dwType;
    WideToAscii(lpNetResource->lpLocalName, req.textA, sizeof(req.textA));
    WideToAscii(lpNetResource->lpRemoteName, req.textB, sizeof(req.textB));
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    SetLastError(req.status);
    return req.status;
}

__declspec(dllexport) uint32_t WNetAddConnection2A(
    const MicaNetResourceA* lpNetResource,
    const char* /*lpPassword*/,
    const char* /*lpUserName*/,
    uint32_t dwFlags
) noexcept {
    if (!lpNetResource || !lpNetResource->lpRemoteName) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_MPR_ADD_CONN;
    req.flags  = dwFlags;
    req.param1 = lpNetResource->dwType;
    CopyAscii(req.textA, lpNetResource->lpLocalName, sizeof(req.textA));
    CopyAscii(req.textB, lpNetResource->lpRemoteName, sizeof(req.textB));
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    SetLastError(req.status);
    return req.status;
}

__declspec(dllexport) uint32_t WNetCancelConnection2W(
    const wchar_t* lpName,
    uint32_t dwFlags,
    int32_t fForce
) noexcept {
    if (!lpName || !lpName[0]) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_MPR_CANCEL_CONN;
    req.flags  = dwFlags;
    req.param1 = fForce ? 1u : 0u;
    WideToAscii(lpName, req.textA, sizeof(req.textA));
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    SetLastError(req.status);
    return req.status;
}

__declspec(dllexport) uint32_t WNetCancelConnection2A(
    const char* lpName,
    uint32_t dwFlags,
    int32_t fForce
) noexcept {
    if (!lpName || !lpName[0]) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_MPR_CANCEL_CONN;
    req.flags  = dwFlags;
    req.param1 = fForce ? 1u : 0u;
    CopyAscii(req.textA, lpName, sizeof(req.textA));
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    SetLastError(req.status);
    return req.status;
}

__declspec(dllexport) uint32_t WNetGetConnectionW(
    const wchar_t* lpLocalName,
    wchar_t* lpRemoteName,
    uint32_t* lpnLength
) noexcept {
    if (!lpLocalName || !lpnLength) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op = micant::abi::MICA_M86_OP_MPR_GET_CONN;
    WideToAscii(lpLocalName, req.textA, sizeof(req.textA));
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    if (req.status != 0u) { SetLastError(req.status); return req.status; }
    uint32_t need = req.outLen;
    if (!lpRemoteName || *lpnLength < need) {
        *lpnLength = need;
        SetLastError(234u);
        return 234u; // ERROR_MORE_DATA
    }
    AsciiToWide(req.textB, lpRemoteName, *lpnLength);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t WNetGetConnectionA(
    const char* lpLocalName,
    char* lpRemoteName,
    uint32_t* lpnLength
) noexcept {
    if (!lpLocalName || !lpnLength) { SetLastError(87u); return 87u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op = micant::abi::MICA_M86_OP_MPR_GET_CONN;
    CopyAscii(req.textA, lpLocalName, sizeof(req.textA));
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    if (req.status != 0u) { SetLastError(req.status); return req.status; }
    uint32_t need = req.outLen;
    if (!lpRemoteName || *lpnLength < need) {
        *lpnLength = need;
        SetLastError(234u);
        return 234u;
    }
    CopyAscii(lpRemoteName, req.textB, *lpnLength);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t WNetGetUserW(
    const wchar_t* /*lpName*/,
    wchar_t* lpUserName,
    uint32_t* lpnLength
) noexcept {
    if (!lpnLength) { SetLastError(87u); return 87u; }
    static constexpr const char kUser[] = "MicaUser";
    uint32_t need = static_cast<uint32_t>(sizeof(kUser));
    if (!lpUserName || *lpnLength < need) {
        *lpnLength = need;
        SetLastError(234u);
        return 234u;
    }
    AsciiToWide(kUser, lpUserName, *lpnLength);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t WNetGetUserA(
    const char* /*lpName*/,
    char* lpUserName,
    uint32_t* lpnLength
) noexcept {
    if (!lpnLength) { SetLastError(87u); return 87u; }
    static constexpr const char kUser[] = "MicaUser";
    uint32_t need = static_cast<uint32_t>(sizeof(kUser));
    if (!lpUserName || *lpnLength < need) {
        *lpnLength = need;
        SetLastError(234u);
        return 234u;
    }
    CopyAscii(lpUserName, kUser, *lpnLength);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t WNetOpenEnumW(
    uint32_t dwScope,
    uint32_t dwType,
    uint32_t dwUsage,
    const MicaNetResourceW* /*lpNetResource*/,
    void** lphEnum
) noexcept {
    if (!lphEnum) { SetLastError(87u); return 87u; }
    *lphEnum = nullptr;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_MPR_OPEN_ENUM;
    req.param1 = dwScope;
    req.param2 = dwType;
    req.flags  = dwUsage;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(87u); return 87u; }
    if (req.status != 0u) { SetLastError(req.status); return req.status; }
    *lphEnum = reinterpret_cast<void*>(req.handle);
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t WNetEnumResourceW(
    void* hEnum,
    uint32_t* lpcCount,
    void* lpBuffer,
    uint32_t* lpBufferSize
) noexcept {
    if (!hEnum || !lpcCount || !lpBuffer || !lpBufferSize) { SetLastError(87u); return 87u; }
    uint32_t maxWant = (*lpcCount == 0xFFFFFFFFu) ? 16u : *lpcCount;
    if (maxWant == 0u) { *lpcCount = 0u; SetLastError(0u); return 0u; }

    auto* base = static_cast<uint8_t*>(lpBuffer);
    uint32_t strEnd = *lpBufferSize & ~1u;
    uint32_t count = 0u;
    static constexpr const char kProv[] = "MicaNT Network";

    while (count < maxWant) {
        micant::abi::MicaCabMprXInputDsoundOpReq req{};
        req.op     = micant::abi::MICA_M86_OP_MPR_ENUM_NEXT;
        req.handle = reinterpret_cast<uint64_t>(hEnum);
        if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) {
            SetLastError(87u);
            return 87u;
        }
        if (req.status == 259u) { // ERROR_NO_MORE_ITEMS
            if (count == 0u) {
                *lpcCount = 0u;
                SetLastError(259u);
                return 259u;
            }
            break;
        }
        if (req.status != 0u) {
            SetLastError(req.status);
            return req.status;
        }

        uint32_t locBytes  = static_cast<uint32_t>(AsciiLen(req.textA) + 1u) * 2u;
        uint32_t remBytes  = static_cast<uint32_t>(AsciiLen(req.textB) + 1u) * 2u;
        uint32_t provBytes = static_cast<uint32_t>(sizeof(kProv)) * 2u;
        uint32_t needStr   = locBytes + remBytes + provBytes;
        uint32_t structEnd = (count + 1u) * static_cast<uint32_t>(sizeof(MicaNetResourceW));
        if (structEnd + needStr > strEnd) {
            if (count == 0u) {
                *lpBufferSize = structEnd + needStr;
                *lpcCount = 0u;
                SetLastError(234u);
                return 234u;
            }
            break;
        }

        strEnd -= provBytes;
        auto* pProv = reinterpret_cast<wchar_t*>(base + strEnd);
        AsciiToWide(kProv, pProv, sizeof(kProv));

        strEnd -= remBytes;
        auto* pRem = reinterpret_cast<wchar_t*>(base + strEnd);
        AsciiToWide(req.textB, pRem, remBytes / 2u);

        strEnd -= locBytes;
        auto* pLoc = reinterpret_cast<wchar_t*>(base + strEnd);
        AsciiToWide(req.textA, pLoc, locBytes / 2u);

        auto* entry = reinterpret_cast<MicaNetResourceW*>(base) + count;
        entry->dwScope       = req.param2;
        entry->dwType        = req.param1;
        entry->dwDisplayType = 3u; // RESOURCEDISPLAYTYPE_SHARE
        entry->dwUsage       = req.param3;
        entry->lpLocalName   = pLoc;
        entry->lpRemoteName  = pRem;
        entry->lpComment     = nullptr;
        entry->lpProvider    = pProv;
        ++count;
    }

    *lpcCount = count;
    SetLastError(0u);
    return 0u;
}

__declspec(dllexport) uint32_t WNetCloseEnum(void* hEnum) noexcept {
    if (!hEnum) { SetLastError(6u); return 6u; }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_MPR_CLOSE_ENUM;
    req.handle = reinterpret_cast<uint64_t>(hEnum);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL) { SetLastError(6u); return 6u; }
    SetLastError(req.status);
    return req.status;
}

} // extern "C"
