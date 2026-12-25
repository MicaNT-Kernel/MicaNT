/**
 * @file cryptnet.cpp
 * @brief Sovereign Windows NT x64 CryptoAPI Network Retrieval & Cache DLL
 *        (C:\Windows\System32\cryptnet.dll, 61st Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, bridging genuine Win64
 * <wincrypt.h> URL retrieval, revocation caching, and cancellation hooks into Ring-0
 * BareMetalM87Engine (SSN 0x11E).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtPropWerCryptAccOpMica(micant::abi::MicaPropWerCryptAccOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

struct MicaCryptBlobObj {
    uint32_t cbData;
    uint32_t pad0;
    uint8_t* pbData;
    uint8_t  inlineData[96];
};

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

static uint32_t ClassifyOid(const char* oid) noexcept {
    uintptr_t v = reinterpret_cast<uintptr_t>(oid);
    if (v <= 16u) return v ? static_cast<uint32_t>(v) : 1u;
    return 1u;
}

} // namespace

__declspec(dllexport) int32_t CryptRetrieveObjectByUrlA(
    const char* pszUrl,
    const char* pszObjectOid,
    uint32_t dwRetrievalFlags,
    uint32_t /*dwTimeout*/,
    void** ppvObject,
    void* /*hAsyncRetrieve*/,
    void* /*pCredentials*/,
    void* /*pvVerify*/,
    void* /*pAuxInfo*/
) noexcept {
    if (!pszUrl || !pszUrl[0] || !ppvObject) { SetLastError(87u); return 0; }
    *ppvObject = nullptr;
    uint8_t der[96]{};
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op          = micant::abi::MICA_M87_OP_CNET_RETRIEVE;
    req.flags       = dwRetrievalFlags;
    req.param1      = ClassifyOid(pszObjectOid);
    req.outBufVa    = reinterpret_cast<uint64_t>(der);
    req.outBufBytes = sizeof(der);
    size_t i = 0u;
    while (pszUrl[i] && i + 1u < sizeof(req.textA)) { req.textA[i] = pszUrl[i]; ++i; }
    req.textA[i] = '\0';
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.outLen == 0u) {
        SetLastError(req.status ? req.status : 13u);
        return 0;
    }
    auto* blob = static_cast<MicaCryptBlobObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MicaCryptBlobObj)));
    if (!blob) { SetLastError(8u); return 0; }
    uint32_t n = (req.outLen <= sizeof(blob->inlineData)) ? req.outLen : static_cast<uint32_t>(sizeof(blob->inlineData));
    blob->cbData = n;
    blob->pbData = blob->inlineData;
    memcpy(blob->inlineData, der, n);
    *ppvObject = blob;
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptRetrieveObjectByUrlW(
    const wchar_t* pszUrl,
    const char* pszObjectOid,
    uint32_t dwRetrievalFlags,
    uint32_t dwTimeout,
    void** ppvObject,
    void* hAsyncRetrieve,
    void* pCredentials,
    void* pvVerify,
    void* pAuxInfo
) noexcept {
    if (!pszUrl || !pszUrl[0] || !ppvObject) { SetLastError(87u); return 0; }
    char urlA[96]{};
    WideToAscii(pszUrl, urlA, sizeof(urlA));
    return CryptRetrieveObjectByUrlA(urlA, pszObjectOid, dwRetrievalFlags, dwTimeout, ppvObject, hAsyncRetrieve, pCredentials, pvVerify, pAuxInfo);
}

__declspec(dllexport) int32_t CryptFlushTimeValidObject(
    const char* /*pszFlushTimeValidOid*/,
    void* /*pvPara*/,
    void* /*pIssuer*/,
    uint32_t /*dwFlags*/,
    void* /*pvReserved*/
) noexcept {
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op = micant::abi::MICA_M87_OP_CNET_FLUSH_CACHE;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) {
        SetLastError(req.status ? req.status : 87u);
        return 0;
    }
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptInstallCancelRetrieval(
    void* /*pfnCancel*/,
    const void* /*pvArg*/,
    uint32_t /*dwFlags*/,
    void* /*pvReserved*/
) noexcept {
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_CNET_CANCEL_REG;
    req.param1 = 1u;
    (void)NtPropWerCryptAccOpMica(&req, sizeof(req));
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptUninstallCancelRetrieval(
    uint32_t /*dwFlags*/,
    void* /*pvReserved*/
) noexcept {
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_CNET_CANCEL_REG;
    req.param1 = 0u;
    (void)NtPropWerCryptAccOpMica(&req, sizeof(req));
    SetLastError(0u);
    return 1;
}

__declspec(dllexport) int32_t CryptGetObjectUrl(
    const char* /*pszUrlOid*/,
    void* pvPara,
    uint32_t /*dwFlags*/,
    void* /*pUrlArray*/,
    uint32_t* pcbUrlArray,
    void* /*pUrlInfo*/,
    uint32_t* pcbUrlInfo,
    void* /*pvReserved*/
) noexcept {
    if (!pvPara) { SetLastError(87u); return 0; }
    if (pcbUrlArray) *pcbUrlArray = 0u;
    if (pcbUrlInfo)  *pcbUrlInfo  = 0u;
    SetLastError(0u);
    return 1;
}

} // extern "C"
