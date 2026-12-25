/**
 * @file ncrypt.cpp
 * @brief Sovereign Windows NT x64 CNG Key Storage Provider (KSP) Runtime DLL
 *        (C:\Windows\System32\ncrypt.dll, 44th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, exposing authentic Win64
 * <ncrypt.h> APIs backed by Ring-0 BareMetalKtmWnfKsp82Engine (handle tag 0x7A, SSN 0x114)
 * with hardware-entropy key generation, persisted/ephemeral key vaults, real NIST SP 800-38D
 * AES-256-GCM authenticated encryption/decryption, and constant-time RFC 2104 HMAC-SHA256 signing.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ktm_wnf_ksp82.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtKtmWnfKspOpMica(micant::abi::MicaKtmWnfKspOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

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

static constexpr uint32_t HEAP_ZERO_MEM      = 0x00000008u;
static constexpr int32_t  ST_OK              = 0;
static constexpr int32_t  ST_NO_MEMORY       = static_cast<int32_t>(0x8009000Eu);
static constexpr int32_t  ST_INVALID_HANDLE  = static_cast<int32_t>(0x80090026u);
static constexpr int32_t  ST_INVALID_PARAM   = static_cast<int32_t>(0x80090027u);
static constexpr int32_t  ST_NOT_SUPPORTED   = static_cast<int32_t>(0x80090029u);

struct Win64NCryptKeyName {
    wchar_t* pszName;
    wchar_t* pszAlgid;
    uint32_t dwLegacyKeySpec;
    uint32_t dwFlags;
};
static_assert(sizeof(Win64NCryptKeyName) == 24);

struct Win64NCryptProviderName {
    wchar_t* pszName;
    wchar_t* pszComment;
};
static_assert(sizeof(Win64NCryptProviderName) == 16);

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
static char Low(char c) noexcept { return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c; }
static bool EqI(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0u;
    while (a[i] && b[i]) { if (Low(a[i]) != Low(b[i])) return false; ++i; }
    return a[i] == '\0' && b[i] == '\0';
}

static int32_t CallK82(micant::abi::MicaKtmWnfKspOpReq& req) noexcept {
    uint64_t nt = NtKtmWnfKspOpMica(&req, sizeof(req));
    if (nt != 0ULL) return ST_INVALID_PARAM;
    return static_cast<int32_t>(req.status);
}

} // namespace

__declspec(dllexport) int32_t NCryptOpenStorageProvider(
    uint64_t*      phProvider,
    const wchar_t* /*pszProviderName*/,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!phProvider) return ST_INVALID_PARAM;
    *phProvider = 0ULL;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op = micant::abi::MICA_K82_OP_KSP_OPEN_PROV;
    int32_t st = CallK82(req);
    if (st == 0) *phProvider = req.handle;
    return st;
}

__declspec(dllexport) int32_t NCryptCreatePersistedKey(
    uint64_t       hProvider,
    uint64_t*      phKey,
    const wchar_t* pszAlgId,
    const wchar_t* pszKeyName,
    uint32_t       /*dwLegacyKeySpec*/,
    uint32_t       dwFlags
) noexcept {
    if (!phKey || !pszAlgId) return ST_INVALID_PARAM;
    *phKey = 0ULL;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_KSP_CREATE_KEY;
    req.handle = hProvider;
    req.flags  = dwFlags;
    WideToAscii(pszAlgId, req.subKey, sizeof(req.subKey));
    if (pszKeyName) WideToAscii(pszKeyName, req.name, sizeof(req.name));
    int32_t st = CallK82(req);
    if (st == 0) *phKey = req.val64;
    return st;
}

__declspec(dllexport) int32_t NCryptOpenKey(
    uint64_t       hProvider,
    uint64_t*      phKey,
    const wchar_t* pszKeyName,
    uint32_t       /*dwLegacyKeySpec*/,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!phKey || !pszKeyName) return ST_INVALID_PARAM;
    *phKey = 0ULL;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_KSP_OPEN_KEY;
    req.handle = hProvider;
    WideToAscii(pszKeyName, req.name, sizeof(req.name));
    int32_t st = CallK82(req);
    if (st == 0) *phKey = req.val64;
    return st;
}

__declspec(dllexport) int32_t NCryptFinalizeKey(uint64_t hKey, uint32_t /*dwFlags*/) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_KSP_FINALIZE_KEY;
    req.handle = hKey;
    return CallK82(req);
}

__declspec(dllexport) int32_t NCryptDeleteKey(uint64_t hKey, uint32_t /*dwFlags*/) noexcept {
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_KSP_DELETE_KEY;
    req.handle = hKey;
    return CallK82(req);
}

__declspec(dllexport) int32_t NCryptFreeObject(uint64_t hObject) noexcept {
    if (hObject == 0ULL) return ST_INVALID_HANDLE;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_KSP_FREE_OBJ;
    req.handle = hObject;
    return CallK82(req);
}

__declspec(dllexport) int32_t NCryptFreeBuffer(void* pvInput) noexcept {
    if (pvInput) (void)HeapFree(GetProcessHeap(), 0u, pvInput);
    return ST_OK;
}

__declspec(dllexport) int32_t NCryptSetProperty(
    uint64_t       hObject,
    const wchar_t* pszProperty,
    const uint8_t* pbInput,
    uint32_t       cbInput,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pszProperty || !pbInput) return ST_INVALID_PARAM;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op         = micant::abi::MICA_K82_OP_KSP_SET_PROP;
    req.handle     = hObject;
    req.inBufVa    = reinterpret_cast<uint64_t>(pbInput);
    req.inBufBytes = cbInput;
    WideToAscii(pszProperty, req.subKey, sizeof(req.subKey));
    return CallK82(req);
}

__declspec(dllexport) int32_t NCryptGetProperty(
    uint64_t       hObject,
    const wchar_t* pszProperty,
    uint8_t*       pbOutput,
    uint32_t       cbOutput,
    uint32_t*      pcbResult,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pszProperty || !pcbResult) return ST_INVALID_PARAM;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op          = micant::abi::MICA_K82_OP_KSP_GET_PROP;
    req.handle      = hObject;
    req.outBufVa    = reinterpret_cast<uint64_t>(pbOutput);
    req.outBufBytes = pbOutput ? cbOutput : 0u;
    WideToAscii(pszProperty, req.subKey, sizeof(req.subKey));
    int32_t st = CallK82(req);
    *pcbResult = req.outLen;
    return st;
}

__declspec(dllexport) int32_t NCryptEncrypt(
    uint64_t       hKey,
    const uint8_t* pbInput,
    uint32_t       cbInput,
    void*          /*pPaddingInfo*/,
    uint8_t*       pbOutput,
    uint32_t       cbOutput,
    uint32_t*      pcbResult,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pcbResult || (cbInput > 0u && !pbInput)) return ST_INVALID_PARAM;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op          = micant::abi::MICA_K82_OP_KSP_ENCRYPT;
    req.handle      = hKey;
    req.inBufVa     = reinterpret_cast<uint64_t>(pbInput);
    req.inBufBytes  = cbInput;
    req.outBufVa    = reinterpret_cast<uint64_t>(pbOutput);
    req.outBufBytes = pbOutput ? cbOutput : 0u;
    int32_t st = CallK82(req);
    *pcbResult = req.outLen;
    return st;
}

__declspec(dllexport) int32_t NCryptDecrypt(
    uint64_t       hKey,
    const uint8_t* pbInput,
    uint32_t       cbInput,
    void*          /*pPaddingInfo*/,
    uint8_t*       pbOutput,
    uint32_t       cbOutput,
    uint32_t*      pcbResult,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pcbResult || !pbInput) return ST_INVALID_PARAM;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op          = micant::abi::MICA_K82_OP_KSP_DECRYPT;
    req.handle      = hKey;
    req.inBufVa     = reinterpret_cast<uint64_t>(pbInput);
    req.inBufBytes  = cbInput;
    req.outBufVa    = reinterpret_cast<uint64_t>(pbOutput);
    req.outBufBytes = pbOutput ? cbOutput : 0u;
    int32_t st = CallK82(req);
    *pcbResult = req.outLen;
    return st;
}

__declspec(dllexport) int32_t NCryptSignHash(
    uint64_t       hKey,
    void*          /*pPaddingInfo*/,
    const uint8_t* pbHashValue,
    uint32_t       cbHashValue,
    uint8_t*       pbSignature,
    uint32_t       cbSignature,
    uint32_t*      pcbResult,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pcbResult || !pbHashValue || cbHashValue == 0u) return ST_INVALID_PARAM;
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op          = micant::abi::MICA_K82_OP_KSP_SIGN_HASH;
    req.handle      = hKey;
    req.inBufVa     = reinterpret_cast<uint64_t>(pbHashValue);
    req.inBufBytes  = cbHashValue;
    req.outBufVa    = reinterpret_cast<uint64_t>(pbSignature);
    req.outBufBytes = pbSignature ? cbSignature : 0u;
    int32_t st = CallK82(req);
    *pcbResult = req.outLen;
    return st;
}

__declspec(dllexport) int32_t NCryptVerifySignature(
    uint64_t       hKey,
    void*          /*pPaddingInfo*/,
    const uint8_t* pbHashValue,
    uint32_t       cbHashValue,
    const uint8_t* pbSignature,
    uint32_t       cbSignature,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pbHashValue || !pbSignature || cbHashValue == 0u || cbHashValue + cbSignature > 512u) {
        return ST_INVALID_PARAM;
    }
    uint8_t packed[512]{};
    memcpy(packed, pbHashValue, cbHashValue);
    memcpy(packed + cbHashValue, pbSignature, cbSignature);

    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op         = micant::abi::MICA_K82_OP_KSP_VERIFY_SIG;
    req.handle     = hKey;
    req.inBufVa    = reinterpret_cast<uint64_t>(packed);
    req.inBufBytes = cbHashValue + cbSignature;
    req.param1     = cbHashValue;
    req.param2     = cbSignature;
    return CallK82(req);
}

__declspec(dllexport) int32_t NCryptIsKeyHandle(uint64_t hKey) noexcept {
    return ((hKey & 0xFF000000ULL) == micant::abi::MICA_NCRYPT_HANDLE_TAG) ? 1 : 0;
}

__declspec(dllexport) int32_t NCryptIsAlgSupported(
    uint64_t       /*hProvider*/,
    const wchar_t* pszAlgId,
    uint32_t       /*dwFlags*/
) noexcept {
    if (!pszAlgId) return ST_INVALID_PARAM;
    char alg[32]{};
    WideToAscii(pszAlgId, alg, sizeof(alg));
    if (EqI(alg, "AES") || EqI(alg, "ECDSA_P256") || EqI(alg, "RSA") || EqI(alg, "HMAC")) {
        return ST_OK;
    }
    return ST_NOT_SUPPORTED;
}

__declspec(dllexport) int32_t NCryptEnumKeys(
    uint64_t             hProvider,
    const wchar_t*       /*pszScope*/,
    Win64NCryptKeyName** ppKeyName,
    void**               ppEnumState,
    uint32_t             /*dwFlags*/
) noexcept {
    if (!ppKeyName || !ppEnumState) return ST_INVALID_PARAM;
    *ppKeyName = nullptr;
    uint32_t ord = static_cast<uint32_t>(reinterpret_cast<uintptr_t>(*ppEnumState));
    micant::abi::MicaKtmWnfKspOpReq req{};
    req.op     = micant::abi::MICA_K82_OP_KSP_ENUM_KEY;
    req.handle = hProvider;
    req.param1 = ord;
    int32_t st = CallK82(req);
    if (st != 0) return st;

    size_t nLen = AsciiLen(req.name);
    size_t aLen = AsciiLen(req.subKey);
    size_t totalBytes = sizeof(Win64NCryptKeyName) + (nLen + 1u + aLen + 1u) * sizeof(wchar_t);
    auto* blk = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, totalBytes));
    if (!blk) return ST_NO_MEMORY;
    auto* kn = reinterpret_cast<Win64NCryptKeyName*>(blk);
    auto* wName = reinterpret_cast<wchar_t*>(blk + sizeof(Win64NCryptKeyName));
    auto* wAlg  = wName + (nLen + 1u);
    for (size_t i = 0u; i < nLen; ++i) wName[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.name[i]));
    wName[nLen] = 0;
    for (size_t i = 0u; i < aLen; ++i) wAlg[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.subKey[i]));
    wAlg[aLen] = 0;
    kn->pszName         = wName;
    kn->pszAlgid        = wAlg;
    kn->dwLegacyKeySpec = 0u;
    kn->dwFlags         = 0u;

    *ppEnumState = reinterpret_cast<void*>(static_cast<uintptr_t>(ord + 1u));
    *ppKeyName   = kn;
    return ST_OK;
}

__declspec(dllexport) int32_t NCryptEnumStorageProviders(
    uint32_t*                  pdwProviderCount,
    Win64NCryptProviderName**  ppProviderList,
    uint32_t                   /*dwFlags*/
) noexcept {
    if (!pdwProviderCount || !ppProviderList) return ST_INVALID_PARAM;
    static constexpr wchar_t kName[] = L"Microsoft Software Key Storage Provider";
    static constexpr wchar_t kDesc[] = L"MicaNT Sovereign Ring-0 CNG KSP";
    size_t bytes = sizeof(Win64NCryptProviderName) + sizeof(kName) + sizeof(kDesc);
    auto* blk = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, bytes));
    if (!blk) return ST_NO_MEMORY;
    auto* p = reinterpret_cast<Win64NCryptProviderName*>(blk);
    auto* wn = reinterpret_cast<wchar_t*>(blk + sizeof(Win64NCryptProviderName));
    auto* wd = wn + (sizeof(kName) / sizeof(wchar_t));
    memcpy(wn, kName, sizeof(kName));
    memcpy(wd, kDesc, sizeof(kDesc));
    p->pszName    = wn;
    p->pszComment = wd;
    *pdwProviderCount = 1u;
    *ppProviderList   = p;
    return ST_OK;
}

} // extern "C"
