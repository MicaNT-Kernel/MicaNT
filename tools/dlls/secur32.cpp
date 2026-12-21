/**
 * @file secur32.cpp
 * @brief Sovereign Windows Security Support Provider Interface DLL (secur32.dll)
 *        for MicaNT System32 (Milestone 73).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through ntdll.dll,
 * kernel32.dll & advapi32.dll IAT!
 *
 * Implements authentic Win64 SSPI & LSA APIs backed by Ring-0 BareMetalSspiEngine
 * (FIPS 198-1 HMAC-SHA256 & FIPS 197 + NIST SP 800-38D AES-256-GCM AEAD):
 *   - EnumerateSecurityPackagesW/A, QuerySecurityPackageInfoW/A, FreeContextBuffer
 *   - AcquireCredentialsHandleW/A, FreeCredentialsHandle
 *   - InitializeSecurityContextW/A, AcceptSecurityContext, CompleteAuthToken,
 *     DeleteSecurityContext
 *   - QueryContextAttributesW/A, QueryContextAttributesExW/A
 *   - MakeSignature, VerifySignature, EncryptMessage, DecryptMessage
 *   - GetUserNameExW/A (NameSamCompatible, NameUserPrincipal, NameDisplay)
 *   - LsaConnectUntrusted, LsaLookupAuthenticationPackage, LsaDeregisterLogonProcess
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sspi_ole.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtSspiOpMica(micant::abi::MicaSspiOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void     SetLastError(uint32_t dwErrCode) noexcept;
__declspec(dllimport) int32_t  GetComputerNameW(wchar_t* lpBuffer, uint32_t* nSize) noexcept;
__declspec(dllimport) int32_t  GetUserNameW(wchar_t* lpBuffer, uint32_t* pcbBuffer) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

// ============================================================================
// Binary-Exact Win64 SSPI Types
// ============================================================================

struct Win64SecHandle {
    uint64_t dwLower;
    uint64_t dwUpper;
};
static_assert(sizeof(Win64SecHandle) == 16);

struct Win64SecBuffer {
    uint32_t cbBuffer;
    uint32_t BufferType;
    void*    pvBuffer;
};
static_assert(sizeof(Win64SecBuffer) == 16);

struct Win64SecBufferDesc {
    uint32_t        ulVersion;
    uint32_t        cBuffers;
    Win64SecBuffer* pBuffers;
};
static_assert(sizeof(Win64SecBufferDesc) == 16);

struct Win64SecPkgInfoW {
    uint32_t fCapabilities;
    uint16_t wVersion;
    uint16_t wRPCID;
    uint32_t cbMaxToken;
    uint32_t pad0;
    wchar_t* Name;
    wchar_t* Comment;
};
static_assert(sizeof(Win64SecPkgInfoW) == 32);

struct Win64SecPkgInfoA {
    uint32_t fCapabilities;
    uint16_t wVersion;
    uint16_t wRPCID;
    uint32_t cbMaxToken;
    uint32_t pad0;
    char*    Name;
    char*    Comment;
};
static_assert(sizeof(Win64SecPkgInfoA) == 32);

struct Win64SecPkgContextSizes {
    uint32_t cbMaxToken;
    uint32_t cbMaxSignature;
    uint32_t cbBlockSize;
    uint32_t cbSecurityTrailer;
};

struct Win64SecPkgContextStreamSizes {
    uint32_t cbHeader;
    uint32_t cbTrailer;
    uint32_t cbMaximumMessage;
    uint32_t cBuffers;
    uint32_t cbBlockSize;
};

struct Win64SecPkgContextNamesW { wchar_t* sUserName; };
struct Win64SecPkgContextNamesA { char*    sUserName; };
struct Win64SecPkgContextSessionKey { uint32_t SessionKeyLength; uint32_t pad0; uint8_t* SessionKey; };

struct Win64LsaString {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t pad0;
    char*    Buffer;
};

namespace {

static constexpr uint32_t SECBUF_DATA           = 1u;
static constexpr uint32_t SECBUF_TOKEN          = 2u;
static constexpr uint32_t SECBUF_STREAM_TRAILER = 6u;
static constexpr uint32_t SECBUF_STREAM_HEADER  = 7u;

static inline char secLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

static size_t secStrLenA(const char* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static bool secStrEqIA(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (secLower(*a++) != secLower(*b++)) return false; }
    return *a == '\0' && *b == '\0';
}

static void secCopyWToA(char* dst, size_t cap, const wchar_t* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = static_cast<char>(src[i] & 0x7Fu); ++i; }
    }
    dst[i] = '\0';
}

static void secCopyAToA(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (src[i] && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = '\0';
}

static Win64SecBuffer* secFindBuf(Win64SecBufferDesc* desc, uint32_t type) noexcept {
    if (!desc || !desc->pBuffers) return nullptr;
    for (uint32_t i = 0u; i < desc->cBuffers; ++i) {
        if ((desc->pBuffers[i].BufferType & 0x0FFFFFFFu) == type) return &desc->pBuffers[i];
    }
    return nullptr;
}

static uint64_t secHandleVal(const Win64SecHandle* h) noexcept {
    if (!h) return 0ULL;
    if (h->dwLower == ~0ULL && h->dwUpper == ~0ULL) return 0ULL;
    return h->dwLower;
}

static void secBuildDefaultPrincipalA(char out[64]) noexcept {
    wchar_t comp[32]{}, user[32]{};
    uint32_t cLen = 32u, uLen = 32u;
    if (GetComputerNameW(comp, &cLen) == 0) {
        const wchar_t* defC = L"MICANT-HOST";
        size_t i = 0u; while (defC[i]) { comp[i] = defC[i]; ++i; } comp[i] = 0;
    }
    if (GetUserNameW(user, &uLen) == 0) {
        const wchar_t* defU = L"SYSTEM";
        size_t i = 0u; while (defU[i]) { user[i] = defU[i]; ++i; } user[i] = 0;
    }
    size_t p = 0u;
    for (size_t i = 0u; comp[i] && p + 2u < 64u; ++i) out[p++] = static_cast<char>(comp[i] & 0x7Fu);
    if (p + 2u < 64u) out[p++] = '\\';
    for (size_t i = 0u; user[i] && p + 1u < 64u; ++i) out[p++] = static_cast<char>(user[i] & 0x7Fu);
    out[p] = '\0';
}

} // namespace

// ============================================================================
// 1. Security Package Enumeration & Context Buffer Management
// ============================================================================

__declspec(dllexport) int32_t FreeContextBuffer(void* pvContextBuffer) noexcept {
    if (!pvContextBuffer) return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
    HeapFree(GetProcessHeap(), 0u, pvContextBuffer);
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t EnumerateSecurityPackagesW(uint32_t* pcPackages, Win64SecPkgInfoW** ppPackageInfo) noexcept {
    if (!pcPackages || !ppPackageInfo) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    micant::abi::MicaSspiPkgDesc kPkgs[3]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_ENUM_PACKAGES;
    req.outBufVa    = reinterpret_cast<uint64_t>(kPkgs);
    req.outBufBytes = sizeof(kPkgs);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL || req.outCount == 0u) {
        return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
    }
    uint32_t n = (req.outCount <= 3u) ? req.outCount : 3u;
    size_t strBytes = n * (48u + 64u) * sizeof(wchar_t);
    size_t totalSz  = n * sizeof(Win64SecPkgInfoW) + strBytes;
    auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, totalSz));
    if (!raw) return static_cast<int32_t>(0x80090300u);

    auto* arr = reinterpret_cast<Win64SecPkgInfoW*>(raw);
    auto* strCur = reinterpret_cast<wchar_t*>(raw + n * sizeof(Win64SecPkgInfoW));
    for (uint32_t i = 0u; i < n; ++i) {
        arr[i].fCapabilities = kPkgs[i].capabilities;
        arr[i].wVersion      = kPkgs[i].version;
        arr[i].wRPCID        = kPkgs[i].rpcId;
        arr[i].cbMaxToken    = kPkgs[i].maxToken;
        arr[i].Name          = strCur;
        for (size_t k = 0u; k < 48u; ++k) strCur[k] = static_cast<wchar_t>(static_cast<uint8_t>(kPkgs[i].name[k]));
        strCur += 48u;
        arr[i].Comment       = strCur;
        for (size_t k = 0u; k < 64u; ++k) strCur[k] = static_cast<wchar_t>(static_cast<uint8_t>(kPkgs[i].comment[k]));
        strCur += 64u;
    }
    *pcPackages    = n;
    *ppPackageInfo = arr;
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t EnumerateSecurityPackagesA(uint32_t* pcPackages, Win64SecPkgInfoA** ppPackageInfo) noexcept {
    if (!pcPackages || !ppPackageInfo) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    micant::abi::MicaSspiPkgDesc kPkgs[3]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_ENUM_PACKAGES;
    req.outBufVa    = reinterpret_cast<uint64_t>(kPkgs);
    req.outBufBytes = sizeof(kPkgs);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL || req.outCount == 0u) {
        return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
    }
    uint32_t n = (req.outCount <= 3u) ? req.outCount : 3u;
    size_t totalSz = n * sizeof(Win64SecPkgInfoA) + n * (48u + 64u);
    auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, totalSz));
    if (!raw) return static_cast<int32_t>(0x80090300u);

    auto* arr = reinterpret_cast<Win64SecPkgInfoA*>(raw);
    auto* strCur = reinterpret_cast<char*>(raw + n * sizeof(Win64SecPkgInfoA));
    for (uint32_t i = 0u; i < n; ++i) {
        arr[i].fCapabilities = kPkgs[i].capabilities;
        arr[i].wVersion      = kPkgs[i].version;
        arr[i].wRPCID        = kPkgs[i].rpcId;
        arr[i].cbMaxToken    = kPkgs[i].maxToken;
        arr[i].Name          = strCur;
        secCopyAToA(strCur, 48u, kPkgs[i].name);
        strCur += 48u;
        arr[i].Comment       = strCur;
        secCopyAToA(strCur, 64u, kPkgs[i].comment);
        strCur += 64u;
    }
    *pcPackages    = n;
    *ppPackageInfo = arr;
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t QuerySecurityPackageInfoW(const wchar_t* pszPackageName, Win64SecPkgInfoW** ppPackageInfo) noexcept {
    if (!pszPackageName || !ppPackageInfo) return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
    char targetA[48]{};
    secCopyWToA(targetA, sizeof(targetA), pszPackageName);
    micant::abi::MicaSspiPkgDesc kPkgs[3]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_ENUM_PACKAGES;
    req.outBufVa    = reinterpret_cast<uint64_t>(kPkgs);
    req.outBufBytes = sizeof(kPkgs);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
    for (uint32_t i = 0u; i < req.outCount && i < 3u; ++i) {
        if (secStrEqIA(kPkgs[i].name, targetA)) {
            auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(Win64SecPkgInfoW) + (48u + 64u) * 2u));
            if (!raw) return static_cast<int32_t>(0x80090300u);
            auto* p = reinterpret_cast<Win64SecPkgInfoW*>(raw);
            auto* w = reinterpret_cast<wchar_t*>(raw + sizeof(Win64SecPkgInfoW));
            p->fCapabilities = kPkgs[i].capabilities; p->wVersion = kPkgs[i].version;
            p->wRPCID = kPkgs[i].rpcId; p->cbMaxToken = kPkgs[i].maxToken;
            p->Name = w; for (size_t k = 0u; k < 48u; ++k) w[k] = static_cast<wchar_t>(static_cast<uint8_t>(kPkgs[i].name[k]));
            p->Comment = w + 48u; for (size_t k = 0u; k < 64u; ++k) p->Comment[k] = static_cast<wchar_t>(static_cast<uint8_t>(kPkgs[i].comment[k]));
            *ppPackageInfo = p;
            return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
        }
    }
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
}

__declspec(dllexport) int32_t QuerySecurityPackageInfoA(const char* pszPackageName, Win64SecPkgInfoA** ppPackageInfo) noexcept {
    if (!pszPackageName || !ppPackageInfo) return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
    micant::abi::MicaSspiPkgDesc kPkgs[3]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_ENUM_PACKAGES;
    req.outBufVa    = reinterpret_cast<uint64_t>(kPkgs);
    req.outBufBytes = sizeof(kPkgs);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
    for (uint32_t i = 0u; i < req.outCount && i < 3u; ++i) {
        if (secStrEqIA(kPkgs[i].name, pszPackageName)) {
            auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(Win64SecPkgInfoA) + 112u));
            if (!raw) return static_cast<int32_t>(0x80090300u);
            auto* p = reinterpret_cast<Win64SecPkgInfoA*>(raw);
            auto* s = reinterpret_cast<char*>(raw + sizeof(Win64SecPkgInfoA));
            p->fCapabilities = kPkgs[i].capabilities; p->wVersion = kPkgs[i].version;
            p->wRPCID = kPkgs[i].rpcId; p->cbMaxToken = kPkgs[i].maxToken;
            p->Name = s; secCopyAToA(s, 48u, kPkgs[i].name);
            p->Comment = s + 48u; secCopyAToA(p->Comment, 64u, kPkgs[i].comment);
            *ppPackageInfo = p;
            return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
        }
    }
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_SECPKG_NOT_FOUND);
}

// ============================================================================
// 2. Credentials & Security Context Handshake Lifecycle
// ============================================================================

__declspec(dllexport) int32_t AcquireCredentialsHandleW(
    const wchar_t* pszPrincipal,
    const wchar_t* pszPackage,
    uint32_t fCredentialUse,
    void* /*pvLogonId*/,
    void* /*pAuthData*/,
    void* /*pGetKeyFn*/,
    void* /*pvGetKeyArgument*/,
    Win64SecHandle* phCredential,
    uint64_t* ptsExpiry
) noexcept {
    if (!pszPackage || !phCredential) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    micant::abi::MicaSspiOpReq req{};
    req.op     = micant::abi::MICA_SSPI_OP_ACQUIRE_CRED;
    req.param0 = fCredentialUse;
    secCopyWToA(req.packageName, sizeof(req.packageName), pszPackage);
    if (pszPrincipal && pszPrincipal[0]) {
        secCopyWToA(req.principalName, sizeof(req.principalName), pszPrincipal);
    } else {
        secBuildDefaultPrincipalA(req.principalName);
    }
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus != micant::abi::MICA_SEC_E_OK) return static_cast<int32_t>(req.outSecStatus);
    phCredential->dwLower = req.credHandle;
    phCredential->dwUpper = req.credHandle;
    if (ptsExpiry) *ptsExpiry = 0x7FFFFFFFFFFFFFFFULL;
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t AcquireCredentialsHandleA(
    const char* pszPrincipal,
    const char* pszPackage,
    uint32_t fCredentialUse,
    void* /*pvLogonId*/,
    void* /*pAuthData*/,
    void* /*pGetKeyFn*/,
    void* /*pvGetKeyArgument*/,
    Win64SecHandle* phCredential,
    uint64_t* ptsExpiry
) noexcept {
    if (!pszPackage || !phCredential) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    micant::abi::MicaSspiOpReq req{};
    req.op     = micant::abi::MICA_SSPI_OP_ACQUIRE_CRED;
    req.param0 = fCredentialUse;
    secCopyAToA(req.packageName, sizeof(req.packageName), pszPackage);
    if (pszPrincipal && pszPrincipal[0]) {
        secCopyAToA(req.principalName, sizeof(req.principalName), pszPrincipal);
    } else {
        secBuildDefaultPrincipalA(req.principalName);
    }
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus != micant::abi::MICA_SEC_E_OK) return static_cast<int32_t>(req.outSecStatus);
    phCredential->dwLower = req.credHandle;
    phCredential->dwUpper = req.credHandle;
    if (ptsExpiry) *ptsExpiry = 0x7FFFFFFFFFFFFFFFULL;
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t FreeCredentialsHandle(Win64SecHandle* phCredential) noexcept {
    uint64_t h = secHandleVal(phCredential);
    if (h == 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    micant::abi::MicaSspiOpReq req{};
    req.op         = micant::abi::MICA_SSPI_OP_FREE_CRED;
    req.credHandle = h;
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus == micant::abi::MICA_SEC_E_OK) {
        phCredential->dwLower = ~0ULL;
        phCredential->dwUpper = ~0ULL;
    }
    return static_cast<int32_t>(req.outSecStatus);
}

__declspec(dllexport) int32_t InitializeSecurityContextW(
    Win64SecHandle* phCredential,
    Win64SecHandle* phContext,
    const wchar_t* pszTargetName,
    uint32_t fContextReq,
    uint32_t /*Reserved1*/,
    uint32_t /*TargetDataRep*/,
    Win64SecBufferDesc* pInput,
    uint32_t /*Reserved2*/,
    Win64SecHandle* phNewContext,
    Win64SecBufferDesc* pOutput,
    uint32_t* pfContextAttr,
    uint64_t* ptsExpiry
) noexcept {
    micant::abi::MicaSspiOpReq req{};
    req.op         = micant::abi::MICA_SSPI_OP_INIT_CTX;
    req.param0     = fContextReq;
    req.credHandle = secHandleVal(phCredential);
    req.ctxHandle  = secHandleVal(phContext);
    secCopyWToA(req.targetName, sizeof(req.targetName), pszTargetName);

    Win64SecBuffer* inTok  = secFindBuf(pInput, SECBUF_TOKEN);
    Win64SecBuffer* outTok = secFindBuf(pOutput, SECBUF_TOKEN);
    if (inTok && inTok->pvBuffer && inTok->cbBuffer > 0u) {
        req.inBufVa    = reinterpret_cast<uint64_t>(inTok->pvBuffer);
        req.inBufBytes = inTok->cbBuffer;
    }
    bool allocOut = ((fContextReq & 0x00000100u /*ISC_REQ_ALLOCATE_MEMORY*/) != 0u);
    void* heapTok = nullptr;
    if (outTok) {
        if (allocOut || !outTok->pvBuffer) {
            heapTok = HeapAlloc(GetProcessHeap(), 8u, 256u);
            if (!heapTok) return static_cast<int32_t>(0x80090300u);
            req.outBufVa    = reinterpret_cast<uint64_t>(heapTok);
            req.outBufBytes = 256u;
        } else {
            req.outBufVa    = reinterpret_cast<uint64_t>(outTok->pvBuffer);
            req.outBufBytes = outTok->cbBuffer;
        }
    }
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) {
        if (heapTok) HeapFree(GetProcessHeap(), 0u, heapTok);
        return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    }
    if (req.outSecStatus == micant::abi::MICA_SEC_E_OK || req.outSecStatus == micant::abi::MICA_SEC_I_CONTINUE_NEEDED) {
        if (phNewContext) { phNewContext->dwLower = req.ctxHandle; phNewContext->dwUpper = req.ctxHandle; }
        if (pfContextAttr) *pfContextAttr = req.outContextAttr;
        if (ptsExpiry) *ptsExpiry = 0x7FFFFFFFFFFFFFFFULL;
        if (outTok) {
            if (heapTok) outTok->pvBuffer = heapTok;
            outTok->cbBuffer = req.outBufBytes;
        }
    } else if (heapTok) {
        HeapFree(GetProcessHeap(), 0u, heapTok);
    }
    return static_cast<int32_t>(req.outSecStatus);
}

__declspec(dllexport) int32_t InitializeSecurityContextA(
    Win64SecHandle* phCredential, Win64SecHandle* phContext, const char* pszTargetName,
    uint32_t fContextReq, uint32_t Reserved1, uint32_t TargetDataRep,
    Win64SecBufferDesc* pInput, uint32_t Reserved2,
    Win64SecHandle* phNewContext, Win64SecBufferDesc* pOutput,
    uint32_t* pfContextAttr, uint64_t* ptsExpiry
) noexcept {
    wchar_t wTarget[64]{};
    if (pszTargetName) {
        size_t i = 0u;
        while (pszTargetName[i] && i + 1u < 64u) { wTarget[i] = static_cast<wchar_t>(static_cast<uint8_t>(pszTargetName[i])); ++i; }
        wTarget[i] = 0;
    }
    return InitializeSecurityContextW(phCredential, phContext, pszTargetName ? wTarget : nullptr,
                                      fContextReq, Reserved1, TargetDataRep, pInput, Reserved2,
                                      phNewContext, pOutput, pfContextAttr, ptsExpiry);
}

__declspec(dllexport) int32_t AcceptSecurityContext(
    Win64SecHandle* phCredential,
    Win64SecHandle* phContext,
    Win64SecBufferDesc* pInput,
    uint32_t fContextReq,
    uint32_t /*TargetDataRep*/,
    Win64SecHandle* phNewContext,
    Win64SecBufferDesc* pOutput,
    uint32_t* pfContextAttr,
    uint64_t* ptsExpiry
) noexcept {
    micant::abi::MicaSspiOpReq req{};
    req.op         = micant::abi::MICA_SSPI_OP_ACCEPT_CTX;
    req.param0     = fContextReq;
    req.credHandle = secHandleVal(phCredential);
    req.ctxHandle  = secHandleVal(phContext);

    Win64SecBuffer* inTok  = secFindBuf(pInput, SECBUF_TOKEN);
    Win64SecBuffer* outTok = secFindBuf(pOutput, SECBUF_TOKEN);
    if (inTok && inTok->pvBuffer && inTok->cbBuffer > 0u) {
        req.inBufVa    = reinterpret_cast<uint64_t>(inTok->pvBuffer);
        req.inBufBytes = inTok->cbBuffer;
    }
    bool allocOut = ((fContextReq & 0x00000100u /*ASC_REQ_ALLOCATE_MEMORY*/) != 0u);
    void* heapTok = nullptr;
    if (outTok) {
        if (allocOut || !outTok->pvBuffer) {
            heapTok = HeapAlloc(GetProcessHeap(), 8u, 256u);
            if (!heapTok) return static_cast<int32_t>(0x80090300u);
            req.outBufVa    = reinterpret_cast<uint64_t>(heapTok);
            req.outBufBytes = 256u;
        } else {
            req.outBufVa    = reinterpret_cast<uint64_t>(outTok->pvBuffer);
            req.outBufBytes = outTok->cbBuffer;
        }
    }
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) {
        if (heapTok) HeapFree(GetProcessHeap(), 0u, heapTok);
        return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    }
    if (req.outSecStatus == micant::abi::MICA_SEC_E_OK || req.outSecStatus == micant::abi::MICA_SEC_I_CONTINUE_NEEDED) {
        if (phNewContext) { phNewContext->dwLower = req.ctxHandle; phNewContext->dwUpper = req.ctxHandle; }
        if (pfContextAttr) *pfContextAttr = req.outContextAttr;
        if (ptsExpiry) *ptsExpiry = 0x7FFFFFFFFFFFFFFFULL;
        if (outTok) {
            if (heapTok && req.outBufBytes > 0u) {
                outTok->pvBuffer = heapTok;
            } else if (heapTok) {
                HeapFree(GetProcessHeap(), 0u, heapTok);
                outTok->pvBuffer = nullptr;
            }
            outTok->cbBuffer = req.outBufBytes;
        }
    } else if (heapTok) {
        HeapFree(GetProcessHeap(), 0u, heapTok);
    }
    return static_cast<int32_t>(req.outSecStatus);
}

__declspec(dllexport) int32_t CompleteAuthToken(Win64SecHandle* phContext, Win64SecBufferDesc* /*pToken*/) noexcept {
    return (secHandleVal(phContext) != 0ULL)
        ? static_cast<int32_t>(micant::abi::MICA_SEC_E_OK)
        : static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
}

__declspec(dllexport) int32_t DeleteSecurityContext(Win64SecHandle* phContext) noexcept {
    uint64_t h = secHandleVal(phContext);
    if (h == 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    micant::abi::MicaSspiOpReq req{};
    req.op        = micant::abi::MICA_SSPI_OP_DELETE_CTX;
    req.ctxHandle = h;
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus == micant::abi::MICA_SEC_E_OK) {
        phContext->dwLower = ~0ULL;
        phContext->dwUpper = ~0ULL;
    }
    return static_cast<int32_t>(req.outSecStatus);
}

// ============================================================================
// 3. QueryContextAttributes, MakeSignature/VerifySignature & Encrypt/DecryptMessage
// ============================================================================

__declspec(dllexport) int32_t QueryContextAttributesW(Win64SecHandle* phContext, uint32_t ulAttribute, void* pBuffer) noexcept {
    uint64_t h = secHandleVal(phContext);
    if (h == 0ULL || !pBuffer) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    uint8_t kBuf[128]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_QUERY_CTX;
    req.ctxHandle   = h;
    req.param0      = ulAttribute;
    req.outBufVa    = reinterpret_cast<uint64_t>(kBuf);
    req.outBufBytes = sizeof(kBuf);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus != micant::abi::MICA_SEC_E_OK) return static_cast<int32_t>(req.outSecStatus);

    if (ulAttribute == micant::abi::MICA_SECPKG_ATTR_SIZES) {
        memcpy(pBuffer, kBuf, sizeof(Win64SecPkgContextSizes));
    } else if (ulAttribute == micant::abi::MICA_SECPKG_ATTR_STREAM_SIZES) {
        memcpy(pBuffer, kBuf, sizeof(Win64SecPkgContextStreamSizes));
    } else if (ulAttribute == micant::abi::MICA_SECPKG_ATTR_NAMES) {
        const char* s = reinterpret_cast<const char*>(kBuf);
        size_t n = secStrLenA(s);
        auto* w = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 8u, (n + 1u) * sizeof(wchar_t)));
        if (!w) return static_cast<int32_t>(0x80090300u);
        for (size_t i = 0u; i <= n; ++i) w[i] = static_cast<wchar_t>(static_cast<uint8_t>(s[i]));
        static_cast<Win64SecPkgContextNamesW*>(pBuffer)->sUserName = w;
    } else if (ulAttribute == micant::abi::MICA_SECPKG_ATTR_SESSION_KEY) {
        auto* sk = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, 32u));
        if (!sk) return static_cast<int32_t>(0x80090300u);
        memcpy(sk, kBuf, 32u);
        auto* dst = static_cast<Win64SecPkgContextSessionKey*>(pBuffer);
        dst->SessionKeyLength = 32u;
        dst->SessionKey       = sk;
    }
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t QueryContextAttributesA(Win64SecHandle* phContext, uint32_t ulAttribute, void* pBuffer) noexcept {
    if (ulAttribute != micant::abi::MICA_SECPKG_ATTR_NAMES) {
        return QueryContextAttributesW(phContext, ulAttribute, pBuffer);
    }
    uint64_t h = secHandleVal(phContext);
    if (h == 0ULL || !pBuffer) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    char kBuf[128]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_QUERY_CTX;
    req.ctxHandle   = h;
    req.param0      = ulAttribute;
    req.outBufVa    = reinterpret_cast<uint64_t>(kBuf);
    req.outBufBytes = sizeof(kBuf);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus != micant::abi::MICA_SEC_E_OK) return static_cast<int32_t>(req.outSecStatus);
    size_t n = secStrLenA(kBuf);
    auto* a = static_cast<char*>(HeapAlloc(GetProcessHeap(), 8u, n + 1u));
    if (!a) return static_cast<int32_t>(0x80090300u);
    secCopyAToA(a, n + 1u, kBuf);
    static_cast<Win64SecPkgContextNamesA*>(pBuffer)->sUserName = a;
    return static_cast<int32_t>(micant::abi::MICA_SEC_E_OK);
}

__declspec(dllexport) int32_t QueryContextAttributesExW(Win64SecHandle* phContext, uint32_t ulAttribute, void* pBuffer, uint32_t /*cbBuffer*/) noexcept {
    return QueryContextAttributesW(phContext, ulAttribute, pBuffer);
}

__declspec(dllexport) int32_t QueryContextAttributesExA(Win64SecHandle* phContext, uint32_t ulAttribute, void* pBuffer, uint32_t /*cbBuffer*/) noexcept {
    return QueryContextAttributesA(phContext, ulAttribute, pBuffer);
}

__declspec(dllexport) int32_t MakeSignature(Win64SecHandle* phContext, uint32_t fQOP, Win64SecBufferDesc* pMessage, uint32_t MessageSeqNo) noexcept {
    uint64_t h = secHandleVal(phContext);
    Win64SecBuffer* dataBuf = secFindBuf(pMessage, SECBUF_DATA);
    Win64SecBuffer* tokBuf  = secFindBuf(pMessage, SECBUF_TOKEN);
    if (h == 0ULL || !dataBuf || !tokBuf || !tokBuf->pvBuffer || tokBuf->cbBuffer < 32u) {
        return static_cast<int32_t>(h == 0ULL ? micant::abi::MICA_SEC_E_INVALID_HANDLE : micant::abi::MICA_SEC_E_BUFFER_TOO_SMALL);
    }
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_MAKE_SIG;
    req.ctxHandle   = h;
    req.param0      = fQOP;
    req.param1      = MessageSeqNo;
    req.inBufVa     = reinterpret_cast<uint64_t>(dataBuf->pvBuffer);
    req.inBufBytes  = dataBuf->cbBuffer;
    req.auxBufVa    = reinterpret_cast<uint64_t>(tokBuf->pvBuffer);
    req.auxBufBytes = tokBuf->cbBuffer;
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus == micant::abi::MICA_SEC_E_OK) tokBuf->cbBuffer = req.outAuxBytes;
    return static_cast<int32_t>(req.outSecStatus);
}

__declspec(dllexport) int32_t VerifySignature(Win64SecHandle* phContext, Win64SecBufferDesc* pMessage, uint32_t MessageSeqNo, uint32_t* pfQOP) noexcept {
    uint64_t h = secHandleVal(phContext);
    Win64SecBuffer* dataBuf = secFindBuf(pMessage, SECBUF_DATA);
    Win64SecBuffer* tokBuf  = secFindBuf(pMessage, SECBUF_TOKEN);
    if (h == 0ULL || !dataBuf || !tokBuf || !tokBuf->pvBuffer || tokBuf->cbBuffer < 32u) {
        return static_cast<int32_t>(h == 0ULL ? micant::abi::MICA_SEC_E_INVALID_HANDLE : micant::abi::MICA_SEC_E_INVALID_TOKEN);
    }
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_VERIFY_SIG;
    req.ctxHandle   = h;
    req.param0      = pfQOP ? *pfQOP : 0u;
    req.param1      = MessageSeqNo;
    req.inBufVa     = reinterpret_cast<uint64_t>(dataBuf->pvBuffer);
    req.inBufBytes  = dataBuf->cbBuffer;
    req.auxBufVa    = reinterpret_cast<uint64_t>(tokBuf->pvBuffer);
    req.auxBufBytes = tokBuf->cbBuffer;
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (pfQOP && req.outSecStatus == micant::abi::MICA_SEC_E_OK) *pfQOP = 0u;
    return static_cast<int32_t>(req.outSecStatus);
}

__declspec(dllexport) int32_t EncryptMessage(Win64SecHandle* phContext, uint32_t fQOP, Win64SecBufferDesc* pMessage, uint32_t MessageSeqNo) noexcept {
    uint64_t h = secHandleVal(phContext);
    Win64SecBuffer* dataBuf = secFindBuf(pMessage, SECBUF_DATA);
    Win64SecBuffer* tokBuf  = secFindBuf(pMessage, SECBUF_TOKEN);
    Win64SecBuffer* hdrBuf  = secFindBuf(pMessage, SECBUF_STREAM_HEADER);
    Win64SecBuffer* trlBuf  = secFindBuf(pMessage, SECBUF_STREAM_TRAILER);
    if (h == 0ULL || !dataBuf || !dataBuf->pvBuffer) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);

    bool streamMode = (hdrBuf != nullptr && trlBuf != nullptr);
    if (streamMode) {
        if (!hdrBuf->pvBuffer || hdrBuf->cbBuffer < 16u || !trlBuf->pvBuffer || trlBuf->cbBuffer < 16u) {
            return static_cast<int32_t>(micant::abi::MICA_SEC_E_BUFFER_TOO_SMALL);
        }
    } else if (!tokBuf || !tokBuf->pvBuffer || tokBuf->cbBuffer < 32u) {
        return static_cast<int32_t>(micant::abi::MICA_SEC_E_BUFFER_TOO_SMALL);
    }

    uint8_t aux32[32]{};
    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_ENCRYPT_MSG;
    req.ctxHandle   = h;
    req.param0      = fQOP;
    req.param1      = MessageSeqNo;
    req.inBufVa     = reinterpret_cast<uint64_t>(dataBuf->pvBuffer);
    req.inBufBytes  = dataBuf->cbBuffer;
    req.outBufVa    = reinterpret_cast<uint64_t>(dataBuf->pvBuffer);
    req.outBufBytes = dataBuf->cbBuffer;
    req.auxBufVa    = reinterpret_cast<uint64_t>(aux32);
    req.auxBufBytes = sizeof(aux32);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (req.outSecStatus == micant::abi::MICA_SEC_E_OK) {
        if (streamMode) {
            memcpy(hdrBuf->pvBuffer, aux32, 16u);
            hdrBuf->cbBuffer = 16u;
            memcpy(trlBuf->pvBuffer, aux32 + 16u, 16u);
            trlBuf->cbBuffer = 16u;
        } else {
            memcpy(tokBuf->pvBuffer, aux32, 32u);
            tokBuf->cbBuffer = 32u;
        }
    }
    return static_cast<int32_t>(req.outSecStatus);
}

__declspec(dllexport) int32_t DecryptMessage(Win64SecHandle* phContext, Win64SecBufferDesc* pMessage, uint32_t MessageSeqNo, uint32_t* pfQOP) noexcept {
    uint64_t h = secHandleVal(phContext);
    Win64SecBuffer* dataBuf = secFindBuf(pMessage, SECBUF_DATA);
    Win64SecBuffer* tokBuf  = secFindBuf(pMessage, SECBUF_TOKEN);
    Win64SecBuffer* hdrBuf  = secFindBuf(pMessage, SECBUF_STREAM_HEADER);
    Win64SecBuffer* trlBuf  = secFindBuf(pMessage, SECBUF_STREAM_TRAILER);
    if (h == 0ULL || !dataBuf || !dataBuf->pvBuffer) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);

    uint8_t aux32[32]{};
    bool streamMode = (hdrBuf != nullptr && trlBuf != nullptr);
    if (streamMode) {
        if (!hdrBuf->pvBuffer || hdrBuf->cbBuffer < 16u || !trlBuf->pvBuffer || trlBuf->cbBuffer < 16u) {
            return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_TOKEN);
        }
        memcpy(aux32, hdrBuf->pvBuffer, 16u);
        memcpy(aux32 + 16u, trlBuf->pvBuffer, 16u);
    } else {
        if (!tokBuf || !tokBuf->pvBuffer || tokBuf->cbBuffer < 32u) {
            return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_TOKEN);
        }
        memcpy(aux32, tokBuf->pvBuffer, 32u);
    }

    micant::abi::MicaSspiOpReq req{};
    req.op          = micant::abi::MICA_SSPI_OP_DECRYPT_MSG;
    req.ctxHandle   = h;
    req.param0      = pfQOP ? *pfQOP : 0u;
    req.param1      = MessageSeqNo;
    req.inBufVa     = reinterpret_cast<uint64_t>(dataBuf->pvBuffer);
    req.inBufBytes  = dataBuf->cbBuffer;
    req.outBufVa    = reinterpret_cast<uint64_t>(dataBuf->pvBuffer);
    req.outBufBytes = dataBuf->cbBuffer;
    req.auxBufVa    = reinterpret_cast<uint64_t>(aux32);
    req.auxBufBytes = sizeof(aux32);
    if (NtSspiOpMica(&req, sizeof(req)) != 0ULL) return static_cast<int32_t>(micant::abi::MICA_SEC_E_INVALID_HANDLE);
    if (pfQOP && req.outSecStatus == micant::abi::MICA_SEC_E_OK) *pfQOP = 0u;
    return static_cast<int32_t>(req.outSecStatus);
}

// ============================================================================
// 4. GetUserNameExW/A & LSA Authentication Package Lookup
// ============================================================================

static void secFormatExtendedUserA(uint32_t nameFormat, char out[96]) noexcept {
    wchar_t comp[32]{}, user[32]{};
    uint32_t cLen = 32u, uLen = 32u;
    if (GetComputerNameW(comp, &cLen) == 0) {
        const wchar_t* defC = L"MICANT-HOST";
        size_t i = 0u; while (defC[i]) { comp[i] = defC[i]; ++i; } comp[i] = 0;
    }
    if (GetUserNameW(user, &uLen) == 0) {
        const wchar_t* defU = L"SYSTEM";
        size_t i = 0u; while (defU[i]) { user[i] = defU[i]; ++i; } user[i] = 0;
    }
    size_t p = 0u;
    auto appW = [&](const wchar_t* ws) noexcept {
        for (size_t i = 0u; ws[i] && p + 1u < 96u; ++i) out[p++] = static_cast<char>(ws[i] & 0x7Fu);
    };
    auto appA = [&](const char* as) noexcept {
        for (size_t i = 0u; as[i] && p + 1u < 96u; ++i) out[p++] = as[i];
    };
    if (nameFormat == 8u /*NameUserPrincipal*/) {
        appW(user); appA("@micant.local");
    } else if (nameFormat == 3u /*NameDisplay*/) {
        appW(user);
    } else { // NameSamCompatible (2) and default
        appW(comp); appA("\\"); appW(user);
    }
    out[p] = '\0';
}

__declspec(dllexport) uint8_t GetUserNameExW(uint32_t NameFormat, wchar_t* lpNameBuffer, uint32_t* nSize) noexcept {
    if (!nSize) { SetLastError(87u); return 0u; }
    char formatted[96]{};
    secFormatExtendedUserA(NameFormat, formatted);
    uint32_t need = static_cast<uint32_t>(secStrLenA(formatted) + 1u);
    if (!lpNameBuffer || *nSize < need) {
        *nSize = need;
        SetLastError(234u); // ERROR_MORE_DATA
        return 0u;
    }
    for (uint32_t i = 0u; i < need; ++i) lpNameBuffer[i] = static_cast<wchar_t>(static_cast<uint8_t>(formatted[i]));
    *nSize = need - 1u; // Authentic GetUserNameExW sets *nSize to chars written excluding NUL!
    SetLastError(0u);
    return 1u;
}

__declspec(dllexport) uint8_t GetUserNameExA(uint32_t NameFormat, char* lpNameBuffer, uint32_t* nSize) noexcept {
    if (!nSize) { SetLastError(87u); return 0u; }
    char formatted[96]{};
    secFormatExtendedUserA(NameFormat, formatted);
    uint32_t need = static_cast<uint32_t>(secStrLenA(formatted) + 1u);
    if (!lpNameBuffer || *nSize < need) {
        *nSize = need;
        SetLastError(234u);
        return 0u;
    }
    secCopyAToA(lpNameBuffer, *nSize, formatted);
    *nSize = need - 1u;
    SetLastError(0u);
    return 1u;
}

__declspec(dllexport) int32_t LsaConnectUntrusted(void** LsaHandle) noexcept {
    if (!LsaHandle) return static_cast<int32_t>(0xC000000Du);
    *LsaHandle = reinterpret_cast<void*>(0x5C000001ULL);
    return 0;
}

__declspec(dllexport) int32_t LsaLookupAuthenticationPackage(void* LsaHandle, const Win64LsaString* PackageName, uint32_t* AuthenticationPackage) noexcept {
    if (!LsaHandle || !PackageName || !PackageName->Buffer || !AuthenticationPackage) return static_cast<int32_t>(0xC000000Du);
    char nm[48]{};
    size_t n = (PackageName->Length < 47u) ? PackageName->Length : 47u;
    for (size_t i = 0u; i < n; ++i) nm[i] = PackageName->Buffer[i];
    nm[n] = '\0';
    if (secStrEqIA(nm, "Negotiate")) { *AuthenticationPackage = micant::abi::MICA_SSPI_PKG_NEGOTIATE; return 0; }
    if (secStrEqIA(nm, "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0") || secStrEqIA(nm, "NTLM")) {
        *AuthenticationPackage = micant::abi::MICA_SSPI_PKG_NTLM;
        return 0;
    }
    if (secStrEqIA(nm, "Schannel")) { *AuthenticationPackage = micant::abi::MICA_SSPI_PKG_SCHANNEL; return 0; }
    return static_cast<int32_t>(0xC000005Fu); // STATUS_NO_SUCH_PACKAGE
}

__declspec(dllexport) int32_t LsaDeregisterLogonProcess(void* LsaHandle) noexcept {
    return LsaHandle ? 0 : static_cast<int32_t>(0xC0000008u);
}

} // extern "C"
