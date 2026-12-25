// ============================================================================
// MicaNT: Sovereign System32\sspicli.dll (#170 LANDMARK Known DLL — Milestone 114)
// Zero direct syscalls! Implements Windows 7/10/11 SSPI Client Security API
// (EnumerateSecurityPackagesW/A, QuerySecurityPackageInfoW,
// AcquireCredentialsHandleW/FreeCredentialsHandle, InitializeSecurityContextW/
// AcceptSecurityContext/DeleteSecurityContext, FreeContextBuffer, GetUserNameExW)
// backed by Ring-0 extended 16-bit handles 0xFF1D (CRED) & 0xFF1E (CTX)
// via ntdll!NtXa8D3dc43Xi3SspiOpMica (0x154).
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtXa8D3dc43Xi3SspiOpMica(micant::abi::MicaXa8D3dc43Xi3SspiOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t SEC_E_OK_V           = 0;
constexpr int32_t SEC_E_INVALID_HDL_V  = static_cast<int32_t>(0x80090301u);
constexpr int32_t SEC_E_INSUFF_MEM_V   = static_cast<int32_t>(0x80090300u);

struct SecHandle64 {
    uintptr_t dwLower;
    uintptr_t dwUpper;
};
static_assert(sizeof(SecHandle64) == 16u);

struct SecPkgInfoW64 {
    uint32_t  fCapabilities;
    uint16_t  wVersion;
    uint16_t  wRPCID;
    uint32_t  cbMaxToken;
    uint32_t  pad0;
    uint16_t* Name;
    uint16_t* Comment;
};
static_assert(sizeof(SecPkgInfoW64) == 32u);

struct SecPkgInfoA64 {
    uint32_t fCapabilities;
    uint16_t wVersion;
    uint16_t wRPCID;
    uint32_t cbMaxToken;
    uint32_t pad0;
    char*    Name;
    char*    Comment;
};
static_assert(sizeof(SecPkgInfoA64) == 32u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteSspi() noexcept {
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M114_MAGIC;
    req.op    = micant::abi::MICA_M114_OP_SSPI_NOTE;
    (void)NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
}

static uint16_t g_pkgNegW[]     = { 'N','e','g','o','t','i','a','t','e',0 };
static uint16_t g_pkgNegCmtW[]  = { 'M','i','c','a','N','T',' ','S','P','N','E','G','O',0 };
static uint16_t g_pkgNtlmW[]    = { 'N','T','L','M',0 };
static uint16_t g_pkgNtlmCmtW[] = { 'M','i','c','a','N','T',' ','N','T','L','M',0 };
static char     g_pkgNegA[]     = "Negotiate";
static char     g_pkgNegCmtA[]  = "MicaNT SPNEGO";

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t EnumerateSecurityPackagesW(uint32_t* pcPackages, SecPkgInfoW64** ppPackageInfo) noexcept {
    noteSspi();
    if (!pcPackages || !ppPackageInfo) return SEC_E_INVALID_HDL_V;
    auto* arr = static_cast<SecPkgInfoW64*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(SecPkgInfoW64) * 2u));
    if (!arr) return SEC_E_INSUFF_MEM_V;
    arr[0].fCapabilities = 0x00083BB3u;
    arr[0].wVersion      = 1u;
    arr[0].wRPCID        = 9u;
    arr[0].cbMaxToken    = 12288u;
    arr[0].Name          = g_pkgNegW;
    arr[0].Comment       = g_pkgNegCmtW;
    arr[1].fCapabilities = 0x00082B37u;
    arr[1].wVersion      = 1u;
    arr[1].wRPCID        = 10u;
    arr[1].cbMaxToken    = 2888u;
    arr[1].Name          = g_pkgNtlmW;
    arr[1].Comment       = g_pkgNtlmCmtW;
    *pcPackages    = 2u;
    *ppPackageInfo = arr;
    return SEC_E_OK_V;
}

__declspec(dllexport) int32_t EnumerateSecurityPackagesA(uint32_t* pcPackages, SecPkgInfoA64** ppPackageInfo) noexcept {
    noteSspi();
    if (!pcPackages || !ppPackageInfo) return SEC_E_INVALID_HDL_V;
    auto* arr = static_cast<SecPkgInfoA64*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(SecPkgInfoA64)));
    if (!arr) return SEC_E_INSUFF_MEM_V;
    arr[0].fCapabilities = 0x00083BB3u;
    arr[0].wVersion      = 1u;
    arr[0].wRPCID        = 9u;
    arr[0].cbMaxToken    = 12288u;
    arr[0].Name          = g_pkgNegA;
    arr[0].Comment       = g_pkgNegCmtA;
    *pcPackages    = 1u;
    *ppPackageInfo = arr;
    return SEC_E_OK_V;
}

__declspec(dllexport) int32_t QuerySecurityPackageInfoW(uint16_t* /*pPackageName*/, SecPkgInfoW64** ppPackageInfo) noexcept {
    noteSspi();
    if (!ppPackageInfo) return SEC_E_INVALID_HDL_V;
    auto* p = static_cast<SecPkgInfoW64*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(SecPkgInfoW64)));
    if (!p) return SEC_E_INSUFF_MEM_V;
    p->fCapabilities = 0x00083BB3u;
    p->wVersion      = 1u;
    p->wRPCID        = 9u;
    p->cbMaxToken    = 12288u;
    p->Name          = g_pkgNegW;
    p->Comment       = g_pkgNegCmtW;
    *ppPackageInfo   = p;
    return SEC_E_OK_V;
}

__declspec(dllexport) int32_t AcquireCredentialsHandleW(
    uint16_t* /*pszPrincipal*/, uint16_t* /*pszPackage*/, uint32_t fCredentialUse,
    void* /*pvLogonId*/, void* /*pAuthData*/, void* /*pGetKeyFn*/, void* /*pvGetKeyArgument*/,
    SecHandle64* phCredential, int64_t* ptsExpiry
) noexcept {
    if (!phCredential) return SEC_E_INVALID_HDL_V;
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M114_MAGIC;
    req.op    = micant::abi::MICA_M114_OP_CRED_OPEN;
    req.flags = fCredentialUse;
    if (NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req)) != 0ULL) return SEC_E_INSUFF_MEM_V;
    phCredential->dwLower = static_cast<uintptr_t>(req.handle);
    phCredential->dwUpper = 0x53535049ULL; // 'SSPI'
    if (ptsExpiry) *ptsExpiry = 0x7FFFFFFFFFFFFFFFLL;
    return SEC_E_OK_V;
}

__declspec(dllexport) int32_t FreeCredentialsHandle(SecHandle64* phCredential) noexcept {
    if (!phCredential || phCredential->dwLower == 0u) return SEC_E_INVALID_HDL_V;
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M114_MAGIC;
    req.op     = micant::abi::MICA_M114_OP_CRED_CLOSE;
    req.handle = static_cast<uint64_t>(phCredential->dwLower);
    uint64_t st = NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
    phCredential->dwLower = 0u;
    phCredential->dwUpper = 0u;
    return st == 0ULL ? SEC_E_OK_V : SEC_E_INVALID_HDL_V;
}

__declspec(dllexport) int32_t InitializeSecurityContextW(
    SecHandle64* phCredential, SecHandle64* phContext, uint16_t* /*pszTargetName*/,
    uint32_t fContextReq, uint32_t /*Reserved1*/, uint32_t /*TargetDataRep*/,
    void* /*pInput*/, uint32_t /*Reserved2*/, SecHandle64* phNewContext,
    void* /*pOutput*/, uint32_t* pfContextAttr, int64_t* ptsExpiry
) noexcept {
    if (!phCredential || !phNewContext) return SEC_E_INVALID_HDL_V;
    if (!phContext) {
        micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
        zeroMem(&req, sizeof(req));
        req.magic = micant::abi::MICA_M114_MAGIC;
        req.op    = micant::abi::MICA_M114_OP_CTX_OPEN;
        req.flags = fContextReq;
        if (NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req)) != 0ULL) return SEC_E_INSUFF_MEM_V;
        phNewContext->dwLower = static_cast<uintptr_t>(req.handle);
        phNewContext->dwUpper = 0x53435458ULL; // 'SCTX'
    } else {
        noteSspi();
        *phNewContext = *phContext;
    }
    if (pfContextAttr) *pfContextAttr = fContextReq;
    if (ptsExpiry) *ptsExpiry = 0x7FFFFFFFFFFFFFFFLL;
    return SEC_E_OK_V;
}

__declspec(dllexport) int32_t AcceptSecurityContext(
    SecHandle64* phCredential, SecHandle64* phContext, void* /*pInput*/,
    uint32_t fContextReq, uint32_t /*TargetDataRep*/, SecHandle64* phNewContext,
    void* /*pOutput*/, uint32_t* pfContextAttr, int64_t* ptsExpiry
) noexcept {
    return InitializeSecurityContextW(phCredential, phContext, nullptr, fContextReq, 0u, 0u, nullptr, 0u, phNewContext, nullptr, pfContextAttr, ptsExpiry);
}

__declspec(dllexport) int32_t DeleteSecurityContext(SecHandle64* phContext) noexcept {
    if (!phContext || phContext->dwLower == 0u) return SEC_E_INVALID_HDL_V;
    micant::abi::MicaXa8D3dc43Xi3SspiOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M114_MAGIC;
    req.op     = micant::abi::MICA_M114_OP_CTX_CLOSE;
    req.handle = static_cast<uint64_t>(phContext->dwLower);
    uint64_t st = NtXa8D3dc43Xi3SspiOpMica(&req, sizeof(req));
    phContext->dwLower = 0u;
    phContext->dwUpper = 0u;
    return st == 0ULL ? SEC_E_OK_V : SEC_E_INVALID_HDL_V;
}

__declspec(dllexport) int32_t FreeContextBuffer(void* pvContextBuffer) noexcept {
    noteSspi();
    if (!pvContextBuffer) return SEC_E_INVALID_HDL_V;
    HeapFree(GetProcessHeap(), 0u, pvContextBuffer);
    return SEC_E_OK_V;
}

__declspec(dllexport) uint8_t GetUserNameExW(uint32_t /*nameFormat*/, uint16_t* lpNameBuffer, uint32_t* nSize) noexcept {
    noteSspi();
    if (!nSize) return 0u;
    static constexpr uint16_t kUser[] = { 'M','I','C','A','N','T','\\','S','Y','S','T','E','M',0 };
    constexpr uint32_t kLen = 13u;
    if (!lpNameBuffer || *nSize <= kLen) {
        *nSize = kLen + 1u;
        return 0u;
    }
    for (uint32_t i = 0; i <= kLen; ++i) lpNameBuffer[i] = kUser[i];
    *nSize = kLen;
    return 1u;
}

} // extern "C"
