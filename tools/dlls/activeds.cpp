// ============================================================================
// MicaNT: Sovereign System32\activeds.dll (#140 LANDMARK Known DLL — M107)
// Zero direct syscalls! Implements ADSI memory/string allocators, RFC 4515
// LDAP binary hex-encoding (ADsEncodeBinaryData), last-error state, and
// ADsGetObject/ADsOpenObject routed through ntdll!NtAclAdsClusTcOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtAclAdsClusTcOpMica(micant::abi::MicaAclAdsClusTcOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t flags, void* mem, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_VAL        = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);
constexpr int32_t E_NOINTERFACE_V = static_cast<int32_t>(0x80004002u);

uint32_t g_adsLastErr = 0u;
uint16_t g_adsErrBuf[128]{};
uint16_t g_adsProvBuf[64]{};

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void noteAds() noexcept {
    micant::abi::MicaAclAdsClusTcOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M107_MAGIC;
    req.op    = micant::abi::MICA_M107_OP_ADS_NOTE;
    (void)NtAclAdsClusTcOpMica(&req, sizeof(req));
}

inline size_t wlen(const uint16_t* s) noexcept {
    size_t n = 0;
    while (s && s[n] != 0u) ++n;
    return n;
}

inline void wcopy(uint16_t* dst, size_t cap, const uint16_t* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    if (src) {
        while (src[i] != 0u && i + 1u < cap) { dst[i] = src[i]; ++i; }
    }
    dst[i] = 0u;
}

// Minimal COM IUnknown object returned by ADsGetObject / ADsOpenObject
struct AdsObjVtbl {
    int32_t  (*QueryInterface)(void* self, const void* riid, void** ppv) noexcept;
    uint32_t (*AddRef)(void* self) noexcept;
    uint32_t (*Release)(void* self) noexcept;
};

struct AdsComObj {
    const AdsObjVtbl* vtbl;
    volatile uint32_t refCount;
};

int32_t AdsQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv) return E_INVALIDARG_V;
    if (!riid) { *ppv = nullptr; return E_NOINTERFACE_V; }
    auto* obj = static_cast<AdsComObj*>(self);
    __atomic_add_fetch(&obj->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_VAL;
}

uint32_t AdsAddRef(void* self) noexcept {
    auto* obj = static_cast<AdsComObj*>(self);
    return __atomic_add_fetch(&obj->refCount, 1u, __ATOMIC_RELAXED);
}

uint32_t AdsRelease(void* self) noexcept {
    auto* obj = static_cast<AdsComObj*>(self);
    uint32_t r = __atomic_sub_fetch(&obj->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        (void)HeapFree(GetProcessHeap(), 0u, obj);
    }
    return r;
}

const AdsObjVtbl g_adsVtbl = { &AdsQI, &AdsAddRef, &AdsRelease };

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) void* AllocADsMem(uint32_t cb) noexcept {
    noteAds();
    void* p = HeapAlloc(GetProcessHeap(), 0x00000008u /*HEAP_ZERO_MEMORY*/, cb ? cb : 1u);
    return p;
}

__declspec(dllexport) int32_t FreeADsMem(void* pMem) noexcept {
    noteAds();
    if (!pMem) return 1;
    return HeapFree(GetProcessHeap(), 0u, pMem) ? 1 : 0;
}

__declspec(dllexport) void* ReallocADsMem(void* pOldMem, uint32_t cbOld, uint32_t cbNew) noexcept {
    noteAds();
    (void)cbOld;
    if (!pOldMem) return HeapAlloc(GetProcessHeap(), 0x00000008u, cbNew ? cbNew : 1u);
    return HeapReAlloc(GetProcessHeap(), 0x00000008u, pOldMem, cbNew ? cbNew : 1u);
}

__declspec(dllexport) uint16_t* AllocADsStr(const uint16_t* pStr) noexcept {
    noteAds();
    if (!pStr) return nullptr;
    size_t len = wlen(pStr);
    auto* out = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), 0x00000008u, (len + 1u) * sizeof(uint16_t)));
    if (!out) return nullptr;
    for (size_t i = 0; i <= len; ++i) out[i] = pStr[i];
    return out;
}

__declspec(dllexport) int32_t FreeADsStr(uint16_t* pStr) noexcept {
    noteAds();
    if (!pStr) return 1;
    return HeapFree(GetProcessHeap(), 0u, pStr) ? 1 : 0;
}

__declspec(dllexport) int32_t ReallocADsStr(uint16_t** ppStr, const uint16_t* pStr) noexcept {
    noteAds();
    if (!ppStr) return 0;
    if (*ppStr) { (void)HeapFree(GetProcessHeap(), 0u, *ppStr); *ppStr = nullptr; }
    if (!pStr) return 1;
    *ppStr = AllocADsStr(pStr);
    return (*ppStr != nullptr) ? 1 : 0;
}

__declspec(dllexport) void ADsSetLastError(uint32_t dwErr, const uint16_t* pszError, const uint16_t* pszProvider) noexcept {
    noteAds();
    g_adsLastErr = dwErr;
    wcopy(g_adsErrBuf, 128u, pszError);
    wcopy(g_adsProvBuf, 64u, pszProvider);
}

__declspec(dllexport) int32_t ADsGetLastError(
    uint32_t* lpError, uint16_t* lpErrorBuf, uint32_t dwErrorBufLen, uint16_t* lpNameBuf, uint32_t dwNameBufLen
) noexcept {
    noteAds();
    if (!lpError || !lpErrorBuf || !lpNameBuf) return E_INVALIDARG_V;
    *lpError = g_adsLastErr;
    wcopy(lpErrorBuf, dwErrorBufLen, g_adsErrBuf);
    wcopy(lpNameBuf, dwNameBufLen, g_adsProvBuf);
    return S_OK_VAL;
}

__declspec(dllexport) int32_t ADsEncodeBinaryData(
    const uint8_t* pbSrcData, uint32_t dwSrcLen, uint16_t** ppszDestData
) noexcept {
    noteAds();
    if (!ppszDestData || (dwSrcLen > 0u && !pbSrcData)) return E_INVALIDARG_V;
    *ppszDestData = nullptr;
    size_t chars = static_cast<size_t>(dwSrcLen) * 3u + 1u;
    auto* out = static_cast<uint16_t*>(HeapAlloc(GetProcessHeap(), 0x00000008u, chars * sizeof(uint16_t)));
    if (!out) return E_OUTOFMEMORY_V;
    static constexpr char kHex[] = "0123456789ABCDEF";
    for (uint32_t i = 0; i < dwSrcLen; ++i) {
        out[i * 3u + 0u] = static_cast<uint16_t>('\\');
        out[i * 3u + 1u] = static_cast<uint16_t>(kHex[(pbSrcData[i] >> 4) & 0xFu]);
        out[i * 3u + 2u] = static_cast<uint16_t>(kHex[pbSrcData[i] & 0xFu]);
    }
    out[dwSrcLen * 3u] = 0u;
    *ppszDestData = out;
    return S_OK_VAL;
}

__declspec(dllexport) int32_t ADsGetObject(const uint16_t* lpszPathName, const void* /*riid*/, void** ppObject) noexcept {
    noteAds();
    if (!lpszPathName || !ppObject) return E_INVALIDARG_V;
    auto* obj = static_cast<AdsComObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(AdsComObj)));
    if (!obj) { *ppObject = nullptr; return E_OUTOFMEMORY_V; }
    obj->vtbl = &g_adsVtbl;
    obj->refCount = 1u;
    *ppObject = obj;
    return S_OK_VAL;
}

__declspec(dllexport) int32_t ADsOpenObject(
    const uint16_t* lpszPathName, const uint16_t* /*user*/, const uint16_t* /*pass*/,
    uint32_t /*flags*/, const void* riid, void** ppObject
) noexcept {
    return ADsGetObject(lpszPathName, riid, ppObject);
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept {
    return S_OK_VAL;
}

} // extern "C"
