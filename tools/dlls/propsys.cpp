/**
 * @file propsys.cpp
 * @brief Sovereign Windows NT x64 Property System DLL
 *        (C:\Windows\System32\propsys.dll, 59th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, providing binary-exact
 * <propsys.h> IPropertyStore (8 COM vtable slots), PROPERTYKEY string formatting/parsing,
 * and PROPVARIANT helpers backed by Ring-0 BareMetalM87Engine (handle tag 0x92, SSN 0x11E).
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/propsys_wer_cryptnet_oleacc87.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtPropWerCryptAccOpMica(micant::abi::MicaPropWerCryptAccOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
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

inline constexpr int32_t S_OK_HR             = 0;
inline constexpr int32_t E_INVALIDARG_HR     = static_cast<int32_t>(0x80070057u);
inline constexpr int32_t E_OUTOFMEMORY_HR    = static_cast<int32_t>(0x8007000Eu);
inline constexpr int32_t E_FAIL_HR           = static_cast<int32_t>(0x80004005u);
inline constexpr int32_t TYPE_E_BUFFERTOOSMALL_HR = static_cast<int32_t>(0x80028016u);

struct MicaGuid {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};

struct MicaPropertyKey {
    MicaGuid fmtid;
    uint32_t pid;
};
static_assert(sizeof(MicaPropertyKey) == 20, "PROPERTYKEY must be 20 bytes");

struct MicaPropVariant {
    uint16_t vt;
    uint16_t wReserved1;
    uint16_t wReserved2;
    uint16_t wReserved3;
    union {
        int32_t  lVal;
        uint32_t ulVal;
        uint64_t uhVal;
        wchar_t* pwszVal;
        char*    pszVal;
    };
    uint64_t extra;
};
static_assert(sizeof(MicaPropVariant) == 24, "PROPVARIANT must be 24 bytes");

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

static int32_t HexVal(wchar_t c) noexcept {
    if (c >= L'0' && c <= L'9') return static_cast<int32_t>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int32_t>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int32_t>(c - L'A' + 10);
    return -1;
}

static bool ParseHexU32(const wchar_t* s, int digits, uint32_t& out) noexcept {
    uint32_t v = 0u;
    for (int i = 0; i < digits; ++i) {
        int32_t d = HexVal(s[i]);
        if (d < 0) return false;
        v = (v << 4) | static_cast<uint32_t>(d);
    }
    out = v;
    return true;
}

struct MicaPropStoreObj;

struct MicaIPropertyStoreVtbl {
    int32_t  (*QueryInterface)(MicaPropStoreObj*, const void*, void**) noexcept;           // 0
    uint32_t (*AddRef)(MicaPropStoreObj*) noexcept;                                        // 1
    uint32_t (*Release)(MicaPropStoreObj*) noexcept;                                       // 2
    int32_t  (*GetCount)(MicaPropStoreObj*, uint32_t*) noexcept;                           // 3
    int32_t  (*GetAt)(MicaPropStoreObj*, uint32_t, MicaPropertyKey*) noexcept;             // 4
    int32_t  (*GetValue)(MicaPropStoreObj*, const MicaPropertyKey*, MicaPropVariant*) noexcept; // 5
    int32_t  (*SetValue)(MicaPropStoreObj*, const MicaPropertyKey*, const MicaPropVariant*) noexcept; // 6
    int32_t  (*Commit)(MicaPropStoreObj*) noexcept;                                        // 7
};

struct MicaPropStoreObj {
    const MicaIPropertyStoreVtbl* lpVtbl;
    uint32_t refCount;
    uint64_t kHandle;
};

static uint32_t PsAddRef(MicaPropStoreObj* self) noexcept {
    return self ? ++self->refCount : 0u;
}

static int32_t PsQueryInterface(MicaPropStoreObj* self, const void* riid, void** ppv) noexcept {
    if (!self || !riid || !ppv) return E_INVALIDARG_HR;
    *ppv = self;
    PsAddRef(self);
    return S_OK_HR;
}

static uint32_t PsRelease(MicaPropStoreObj* self) noexcept {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        micant::abi::MicaPropWerCryptAccOpReq req{};
        req.op     = micant::abi::MICA_M87_OP_PROP_CLOSE_STORE;
        req.handle = self->kHandle;
        (void)NtPropWerCryptAccOpMica(&req, sizeof(req));
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

static int32_t PsGetCount(MicaPropStoreObj* self, uint32_t* cProps) noexcept {
    if (!self || !cProps) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_PROP_GET_COUNT;
    req.handle = self->kHandle;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    *cProps = req.param1;
    return S_OK_HR;
}

static int32_t PsGetAt(MicaPropStoreObj* self, uint32_t iProp, MicaPropertyKey* pkey) noexcept {
    if (!self || !pkey) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_PROP_GET_AT;
    req.handle = self->kHandle;
    req.param1 = iProp;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_INVALIDARG_HR;
    memcpy(&pkey->fmtid, req.guid, 16u);
    pkey->pid = req.param2;
    return S_OK_HR;
}

static int32_t PsGetValue(MicaPropStoreObj* self, const MicaPropertyKey* key, MicaPropVariant* pv) noexcept {
    if (!self || !key || !pv) return E_INVALIDARG_HR;
    memset(pv, 0, sizeof(*pv));
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_PROP_GET_VALUE;
    req.handle = self->kHandle;
    memcpy(req.guid, &key->fmtid, 16u);
    req.param1 = key->pid;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    pv->vt = static_cast<uint16_t>(req.param2);
    if (pv->vt == 31u /*VT_LPWSTR*/) {
        size_t len = AsciiLen(req.textA);
        auto* wstr = static_cast<wchar_t*>(HeapAlloc(GetProcessHeap(), 8u, (len + 1u) * sizeof(wchar_t)));
        if (!wstr) { pv->vt = 0u; return E_OUTOFMEMORY_HR; }
        for (size_t i = 0u; i < len; ++i) wstr[i] = static_cast<wchar_t>(static_cast<uint8_t>(req.textA[i]));
        wstr[len] = L'\0';
        pv->pwszVal = wstr;
    } else if (pv->vt == 3u /*VT_I4*/ || pv->vt == 19u /*VT_UI4*/ || pv->vt == 11u /*VT_BOOL*/) {
        pv->ulVal = req.param3;
    }
    return S_OK_HR;
}

static int32_t PsSetValue(MicaPropStoreObj* self, const MicaPropertyKey* key, const MicaPropVariant* propvar) noexcept {
    if (!self || !key || !propvar) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_PROP_SET_VALUE;
    req.handle = self->kHandle;
    memcpy(req.guid, &key->fmtid, 16u);
    req.param1 = key->pid;
    req.param2 = propvar->vt;
    if (propvar->vt == 31u /*VT_LPWSTR*/ && propvar->pwszVal) {
        WideToAscii(propvar->pwszVal, req.textA, sizeof(req.textA));
    } else if (propvar->vt == 30u /*VT_LPSTR*/ && propvar->pszVal) {
        req.param2 = 31u;
        size_t i = 0u;
        while (propvar->pszVal[i] && i + 1u < sizeof(req.textA)) { req.textA[i] = propvar->pszVal[i]; ++i; }
        req.textA[i] = '\0';
    } else {
        req.param3 = propvar->ulVal;
    }
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    return S_OK_HR;
}

static int32_t PsCommit(MicaPropStoreObj* self) noexcept {
    if (!self) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_PROP_COMMIT;
    req.handle = self->kHandle;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    return S_OK_HR;
}

static const MicaIPropertyStoreVtbl g_propStoreVtbl = {
    &PsQueryInterface,
    &PsAddRef,
    &PsRelease,
    &PsGetCount,
    &PsGetAt,
    &PsGetValue,
    &PsSetValue,
    &PsCommit,
};

} // namespace

__declspec(dllexport) int32_t PSCreateMemoryPropertyStore(const void* riid, void** ppv) noexcept {
    if (!riid || !ppv) return E_INVALIDARG_HR;
    *ppv = nullptr;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op = micant::abi::MICA_M87_OP_PROP_CREATE_STORE;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return E_FAIL_HR;
    }
    auto* obj = static_cast<MicaPropStoreObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MicaPropStoreObj)));
    if (!obj) {
        micant::abi::MicaPropWerCryptAccOpReq cl{};
        cl.op     = micant::abi::MICA_M87_OP_PROP_CLOSE_STORE;
        cl.handle = req.handle;
        (void)NtPropWerCryptAccOpMica(&cl, sizeof(cl));
        return E_OUTOFMEMORY_HR;
    }
    obj->lpVtbl   = &g_propStoreVtbl;
    obj->refCount = 1u;
    obj->kHandle  = req.handle;
    *ppv = obj;
    SetLastError(0u);
    return S_OK_HR;
}

__declspec(dllexport) int32_t PSStringFromPropertyKey(
    const MicaPropertyKey* pkey,
    wchar_t* psz,
    uint32_t cch
) noexcept {
    if (!pkey || !psz || cch == 0u) return E_INVALIDARG_HR;
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    wchar_t tmp[64]{};
    uint32_t p = 0u;
    auto putHex = [&](uint32_t val, int digits) noexcept {
        for (int i = digits - 1; i >= 0; --i) tmp[p++] = kHex[(val >> (i * 4)) & 0xFu];
    };
    tmp[p++] = L'{';
    putHex(pkey->fmtid.Data1, 8); tmp[p++] = L'-';
    putHex(pkey->fmtid.Data2, 4); tmp[p++] = L'-';
    putHex(pkey->fmtid.Data3, 4); tmp[p++] = L'-';
    putHex(pkey->fmtid.Data4[0], 2); putHex(pkey->fmtid.Data4[1], 2); tmp[p++] = L'-';
    for (int i = 2; i < 8; ++i) putHex(pkey->fmtid.Data4[i], 2);
    tmp[p++] = L'}';
    tmp[p++] = L' ';

    char dBuf[16]{};
    int dn = 0;
    uint32_t v = pkey->pid;
    if (v == 0u) dBuf[dn++] = '0';
    else { while (v > 0u && dn < 15) { dBuf[dn++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } }
    while (dn > 0) tmp[p++] = static_cast<wchar_t>(dBuf[--dn]);
    tmp[p] = L'\0';

    if (p + 1u > cch) return TYPE_E_BUFFERTOOSMALL_HR;
    for (uint32_t i = 0u; i <= p; ++i) psz[i] = tmp[i];
    return S_OK_HR;
}

__declspec(dllexport) int32_t PSPropertyKeyFromString(
    const wchar_t* pszString,
    MicaPropertyKey* pkey
) noexcept {
    if (!pszString || !pkey) return E_INVALIDARG_HR;
    memset(pkey, 0, sizeof(*pkey));
    if (pszString[0] != L'{' || pszString[9] != L'-' || pszString[14] != L'-' ||
        pszString[19] != L'-' || pszString[24] != L'-' || pszString[37] != L'}') {
        return E_INVALIDARG_HR;
    }
    uint32_t d1 = 0u, d2 = 0u, d3 = 0u, tmp = 0u;
    if (!ParseHexU32(pszString + 1, 8, d1) || !ParseHexU32(pszString + 10, 4, d2) || !ParseHexU32(pszString + 15, 4, d3)) {
        return E_INVALIDARG_HR;
    }
    pkey->fmtid.Data1 = d1;
    pkey->fmtid.Data2 = static_cast<uint16_t>(d2);
    pkey->fmtid.Data3 = static_cast<uint16_t>(d3);
    if (!ParseHexU32(pszString + 20, 2, tmp)) return E_INVALIDARG_HR; pkey->fmtid.Data4[0] = static_cast<uint8_t>(tmp);
    if (!ParseHexU32(pszString + 22, 2, tmp)) return E_INVALIDARG_HR; pkey->fmtid.Data4[1] = static_cast<uint8_t>(tmp);
    for (int i = 0; i < 6; ++i) {
        if (!ParseHexU32(pszString + 25 + i * 2, 2, tmp)) return E_INVALIDARG_HR;
        pkey->fmtid.Data4[2 + i] = static_cast<uint8_t>(tmp);
    }
    const wchar_t* q = pszString + 38;
    while (*q == L' ' || *q == L'\t') ++q;
    if (*q < L'0' || *q > L'9') return E_INVALIDARG_HR;
    uint32_t pid = 0u;
    while (*q >= L'0' && *q <= L'9') {
        pid = pid * 10u + static_cast<uint32_t>(*q - L'0');
        ++q;
    }
    pkey->pid = pid;
    return S_OK_HR;
}

__declspec(dllexport) uint32_t PropVariantToUInt32WithDefault(
    const MicaPropVariant* propvar,
    uint32_t ulDefault
) noexcept {
    if (!propvar) return ulDefault;
    if (propvar->vt == 19u /*VT_UI4*/ || propvar->vt == 3u /*VT_I4*/) return propvar->ulVal;
    return ulDefault;
}

__declspec(dllexport) const wchar_t* PropVariantToStringWithDefault(
    const MicaPropVariant* propvar,
    const wchar_t* pszDefault
) noexcept {
    if (!propvar) return pszDefault;
    if (propvar->vt == 31u /*VT_LPWSTR*/ && propvar->pwszVal) return propvar->pwszVal;
    return pszDefault;
}

__declspec(dllexport) int32_t PropVariantClear(MicaPropVariant* pvar) noexcept {
    if (!pvar) return E_INVALIDARG_HR;
    if (pvar->vt == 31u /*VT_LPWSTR*/ && pvar->pwszVal) {
        HeapFree(GetProcessHeap(), 0u, pvar->pwszVal);
    }
    memset(pvar, 0, sizeof(*pvar));
    return S_OK_HR;
}

} // extern "C"
