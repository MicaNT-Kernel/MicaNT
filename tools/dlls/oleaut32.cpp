/**
 * @file oleaut32.cpp
 * @brief Sovereign Windows OLE Automation DLL (oleaut32.dll) for MicaNT System32 (Milestone 73).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through kernel32.dll IAT!
 *
 * Implements binary-exact Win64 OLE Automation ABI:
 *   - BSTR engine ([uint32_t byteLen][UTF-16LE chars][0x0000]):
 *       SysAllocString, SysAllocStringLen, SysAllocStringByteLen, SysReAllocString,
 *       SysReAllocStringLen, SysFreeString, SysStringLen, SysStringByteLen
 *   - 24-byte VARIANT engine:
 *       VariantInit, VariantClear, VariantCopy, VariantCopyInd, VariantChangeType,
 *       VariantChangeTypeEx, VarI4FromStr, VarR8FromStr, VarBstrFromI4, VarBstrFromR8,
 *       VarBstrFromBool, VarBoolFromStr, VarI4FromR8, VarR8FromI4
 *   - Binary-exact 32-byte SAFEARRAY engine (1D & multi-dimensional, FADF_HAVEVARTYPE):
 *       SafeArrayCreate, SafeArrayCreateVector, SafeArrayDestroy, SafeArrayCopy,
 *       SafeArrayGetDim, SafeArrayGetElemsize, SafeArrayGetVartype, SafeArrayGetLBound,
 *       SafeArrayGetUBound, SafeArrayLock, SafeArrayUnlock, SafeArrayAccessData,
 *       SafeArrayUnaccessData, SafeArrayGetElement, SafeArrayPutElement, SafeArrayRedim,
 *       VectorFromBstr, BstrFromVector
 *   - OLE Automation Date engine (1899-12-30 epoch):
 *       SystemTimeToVariantTime, VariantTimeToSystemTime
 */

#include <cstdint>
#include <cstddef>

extern "C" {

__declspec(dllimport) void*   GetProcessHeap() noexcept;
__declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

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
// Binary-Exact Win64 OLE Automation Types
// ============================================================================

using BstrPtr = wchar_t*;

static constexpr int32_t OA_S_OK               = 0;
static constexpr int32_t OA_E_OUTOFMEMORY      = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t OA_E_INVALIDARG       = static_cast<int32_t>(0x80070057u);
static constexpr int32_t OA_DISP_E_BADVARTYPE  = static_cast<int32_t>(0x80020008u);
static constexpr int32_t OA_DISP_E_BADINDEX    = static_cast<int32_t>(0x8002000Bu);
static constexpr int32_t OA_DISP_E_TYPEMISMATCH= static_cast<int32_t>(0x80020005u);
static constexpr int32_t OA_DISP_E_OVERFLOW    = static_cast<int32_t>(0x8002000Au);
static constexpr int32_t OA_DISP_E_ARRAYISLOCKED = static_cast<int32_t>(0x8002000Du);

static constexpr uint16_t OA_VT_EMPTY    = 0u;
static constexpr uint16_t OA_VT_NULL     = 1u;
static constexpr uint16_t OA_VT_I2       = 2u;
static constexpr uint16_t OA_VT_I4       = 3u;
static constexpr uint16_t OA_VT_R4       = 4u;
static constexpr uint16_t OA_VT_R8       = 5u;
static constexpr uint16_t OA_VT_DATE     = 7u;
static constexpr uint16_t OA_VT_BSTR     = 8u;
static constexpr uint16_t OA_VT_DISPATCH = 9u;
static constexpr uint16_t OA_VT_ERROR    = 10u;
static constexpr uint16_t OA_VT_BOOL     = 11u;
static constexpr uint16_t OA_VT_VARIANT  = 12u;
static constexpr uint16_t OA_VT_UNKNOWN  = 13u;
static constexpr uint16_t OA_VT_I1       = 16u;
static constexpr uint16_t OA_VT_UI1      = 17u;
static constexpr uint16_t OA_VT_UI2      = 18u;
static constexpr uint16_t OA_VT_UI4      = 19u;
static constexpr uint16_t OA_VT_I8       = 20u;
static constexpr uint16_t OA_VT_UI8      = 21u;
static constexpr uint16_t OA_VT_INT      = 22u;
static constexpr uint16_t OA_VT_UINT     = 23u;
static constexpr uint16_t OA_VT_ARRAY    = 0x2000u;
static constexpr uint16_t OA_VT_BYREF    = 0x4000u;

static constexpr uint16_t OA_FADF_BSTR        = 0x0100u;
static constexpr uint16_t OA_FADF_VARIANT     = 0x0800u;
static constexpr uint16_t OA_FADF_HAVEVARTYPE = 0x0080u;

struct Win64SafeArrayBound {
    uint32_t cElements;
    int32_t  lLbound;
};
static_assert(sizeof(Win64SafeArrayBound) == 8);

struct Win64SafeArray {
    uint16_t            cDims;
    uint16_t            fFeatures;
    uint32_t            cbElements;
    uint32_t            cLocks;
    uint32_t            pad0;
    void*               pvData;
    Win64SafeArrayBound rgsabound[1];
};
static_assert(sizeof(Win64SafeArray) == 32);

struct Win64Variant {
    uint16_t vt;
    uint16_t wReserved1;
    uint16_t wReserved2;
    uint16_t wReserved3;
    union {
        int64_t         llVal;
        uint64_t        ullVal;
        int32_t         lVal;
        uint32_t        ulVal;
        int16_t         iVal;
        uint16_t        uiVal;
        int8_t          cVal;
        uint8_t         bVal;
        float           fltVal;
        double          dblVal;
        int16_t         boolVal;
        BstrPtr         bstrVal;
        Win64SafeArray* parray;
        void*           punkVal;
        void*           byref;
        uint64_t        raw[2];
    };
};
static_assert(sizeof(Win64Variant) == 24);

struct Win64SystemTime {
    uint16_t wYear;
    uint16_t wMonth;
    uint16_t wDayOfWeek;
    uint16_t wDay;
    uint16_t wHour;
    uint16_t wMinute;
    uint16_t wSecond;
    uint16_t wMilliseconds;
};

struct ComIUnknownVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
};
struct ComIUnknownObj { ComIUnknownVtbl* lpVtbl; };

// Forward declarations for mutual recursion (VARIANT <-> SAFEARRAY <-> BSTR)
__declspec(dllexport) BstrPtr  SysAllocStringLen(const wchar_t* strIn, uint32_t ui) noexcept;
__declspec(dllexport) void     SysFreeString(BstrPtr bstrString) noexcept;
__declspec(dllexport) uint32_t SysStringByteLen(BstrPtr bstr) noexcept;
__declspec(dllexport) int32_t  VariantClear(Win64Variant* pvarg) noexcept;
__declspec(dllexport) int32_t  VariantCopy(Win64Variant* pvargDest, const Win64Variant* pvargSrc) noexcept;
__declspec(dllexport) int32_t  SafeArrayDestroy(Win64SafeArray* psa) noexcept;
__declspec(dllexport) int32_t  SafeArrayCopy(Win64SafeArray* psa, Win64SafeArray** ppsaOut) noexcept;

namespace {

static size_t oaWcsLen(const wchar_t* s) noexcept {
    size_t n = 0u;
    if (s) while (s[n]) ++n;
    return n;
}

static uint32_t oaElemSizeForVt(uint16_t vt) noexcept {
    switch (vt) {
        case OA_VT_I1: case OA_VT_UI1: return 1u;
        case OA_VT_I2: case OA_VT_UI2: case OA_VT_BOOL: return 2u;
        case OA_VT_I4: case OA_VT_UI4: case OA_VT_INT: case OA_VT_UINT: case OA_VT_R4: case OA_VT_ERROR: return 4u;
        case OA_VT_I8: case OA_VT_UI8: case OA_VT_R8: case OA_VT_DATE:
        case OA_VT_BSTR: case OA_VT_UNKNOWN: case OA_VT_DISPATCH: return 8u;
        case OA_VT_VARIANT: return sizeof(Win64Variant);
        default: return 0u;
    }
}

static size_t oaSafeArrayTotalElements(const Win64SafeArray* psa) noexcept {
    if (!psa || psa->cDims == 0u) return 0u;
    size_t total = 1u;
    for (uint16_t d = 0u; d < psa->cDims; ++d) {
        total *= static_cast<size_t>(psa->rgsabound[d].cElements);
    }
    return total;
}

static bool oaParseInt64(const wchar_t* s, int64_t& out) noexcept {
    if (!s) return false;
    while (*s == L' ' || *s == L'\t') ++s;
    bool neg = false;
    if (*s == L'-') { neg = true; ++s; }
    else if (*s == L'+') { ++s; }
    if (*s < L'0' || *s > L'9') return false;
    uint64_t acc = 0ULL;
    while (*s >= L'0' && *s <= L'9') {
        acc = acc * 10ULL + static_cast<uint64_t>(*s - L'0');
        ++s;
    }
    while (*s == L' ' || *s == L'\t') ++s;
    if (*s != 0) return false;
    out = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
    return true;
}

static bool oaParseDouble(const wchar_t* s, double& out) noexcept {
    if (!s) return false;
    while (*s == L' ' || *s == L'\t') ++s;
    bool neg = false;
    if (*s == L'-') { neg = true; ++s; }
    else if (*s == L'+') { ++s; }
    bool any = false;
    double val = 0.0;
    while (*s >= L'0' && *s <= L'9') {
        val = val * 10.0 + static_cast<double>(*s - L'0');
        any = true;
        ++s;
    }
    if (*s == L'.') {
        ++s;
        double scale = 0.1;
        while (*s >= L'0' && *s <= L'9') {
            val += static_cast<double>(*s - L'0') * scale;
            scale *= 0.1;
            any = true;
            ++s;
        }
    }
    while (*s == L' ' || *s == L'\t') ++s;
    if (!any || *s != 0) return false;
    out = neg ? -val : val;
    return true;
}

static BstrPtr oaFormatInt64Bstr(int64_t v) noexcept {
    wchar_t buf[32]{};
    size_t pos = 0u;
    uint64_t mag = 0ULL;
    if (v < 0) {
        buf[pos++] = L'-';
        mag = static_cast<uint64_t>(-(v + 1)) + 1ULL;
    } else {
        mag = static_cast<uint64_t>(v);
    }
    wchar_t rev[24]{};
    size_t n = 0u;
    do { rev[n++] = static_cast<wchar_t>(L'0' + (mag % 10ULL)); mag /= 10ULL; } while (mag > 0ULL && n < 24u);
    while (n > 0u) buf[pos++] = rev[--n];
    buf[pos] = 0;
    return SysAllocStringLen(buf, static_cast<uint32_t>(pos));
}

static BstrPtr oaFormatDoubleBstr(double v) noexcept {
    wchar_t buf[64]{};
    size_t pos = 0u;
    if (v < 0.0) { buf[pos++] = L'-'; v = -v; }
    uint64_t intPart = static_cast<uint64_t>(v);
    double frac = v - static_cast<double>(intPart);
    uint64_t scaled = static_cast<uint64_t>(frac * 1000000.0 + 0.5);
    if (scaled >= 1000000ULL) { ++intPart; scaled -= 1000000ULL; }
    wchar_t rev[24]{};
    size_t n = 0u;
    do { rev[n++] = static_cast<wchar_t>(L'0' + (intPart % 10ULL)); intPart /= 10ULL; } while (intPart > 0ULL && n < 24u);
    while (n > 0u) buf[pos++] = rev[--n];
    if (scaled > 0ULL) {
        buf[pos++] = L'.';
        wchar_t fbuf[6]{};
        for (int i = 5; i >= 0; --i) { fbuf[i] = static_cast<wchar_t>(L'0' + (scaled % 10ULL)); scaled /= 10ULL; }
        size_t flen = 6u;
        while (flen > 1u && fbuf[flen - 1u] == L'0') --flen;
        for (size_t i = 0u; i < flen; ++i) buf[pos++] = fbuf[i];
    }
    buf[pos] = 0;
    return SysAllocStringLen(buf, static_cast<uint32_t>(pos));
}

static bool oaWStrEqI(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) {
        wchar_t ca = (*a >= L'A' && *a <= L'Z') ? static_cast<wchar_t>(*a + 32) : *a;
        wchar_t cb = (*b >= L'A' && *b <= L'Z') ? static_cast<wchar_t>(*b + 32) : *b;
        if (ca != cb) return false;
        ++a; ++b;
    }
    return *a == 0 && *b == 0;
}

static int64_t oaDaysFromCivil(int32_t y, uint32_t m, uint32_t d) noexcept {
    y -= (m <= 2u) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    uint32_t yoe = static_cast<uint32_t>(y - era * 400);
    uint32_t doy = (153u * (m + (m > 2u ? static_cast<uint32_t>(-3) : 9u)) + 2u) / 5u + d - 1u;
    uint32_t doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468; // days since 1970-01-01
}

static void oaCivilFromDays(int64_t z, uint16_t& y, uint16_t& m, uint16_t& d, uint16_t& dow) noexcept {
    int64_t wd = (z + 4) % 7;
    if (wd < 0) wd += 7;
    dow = static_cast<uint16_t>(wd);
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint32_t doe = static_cast<uint32_t>(z - era * 146097);
    uint32_t yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t yr   = static_cast<int64_t>(yoe) + era * 400;
    uint32_t doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    uint32_t mp  = (5u * doy + 2u) / 153u;
    uint32_t day = doy - (153u * mp + 2u) / 5u + 1u;
    uint32_t mon = mp + (mp < 10u ? 3u : static_cast<uint32_t>(-9));
    yr += (mon <= 2u) ? 1 : 0;
    y = static_cast<uint16_t>(yr);
    m = static_cast<uint16_t>(mon);
    d = static_cast<uint16_t>(day);
}

} // namespace

// ============================================================================
// 1. Binary-Exact Win64 BSTR Engine
// ============================================================================

__declspec(dllexport) BstrPtr SysAllocStringByteLen(const char* psz, uint32_t len) noexcept {
    size_t allocSz = 4u + static_cast<size_t>(len) + 2u;
    auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u /*HEAP_ZERO_MEMORY*/, allocSz));
    if (!raw) return nullptr;
    *reinterpret_cast<uint32_t*>(raw) = len;
    if (psz && len > 0u) memcpy(raw + 4u, psz, len);
    raw[4u + len]      = 0u;
    raw[4u + len + 1u] = 0u;
    return reinterpret_cast<BstrPtr>(raw + 4u);
}

__declspec(dllexport) BstrPtr SysAllocStringLen(const wchar_t* strIn, uint32_t ui) noexcept {
    uint32_t byteLen = ui * static_cast<uint32_t>(sizeof(wchar_t));
    size_t allocSz = 4u + static_cast<size_t>(byteLen) + 2u;
    auto* raw = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, allocSz));
    if (!raw) return nullptr;
    *reinterpret_cast<uint32_t*>(raw) = byteLen;
    auto* out = reinterpret_cast<wchar_t*>(raw + 4u);
    if (strIn && ui > 0u) {
        for (uint32_t i = 0u; i < ui; ++i) out[i] = strIn[i];
    }
    out[ui] = 0;
    return out;
}

__declspec(dllexport) BstrPtr SysAllocString(const wchar_t* psz) noexcept {
    if (!psz) return nullptr;
    return SysAllocStringLen(psz, static_cast<uint32_t>(oaWcsLen(psz)));
}

__declspec(dllexport) int32_t SysReAllocStringLen(BstrPtr* pbstr, const wchar_t* psz, uint32_t len) noexcept {
    if (!pbstr) return 0;
    BstrPtr nw = SysAllocStringLen(psz, len);
    if (!nw) return 0;
    if (*pbstr) SysFreeString(*pbstr);
    *pbstr = nw;
    return 1;
}

__declspec(dllexport) int32_t SysReAllocString(BstrPtr* pbstr, const wchar_t* psz) noexcept {
    if (!pbstr) return 0;
    if (!psz) {
        if (*pbstr) { SysFreeString(*pbstr); *pbstr = nullptr; }
        return 1;
    }
    return SysReAllocStringLen(pbstr, psz, static_cast<uint32_t>(oaWcsLen(psz)));
}

__declspec(dllexport) void SysFreeString(BstrPtr bstrString) noexcept {
    if (!bstrString) return;
    auto* raw = reinterpret_cast<uint8_t*>(bstrString) - 4u;
    HeapFree(GetProcessHeap(), 0u, raw);
}

__declspec(dllexport) uint32_t SysStringByteLen(BstrPtr bstr) noexcept {
    if (!bstr) return 0u;
    return reinterpret_cast<const uint32_t*>(bstr)[-1];
}

__declspec(dllexport) uint32_t SysStringLen(BstrPtr bstr) noexcept {
    return SysStringByteLen(bstr) / static_cast<uint32_t>(sizeof(wchar_t));
}

// ============================================================================
// 2. Binary-Exact Win64 VARIANT Engine
// ============================================================================

__declspec(dllexport) void VariantInit(Win64Variant* pvarg) noexcept {
    if (!pvarg) return;
    memset(pvarg, 0, sizeof(*pvarg));
    pvarg->vt = OA_VT_EMPTY;
}

__declspec(dllexport) int32_t VariantClear(Win64Variant* pvarg) noexcept {
    if (!pvarg) return OA_E_INVALIDARG;
    if ((pvarg->vt & OA_VT_BYREF) == 0u) {
        if ((pvarg->vt & OA_VT_ARRAY) != 0u) {
            if (pvarg->parray) {
                int32_t hr = SafeArrayDestroy(pvarg->parray);
                if (hr != OA_S_OK) return hr;
            }
        } else if (pvarg->vt == OA_VT_BSTR) {
            if (pvarg->bstrVal) SysFreeString(pvarg->bstrVal);
        } else if (pvarg->vt == OA_VT_UNKNOWN || pvarg->vt == OA_VT_DISPATCH) {
            if (pvarg->punkVal) {
                auto* unk = static_cast<ComIUnknownObj*>(pvarg->punkVal);
                if (unk->lpVtbl && unk->lpVtbl->Release) unk->lpVtbl->Release(unk);
            }
        }
    }
    memset(pvarg, 0, sizeof(*pvarg));
    pvarg->vt = OA_VT_EMPTY;
    return OA_S_OK;
}

__declspec(dllexport) int32_t VariantCopy(Win64Variant* pvargDest, const Win64Variant* pvargSrc) noexcept {
    if (!pvargDest || !pvargSrc) return OA_E_INVALIDARG;
    if (pvargDest == pvargSrc) return OA_S_OK;
    int32_t hr = VariantClear(pvargDest);
    if (hr != OA_S_OK) return hr;
    *pvargDest = *pvargSrc;
    if ((pvargSrc->vt & OA_VT_BYREF) == 0u) {
        if ((pvargSrc->vt & OA_VT_ARRAY) != 0u && pvargSrc->parray) {
            Win64SafeArray* copySa = nullptr;
            hr = SafeArrayCopy(pvargSrc->parray, &copySa);
            if (hr != OA_S_OK) { pvargDest->vt = OA_VT_EMPTY; return hr; }
            pvargDest->parray = copySa;
        } else if (pvargSrc->vt == OA_VT_BSTR && pvargSrc->bstrVal) {
            uint32_t bLen = SysStringByteLen(pvargSrc->bstrVal);
            pvargDest->bstrVal = SysAllocStringByteLen(reinterpret_cast<const char*>(pvargSrc->bstrVal), bLen);
            if (!pvargDest->bstrVal) { pvargDest->vt = OA_VT_EMPTY; return OA_E_OUTOFMEMORY; }
        } else if ((pvargSrc->vt == OA_VT_UNKNOWN || pvargSrc->vt == OA_VT_DISPATCH) && pvargSrc->punkVal) {
            auto* unk = static_cast<ComIUnknownObj*>(pvargSrc->punkVal);
            if (unk->lpVtbl && unk->lpVtbl->AddRef) unk->lpVtbl->AddRef(unk);
        }
    }
    return OA_S_OK;
}

__declspec(dllexport) int32_t VariantCopyInd(Win64Variant* pvarDest, const Win64Variant* pvargSrc) noexcept {
    if (!pvarDest || !pvargSrc) return OA_E_INVALIDARG;
    if ((pvargSrc->vt & OA_VT_BYREF) == 0u) return VariantCopy(pvarDest, pvargSrc);
    Win64Variant tmp{};
    VariantInit(&tmp);
    uint16_t base = static_cast<uint16_t>(pvargSrc->vt & ~OA_VT_BYREF);
    tmp.vt = base;
    if (pvargSrc->byref) {
        if (base == OA_VT_I4 || base == OA_VT_UI4 || base == OA_VT_INT || base == OA_VT_UINT) tmp.lVal = *static_cast<const int32_t*>(pvargSrc->byref);
        else if (base == OA_VT_I8 || base == OA_VT_UI8) tmp.llVal = *static_cast<const int64_t*>(pvargSrc->byref);
        else if (base == OA_VT_R8 || base == OA_VT_DATE) tmp.dblVal = *static_cast<const double*>(pvargSrc->byref);
        else if (base == OA_VT_BSTR) tmp.bstrVal = *static_cast<BstrPtr const*>(pvargSrc->byref);
        else if (base == OA_VT_VARIANT) return VariantCopy(pvarDest, static_cast<const Win64Variant*>(pvargSrc->byref));
    }
    return VariantCopy(pvarDest, &tmp);
}

__declspec(dllexport) int32_t VarI4FromStr(const wchar_t* strIn, uint32_t /*lcid*/, uint32_t /*dwFlags*/, int32_t* plOut) noexcept {
    if (!plOut) return OA_E_INVALIDARG;
    int64_t v = 0;
    if (!oaParseInt64(strIn, v)) return OA_DISP_E_TYPEMISMATCH;
    if (v < -2147483648LL || v > 2147483647LL) return OA_DISP_E_OVERFLOW;
    *plOut = static_cast<int32_t>(v);
    return OA_S_OK;
}

__declspec(dllexport) int32_t VarR8FromStr(const wchar_t* strIn, uint32_t /*lcid*/, uint32_t /*dwFlags*/, double* pdblOut) noexcept {
    if (!pdblOut) return OA_E_INVALIDARG;
    return oaParseDouble(strIn, *pdblOut) ? OA_S_OK : OA_DISP_E_TYPEMISMATCH;
}

__declspec(dllexport) int32_t VarBstrFromI4(int32_t lIn, uint32_t /*lcid*/, uint32_t /*dwFlags*/, BstrPtr* pbstrOut) noexcept {
    if (!pbstrOut) return OA_E_INVALIDARG;
    *pbstrOut = oaFormatInt64Bstr(lIn);
    return *pbstrOut ? OA_S_OK : OA_E_OUTOFMEMORY;
}

__declspec(dllexport) int32_t VarBstrFromR8(double dblIn, uint32_t /*lcid*/, uint32_t /*dwFlags*/, BstrPtr* pbstrOut) noexcept {
    if (!pbstrOut) return OA_E_INVALIDARG;
    *pbstrOut = oaFormatDoubleBstr(dblIn);
    return *pbstrOut ? OA_S_OK : OA_E_OUTOFMEMORY;
}

__declspec(dllexport) int32_t VarBstrFromBool(int16_t boolIn, uint32_t /*lcid*/, uint32_t /*dwFlags*/, BstrPtr* pbstrOut) noexcept {
    if (!pbstrOut) return OA_E_INVALIDARG;
    *pbstrOut = SysAllocString(boolIn ? L"True" : L"False");
    return *pbstrOut ? OA_S_OK : OA_E_OUTOFMEMORY;
}

__declspec(dllexport) int32_t VarBoolFromStr(const wchar_t* strIn, uint32_t /*lcid*/, uint32_t /*dwFlags*/, int16_t* pboolOut) noexcept {
    if (!strIn || !pboolOut) return OA_E_INVALIDARG;
    if (oaWStrEqI(strIn, L"true") || oaWStrEqI(strIn, L"1") || oaWStrEqI(strIn, L"-1")) { *pboolOut = -1; return OA_S_OK; }
    if (oaWStrEqI(strIn, L"false") || oaWStrEqI(strIn, L"0")) { *pboolOut = 0; return OA_S_OK; }
    return OA_DISP_E_TYPEMISMATCH;
}

__declspec(dllexport) int32_t VarI4FromR8(double dblIn, int32_t* plOut) noexcept {
    if (!plOut) return OA_E_INVALIDARG;
    *plOut = static_cast<int32_t>(dblIn >= 0.0 ? (dblIn + 0.5) : (dblIn - 0.5));
    return OA_S_OK;
}

__declspec(dllexport) int32_t VarR8FromI4(int32_t lIn, double* pdblOut) noexcept {
    if (!pdblOut) return OA_E_INVALIDARG;
    *pdblOut = static_cast<double>(lIn);
    return OA_S_OK;
}

__declspec(dllexport) int32_t VariantChangeTypeEx(
    Win64Variant* pvargDest,
    const Win64Variant* pvargSrc,
    uint32_t /*lcid*/,
    uint16_t /*wFlags*/,
    uint16_t vt
) noexcept {
    if (!pvargDest || !pvargSrc) return OA_E_INVALIDARG;
    if (pvargSrc->vt == vt) return VariantCopy(pvargDest, pvargSrc);

    // Copy src to a safe temporary in case pvargDest == pvargSrc
    Win64Variant src{};
    VariantInit(&src);
    int32_t hr = VariantCopyInd(&src, pvargSrc);
    if (hr != OA_S_OK) return hr;

    Win64Variant out{};
    VariantInit(&out);
    out.vt = vt;

    // Extract canonical double / int64 / bool representation from src
    double numD = 0.0;
    int64_t numI = 0;
    bool hasNum = false;
    switch (src.vt) {
        case OA_VT_EMPTY: numI = 0; numD = 0.0; hasNum = true; break;
        case OA_VT_I1:    numI = src.cVal;  numD = static_cast<double>(numI); hasNum = true; break;
        case OA_VT_UI1:   numI = src.bVal;  numD = static_cast<double>(numI); hasNum = true; break;
        case OA_VT_I2:    numI = src.iVal;  numD = static_cast<double>(numI); hasNum = true; break;
        case OA_VT_UI2:   numI = src.uiVal; numD = static_cast<double>(numI); hasNum = true; break;
        case OA_VT_I4:
        case OA_VT_INT:   numI = src.lVal;  numD = static_cast<double>(numI); hasNum = true; break;
        case OA_VT_UI4:
        case OA_VT_UINT:  numI = static_cast<int64_t>(src.ulVal); numD = static_cast<double>(src.ulVal); hasNum = true; break;
        case OA_VT_I8:    numI = src.llVal; numD = static_cast<double>(src.llVal); hasNum = true; break;
        case OA_VT_UI8:   numI = static_cast<int64_t>(src.ullVal); numD = static_cast<double>(src.ullVal); hasNum = true; break;
        case OA_VT_R4:    numD = static_cast<double>(src.fltVal); numI = static_cast<int64_t>(numD); hasNum = true; break;
        case OA_VT_R8:
        case OA_VT_DATE:  numD = src.dblVal; numI = static_cast<int64_t>(numD); hasNum = true; break;
        case OA_VT_BOOL:  numI = src.boolVal ? -1 : 0; numD = static_cast<double>(numI); hasNum = true; break;
        case OA_VT_BSTR: {
            if (vt == OA_VT_BOOL) {
                int16_t b = 0;
                hr = VarBoolFromStr(src.bstrVal ? src.bstrVal : L"", 0u, 0u, &b);
                VariantClear(&src);
                if (hr != OA_S_OK) return hr;
                out.boolVal = b;
                VariantClear(pvargDest);
                *pvargDest = out;
                return OA_S_OK;
            }
            if (oaParseInt64(src.bstrVal, numI)) { numD = static_cast<double>(numI); hasNum = true; }
            else if (oaParseDouble(src.bstrVal, numD)) { numI = static_cast<int64_t>(numD); hasNum = true; }
            break;
        }
        default: break;
    }

    if (vt == OA_VT_EMPTY || vt == OA_VT_NULL) {
        VariantClear(&src);
        VariantClear(pvargDest);
        *pvargDest = out;
        return OA_S_OK;
    }

    if (vt == OA_VT_BSTR) {
        BstrPtr bs = nullptr;
        if (src.vt == OA_VT_BOOL) bs = SysAllocString(src.boolVal ? L"True" : L"False");
        else if (src.vt == OA_VT_R4 || src.vt == OA_VT_R8 || src.vt == OA_VT_DATE) bs = oaFormatDoubleBstr(numD);
        else if (hasNum) bs = oaFormatInt64Bstr(numI);
        else { VariantClear(&src); return OA_DISP_E_TYPEMISMATCH; }
        VariantClear(&src);
        if (!bs) return OA_E_OUTOFMEMORY;
        out.bstrVal = bs;
        VariantClear(pvargDest);
        *pvargDest = out;
        return OA_S_OK;
    }

    if (!hasNum) { VariantClear(&src); return OA_DISP_E_TYPEMISMATCH; }
    switch (vt) {
        case OA_VT_I1:   out.cVal    = static_cast<int8_t>(numI); break;
        case OA_VT_UI1:  out.bVal    = static_cast<uint8_t>(numI); break;
        case OA_VT_I2:   out.iVal    = static_cast<int16_t>(numI); break;
        case OA_VT_UI2:  out.uiVal   = static_cast<uint16_t>(numI); break;
        case OA_VT_I4:
        case OA_VT_INT:  out.lVal    = static_cast<int32_t>(numI); break;
        case OA_VT_UI4:
        case OA_VT_UINT: out.ulVal   = static_cast<uint32_t>(numI); break;
        case OA_VT_I8:   out.llVal   = numI; break;
        case OA_VT_UI8:  out.ullVal  = static_cast<uint64_t>(numI); break;
        case OA_VT_R4:   out.fltVal  = static_cast<float>(numD); break;
        case OA_VT_R8:
        case OA_VT_DATE: out.dblVal  = numD; break;
        case OA_VT_BOOL: out.boolVal = (numD != 0.0) ? static_cast<int16_t>(-1) : static_cast<int16_t>(0); break;
        default: VariantClear(&src); return OA_DISP_E_BADVARTYPE;
    }
    VariantClear(&src);
    VariantClear(pvargDest);
    *pvargDest = out;
    return OA_S_OK;
}

__declspec(dllexport) int32_t VariantChangeType(
    Win64Variant* pvargDest,
    const Win64Variant* pvargSrc,
    uint16_t wFlags,
    uint16_t vt
) noexcept {
    return VariantChangeTypeEx(pvargDest, pvargSrc, 0x0409u, wFlags, vt);
}

// ============================================================================
// 3. Binary-Exact Win64 SAFEARRAY Engine (1D & Multi-Dimensional)
// ============================================================================

__declspec(dllexport) Win64SafeArray* SafeArrayCreate(
    uint16_t vt,
    uint32_t cDims,
    const Win64SafeArrayBound* rgsabound
) noexcept {
    if (cDims == 0u || cDims > 16u || !rgsabound) return nullptr;
    uint32_t elemSz = oaElemSizeForVt(vt);
    if (elemSz == 0u) return nullptr;

    size_t totalElems = 1u;
    for (uint32_t i = 0u; i < cDims; ++i) totalElems *= static_cast<size_t>(rgsabound[i].cElements);

    // Prepend 4-byte VARTYPE header before SAFEARRAY (exact Windows FADF_HAVEVARTYPE layout!)
    size_t hdrBytes = 4u + sizeof(Win64SafeArray) + (cDims - 1u) * sizeof(Win64SafeArrayBound);
    auto* rawHdr = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, hdrBytes));
    if (!rawHdr) return nullptr;
    *reinterpret_cast<uint32_t*>(rawHdr) = vt;
    auto* psa = reinterpret_cast<Win64SafeArray*>(rawHdr + 4u);

    void* data = nullptr;
    if (totalElems > 0u) {
        data = HeapAlloc(GetProcessHeap(), 8u, totalElems * elemSz);
        if (!data) { HeapFree(GetProcessHeap(), 0u, rawHdr); return nullptr; }
    }

    psa->cDims      = static_cast<uint16_t>(cDims);
    psa->fFeatures  = OA_FADF_HAVEVARTYPE |
                      ((vt == OA_VT_BSTR) ? OA_FADF_BSTR : 0u) |
                      ((vt == OA_VT_VARIANT) ? OA_FADF_VARIANT : 0u);
    psa->cbElements = elemSz;
    psa->cLocks     = 0u;
    psa->pvData     = data;
    // Windows SafeArrayCreate reverses rgsabound into internal right-to-left storage!
    for (uint32_t i = 0u; i < cDims; ++i) {
        psa->rgsabound[i] = rgsabound[cDims - 1u - i];
    }
    return psa;
}

__declspec(dllexport) Win64SafeArray* SafeArrayCreateVector(uint16_t vt, int32_t lLbound, uint32_t cElements) noexcept {
    Win64SafeArrayBound b{ cElements, lLbound };
    return SafeArrayCreate(vt, 1u, &b);
}

__declspec(dllexport) int32_t SafeArrayDestroy(Win64SafeArray* psa) noexcept {
    if (!psa) return OA_S_OK;
    if (psa->cLocks != 0u) return OA_DISP_E_ARRAYISLOCKED;
    size_t total = oaSafeArrayTotalElements(psa);
    if (psa->pvData) {
        if ((psa->fFeatures & OA_FADF_BSTR) != 0u) {
            auto* arr = static_cast<BstrPtr*>(psa->pvData);
            for (size_t i = 0u; i < total; ++i) if (arr[i]) SysFreeString(arr[i]);
        } else if ((psa->fFeatures & OA_FADF_VARIANT) != 0u) {
            auto* arr = static_cast<Win64Variant*>(psa->pvData);
            for (size_t i = 0u; i < total; ++i) VariantClear(&arr[i]);
        }
        HeapFree(GetProcessHeap(), 0u, psa->pvData);
        psa->pvData = nullptr;
    }
    auto* rawHdr = reinterpret_cast<uint8_t*>(psa) - 4u;
    HeapFree(GetProcessHeap(), 0u, rawHdr);
    return OA_S_OK;
}

__declspec(dllexport) uint32_t SafeArrayGetDim(Win64SafeArray* psa) noexcept {
    return psa ? psa->cDims : 0u;
}

__declspec(dllexport) uint32_t SafeArrayGetElemsize(Win64SafeArray* psa) noexcept {
    return psa ? psa->cbElements : 0u;
}

__declspec(dllexport) int32_t SafeArrayGetVartype(Win64SafeArray* psa, uint16_t* pvt) noexcept {
    if (!psa || !pvt) return OA_E_INVALIDARG;
    if ((psa->fFeatures & OA_FADF_HAVEVARTYPE) != 0u) {
        *pvt = static_cast<uint16_t>(reinterpret_cast<const uint32_t*>(psa)[-1]);
        return OA_S_OK;
    }
    if ((psa->fFeatures & OA_FADF_BSTR) != 0u) { *pvt = OA_VT_BSTR; return OA_S_OK; }
    if ((psa->fFeatures & OA_FADF_VARIANT) != 0u) { *pvt = OA_VT_VARIANT; return OA_S_OK; }
    return OA_E_INVALIDARG;
}

__declspec(dllexport) int32_t SafeArrayGetLBound(Win64SafeArray* psa, uint32_t nDim, int32_t* plLbound) noexcept {
    if (!psa || !plLbound || nDim == 0u || nDim > psa->cDims) return OA_DISP_E_BADINDEX;
    *plLbound = psa->rgsabound[psa->cDims - nDim].lLbound;
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayGetUBound(Win64SafeArray* psa, uint32_t nDim, int32_t* plUbound) noexcept {
    if (!psa || !plUbound || nDim == 0u || nDim > psa->cDims) return OA_DISP_E_BADINDEX;
    const auto& b = psa->rgsabound[psa->cDims - nDim];
    *plUbound = b.lLbound + static_cast<int32_t>(b.cElements) - 1;
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayLock(Win64SafeArray* psa) noexcept {
    if (!psa) return OA_E_INVALIDARG;
    ++psa->cLocks;
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayUnlock(Win64SafeArray* psa) noexcept {
    if (!psa || psa->cLocks == 0u) return OA_E_INVALIDARG;
    --psa->cLocks;
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayAccessData(Win64SafeArray* psa, void** ppvData) noexcept {
    if (!psa || !ppvData) return OA_E_INVALIDARG;
    ++psa->cLocks;
    *ppvData = psa->pvData;
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayUnaccessData(Win64SafeArray* psa) noexcept {
    return SafeArrayUnlock(psa);
}

static bool oaComputeFlatIndex(const Win64SafeArray* psa, const int32_t* rgIndices, size_t& outFlat) noexcept {
    if (!psa || !rgIndices || psa->cDims == 0u) return false;
    size_t flat = 0u;
    size_t stride = 1u;
    // Column-major (dim 1 varies fastest, exact Windows SAFEARRAY ABI!)
    for (uint32_t d = 0u; d < psa->cDims; ++d) {
        const auto& b = psa->rgsabound[psa->cDims - 1u - d];
        int64_t rel = static_cast<int64_t>(rgIndices[d]) - static_cast<int64_t>(b.lLbound);
        if (rel < 0 || static_cast<uint64_t>(rel) >= b.cElements) return false;
        flat += static_cast<size_t>(rel) * stride;
        stride *= b.cElements;
    }
    outFlat = flat;
    return true;
}

__declspec(dllexport) int32_t SafeArrayPutElement(Win64SafeArray* psa, const int32_t* rgIndices, void* pv) noexcept {
    size_t flat = 0u;
    if (!oaComputeFlatIndex(psa, rgIndices, flat) || !psa->pvData) return OA_DISP_E_BADINDEX;
    auto* slot = static_cast<uint8_t*>(psa->pvData) + flat * psa->cbElements;
    if ((psa->fFeatures & OA_FADF_BSTR) != 0u) {
        auto* dst = reinterpret_cast<BstrPtr*>(slot);
        if (*dst) { SysFreeString(*dst); *dst = nullptr; }
        if (pv) {
            auto src = static_cast<BstrPtr>(pv);
            *dst = SysAllocStringByteLen(reinterpret_cast<const char*>(src), SysStringByteLen(src));
            if (!*dst) return OA_E_OUTOFMEMORY;
        }
        return OA_S_OK;
    }
    if ((psa->fFeatures & OA_FADF_VARIANT) != 0u) {
        if (!pv) return OA_E_INVALIDARG;
        return VariantCopy(reinterpret_cast<Win64Variant*>(slot), static_cast<const Win64Variant*>(pv));
    }
    if (!pv) return OA_E_INVALIDARG;
    memcpy(slot, pv, psa->cbElements);
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayGetElement(Win64SafeArray* psa, const int32_t* rgIndices, void* pv) noexcept {
    if (!pv) return OA_E_INVALIDARG;
    size_t flat = 0u;
    if (!oaComputeFlatIndex(psa, rgIndices, flat) || !psa->pvData) return OA_DISP_E_BADINDEX;
    const auto* slot = static_cast<const uint8_t*>(psa->pvData) + flat * psa->cbElements;
    if ((psa->fFeatures & OA_FADF_BSTR) != 0u) {
        BstrPtr src = *reinterpret_cast<const BstrPtr*>(slot);
        *static_cast<BstrPtr*>(pv) = src
            ? SysAllocStringByteLen(reinterpret_cast<const char*>(src), SysStringByteLen(src))
            : nullptr;
        return OA_S_OK;
    }
    if ((psa->fFeatures & OA_FADF_VARIANT) != 0u) {
        VariantInit(static_cast<Win64Variant*>(pv));
        return VariantCopy(static_cast<Win64Variant*>(pv), reinterpret_cast<const Win64Variant*>(slot));
    }
    memcpy(pv, slot, psa->cbElements);
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayCopy(Win64SafeArray* psa, Win64SafeArray** ppsaOut) noexcept {
    if (!ppsaOut) return OA_E_INVALIDARG;
    *ppsaOut = nullptr;
    if (!psa) return OA_S_OK;
    uint16_t vt = OA_VT_UI1;
    (void)SafeArrayGetVartype(psa, &vt);
    Win64SafeArrayBound bounds[16]{};
    for (uint32_t i = 0u; i < psa->cDims && i < 16u; ++i) {
        bounds[i] = psa->rgsabound[psa->cDims - 1u - i];
    }
    Win64SafeArray* dst = SafeArrayCreate(vt, psa->cDims, bounds);
    if (!dst) return OA_E_OUTOFMEMORY;
    size_t total = oaSafeArrayTotalElements(psa);
    if (total > 0u && psa->pvData && dst->pvData) {
        if ((psa->fFeatures & OA_FADF_BSTR) != 0u) {
            const auto* sArr = static_cast<const BstrPtr*>(psa->pvData);
            auto* dArr = static_cast<BstrPtr*>(dst->pvData);
            for (size_t i = 0u; i < total; ++i) {
                if (sArr[i]) dArr[i] = SysAllocStringByteLen(reinterpret_cast<const char*>(sArr[i]), SysStringByteLen(sArr[i]));
            }
        } else if ((psa->fFeatures & OA_FADF_VARIANT) != 0u) {
            const auto* sArr = static_cast<const Win64Variant*>(psa->pvData);
            auto* dArr = static_cast<Win64Variant*>(dst->pvData);
            for (size_t i = 0u; i < total; ++i) {
                VariantInit(&dArr[i]);
                (void)VariantCopy(&dArr[i], &sArr[i]);
            }
        } else {
            memcpy(dst->pvData, psa->pvData, total * psa->cbElements);
        }
    }
    *ppsaOut = dst;
    return OA_S_OK;
}

__declspec(dllexport) int32_t SafeArrayRedim(Win64SafeArray* psa, const Win64SafeArrayBound* psaboundNew) noexcept {
    if (!psa || !psaboundNew) return OA_E_INVALIDARG;
    if (psa->cLocks != 0u) return OA_DISP_E_ARRAYISLOCKED;
    size_t oldTotal = oaSafeArrayTotalElements(psa);
    Win64SafeArrayBound oldB = psa->rgsabound[0];
    psa->rgsabound[0] = *psaboundNew;
    size_t newTotal = oaSafeArrayTotalElements(psa);
    void* newData = (newTotal > 0u) ? HeapAlloc(GetProcessHeap(), 8u, newTotal * psa->cbElements) : nullptr;
    if (newTotal > 0u && !newData) { psa->rgsabound[0] = oldB; return OA_E_OUTOFMEMORY; }
    size_t copyN = (oldTotal < newTotal) ? oldTotal : newTotal;
    if (copyN > 0u && psa->pvData && newData) memcpy(newData, psa->pvData, copyN * psa->cbElements);
    if (psa->pvData) HeapFree(GetProcessHeap(), 0u, psa->pvData);
    psa->pvData = newData;
    return OA_S_OK;
}

__declspec(dllexport) int32_t VectorFromBstr(BstrPtr bstr, Win64SafeArray** ppsa) noexcept {
    if (!ppsa) return OA_E_INVALIDARG;
    uint32_t len = SysStringByteLen(bstr);
    Win64SafeArray* sa = SafeArrayCreateVector(OA_VT_UI1, 0, len);
    if (!sa) return OA_E_OUTOFMEMORY;
    if (len > 0u && bstr && sa->pvData) memcpy(sa->pvData, bstr, len);
    *ppsa = sa;
    return OA_S_OK;
}

__declspec(dllexport) int32_t BstrFromVector(Win64SafeArray* psa, BstrPtr* pbstr) noexcept {
    if (!psa || !pbstr || psa->cDims != 1u || psa->cbElements != 1u) return OA_E_INVALIDARG;
    uint32_t len = psa->rgsabound[0].cElements;
    *pbstr = SysAllocStringByteLen(static_cast<const char*>(psa->pvData), len);
    return *pbstr ? OA_S_OK : OA_E_OUTOFMEMORY;
}

// ============================================================================
// 4. Authentic OLE Automation DATE (1899-12-30 Epoch) Conversions
// ============================================================================

__declspec(dllexport) int32_t SystemTimeToVariantTime(const Win64SystemTime* lpSystemTime, double* pvtime) noexcept {
    if (!lpSystemTime || !pvtime) return 0;
    if (lpSystemTime->wMonth < 1u || lpSystemTime->wMonth > 12u ||
        lpSystemTime->wDay < 1u || lpSystemTime->wDay > 31u ||
        lpSystemTime->wHour > 23u || lpSystemTime->wMinute > 59u || lpSystemTime->wSecond > 59u) {
        return 0;
    }
    int64_t epoch1899 = oaDaysFromCivil(1899, 12u, 30u);
    int64_t days = oaDaysFromCivil(lpSystemTime->wYear, lpSystemTime->wMonth, lpSystemTime->wDay) - epoch1899;
    double frac = (static_cast<double>(lpSystemTime->wHour) * 3600.0 +
                   static_cast<double>(lpSystemTime->wMinute) * 60.0 +
                   static_cast<double>(lpSystemTime->wSecond)) / 86400.0;
    *pvtime = (days >= 0) ? (static_cast<double>(days) + frac) : (static_cast<double>(days) - frac);
    return 1;
}

__declspec(dllexport) int32_t VariantTimeToSystemTime(double vtime, Win64SystemTime* lpSystemTime) noexcept {
    if (!lpSystemTime) return 0;
    int64_t days = static_cast<int64_t>(vtime);
    double frac  = vtime - static_cast<double>(days);
    if (frac < 0.0) frac = -frac;
    uint32_t totalSec = static_cast<uint32_t>(frac * 86400.0 + 0.5);
    if (totalSec >= 86400u) { totalSec -= 86400u; days += (vtime >= 0.0 ? 1 : -1); }
    int64_t epoch1899 = oaDaysFromCivil(1899, 12u, 30u);
    uint16_t y = 0u, m = 0u, d = 0u, dow = 0u;
    oaCivilFromDays(epoch1899 + days, y, m, d, dow);
    lpSystemTime->wYear         = y;
    lpSystemTime->wMonth        = m;
    lpSystemTime->wDayOfWeek    = dow;
    lpSystemTime->wDay          = d;
    lpSystemTime->wHour         = static_cast<uint16_t>(totalSec / 3600u);
    lpSystemTime->wMinute       = static_cast<uint16_t>((totalSec % 3600u) / 60u);
    lpSystemTime->wSecond       = static_cast<uint16_t>(totalSec % 60u);
    lpSystemTime->wMilliseconds = 0u;
    return 1;
}

} // extern "C"
