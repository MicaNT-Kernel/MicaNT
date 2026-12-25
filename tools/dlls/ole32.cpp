/**
 * @file ole32.cpp
 * @brief Sovereign Component Object Model (COM/OLE) DLL (ole32.dll) for MicaNT System32 (Milestone 60).
 *
 * Freestanding ISO C++23. Clean-Room design. Zero proprietary headers.
 * ZERO direct `syscall` instructions: chains strictly through kernel32.dll IAT!
 *
 * Implements authentic Win32 COM runtime APIs:
 *   - Per-thread COM apartment initialization & refcounting (TEB+0x74/+0x78):
 *     CoInitialize, CoInitializeEx (STA/MTA, S_OK / S_FALSE / RPC_E_CHANGED_MODE), CoUninitialize
 *   - Process Heap-backed COM Task Memory Allocator:
 *     CoTaskMemAlloc, CoTaskMemRealloc, CoTaskMemFree
 *   - Canonical GUID/CLSID formatting, parsing & comparison:
 *     IsEqualGUID, StringFromGUID2, StringFromCLSID, CLSIDFromString
 *   - In-Process COM Class Object Registry (authentic 3-slot IUnknown / IClassFactory vtable ABI):
 *     CoRegisterClassObject, CoRevokeClassObject, CoGetClassObject, CoCreateInstance
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/com_runtime78.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtComRuntimeOpMica(micant::abi::MicaComRtOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*   HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

namespace {

struct ComGuid {
    uint32_t data1;
    uint16_t data2;
    uint16_t data3;
    uint8_t  data4[8];
};
static_assert(sizeof(ComGuid) == 16);

struct ComUnknownVtbl {
    int32_t  (*QueryInterface)(void* self, const ComGuid* riid, void** ppvObject);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
};

struct ComUnknown {
    const ComUnknownVtbl* lpVtbl;
};

struct ComClassFactoryVtbl {
    int32_t  (*QueryInterface)(void* self, const ComGuid* riid, void** ppvObject);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*CreateInstance)(void* self, void* pUnkOuter, const ComGuid* riid, void** ppvObject);
    int32_t  (*LockServer)(void* self, int32_t fLock);
};

struct ComClassFactory {
    const ComClassFactoryVtbl* lpVtbl;
};

static constexpr int32_t HR_S_OK                 = 0;
static constexpr int32_t HR_S_FALSE              = 1;
static constexpr int32_t HR_E_NOINTERFACE        = static_cast<int32_t>(0x80004002u);
static constexpr int32_t HR_E_POINTER            = static_cast<int32_t>(0x80004003u);
static constexpr int32_t HR_E_OUTOFMEMORY        = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t HR_E_INVALIDARG         = static_cast<int32_t>(0x80070057u);
static constexpr int32_t HR_REGDB_E_CLASSNOTREG  = static_cast<int32_t>(0x80040154u);
static constexpr int32_t HR_CO_E_NOTINITIALIZED  = static_cast<int32_t>(0x800401F0u);
static constexpr int32_t HR_CO_E_CLASSSTRING     = static_cast<int32_t>(0x800401F3u);
static constexpr int32_t HR_RPC_E_CHANGED_MODE   = static_cast<int32_t>(0x80010106u);

static constexpr uint32_t COINIT_APARTMENTTHREADED_BIT = 0x2u;

static constexpr ComGuid IID_ICLASSFACTORY_VAL = {
    0x00000001u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}
};

struct ClassObjectSlot {
    bool        inUse;
    uint32_t    cookie;
    uint32_t    clsContext;
    uint32_t    regFlags;
    ComGuid     clsid;
    ComUnknown* pUnk;
};

static constexpr size_t MAX_CLASS_OBJECTS = 16u;
static ClassObjectSlot   s_classObjects[MAX_CLASS_OBJECTS]{};
static volatile uint32_t s_comLock       = 0u;
static uint32_t          s_nextCookie    = 0x100u;
static uint32_t          s_fallbackCount = 0u;
static uint32_t          s_fallbackModel = 0u;

static inline void oleSpinAcquire() noexcept {
    while (__atomic_exchange_n(&s_comLock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
}

static inline void oleSpinRelease() noexcept {
    __atomic_store_n(&s_comLock, 0u, __ATOMIC_RELEASE);
}

static inline void oleGetThreadComState(uint32_t** outCount, uint32_t** outModel) noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0ULL;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb != 0ULL) {
        *outCount = reinterpret_cast<uint32_t*>(teb + 0x74);
        *outModel = reinterpret_cast<uint32_t*>(teb + 0x78);
        return;
    }
#endif
    *outCount = &s_fallbackCount;
    *outModel = &s_fallbackModel;
}

static bool guidEqualRaw(const ComGuid* a, const ComGuid* b) noexcept {
    if (!a || !b) return false;
    const auto* pa = reinterpret_cast<const uint8_t*>(a);
    const auto* pb = reinterpret_cast<const uint8_t*>(b);
    for (size_t i = 0u; i < 16u; ++i) {
        if (pa[i] != pb[i]) return false;
    }
    return true;
}

static inline wchar_t hexNibbleW(uint32_t v) noexcept {
    v &= 0xFu;
    return static_cast<wchar_t>((v < 10u) ? (L'0' + v) : (L'A' + (v - 10u)));
}

static inline int parseHexW(wchar_t c) noexcept {
    if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int>(c - L'A' + 10);
    return -1;
}

static bool parseHexDigitsW(const wchar_t* s, size_t count, uint64_t* outVal) noexcept {
    uint64_t v = 0ULL;
    for (size_t i = 0u; i < count; ++i) {
        int d = parseHexW(s[i]);
        if (d < 0) return false;
        v = (v << 4) | static_cast<uint64_t>(d);
    }
    *outVal = v;
    return true;
}

} // namespace

__declspec(dllexport) int32_t CoInitializeEx(void* pvReserved, unsigned long dwCoInit) noexcept {
    if (pvReserved != nullptr) return HR_E_INVALIDARG;
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    oleGetThreadComState(&pCount, &pModel);

    uint32_t wantModel = ((dwCoInit & COINIT_APARTMENTTHREADED_BIT) != 0u) ? COINIT_APARTMENTTHREADED_BIT : 0u;
    if (*pCount == 0u) {
        *pCount = 1u;
        *pModel = wantModel;
        return HR_S_OK;
    }
    if (*pModel != wantModel) {
        return HR_RPC_E_CHANGED_MODE;
    }
    *pCount = *pCount + 1u;
    return HR_S_FALSE;
}

__declspec(dllexport) int32_t CoInitialize(void* pvReserved) noexcept {
    return CoInitializeEx(pvReserved, COINIT_APARTMENTTHREADED_BIT);
}

__declspec(dllexport) void CoUninitialize() noexcept {
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    oleGetThreadComState(&pCount, &pModel);
    if (*pCount > 0u) {
        *pCount = *pCount - 1u;
        if (*pCount == 0u) *pModel = 0u;
    }
}

__declspec(dllexport) void* CoTaskMemAlloc(size_t cb) noexcept {
    return HeapAlloc(GetProcessHeap(), 0u, (cb == 0u) ? 1u : cb);
}

__declspec(dllexport) void* CoTaskMemRealloc(void* pv, size_t cb) noexcept {
    if (!pv) return CoTaskMemAlloc(cb);
    if (cb == 0u) {
        (void)HeapFree(GetProcessHeap(), 0u, pv);
        return nullptr;
    }
    return HeapReAlloc(GetProcessHeap(), 0u, pv, cb);
}

__declspec(dllexport) void CoTaskMemFree(void* pv) noexcept {
    if (!pv) return;
    (void)HeapFree(GetProcessHeap(), 0u, pv);
}

__declspec(dllexport) int32_t IsEqualGUID(const void* rguid1, const void* rguid2) noexcept {
    return guidEqualRaw(static_cast<const ComGuid*>(rguid1), static_cast<const ComGuid*>(rguid2)) ? 1 : 0;
}

__declspec(dllexport) int32_t StringFromGUID2(const void* rguid, wchar_t* lpsz, int32_t cchMax) noexcept {
    if (!rguid || !lpsz || cchMax < 39) return 0;
    const auto* g = static_cast<const ComGuid*>(rguid);
    int32_t p = 0;
    lpsz[p++] = L'{';
    for (int i = 7; i >= 0; --i) lpsz[p++] = hexNibbleW(g->data1 >> (i * 4));
    lpsz[p++] = L'-';
    for (int i = 3; i >= 0; --i) lpsz[p++] = hexNibbleW(g->data2 >> (i * 4));
    lpsz[p++] = L'-';
    for (int i = 3; i >= 0; --i) lpsz[p++] = hexNibbleW(g->data3 >> (i * 4));
    lpsz[p++] = L'-';
    for (int b = 0; b < 2; ++b) {
        lpsz[p++] = hexNibbleW(g->data4[b] >> 4);
        lpsz[p++] = hexNibbleW(g->data4[b]);
    }
    lpsz[p++] = L'-';
    for (int b = 2; b < 8; ++b) {
        lpsz[p++] = hexNibbleW(g->data4[b] >> 4);
        lpsz[p++] = hexNibbleW(g->data4[b]);
    }
    lpsz[p++] = L'}';
    lpsz[p++] = L'\0';
    return p; // 39
}

__declspec(dllexport) int32_t StringFromCLSID(const void* rclsid, wchar_t** lplpsz) noexcept {
    if (!rclsid || !lplpsz) return HR_E_INVALIDARG;
    *lplpsz = nullptr;
    auto* buf = static_cast<wchar_t*>(CoTaskMemAlloc(39u * sizeof(wchar_t)));
    if (!buf) return HR_E_OUTOFMEMORY;
    if (StringFromGUID2(rclsid, buf, 39) != 39) {
        CoTaskMemFree(buf);
        return HR_E_INVALIDARG;
    }
    *lplpsz = buf;
    return HR_S_OK;
}

__declspec(dllexport) int32_t CLSIDFromString(const wchar_t* lpsz, void* pclsid) noexcept {
    if (!lpsz || !pclsid) return HR_E_INVALIDARG;
    // Canonical format: {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} (38 chars)
    if (lpsz[0] != L'{' || lpsz[9] != L'-' || lpsz[14] != L'-' ||
        lpsz[19] != L'-' || lpsz[24] != L'-' || lpsz[37] != L'}' || lpsz[38] != L'\0') {
        return HR_CO_E_CLASSSTRING;
    }
    uint64_t d1 = 0, d2 = 0, d3 = 0, d4a = 0, d4b = 0;
    if (!parseHexDigitsW(lpsz + 1, 8u, &d1) ||
        !parseHexDigitsW(lpsz + 10, 4u, &d2) ||
        !parseHexDigitsW(lpsz + 15, 4u, &d3) ||
        !parseHexDigitsW(lpsz + 20, 4u, &d4a) ||
        !parseHexDigitsW(lpsz + 25, 12u, &d4b)) {
        return HR_CO_E_CLASSSTRING;
    }
    auto* g = static_cast<ComGuid*>(pclsid);
    g->data1    = static_cast<uint32_t>(d1);
    g->data2    = static_cast<uint16_t>(d2);
    g->data3    = static_cast<uint16_t>(d3);
    g->data4[0] = static_cast<uint8_t>((d4a >> 8) & 0xFFu);
    g->data4[1] = static_cast<uint8_t>(d4a & 0xFFu);
    for (int i = 0; i < 6; ++i) {
        g->data4[2 + i] = static_cast<uint8_t>((d4b >> ((5 - i) * 8)) & 0xFFu);
    }
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoRegisterClassObject(
    const void* rclsid,
    void* pUnk,
    unsigned long dwClsContext,
    unsigned long flags,
    uint32_t* lpdwRegister
) noexcept {
    if (!rclsid || !pUnk || !lpdwRegister) return HR_E_INVALIDARG;
    *lpdwRegister = 0u;
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    oleGetThreadComState(&pCount, &pModel);
    if (*pCount == 0u) return HR_CO_E_NOTINITIALIZED;

    auto* unk = static_cast<ComUnknown*>(pUnk);
    if (!unk->lpVtbl || !unk->lpVtbl->AddRef) return HR_E_INVALIDARG;

    oleSpinAcquire();
    uint32_t assigned = 0u;
    for (size_t i = 0u; i < MAX_CLASS_OBJECTS; ++i) {
        if (!s_classObjects[i].inUse) {
            assigned = ++s_nextCookie;
            s_classObjects[i].inUse      = true;
            s_classObjects[i].cookie     = assigned;
            s_classObjects[i].clsContext = static_cast<uint32_t>(dwClsContext);
            s_classObjects[i].regFlags   = static_cast<uint32_t>(flags);
            s_classObjects[i].clsid      = *static_cast<const ComGuid*>(rclsid);
            s_classObjects[i].pUnk       = unk;
            break;
        }
    }
    oleSpinRelease();
    if (assigned == 0u) return HR_E_OUTOFMEMORY;

    (void)unk->lpVtbl->AddRef(unk);
    *lpdwRegister = assigned;
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoRevokeClassObject(uint32_t dwRegister) noexcept {
    if (dwRegister == 0u) return HR_E_INVALIDARG;
    ComUnknown* unk = nullptr;
    oleSpinAcquire();
    for (size_t i = 0u; i < MAX_CLASS_OBJECTS; ++i) {
        if (s_classObjects[i].inUse && s_classObjects[i].cookie == dwRegister) {
            unk = s_classObjects[i].pUnk;
            s_classObjects[i].inUse  = false;
            s_classObjects[i].cookie = 0u;
            s_classObjects[i].pUnk   = nullptr;
            break;
        }
    }
    oleSpinRelease();
    if (!unk) return HR_E_INVALIDARG;
    if (unk->lpVtbl && unk->lpVtbl->Release) (void)unk->lpVtbl->Release(unk);
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoGetClassObject(
    const void* rclsid,
    unsigned long dwClsContext,
    void* /*pvReserved*/,
    const void* riid,
    void** ppv
) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid) return HR_E_INVALIDARG;

    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    oleGetThreadComState(&pCount, &pModel);
    if (*pCount == 0u) return HR_CO_E_NOTINITIALIZED;

    ComUnknown* unk = nullptr;
    oleSpinAcquire();
    for (size_t i = 0u; i < MAX_CLASS_OBJECTS; ++i) {
        if (s_classObjects[i].inUse &&
            guidEqualRaw(&s_classObjects[i].clsid, static_cast<const ComGuid*>(rclsid))) {
            if (dwClsContext == 0u || (s_classObjects[i].clsContext & static_cast<uint32_t>(dwClsContext)) != 0u) {
                unk = s_classObjects[i].pUnk;
                break;
            }
        }
    }
    oleSpinRelease();
    if (!unk || !unk->lpVtbl || !unk->lpVtbl->QueryInterface) return HR_REGDB_E_CLASSNOTREG;
    return unk->lpVtbl->QueryInterface(unk, static_cast<const ComGuid*>(riid), ppv);
}

__declspec(dllexport) int32_t CoCreateInstance(
    const void* rclsid,
    void* pUnkOuter,
    unsigned long dwClsContext,
    const void* riid,
    void** ppv
) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid) return HR_E_INVALIDARG;

    void* factoryRaw = nullptr;
    int32_t hr = CoGetClassObject(rclsid, dwClsContext, nullptr, &IID_ICLASSFACTORY_VAL, &factoryRaw);
    if (hr < 0 || !factoryRaw) return hr;

    auto* factory = static_cast<ComClassFactory*>(factoryRaw);
    int32_t createHr = HR_E_NOINTERFACE;
    if (factory->lpVtbl && factory->lpVtbl->CreateInstance) {
        createHr = factory->lpVtbl->CreateInstance(factory, pUnkOuter, static_cast<const ComGuid*>(riid), ppv);
    }
    if (factory->lpVtbl && factory->lpVtbl->Release) {
        (void)factory->lpVtbl->Release(factory);
    }
    return createHr;
}

__declspec(dllexport) int32_t CoGetApartmentType(int32_t* pAptType, int32_t* pAptQualifier) noexcept {
    if (!pAptType || !pAptQualifier) return HR_E_INVALIDARG;
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    oleGetThreadComState(&pCount, &pModel);
    if (*pCount == 0u) {
        *pAptType      = -1;
        *pAptQualifier = 0;
        return HR_CO_E_NOTINITIALIZED;
    }
    *pAptType      = (*pModel != 0u) ? 0 : 1;
    *pAptQualifier = 0;
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoCreateGuid(void* pguid) noexcept {
    if (!pguid) return HR_E_INVALIDARG;
    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_GEN_GUID;
    uint64_t st = NtComRuntimeOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0 || req.status != 0u) return HR_E_INVALIDARG;
    *static_cast<micant::abi::MicaComGuid16*>(pguid) = req.guid;
    return HR_S_OK;
}

__declspec(dllexport) int32_t IIDFromString(const wchar_t* lpsz, void* lpiid) noexcept {
    return CLSIDFromString(lpsz, lpiid);
}

__declspec(dllexport) int32_t CoIncrementMTAUsage(void** pCookie) noexcept {
    if (!pCookie) return HR_E_INVALIDARG;
    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_MTA_INC;
    uint64_t st = NtComRuntimeOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0 || req.status != 0u) return HR_E_INVALIDARG;
    *pCookie = reinterpret_cast<void*>(static_cast<uintptr_t>(0x78000000u | req.param2));
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoDecrementMTAUsage(void* cookie) noexcept {
    if (!cookie) return HR_E_INVALIDARG;
    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_MTA_DEC;
    uint64_t st = NtComRuntimeOpMica(&req, sizeof(req));
    return (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) ? HR_E_INVALIDARG : static_cast<int32_t>(req.status);
}

__declspec(dllexport) int32_t PropVariantClear(void* pvar) noexcept {
    if (!pvar) return HR_E_INVALIDARG;
    struct RawPropVar { uint16_t vt; uint16_t r1, r2, r3; void* ptrVal; uint64_t extra; };
    auto* pv = static_cast<RawPropVar*>(pvar);
    if ((pv->vt == 31u || pv->vt == 30u) && pv->ptrVal) {
        CoTaskMemFree(pv->ptrVal);
    }
    auto* b = static_cast<uint8_t*>(pvar);
    for (size_t i = 0u; i < 24u; ++i) b[i] = 0u;
    return HR_S_OK;
}

} // extern "C"
