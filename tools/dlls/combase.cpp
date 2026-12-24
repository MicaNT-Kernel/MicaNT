/**
 * @file combase.cpp
 * @brief Sovereign Windows NT x64 COM & Windows Runtime Core DLL
 *        (C:\Windows\System32\combase.dll, 36th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, backed by Ring-0
 * BareMetalComRuntime78Engine (SSN 0x10C) for SMP-safe COM/WinRT class catalog,
 * RFC 4122 v4 GUIDs, MTA refcounting, and per-PID 0x6A handle auto-reclamation.
 *
 * Serves Windows 10/11 API-Set contracts:
 *   api-ms-win-core-com-l1-1-0.dll
 *   api-ms-win-core-winrt-l1-1-0.dll
 *   api-ms-win-core-winrt-string-l1-1-0.dll
 *   api-ms-win-core-winrt-error-l1-1-0.dll
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/com_runtime78.hpp"

extern "C" {

// --- Dynamic Imports: ntdll.dll & kernel32.dll (0 Direct Syscalls!) ---
__declspec(dllimport) uint64_t NtComRuntimeOpMica(micant::abi::MicaComRtOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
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

static constexpr uint32_t HEAP_ZERO_MEM = 0x00000008u;

static constexpr int32_t HR_S_OK                 = 0;
static constexpr int32_t HR_S_FALSE              = 1;
static constexpr int32_t HR_E_NOINTERFACE        = static_cast<int32_t>(0x80004002u);
static constexpr int32_t HR_E_POINTER            = static_cast<int32_t>(0x80004003u);
static constexpr int32_t HR_E_BOUNDS             = static_cast<int32_t>(0x8000000Bu);
static constexpr int32_t HR_E_OUTOFMEMORY        = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t HR_E_INVALIDARG         = static_cast<int32_t>(0x80070057u);
static constexpr int32_t HR_REGDB_E_CLASSNOTREG  = static_cast<int32_t>(0x80040154u);
static constexpr int32_t HR_CO_E_NOTINITIALIZED  = static_cast<int32_t>(0x800401F0u);
static constexpr int32_t HR_CO_E_CLASSSTRING     = static_cast<int32_t>(0x800401F3u);
static constexpr int32_t HR_RPC_E_CHANGED_MODE   = static_cast<int32_t>(0x80010106u);

static constexpr uint32_t COINIT_STA_BIT = 0x2u;

static constexpr micant::abi::MicaComGuid16 kIidIUnknown =
    {0x00000000u, 0x0000u, 0x0000u, {0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static constexpr micant::abi::MicaComGuid16 kIidIClassFactory =
    {0x00000001u, 0x0000u, 0x0000u, {0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
static constexpr micant::abi::MicaComGuid16 kIidIInspectable =
    {0xAF86E2E0u, 0xB12Du, 0x4C6Au, {0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90}};

struct ComUnknownVtbl {
    int32_t  (*QueryInterface)(void* self, const micant::abi::MicaComGuid16* riid, void** ppvObject);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
};
struct ComUnknown { const ComUnknownVtbl* lpVtbl; };

struct ComClassFactoryVtbl {
    int32_t  (*QueryInterface)(void* self, const micant::abi::MicaComGuid16* riid, void** ppvObject);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*CreateInstance)(void* self, void* pUnkOuter, const micant::abi::MicaComGuid16* riid, void** ppvObject);
    int32_t  (*LockServer)(void* self, int32_t fLock);
};
struct ComClassFactory { const ComClassFactoryVtbl* lpVtbl; };

struct ComMultiQi {
    const micant::abi::MicaComGuid16* pIID;
    void*                             pItf;
    int32_t                           hr;
};

// Binary-exact 24-byte Win64 HSTRING_HEADER (fast-pass stack/ref or heap-allocated)
struct Win64HStringHeader {
    uint32_t       flags;       // bit0 = HSTRING_REFERENCE_FLAG (fast-pass), bit1 = HEAP_ALLOCATED
    uint32_t       length;      // character count (excluding NUL)
    uint32_t       refCount;    // atomic refcount for heap-allocated HSTRING
    uint32_t       magic;       // 0x48535452 ('HSTR')
    const wchar_t* stringRef;   // pointer to NUL-terminated UTF-16LE buffer
};
static_assert(sizeof(Win64HStringHeader) == 24, "Win64HStringHeader must match 24-byte HSTRING_HEADER");

static constexpr uint32_t HSTR_FLAG_REFERENCE = 0x00000001u;
static constexpr uint32_t HSTR_FLAG_HEAP      = 0x00000002u;
static constexpr uint32_t HSTR_MAGIC          = 0x48535452u;

static const wchar_t kEmptyWstr[1] = { L'\0' };

struct ClassObjectSlot {
    bool                       inUse;
    uint32_t                   cookie;
    uint64_t                   ring0Handle;
    uint32_t                   clsContext;
    micant::abi::MicaComGuid16 clsid;
    ComUnknown*                pUnk;
};

static constexpr size_t  MAX_LOCAL_CLASSES = 32u;
static ClassObjectSlot   s_classes[MAX_LOCAL_CLASSES]{};
static volatile uint32_t s_lock            = 0u;
static uint32_t          s_fallbackCount   = 0u;
static uint32_t          s_fallbackModel   = 0u;
static volatile uint32_t s_lastRoErrorHr   = 0u;

static inline void SpinLock() noexcept {
    while (__atomic_exchange_n(&s_lock, 1u, __ATOMIC_ACQUIRE) != 0u) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause");
#endif
    }
}
static inline void SpinUnlock() noexcept {
    __atomic_store_n(&s_lock, 0u, __ATOMIC_RELEASE);
}

static inline void GetThreadComState(uint32_t** outCount, uint32_t** outModel) noexcept {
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

static bool GuidEq(const micant::abi::MicaComGuid16* a, const micant::abi::MicaComGuid16* b) noexcept {
    if (!a || !b) return false;
    const auto* pa = reinterpret_cast<const uint8_t*>(a);
    const auto* pb = reinterpret_cast<const uint8_t*>(b);
    for (size_t i = 0u; i < 16u; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

static void WideToAscii(const wchar_t* src, uint32_t len, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0u;
    if (src) {
        while (i < len && src[i] && i + 1u < cap) {
            dst[i] = (src[i] < 128) ? static_cast<char>(src[i]) : '?';
            ++i;
        }
    }
    dst[i] = '\0';
}

static uint32_t CallRing0(micant::abi::MicaComRtOpReq& req) noexcept {
    uint64_t st = NtComRuntimeOpMica(&req, sizeof(req));
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) return 0x80070057u;
    return req.status;
}

static int32_t ParseHexNibble(wchar_t c) noexcept {
    if (c >= L'0' && c <= L'9') return static_cast<int32_t>(c - L'0');
    if (c >= L'a' && c <= L'f') return static_cast<int32_t>(c - L'a' + 10);
    if (c >= L'A' && c <= L'F') return static_cast<int32_t>(c - L'A' + 10);
    return -1;
}

static bool ParseHexU32(const wchar_t* s, size_t digits, uint32_t& out) noexcept {
    uint32_t v = 0u;
    for (size_t i = 0u; i < digits; ++i) {
        int32_t d = ParseHexNibble(s[i]);
        if (d < 0) return false;
        v = (v << 4) | static_cast<uint32_t>(d);
    }
    out = v;
    return true;
}

// Built-in WinRT System Runtime Object for RoActivateInstance / RoGetActivationFactory
struct BuiltinWinRtObject {
    const ComUnknownVtbl* lpVtbl;
    volatile uint32_t     refCount;
    micant::abi::MicaComGuid16 clsid;
};

static int32_t BuiltinQI(void* self, const micant::abi::MicaComGuid16* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!self || !riid) return HR_E_INVALIDARG;
    if (GuidEq(riid, &kIidIUnknown) || GuidEq(riid, &kIidIInspectable)) {
        auto* o = static_cast<BuiltinWinRtObject*>(self);
        __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = o;
        return HR_S_OK;
    }
    return HR_E_NOINTERFACE;
}
static uint32_t BuiltinAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<BuiltinWinRtObject*>(self)->refCount, 1u, __ATOMIC_ACQ_REL);
}
static uint32_t BuiltinRelease(void* self) noexcept {
    auto* o = static_cast<BuiltinWinRtObject*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) HeapFree(GetProcessHeap(), 0u, o);
    return r;
}
static const ComUnknownVtbl kBuiltinWinRtVtbl = { &BuiltinQI, &BuiltinAddRef, &BuiltinRelease };

static Win64HStringHeader* AllocHeapHString(const wchar_t* src, uint32_t len) noexcept {
    if (len == 0u) return nullptr; // Canonical Windows WinRT spec: empty string == NULL HSTRING!
    size_t total = sizeof(Win64HStringHeader) + (static_cast<size_t>(len) + 1u) * sizeof(wchar_t);
    auto* base = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, total));
    if (!base) return nullptr;
    auto* hdr = reinterpret_cast<Win64HStringHeader*>(base);
    auto* buf = reinterpret_cast<wchar_t*>(base + sizeof(Win64HStringHeader));
    if (src) memcpy(buf, src, static_cast<size_t>(len) * sizeof(wchar_t));
    buf[len] = L'\0';
    hdr->flags     = HSTR_FLAG_HEAP;
    hdr->length    = len;
    hdr->refCount  = 1u;
    hdr->magic     = HSTR_MAGIC;
    hdr->stringRef = buf;
    return hdr;
}

} // namespace

// ============================================================================
// 1. Core COM Apartment, Task Memory, GUIDs & Ring-0 Class Registry
// ============================================================================

__declspec(dllexport) int32_t CoInitializeEx(void* pvReserved, uint32_t dwCoInit) noexcept {
    if (pvReserved != nullptr) return HR_E_INVALIDARG;
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    GetThreadComState(&pCount, &pModel);
    uint32_t wantSta = ((dwCoInit & COINIT_STA_BIT) != 0u) ? COINIT_STA_BIT : 0u;
    if (*pCount == 0u) {
        *pCount = 1u;
        *pModel = wantSta;
        return HR_S_OK;
    }
    if (*pModel != wantSta) return HR_RPC_E_CHANGED_MODE;
    *pCount = *pCount + 1u;
    return HR_S_FALSE;
}

__declspec(dllexport) int32_t CoInitialize(void* pvReserved) noexcept {
    return CoInitializeEx(pvReserved, COINIT_STA_BIT);
}

__declspec(dllexport) void CoUninitialize() noexcept {
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    GetThreadComState(&pCount, &pModel);
    if (*pCount > 0u) {
        *pCount = *pCount - 1u;
        if (*pCount == 0u) *pModel = 0u;
    }
}

__declspec(dllexport) int32_t CoGetApartmentType(int32_t* pAptType, int32_t* pAptQualifier) noexcept {
    if (!pAptType || !pAptQualifier) return HR_E_INVALIDARG;
    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    GetThreadComState(&pCount, &pModel);
    if (*pCount == 0u) {
        *pAptType      = -1; // APTTYPE_CURRENT
        *pAptQualifier = 0;  // APTTYPEQUALIFIER_NONE
        return HR_CO_E_NOTINITIALIZED;
    }
    *pAptType      = (*pModel != 0u) ? 0 /*APTTYPE_STA*/ : 1 /*APTTYPE_MTA*/;
    *pAptQualifier = 0;
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoIncrementMTAUsage(void** pCookie) noexcept {
    if (!pCookie) return HR_E_INVALIDARG;
    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_MTA_INC;
    if (CallRing0(req) != 0u) return HR_E_INVALIDARG;
    *pCookie = reinterpret_cast<void*>(static_cast<uintptr_t>(0x78000000u | req.param2));
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoDecrementMTAUsage(void* cookie) noexcept {
    if (!cookie) return HR_E_INVALIDARG;
    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_MTA_DEC;
    return static_cast<int32_t>(CallRing0(req));
}

__declspec(dllexport) void* CoTaskMemAlloc(size_t cb) noexcept {
    return HeapAlloc(GetProcessHeap(), 0u, cb ? cb : 1u);
}

__declspec(dllexport) void* CoTaskMemRealloc(void* pv, size_t cb) noexcept {
    if (!pv) return CoTaskMemAlloc(cb);
    if (cb == 0u) { HeapFree(GetProcessHeap(), 0u, pv); return nullptr; }
    return HeapReAlloc(GetProcessHeap(), 0u, pv, cb);
}

__declspec(dllexport) void CoTaskMemFree(void* pv) noexcept {
    if (pv) HeapFree(GetProcessHeap(), 0u, pv);
}

__declspec(dllexport) int32_t CoCreateGuid(micant::abi::MicaComGuid16* pguid) noexcept {
    if (!pguid) return HR_E_INVALIDARG;
    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_GEN_GUID;
    uint32_t hr = CallRing0(req);
    if (hr != 0u) return static_cast<int32_t>(hr);
    *pguid = req.guid;
    return HR_S_OK;
}

__declspec(dllexport) int32_t IsEqualGUID(const micant::abi::MicaComGuid16* g1, const micant::abi::MicaComGuid16* g2) noexcept {
    return GuidEq(g1, g2) ? 1 : 0;
}

__declspec(dllexport) int32_t StringFromGUID2(const micant::abi::MicaComGuid16* rguid, wchar_t* lpsz, int32_t cchMax) noexcept {
    if (!rguid || !lpsz || cchMax < 39) return 0;
    static constexpr wchar_t kHex[] = L"0123456789ABCDEF";
    size_t pos = 0u;
    auto putHex = [&](uint32_t v, int digits) noexcept {
        for (int i = digits - 1; i >= 0; --i) lpsz[pos++] = kHex[(v >> (i * 4)) & 0xFu];
    };
    lpsz[pos++] = L'{';
    putHex(rguid->data1, 8); lpsz[pos++] = L'-';
    putHex(rguid->data2, 4); lpsz[pos++] = L'-';
    putHex(rguid->data3, 4); lpsz[pos++] = L'-';
    putHex(rguid->data4[0], 2); putHex(rguid->data4[1], 2); lpsz[pos++] = L'-';
    for (int i = 2; i < 8; ++i) putHex(rguid->data4[i], 2);
    lpsz[pos++] = L'}';
    lpsz[pos++] = L'\0';
    return static_cast<int32_t>(pos); // 39
}

__declspec(dllexport) int32_t StringFromCLSID(const micant::abi::MicaComGuid16* rclsid, wchar_t** lplpsz) noexcept {
    if (!rclsid || !lplpsz) return HR_E_INVALIDARG;
    auto* buf = static_cast<wchar_t*>(CoTaskMemAlloc(39u * sizeof(wchar_t)));
    if (!buf) { *lplpsz = nullptr; return HR_E_OUTOFMEMORY; }
    StringFromGUID2(rclsid, buf, 39);
    *lplpsz = buf;
    return HR_S_OK;
}

__declspec(dllexport) int32_t CLSIDFromString(const wchar_t* lpsz, micant::abi::MicaComGuid16* pclsid) noexcept {
    if (!lpsz || !pclsid) return HR_E_INVALIDARG;
    if (lpsz[0] != L'{' || lpsz[9] != L'-' || lpsz[14] != L'-' ||
        lpsz[19] != L'-' || lpsz[24] != L'-' || lpsz[37] != L'}') {
        return HR_CO_E_CLASSSTRING;
    }
    uint32_t d1 = 0u, d2 = 0u, d3 = 0u, tmp = 0u;
    if (!ParseHexU32(lpsz + 1, 8, d1) || !ParseHexU32(lpsz + 10, 4, d2) || !ParseHexU32(lpsz + 15, 4, d3)) {
        return HR_CO_E_CLASSSTRING;
    }
    micant::abi::MicaComGuid16 g{};
    g.data1 = d1; g.data2 = static_cast<uint16_t>(d2); g.data3 = static_cast<uint16_t>(d3);
    if (!ParseHexU32(lpsz + 20, 2, tmp)) return HR_CO_E_CLASSSTRING; g.data4[0] = static_cast<uint8_t>(tmp);
    if (!ParseHexU32(lpsz + 22, 2, tmp)) return HR_CO_E_CLASSSTRING; g.data4[1] = static_cast<uint8_t>(tmp);
    for (size_t i = 0u; i < 6u; ++i) {
        if (!ParseHexU32(lpsz + 25u + i * 2u, 2, tmp)) return HR_CO_E_CLASSSTRING;
        g.data4[2u + i] = static_cast<uint8_t>(tmp);
    }
    *pclsid = g;
    return HR_S_OK;
}

__declspec(dllexport) int32_t IIDFromString(const wchar_t* lpsz, micant::abi::MicaComGuid16* lpiid) noexcept {
    return CLSIDFromString(lpsz, lpiid);
}

__declspec(dllexport) int32_t CoRegisterClassObject(
    const micant::abi::MicaComGuid16* rclsid,
    void* pUnk,
    uint32_t dwClsContext,
    uint32_t flags,
    uint32_t* lpdwRegister
) noexcept {
    if (!rclsid || !pUnk || !lpdwRegister) return HR_E_INVALIDARG;
    *lpdwRegister = 0u;
    auto* unk = static_cast<ComUnknown*>(pUnk);
    if (!unk->lpVtbl || !unk->lpVtbl->AddRef) return HR_E_INVALIDARG;

    // Register in Ring-0 COM/WinRT Class Catalog (allocates per-PID 0x6A handle!)
    micant::abi::MicaComRtOpReq req{};
    req.op     = micant::abi::MICA_COM_OP_REGISTER_CLASS;
    req.guid   = *rclsid;
    req.param1 = dwClsContext;
    req.flags  = flags & ~1u;
    uint32_t hr = CallRing0(req);
    if (hr != 0u) return static_cast<int32_t>(hr);

    SpinLock();
    bool placed = false;
    for (size_t i = 0u; i < MAX_LOCAL_CLASSES; ++i) {
        if (!s_classes[i].inUse) {
            s_classes[i].inUse       = true;
            s_classes[i].cookie      = req.param2;
            s_classes[i].ring0Handle = req.handle;
            s_classes[i].clsContext  = dwClsContext ? dwClsContext : 1u;
            s_classes[i].clsid       = *rclsid;
            s_classes[i].pUnk        = unk;
            placed = true;
            break;
        }
    }
    SpinUnlock();
    if (!placed) {
        micant::abi::MicaComRtOpReq rev{};
        rev.op = micant::abi::MICA_COM_OP_REVOKE_CLASS;
        rev.handle = req.handle;
        CallRing0(rev);
        return HR_E_OUTOFMEMORY;
    }
    (void)unk->lpVtbl->AddRef(unk);
    *lpdwRegister = req.param2;
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoRevokeClassObject(uint32_t dwRegister) noexcept {
    if (dwRegister == 0u) return HR_E_INVALIDARG;
    ComUnknown* unk = nullptr;
    uint64_t r0h = 0ULL;
    SpinLock();
    for (size_t i = 0u; i < MAX_LOCAL_CLASSES; ++i) {
        if (s_classes[i].inUse && s_classes[i].cookie == dwRegister) {
            unk = s_classes[i].pUnk;
            r0h = s_classes[i].ring0Handle;
            s_classes[i].inUse       = false;
            s_classes[i].cookie      = 0u;
            s_classes[i].ring0Handle = 0ULL;
            s_classes[i].pUnk        = nullptr;
            break;
        }
    }
    SpinUnlock();
    if (!unk) return HR_E_INVALIDARG;
    if (r0h != 0ULL) {
        micant::abi::MicaComRtOpReq rev{};
        rev.op     = micant::abi::MICA_COM_OP_REVOKE_CLASS;
        rev.handle = r0h;
        CallRing0(rev);
    }
    if (unk->lpVtbl && unk->lpVtbl->Release) (void)unk->lpVtbl->Release(unk);
    return HR_S_OK;
}

__declspec(dllexport) int32_t CoGetClassObject(
    const micant::abi::MicaComGuid16* rclsid,
    uint32_t dwClsContext,
    void* /*pvReserved*/,
    const micant::abi::MicaComGuid16* riid,
    void** ppv
) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid) return HR_E_INVALIDARG;

    uint32_t* pCount = nullptr;
    uint32_t* pModel = nullptr;
    GetThreadComState(&pCount, &pModel);
    if (*pCount == 0u) return HR_CO_E_NOTINITIALIZED;

    ComUnknown* unk = nullptr;
    SpinLock();
    for (size_t i = 0u; i < MAX_LOCAL_CLASSES; ++i) {
        if (s_classes[i].inUse && GuidEq(&s_classes[i].clsid, rclsid)) {
            if (dwClsContext == 0u || (s_classes[i].clsContext & dwClsContext) != 0u) {
                unk = s_classes[i].pUnk;
                break;
            }
        }
    }
    SpinUnlock();
    if (!unk || !unk->lpVtbl || !unk->lpVtbl->QueryInterface) return HR_REGDB_E_CLASSNOTREG;
    return unk->lpVtbl->QueryInterface(unk, riid, ppv);
}

__declspec(dllexport) int32_t CoCreateInstance(
    const micant::abi::MicaComGuid16* rclsid,
    void* pUnkOuter,
    uint32_t dwClsContext,
    const micant::abi::MicaComGuid16* riid,
    void** ppv
) noexcept {
    if (!ppv) return HR_E_POINTER;
    *ppv = nullptr;
    if (!rclsid || !riid) return HR_E_INVALIDARG;
    void* factoryRaw = nullptr;
    int32_t hr = CoGetClassObject(rclsid, dwClsContext, nullptr, &kIidIClassFactory, &factoryRaw);
    if (hr < 0 || !factoryRaw) return hr;
    auto* factory = static_cast<ComClassFactory*>(factoryRaw);
    int32_t createHr = HR_E_NOINTERFACE;
    if (factory->lpVtbl && factory->lpVtbl->CreateInstance) {
        createHr = factory->lpVtbl->CreateInstance(factory, pUnkOuter, riid, ppv);
    }
    if (factory->lpVtbl && factory->lpVtbl->Release) (void)factory->lpVtbl->Release(factory);
    return createHr;
}

__declspec(dllexport) int32_t CoCreateInstanceEx(
    const micant::abi::MicaComGuid16* rclsid,
    void* pUnkOuter,
    uint32_t dwClsContext,
    void* /*pServerInfo*/,
    uint32_t dwCount,
    ComMultiQi* pResults
) noexcept {
    if (!rclsid || dwCount == 0u || !pResults) return HR_E_INVALIDARG;
    uint32_t okCnt = 0u;
    for (uint32_t i = 0u; i < dwCount; ++i) {
        pResults[i].pItf = nullptr;
        pResults[i].hr = CoCreateInstance(rclsid, pUnkOuter, dwClsContext, pResults[i].pIID, &pResults[i].pItf);
        if (pResults[i].hr >= 0) ++okCnt;
    }
    return (okCnt == dwCount) ? HR_S_OK : (okCnt > 0u ? HR_S_FALSE : HR_E_NOINTERFACE);
}

// ============================================================================
// 2. Windows Runtime (Ro* & Binary-Exact 24-Byte HSTRING APIs)
// ============================================================================

__declspec(dllexport) int32_t RoInitialize(uint32_t initType) noexcept {
    if (initType > 1u) return HR_E_INVALIDARG;
    uint32_t coInit = (initType == 0u /*RO_INIT_SINGLETHREADED*/) ? COINIT_STA_BIT : 0u /*COINIT_MULTITHREADED*/;
    return CoInitializeEx(nullptr, coInit);
}

__declspec(dllexport) void RoUninitialize() noexcept {
    CoUninitialize();
}

__declspec(dllexport) int32_t WindowsCreateString(
    const wchar_t* sourceString,
    uint32_t length,
    void** string
) noexcept {
    if (!string) return HR_E_INVALIDARG;
    *string = nullptr;
    if (length == 0u) return HR_S_OK;
    if (!sourceString) return HR_E_POINTER;
    auto* hdr = AllocHeapHString(sourceString, length);
    if (!hdr) return HR_E_OUTOFMEMORY;
    *string = hdr;
    micant::abi::MicaComRtOpReq note{};
    note.op = micant::abi::MICA_COM_OP_NOTE_WINRT;
    note.param1 = 2u; note.param2 = 1u;
    CallRing0(note);
    return HR_S_OK;
}

__declspec(dllexport) int32_t WindowsCreateStringReference(
    const wchar_t* sourceString,
    uint32_t length,
    Win64HStringHeader* hstringHeader,
    void** string
) noexcept {
    if (!string || !hstringHeader) return HR_E_INVALIDARG;
    *string = nullptr;
    if (length == 0u) return HR_S_OK;
    if (!sourceString) return HR_E_POINTER;
    if (sourceString[length] != L'\0') return HR_E_INVALIDARG; // WinRT contract: caller buffer must be NUL-terminated!
    hstringHeader->flags     = HSTR_FLAG_REFERENCE;
    hstringHeader->length    = length;
    hstringHeader->refCount  = 1u;
    hstringHeader->magic     = HSTR_MAGIC;
    hstringHeader->stringRef = sourceString;
    *string = hstringHeader;
    return HR_S_OK;
}

__declspec(dllexport) int32_t WindowsDeleteString(void* string) noexcept {
    if (!string) return HR_S_OK;
    auto* hdr = static_cast<Win64HStringHeader*>(string);
    if (hdr->magic != HSTR_MAGIC) return HR_S_OK;
    if ((hdr->flags & HSTR_FLAG_REFERENCE) != 0u) return HR_S_OK; // Fast-pass reference: no-op
    uint32_t rem = __atomic_sub_fetch(&hdr->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        hdr->magic = 0u;
        HeapFree(GetProcessHeap(), 0u, hdr);
    }
    return HR_S_OK;
}

__declspec(dllexport) int32_t WindowsDuplicateString(void* string, void** newString) noexcept {
    if (!newString) return HR_E_INVALIDARG;
    *newString = nullptr;
    if (!string) return HR_S_OK;
    auto* hdr = static_cast<Win64HStringHeader*>(string);
    if (hdr->magic != HSTR_MAGIC) return HR_E_INVALIDARG;
    if ((hdr->flags & HSTR_FLAG_REFERENCE) != 0u) {
        // WinRT contract: duplicating a fast-pass reference promotes to heap HSTRING
        return WindowsCreateString(hdr->stringRef, hdr->length, newString);
    }
    __atomic_add_fetch(&hdr->refCount, 1u, __ATOMIC_ACQ_REL);
    *newString = hdr;
    return HR_S_OK;
}

__declspec(dllexport) const wchar_t* WindowsGetStringRawBuffer(void* string, uint32_t* length) noexcept {
    if (!string) {
        if (length) *length = 0u;
        return kEmptyWstr;
    }
    auto* hdr = static_cast<const Win64HStringHeader*>(string);
    if (hdr->magic != HSTR_MAGIC || !hdr->stringRef) {
        if (length) *length = 0u;
        return kEmptyWstr;
    }
    if (length) *length = hdr->length;
    return hdr->stringRef;
}

__declspec(dllexport) uint32_t WindowsGetStringLen(void* string) noexcept {
    if (!string) return 0u;
    auto* hdr = static_cast<const Win64HStringHeader*>(string);
    return (hdr->magic == HSTR_MAGIC) ? hdr->length : 0u;
}

__declspec(dllexport) int32_t WindowsIsStringEmpty(void* string) noexcept {
    return (WindowsGetStringLen(string) == 0u) ? 1 : 0;
}

__declspec(dllexport) int32_t WindowsCompareStringOrdinal(void* s1, void* s2, int32_t* result) noexcept {
    if (!result) return HR_E_INVALIDARG;
    uint32_t l1 = 0u, l2 = 0u;
    const wchar_t* p1 = WindowsGetStringRawBuffer(s1, &l1);
    const wchar_t* p2 = WindowsGetStringRawBuffer(s2, &l2);
    uint32_t n = (l1 < l2) ? l1 : l2;
    for (uint32_t i = 0u; i < n; ++i) {
        if (p1[i] != p2[i]) { *result = (p1[i] < p2[i]) ? -1 : 1; return HR_S_OK; }
    }
    *result = (l1 < l2) ? -1 : ((l1 > l2) ? 1 : 0);
    return HR_S_OK;
}

__declspec(dllexport) int32_t WindowsConcatString(void* s1, void* s2, void** newString) noexcept {
    if (!newString) return HR_E_INVALIDARG;
    *newString = nullptr;
    uint32_t l1 = 0u, l2 = 0u;
    const wchar_t* p1 = WindowsGetStringRawBuffer(s1, &l1);
    const wchar_t* p2 = WindowsGetStringRawBuffer(s2, &l2);
    uint32_t total = l1 + l2;
    if (total == 0u) return HR_S_OK;
    auto* hdr = AllocHeapHString(nullptr, total);
    if (!hdr) return HR_E_OUTOFMEMORY;
    auto* dst = const_cast<wchar_t*>(hdr->stringRef);
    if (l1 > 0u) memcpy(dst, p1, static_cast<size_t>(l1) * sizeof(wchar_t));
    if (l2 > 0u) memcpy(dst + l1, p2, static_cast<size_t>(l2) * sizeof(wchar_t));
    dst[total] = L'\0';
    *newString = hdr;
    return HR_S_OK;
}

__declspec(dllexport) int32_t WindowsSubstringWithSpecifiedLength(
    void* string, uint32_t startIndex, uint32_t length, void** newString
) noexcept {
    if (!newString) return HR_E_INVALIDARG;
    *newString = nullptr;
    uint32_t srcLen = 0u;
    const wchar_t* p = WindowsGetStringRawBuffer(string, &srcLen);
    if (startIndex > srcLen || length > srcLen - startIndex) return HR_E_BOUNDS;
    return WindowsCreateString(p + startIndex, length, newString);
}

__declspec(dllexport) int32_t WindowsSubstring(void* string, uint32_t startIndex, void** newString) noexcept {
    uint32_t srcLen = WindowsGetStringLen(string);
    if (startIndex > srcLen) return HR_E_BOUNDS;
    return WindowsSubstringWithSpecifiedLength(string, startIndex, srcLen - startIndex, newString);
}

__declspec(dllexport) int32_t WindowsTrimStringStart(void* string, void* trimString, void** newString) noexcept {
    if (!newString) return HR_E_INVALIDARG;
    uint32_t sl = 0u, tl = 0u;
    const wchar_t* sp = WindowsGetStringRawBuffer(string, &sl);
    const wchar_t* tp = WindowsGetStringRawBuffer(trimString, &tl);
    uint32_t off = 0u;
    while (tl > 0u && off + tl <= sl) {
        bool eq = true;
        for (uint32_t i = 0u; i < tl; ++i) if (sp[off + i] != tp[i]) { eq = false; break; }
        if (!eq) break;
        off += tl;
    }
    return WindowsCreateString(sp + off, sl - off, newString);
}

__declspec(dllexport) int32_t WindowsTrimStringEnd(void* string, void* trimString, void** newString) noexcept {
    if (!newString) return HR_E_INVALIDARG;
    uint32_t sl = 0u, tl = 0u;
    const wchar_t* sp = WindowsGetStringRawBuffer(string, &sl);
    const wchar_t* tp = WindowsGetStringRawBuffer(trimString, &tl);
    uint32_t end = sl;
    while (tl > 0u && end >= tl) {
        bool eq = true;
        for (uint32_t i = 0u; i < tl; ++i) if (sp[end - tl + i] != tp[i]) { eq = false; break; }
        if (!eq) break;
        end -= tl;
    }
    return WindowsCreateString(sp, end, newString);
}

__declspec(dllexport) int32_t RoGetActivationFactory(
    void* activatableClassId,
    const micant::abi::MicaComGuid16* iid,
    void** factory
) noexcept {
    if (!factory) return HR_E_POINTER;
    *factory = nullptr;
    if (!activatableClassId || !iid) return HR_E_INVALIDARG;
    uint32_t len = 0u;
    const wchar_t* clsW = WindowsGetStringRawBuffer(activatableClassId, &len);
    if (len == 0u) return HR_E_INVALIDARG;

    micant::abi::MicaComRtOpReq req{};
    req.op = micant::abi::MICA_COM_OP_QUERY_CLASS;
    WideToAscii(clsW, len, req.classId, sizeof(req.classId));
    if (CallRing0(req) != 0u) return HR_REGDB_E_CLASSNOTREG;

    auto* obj = static_cast<BuiltinWinRtObject*>(HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEM, sizeof(BuiltinWinRtObject)));
    if (!obj) return HR_E_OUTOFMEMORY;
    obj->lpVtbl   = &kBuiltinWinRtVtbl;
    obj->refCount = 1u;
    obj->clsid    = req.guid;

    int32_t hr = BuiltinQI(obj, iid, factory);
    BuiltinRelease(obj);
    if (hr >= 0) {
        micant::abi::MicaComRtOpReq note{};
        note.op = micant::abi::MICA_COM_OP_NOTE_WINRT;
        note.param1 = 1u; note.param2 = 1u;
        CallRing0(note);
    }
    return hr;
}

__declspec(dllexport) int32_t RoActivateInstance(void* activatableClassId, void** instance) noexcept {
    return RoGetActivationFactory(activatableClassId, &kIidIInspectable, instance);
}

__declspec(dllexport) int32_t RoOriginateError(int32_t error, void* /*message*/) noexcept {
    __atomic_store_n(&s_lastRoErrorHr, static_cast<uint32_t>(error), __ATOMIC_RELEASE);
    return (error < 0) ? 1 : 0;
}

__declspec(dllexport) int32_t RoOriginateErrorW(int32_t error, uint32_t /*cchMax*/, const wchar_t* /*message*/) noexcept {
    __atomic_store_n(&s_lastRoErrorHr, static_cast<uint32_t>(error), __ATOMIC_RELEASE);
    return (error < 0) ? 1 : 0;
}

// Direct MicaNT Ring-0 Catalog Helpers (for ActivatableClassId registration & auto-reclaim verification)
__declspec(dllexport) uint64_t ComRegisterActivatableClassMica(
    const micant::abi::MicaComGuid16* clsid, const char* activatableClassId
) noexcept {
    if (!clsid) return 0ULL;
    micant::abi::MicaComRtOpReq req{};
    req.op     = micant::abi::MICA_COM_OP_REGISTER_CLASS;
    req.guid   = *clsid;
    req.param1 = 1u;
    if (activatableClassId) {
        size_t i = 0u;
        while (activatableClassId[i] && i + 1u < sizeof(req.classId)) { req.classId[i] = activatableClassId[i]; ++i; }
        req.classId[i] = '\0';
    }
    return (CallRing0(req) == 0u) ? req.handle : 0ULL;
}

__declspec(dllexport) int32_t ComRevokeClassHandleMica(uint64_t regHandle) noexcept {
    micant::abi::MicaComRtOpReq req{};
    req.op     = micant::abi::MICA_COM_OP_REVOKE_CLASS;
    req.handle = regHandle;
    return (CallRing0(req) == 0u) ? 1 : 0;
}

} // extern "C"
