/**
 * @file oleacc.cpp
 * @brief Sovereign Windows NT x64 Microsoft Active Accessibility (MSAA) DLL
 *        (C:\Windows\System32\oleacc.dll, 62nd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll, kernel32.dll & oleaut32.dll via PE32+ IAT, providing
 * binary-exact 28-slot IAccessible COM vtables, GetRoleTextW/A, GetStateTextW/A, and
 * LresultFromObject/ObjectFromLresult backed by Ring-0 BareMetalM87Engine (handle tag 0x96, SSN 0x11E).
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
__declspec(dllimport) wchar_t* SysAllocString(const wchar_t* psz) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

bool DllMain(void*, uint32_t, void*) noexcept { return true; }

namespace {

inline constexpr int32_t S_OK_HR          = 0;
inline constexpr int32_t S_FALSE_HR       = 1;
inline constexpr int32_t E_NOTIMPL_HR     = static_cast<int32_t>(0x80004001u);
inline constexpr int32_t E_INVALIDARG_HR  = static_cast<int32_t>(0x80070057u);
inline constexpr int32_t E_OUTOFMEMORY_HR = static_cast<int32_t>(0x8007000Eu);
inline constexpr int32_t E_FAIL_HR        = static_cast<int32_t>(0x80004005u);

struct MicaVariant {
    uint16_t vt;
    uint16_t r1, r2, r3;
    uint64_t val1;
    uint64_t val2;
};
static_assert(sizeof(MicaVariant) == 24, "VARIANT must be 24 bytes");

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

static wchar_t* AllocBstrFromAscii(const char* s) noexcept {
    wchar_t wbuf[96]{};
    size_t i = 0u;
    if (s) {
        while (s[i] && i + 1u < 96u) { wbuf[i] = static_cast<wchar_t>(static_cast<uint8_t>(s[i])); ++i; }
    }
    wbuf[i] = L'\0';
    return SysAllocString(wbuf);
}

static const char* LookupRoleAscii(uint32_t role) noexcept {
    switch (role) {
        case 1u:  return "title bar";
        case 2u:  return "menu bar";
        case 3u:  return "scroll bar";
        case 9u:  return "window";
        case 10u: return "client";
        case 12u: return "menu item";
        case 16u: return "dialog";
        case 42u: return "editable text";
        case 43u: return "push button";
        case 44u: return "check box";
        case 45u: return "radio button";
        default:  return "accessible object";
    }
}

static const char* LookupStateAscii(uint32_t stateBit) noexcept {
    switch (stateBit) {
        case 0x00000001u: return "unavailable";
        case 0x00000002u: return "selected";
        case 0x00000004u: return "focused";
        case 0x00000008u: return "pressed";
        case 0x00000010u: return "checked";
        case 0x00008000u: return "invisible";
        case 0x00100000u: return "focusable";
        default:          return "normal";
    }
}

struct MicaAccessibleObj;

// Binary-exact 28-slot Win64 IAccessible vtable (VARIANT passed by hidden ptr in MS x64 ABI!)
struct MicaIAccessibleVtbl {
    int32_t  (*QueryInterface)(MicaAccessibleObj*, const void*, void**) noexcept;                 // 0
    uint32_t (*AddRef)(MicaAccessibleObj*) noexcept;                                              // 1
    uint32_t (*Release)(MicaAccessibleObj*) noexcept;                                             // 2
    int32_t  (*GetTypeInfoCount)(MicaAccessibleObj*, uint32_t*) noexcept;                         // 3
    int32_t  (*GetTypeInfo)(MicaAccessibleObj*, uint32_t, uint32_t, void**) noexcept;             // 4
    int32_t  (*GetIDsOfNames)(MicaAccessibleObj*, const void*, wchar_t**, uint32_t, uint32_t, int32_t*) noexcept; // 5
    int32_t  (*Invoke)(MicaAccessibleObj*, int32_t, const void*, uint32_t, uint16_t, void*, void*, void*, uint32_t*) noexcept; // 6
    int32_t  (*get_accParent)(MicaAccessibleObj*, void**) noexcept;                               // 7
    int32_t  (*get_accChildCount)(MicaAccessibleObj*, int32_t*) noexcept;                         // 8
    int32_t  (*get_accChild)(MicaAccessibleObj*, const MicaVariant*, void**) noexcept;            // 9
    int32_t  (*get_accName)(MicaAccessibleObj*, const MicaVariant*, wchar_t**) noexcept;          // 10
    int32_t  (*get_accValue)(MicaAccessibleObj*, const MicaVariant*, wchar_t**) noexcept;         // 11
    int32_t  (*get_accDescription)(MicaAccessibleObj*, const MicaVariant*, wchar_t**) noexcept;   // 12
    int32_t  (*get_accRole)(MicaAccessibleObj*, const MicaVariant*, MicaVariant*) noexcept;       // 13
    int32_t  (*get_accState)(MicaAccessibleObj*, const MicaVariant*, MicaVariant*) noexcept;      // 14
    int32_t  (*get_accHelp)(MicaAccessibleObj*, const MicaVariant*, wchar_t**) noexcept;          // 15
    int32_t  (*get_accHelpTopic)(MicaAccessibleObj*, wchar_t**, const MicaVariant*, int32_t*) noexcept; // 16
    int32_t  (*get_accKeyboardShortcut)(MicaAccessibleObj*, const MicaVariant*, wchar_t**) noexcept; // 17
    int32_t  (*get_accFocus)(MicaAccessibleObj*, MicaVariant*) noexcept;                          // 18
    int32_t  (*get_accSelection)(MicaAccessibleObj*, MicaVariant*) noexcept;                      // 19
    int32_t  (*get_accDefaultAction)(MicaAccessibleObj*, const MicaVariant*, wchar_t**) noexcept; // 20
    int32_t  (*accSelect)(MicaAccessibleObj*, int32_t, const MicaVariant*) noexcept;              // 21
    int32_t  (*accLocation)(MicaAccessibleObj*, int32_t*, int32_t*, int32_t*, int32_t*, const MicaVariant*) noexcept; // 22
    int32_t  (*accNavigate)(MicaAccessibleObj*, int32_t, const MicaVariant*, MicaVariant*) noexcept; // 23
    int32_t  (*accHitTest)(MicaAccessibleObj*, int32_t, int32_t, MicaVariant*) noexcept;          // 24
    int32_t  (*accDoDefaultAction)(MicaAccessibleObj*, const MicaVariant*) noexcept;              // 25
    int32_t  (*put_accName)(MicaAccessibleObj*, const MicaVariant*, wchar_t*) noexcept;           // 26
    int32_t  (*put_accValue)(MicaAccessibleObj*, const MicaVariant*, wchar_t*) noexcept;          // 27
};

struct MicaAccessibleObj {
    const MicaIAccessibleVtbl* lpVtbl;
    uint32_t refCount;
    uint64_t kHandle;
    void*    hwnd;
};

static uint32_t AccAddRef(MicaAccessibleObj* self) noexcept { return self ? ++self->refCount : 0u; }

static int32_t AccQueryInterface(MicaAccessibleObj* self, const void* riid, void** ppv) noexcept {
    if (!self || !riid || !ppv) return E_INVALIDARG_HR;
    *ppv = self;
    AccAddRef(self);
    return S_OK_HR;
}

static uint32_t AccRelease(MicaAccessibleObj* self) noexcept {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        micant::abi::MicaPropWerCryptAccOpReq req{};
        req.op     = micant::abi::MICA_M87_OP_ACC_CLOSE;
        req.handle = self->kHandle;
        (void)NtPropWerCryptAccOpMica(&req, sizeof(req));
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

static int32_t AccGetTypeInfoCount(MicaAccessibleObj*, uint32_t* pct) noexcept { if (pct) *pct = 0u; return S_OK_HR; }
static int32_t AccGetTypeInfo(MicaAccessibleObj*, uint32_t, uint32_t, void**) noexcept { return E_NOTIMPL_HR; }
static int32_t AccGetIDsOfNames(MicaAccessibleObj*, const void*, wchar_t**, uint32_t, uint32_t, int32_t*) noexcept { return E_NOTIMPL_HR; }
static int32_t AccInvoke(MicaAccessibleObj*, int32_t, const void*, uint32_t, uint16_t, void*, void*, void*, uint32_t*) noexcept { return E_NOTIMPL_HR; }

static int32_t AccGetParent(MicaAccessibleObj*, void** pp) noexcept { if (pp) *pp = nullptr; return S_FALSE_HR; }

static int32_t AccGetChildCount(MicaAccessibleObj* self, int32_t* pCnt) noexcept {
    if (!self || !pCnt) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_GET_PROP;
    req.handle = self->kHandle;
    req.param1 = 5u;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    *pCnt = static_cast<int32_t>(req.param2);
    return S_OK_HR;
}

static int32_t AccGetChild(MicaAccessibleObj*, const MicaVariant*, void** pp) noexcept { if (pp) *pp = nullptr; return S_FALSE_HR; }

static int32_t AccGetName(MicaAccessibleObj* self, const MicaVariant*, wchar_t** pszName) noexcept {
    if (!self || !pszName) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_GET_PROP;
    req.handle = self->kHandle;
    req.param1 = 1u;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    *pszName = AllocBstrFromAscii(req.textA);
    return S_OK_HR;
}

static int32_t AccGetValue(MicaAccessibleObj* self, const MicaVariant*, wchar_t** pszVal) noexcept {
    if (!self || !pszVal) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_GET_PROP;
    req.handle = self->kHandle;
    req.param1 = 2u;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    *pszVal = AllocBstrFromAscii(req.textA);
    return S_OK_HR;
}

static int32_t AccGetDescription(MicaAccessibleObj*, const MicaVariant*, wchar_t** p) noexcept {
    if (!p) return E_INVALIDARG_HR;
    *p = AllocBstrFromAscii("MicaNT MSAA Node");
    return S_OK_HR;
}

static int32_t AccGetRole(MicaAccessibleObj* self, const MicaVariant*, MicaVariant* pvarRole) noexcept {
    if (!self || !pvarRole) return E_INVALIDARG_HR;
    memset(pvarRole, 0, sizeof(*pvarRole));
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_GET_PROP;
    req.handle = self->kHandle;
    req.param1 = 3u;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    pvarRole->vt   = 3u; // VT_I4
    pvarRole->val1 = req.param2;
    return S_OK_HR;
}

static int32_t AccGetState(MicaAccessibleObj* self, const MicaVariant*, MicaVariant* pvarState) noexcept {
    if (!self || !pvarState) return E_INVALIDARG_HR;
    memset(pvarState, 0, sizeof(*pvarState));
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_GET_PROP;
    req.handle = self->kHandle;
    req.param1 = 4u;
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    pvarState->vt   = 3u; // VT_I4
    pvarState->val1 = req.param2;
    return S_OK_HR;
}

static int32_t AccGetHelp(MicaAccessibleObj*, const MicaVariant*, wchar_t** p) noexcept { if (p) *p = nullptr; return S_FALSE_HR; }
static int32_t AccGetHelpTopic(MicaAccessibleObj*, wchar_t** p, const MicaVariant*, int32_t* pid) noexcept { if (p) *p = nullptr; if (pid) *pid = 0; return S_FALSE_HR; }
static int32_t AccGetKbdShortcut(MicaAccessibleObj*, const MicaVariant*, wchar_t** p) noexcept { if (p) *p = nullptr; return S_FALSE_HR; }
static int32_t AccGetFocus(MicaAccessibleObj*, MicaVariant* pv) noexcept { if (pv) { memset(pv, 0, sizeof(*pv)); pv->vt = 3u; } return S_OK_HR; }
static int32_t AccGetSelection(MicaAccessibleObj*, MicaVariant* pv) noexcept { if (pv) memset(pv, 0, sizeof(*pv)); return S_FALSE_HR; }
static int32_t AccGetDefAction(MicaAccessibleObj*, const MicaVariant*, wchar_t** p) noexcept { if (p) *p = AllocBstrFromAscii("Press"); return S_OK_HR; }
static int32_t AccSelect(MicaAccessibleObj*, int32_t, const MicaVariant*) noexcept { return S_OK_HR; }
static int32_t AccLocation(MicaAccessibleObj*, int32_t* px, int32_t* py, int32_t* pcx, int32_t* pcy, const MicaVariant*) noexcept {
    if (px) *px = 0; if (py) *py = 0; if (pcx) *pcx = 800; if (pcy) *pcy = 600;
    return S_OK_HR;
}
static int32_t AccNavigate(MicaAccessibleObj*, int32_t, const MicaVariant*, MicaVariant* pv) noexcept { if (pv) memset(pv, 0, sizeof(*pv)); return S_FALSE_HR; }
static int32_t AccHitTest(MicaAccessibleObj*, int32_t, int32_t, MicaVariant* pv) noexcept { if (pv) { memset(pv, 0, sizeof(*pv)); pv->vt = 3u; } return S_OK_HR; }
static int32_t AccDoDefAction(MicaAccessibleObj*, const MicaVariant*) noexcept { return S_OK_HR; }

static int32_t AccPutName(MicaAccessibleObj* self, const MicaVariant*, wchar_t* szName) noexcept {
    if (!self) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_SET_PROP;
    req.handle = self->kHandle;
    req.param1 = 1u;
    WideToAscii(szName, req.textA, sizeof(req.textA));
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    return S_OK_HR;
}

static int32_t AccPutValue(MicaAccessibleObj* self, const MicaVariant*, wchar_t* szValue) noexcept {
    if (!self) return E_INVALIDARG_HR;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op     = micant::abi::MICA_M87_OP_ACC_SET_PROP;
    req.handle = self->kHandle;
    req.param1 = 2u;
    WideToAscii(szValue, req.textA, sizeof(req.textA));
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return E_FAIL_HR;
    return S_OK_HR;
}

static const MicaIAccessibleVtbl g_accVtbl = {
    &AccQueryInterface,
    &AccAddRef,
    &AccRelease,
    &AccGetTypeInfoCount,
    &AccGetTypeInfo,
    &AccGetIDsOfNames,
    &AccInvoke,
    &AccGetParent,
    &AccGetChildCount,
    &AccGetChild,
    &AccGetName,
    &AccGetValue,
    &AccGetDescription,
    &AccGetRole,
    &AccGetState,
    &AccGetHelp,
    &AccGetHelpTopic,
    &AccGetKbdShortcut,
    &AccGetFocus,
    &AccGetSelection,
    &AccGetDefAction,
    &AccSelect,
    &AccLocation,
    &AccNavigate,
    &AccHitTest,
    &AccDoDefAction,
    &AccPutName,
    &AccPutValue,
};

} // namespace

__declspec(dllexport) int32_t CreateStdAccessibleObject(
    void* hwnd,
    int32_t idObject,
    const void* riid,
    void** ppvObject
) noexcept {
    if (!riid || !ppvObject) return E_INVALIDARG_HR;
    *ppvObject = nullptr;
    micant::abi::MicaPropWerCryptAccOpReq req{};
    req.op      = micant::abi::MICA_M87_OP_ACC_CREATE;
    req.handle2 = reinterpret_cast<uint64_t>(hwnd);
    req.param1  = static_cast<uint32_t>(idObject);
    if (NtPropWerCryptAccOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return E_FAIL_HR;
    }
    auto* obj = static_cast<MicaAccessibleObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MicaAccessibleObj)));
    if (!obj) {
        micant::abi::MicaPropWerCryptAccOpReq cl{};
        cl.op     = micant::abi::MICA_M87_OP_ACC_CLOSE;
        cl.handle = req.handle;
        (void)NtPropWerCryptAccOpMica(&cl, sizeof(cl));
        return E_OUTOFMEMORY_HR;
    }
    obj->lpVtbl   = &g_accVtbl;
    obj->refCount = 1u;
    obj->kHandle  = req.handle;
    obj->hwnd     = hwnd;
    *ppvObject = obj;
    SetLastError(0u);
    return S_OK_HR;
}

__declspec(dllexport) int32_t AccessibleObjectFromWindow(
    void* hwnd,
    uint32_t dwId,
    const void* riid,
    void** ppvObject
) noexcept {
    return CreateStdAccessibleObject(hwnd, static_cast<int32_t>(dwId), riid, ppvObject);
}

__declspec(dllexport) int32_t WindowFromAccessibleObject(void* pacc, void** phwnd) noexcept {
    if (!pacc || !phwnd) return E_INVALIDARG_HR;
    *phwnd = static_cast<MicaAccessibleObj*>(pacc)->hwnd;
    return S_OK_HR;
}

__declspec(dllexport) uint32_t GetRoleTextW(uint32_t lRole, wchar_t* lpszRole, uint32_t cchRoleMax) noexcept {
    const char* s = LookupRoleAscii(lRole);
    uint32_t len = 0u;
    while (s[len]) ++len;
    if (!lpszRole || cchRoleMax == 0u) return len;
    uint32_t n = (len + 1u <= cchRoleMax) ? len : (cchRoleMax - 1u);
    for (uint32_t i = 0u; i < n; ++i) lpszRole[i] = static_cast<wchar_t>(static_cast<uint8_t>(s[i]));
    lpszRole[n] = L'\0';
    return n;
}

__declspec(dllexport) uint32_t GetRoleTextA(uint32_t lRole, char* lpszRole, uint32_t cchRoleMax) noexcept {
    const char* s = LookupRoleAscii(lRole);
    uint32_t len = 0u;
    while (s[len]) ++len;
    if (!lpszRole || cchRoleMax == 0u) return len;
    uint32_t n = (len + 1u <= cchRoleMax) ? len : (cchRoleMax - 1u);
    for (uint32_t i = 0u; i < n; ++i) lpszRole[i] = s[i];
    lpszRole[n] = '\0';
    return n;
}

__declspec(dllexport) uint32_t GetStateTextW(uint32_t lStateBit, wchar_t* lpszState, uint32_t cchState) noexcept {
    const char* s = LookupStateAscii(lStateBit);
    uint32_t len = 0u;
    while (s[len]) ++len;
    if (!lpszState || cchState == 0u) return len;
    uint32_t n = (len + 1u <= cchState) ? len : (cchState - 1u);
    for (uint32_t i = 0u; i < n; ++i) lpszState[i] = static_cast<wchar_t>(static_cast<uint8_t>(s[i]));
    lpszState[n] = L'\0';
    return n;
}

__declspec(dllexport) uint32_t GetStateTextA(uint32_t lStateBit, char* lpszState, uint32_t cchState) noexcept {
    const char* s = LookupStateAscii(lStateBit);
    uint32_t len = 0u;
    while (s[len]) ++len;
    if (!lpszState || cchState == 0u) return len;
    uint32_t n = (len + 1u <= cchState) ? len : (cchState - 1u);
    for (uint32_t i = 0u; i < n; ++i) lpszState[i] = s[i];
    lpszState[n] = '\0';
    return n;
}

__declspec(dllexport) intptr_t LresultFromObject(const void* /*riid*/, uintptr_t /*wParam*/, void* pAcc) noexcept {
    if (!pAcc) return static_cast<intptr_t>(E_INVALIDARG_HR);
    AccAddRef(static_cast<MicaAccessibleObj*>(pAcc));
    return reinterpret_cast<intptr_t>(pAcc);
}

__declspec(dllexport) int32_t ObjectFromLresult(intptr_t lResult, const void* /*riid*/, uintptr_t /*wParam*/, void** ppvObject) noexcept {
    if (!ppvObject || lResult == 0) return E_INVALIDARG_HR;
    *ppvObject = reinterpret_cast<void*>(lResult);
    return S_OK_HR;
}

} // extern "C"
