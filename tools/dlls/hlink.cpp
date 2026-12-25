// ============================================================================
// MicaNT: Sovereign System32\hlink.dll (127th Known DLL — Milestone 104)
// Zero direct syscalls! Routes all browse-context handles (0xFA) & special
// reference storage through ntdll.dll!NtHlinkIcmTxfGpOpMica (SSN 0x140).
// Uses ole32.dll!CoTaskMemAlloc for authentic COM-owned output strings.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/hlink_icm_txf_gp104.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtHlinkIcmTxfGpOpMica(micant::abi::MicaHlinkIcmTxfGpOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void*    CoTaskMemAlloc(size_t cb) noexcept;
}

namespace {

constexpr int32_t HR_S_OK       = 0;
constexpr int32_t HR_S_FALSE    = 1;
constexpr int32_t HR_E_INVALID  = static_cast<int32_t>(0x80070057u);
constexpr int32_t HR_E_OUTOFMEM = static_cast<int32_t>(0x8007000Eu);
constexpr int32_t HR_E_FAIL     = static_cast<int32_t>(0x80004005u);
constexpr int32_t HR_E_NOINTF   = static_cast<int32_t>(0x80004002u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline size_t wlen(const uint16_t* s) noexcept {
    size_t n = 0;
    if (s) { while (s[n] != 0u) ++n; }
    return n;
}

inline uint16_t toLowerW(uint16_t c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint16_t>(c + 32u) : c;
}

inline void wideToAscii(const uint16_t* src, char* dst, size_t cap) noexcept {
    size_t k = 0;
    if (src) {
        while (src[k] != 0u && k + 1u < cap) {
            dst[k] = (src[k] < 128u) ? static_cast<char>(src[k]) : '?';
            ++k;
        }
    }
    dst[k] = '\0';
}

inline uint16_t* dupWideCoTask(const uint16_t* src, size_t len) noexcept {
    auto* out = static_cast<uint16_t*>(CoTaskMemAlloc((len + 1u) * sizeof(uint16_t)));
    if (!out) return nullptr;
    for (size_t i = 0; i < len; ++i) out[i] = src[i];
    out[len] = 0u;
    return out;
}

inline uint16_t* dupAsciiAsWideCoTask(const char* src) noexcept {
    size_t n = 0;
    while (src && src[n]) ++n;
    auto* out = static_cast<uint16_t*>(CoTaskMemAlloc((n + 1u) * sizeof(uint16_t)));
    if (!out) return nullptr;
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(src[i]);
    out[n] = 0u;
    return out;
}

inline void noteHlinkOp() noexcept {
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_HLINK_NOTE;
    (void)NtHlinkIcmTxfGpOpMica(&req, sizeof(req));
}

struct Rect32 { int32_t left; int32_t top; int32_t right; int32_t bottom; };
struct HltbInfo { uint32_t uDockType; Rect32 rcTbPos; };
struct HlbwInfo { uint32_t cbSize; uint32_t grfHLBWIF; Rect32 rcFramePos; Rect32 rcDocPos; HltbInfo hltbinfo; };
static_assert(sizeof(HlbwInfo) == 60u, "HLBWINFO must be 60 bytes");

struct BrowseCtxObj {
    void**   vtbl;
    int32_t  refCount;
    uint32_t nextHlid;
    uint32_t currentHlid;
    uint32_t regCookie;
    uint64_t r0Handle;
    HlbwInfo bwInfo;
};

int32_t  bcQueryInterface(BrowseCtxObj* self, const void* riid, void** ppv) noexcept;
uint32_t bcAddRef(BrowseCtxObj* self) noexcept;
uint32_t bcRelease(BrowseCtxObj* self) noexcept;
int32_t  bcRegister(BrowseCtxObj* self, uint32_t, void*, void*, uint32_t* pdwReg) noexcept;
int32_t  bcGetObject(BrowseCtxObj*, void*, int32_t, void** ppv) noexcept;
int32_t  bcRevoke(BrowseCtxObj*, uint32_t) noexcept;
int32_t  bcSetBrowseWindowInfo(BrowseCtxObj* self, HlbwInfo* info) noexcept;
int32_t  bcGetBrowseWindowInfo(BrowseCtxObj* self, HlbwInfo* info) noexcept;
int32_t  bcSetInitialHlink(BrowseCtxObj* self, void*, const uint16_t*, const uint16_t*) noexcept;
int32_t  bcOnNavigateHlink(BrowseCtxObj* self, uint32_t, void*, const uint16_t*, const uint16_t*, uint32_t* puHlid) noexcept;
int32_t  bcUpdateHlink(BrowseCtxObj*, uint32_t, void*, const uint16_t*, const uint16_t*) noexcept;
int32_t  bcEnumNavigationStack(BrowseCtxObj*, uint32_t, uint32_t, void** ppEnum) noexcept;
int32_t  bcQueryHlink(BrowseCtxObj* self, uint32_t, uint32_t uHlid) noexcept;
int32_t  bcGetHlink(BrowseCtxObj*, uint32_t, void** ppHl) noexcept;
int32_t  bcSetCurrentHlink(BrowseCtxObj* self, uint32_t uHlid) noexcept;
int32_t  bcClone(BrowseCtxObj*, void*, const void*, void** ppv) noexcept;
int32_t  bcClose(BrowseCtxObj*, uint32_t) noexcept;

void* g_bcVtbl[17] = {
    reinterpret_cast<void*>(&bcQueryInterface),
    reinterpret_cast<void*>(&bcAddRef),
    reinterpret_cast<void*>(&bcRelease),
    reinterpret_cast<void*>(&bcRegister),
    reinterpret_cast<void*>(&bcGetObject),
    reinterpret_cast<void*>(&bcRevoke),
    reinterpret_cast<void*>(&bcSetBrowseWindowInfo),
    reinterpret_cast<void*>(&bcGetBrowseWindowInfo),
    reinterpret_cast<void*>(&bcSetInitialHlink),
    reinterpret_cast<void*>(&bcOnNavigateHlink),
    reinterpret_cast<void*>(&bcUpdateHlink),
    reinterpret_cast<void*>(&bcEnumNavigationStack),
    reinterpret_cast<void*>(&bcQueryHlink),
    reinterpret_cast<void*>(&bcGetHlink),
    reinterpret_cast<void*>(&bcSetCurrentHlink),
    reinterpret_cast<void*>(&bcClone),
    reinterpret_cast<void*>(&bcClose),
};

int32_t bcQueryInterface(BrowseCtxObj* self, const void* riid, void** ppv) noexcept {
    if (!self || !ppv) return HR_E_INVALID;
    (void)riid;
    *ppv = self;
    bcAddRef(self);
    return HR_S_OK;
}

uint32_t bcAddRef(BrowseCtxObj* self) noexcept {
    return self ? static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL)) : 0u;
}

uint32_t bcRelease(BrowseCtxObj* self) noexcept {
    if (!self) return 0u;
    int32_t rem = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (rem <= 0) {
        if (self->r0Handle != 0ULL) {
            micant::abi::MicaHlinkIcmTxfGpOpReq req{};
            zeroMem(&req, sizeof(req));
            req.magic  = micant::abi::MICA_M104_MAGIC;
            req.op     = micant::abi::MICA_M104_OP_HLINK_CLOSE;
            req.handle = self->r0Handle;
            (void)NtHlinkIcmTxfGpOpMica(&req, sizeof(req));
            self->r0Handle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(rem);
}

int32_t bcRegister(BrowseCtxObj* self, uint32_t, void*, void*, uint32_t* pdwReg) noexcept {
    if (!self) return HR_E_INVALID;
    uint32_t c = ++self->regCookie;
    if (pdwReg) *pdwReg = c;
    noteHlinkOp();
    return HR_S_OK;
}

int32_t bcGetObject(BrowseCtxObj*, void*, int32_t, void** ppv) noexcept {
    if (ppv) *ppv = nullptr;
    return HR_E_FAIL;
}

int32_t bcRevoke(BrowseCtxObj*, uint32_t) noexcept { noteHlinkOp(); return HR_S_OK; }

int32_t bcSetBrowseWindowInfo(BrowseCtxObj* self, HlbwInfo* info) noexcept {
    if (!self || !info) return HR_E_INVALID;
    self->bwInfo = *info;
    noteHlinkOp();
    return HR_S_OK;
}

int32_t bcGetBrowseWindowInfo(BrowseCtxObj* self, HlbwInfo* info) noexcept {
    if (!self || !info) return HR_E_INVALID;
    *info = self->bwInfo;
    noteHlinkOp();
    return HR_S_OK;
}

int32_t bcSetInitialHlink(BrowseCtxObj* self, void*, const uint16_t*, const uint16_t*) noexcept {
    if (!self) return HR_E_INVALID;
    self->currentHlid = 1u;
    noteHlinkOp();
    return HR_S_OK;
}

int32_t bcOnNavigateHlink(BrowseCtxObj* self, uint32_t, void*, const uint16_t*, const uint16_t*, uint32_t* puHlid) noexcept {
    if (!self) return HR_E_INVALID;
    uint32_t id = ++self->nextHlid;
    self->currentHlid = id;
    if (puHlid) *puHlid = id;
    noteHlinkOp();
    return HR_S_OK;
}

int32_t bcUpdateHlink(BrowseCtxObj*, uint32_t, void*, const uint16_t*, const uint16_t*) noexcept { noteHlinkOp(); return HR_S_OK; }
int32_t bcEnumNavigationStack(BrowseCtxObj*, uint32_t, uint32_t, void** ppEnum) noexcept { if (ppEnum) *ppEnum = nullptr; return HR_E_NOINTF; }

int32_t bcQueryHlink(BrowseCtxObj* self, uint32_t, uint32_t uHlid) noexcept {
    if (!self) return HR_E_INVALID;
    noteHlinkOp();
    return (uHlid != 0u && uHlid <= self->nextHlid) ? HR_S_OK : HR_S_FALSE;
}

int32_t bcGetHlink(BrowseCtxObj*, uint32_t, void** ppHl) noexcept { if (ppHl) *ppHl = nullptr; return HR_E_FAIL; }

int32_t bcSetCurrentHlink(BrowseCtxObj* self, uint32_t uHlid) noexcept {
    if (!self) return HR_E_INVALID;
    self->currentHlid = uHlid;
    noteHlinkOp();
    return HR_S_OK;
}

int32_t bcClone(BrowseCtxObj*, void*, const void*, void** ppv) noexcept { if (ppv) *ppv = nullptr; return HR_E_NOINTF; }
int32_t bcClose(BrowseCtxObj*, uint32_t) noexcept { noteHlinkOp(); return HR_S_OK; }

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t HlinkIsShortcut(const uint16_t* pwzFileName) noexcept {
    noteHlinkOp();
    if (!pwzFileName) return HR_E_INVALID;
    size_t n = wlen(pwzFileName);
    if (n < 4u) return HR_S_FALSE;
    uint16_t c0 = pwzFileName[n - 4u];
    uint16_t c1 = toLowerW(pwzFileName[n - 3u]);
    uint16_t c2 = toLowerW(pwzFileName[n - 2u]);
    uint16_t c3 = toLowerW(pwzFileName[n - 1u]);
    if (c0 == '.' && ((c1 == 'u' && c2 == 'r' && c3 == 'l') || (c1 == 'l' && c2 == 'n' && c3 == 'k'))) {
        return HR_S_OK;
    }
    return HR_S_FALSE;
}

__declspec(dllexport) int32_t HlinkTranslateURL(const uint16_t* pwzURL, uint32_t grfFlags, uint16_t** ppwzTranslatedURL) noexcept {
    noteHlinkOp();
    if (!pwzURL || !ppwzTranslatedURL) return HR_E_INVALID;
    size_t n = wlen(pwzURL);
    bool hasScheme = false;
    for (size_t i = 0; i + 2u < n; ++i) {
        if (pwzURL[i] == ':' && pwzURL[i + 1u] == '/' && pwzURL[i + 2u] == '/') { hasScheme = true; break; }
    }
    if (hasScheme || (grfFlags & 1u) != 0u) {
        *ppwzTranslatedURL = dupWideCoTask(pwzURL, n);
        return *ppwzTranslatedURL ? HR_S_OK : HR_E_OUTOFMEM;
    }
    static constexpr uint16_t kHttp[7] = { 'h','t','t','p',':','/','/' };
    auto* out = static_cast<uint16_t*>(CoTaskMemAlloc((n + 8u) * sizeof(uint16_t)));
    if (!out) return HR_E_OUTOFMEM;
    for (size_t i = 0; i < 7u; ++i) out[i] = kHttp[i];
    for (size_t i = 0; i < n; ++i) out[7u + i] = pwzURL[i];
    out[7u + n] = 0u;
    *ppwzTranslatedURL = out;
    return HR_S_OK;
}

__declspec(dllexport) int32_t HlinkSetSpecialReference(uint32_t uReference, const uint16_t* pwzReference) noexcept {
    if (uReference >= 4u) return HR_E_INVALID;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_HLINK_SET_REF;
    req.arg0  = uReference;
    wideToAscii(pwzReference, req.text, sizeof(req.text));
    return (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) == 0ULL) ? HR_S_OK : HR_E_FAIL;
}

__declspec(dllexport) int32_t HlinkGetSpecialReference(uint32_t uReference, uint16_t** ppwzReference) noexcept {
    if (!ppwzReference || uReference >= 4u) return HR_E_INVALID;
    *ppwzReference = nullptr;
    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_HLINK_GET_REF;
    req.arg0  = uReference;
    if (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) != 0ULL) return HR_E_FAIL;
    *ppwzReference = dupAsciiAsWideCoTask(req.text);
    return *ppwzReference ? HR_S_OK : HR_E_OUTOFMEM;
}

__declspec(dllexport) int32_t HlinkGetValueFromParams(const uint16_t* pwzParams, const uint16_t* pwzName, uint16_t** ppwzValue) noexcept {
    noteHlinkOp();
    if (!pwzParams || !pwzName || !ppwzValue) return HR_E_INVALID;
    *ppwzValue = nullptr;
    size_t nameLen = wlen(pwzName);
    if (nameLen == 0u) return HR_E_INVALID;
    const uint16_t* p = pwzParams;
    while (*p != 0u) {
        while (*p == ';' || *p == '&' || *p == ' ') ++p;
        if (*p == 0u) break;
        const uint16_t* eq = p;
        while (*eq != 0u && *eq != '=' && *eq != ';' && *eq != '&') ++eq;
        if (*eq == '=') {
            size_t klen = static_cast<size_t>(eq - p);
            bool match = (klen == nameLen);
            for (size_t i = 0; match && i < nameLen; ++i) {
                if (toLowerW(p[i]) != toLowerW(pwzName[i])) match = false;
            }
            const uint16_t* vstart = eq + 1;
            const uint16_t* vend = vstart;
            while (*vend != 0u && *vend != ';' && *vend != '&') ++vend;
            if (match) {
                *ppwzValue = dupWideCoTask(vstart, static_cast<size_t>(vend - vstart));
                return *ppwzValue ? HR_S_OK : HR_E_OUTOFMEM;
            }
            p = vend;
        } else {
            p = eq;
        }
    }
    return HR_S_FALSE;
}

__declspec(dllexport) int32_t HlinkCreateBrowseContext(void* piunkOuter, const void* riid, void** ppvObj) noexcept {
    (void)riid;
    if (!ppvObj) return HR_E_INVALID;
    *ppvObj = nullptr;
    if (piunkOuter != nullptr) return static_cast<int32_t>(0x80040110u); // CLASS_E_NOAGGREGATION

    micant::abi::MicaHlinkIcmTxfGpOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M104_MAGIC;
    req.op    = micant::abi::MICA_M104_OP_HLINK_OPEN;
    req.arg0  = 1u;
    req.text[0] = 'b'; req.text[1] = 'c'; req.text[2] = '\0';
    if (NtHlinkIcmTxfGpOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) return HR_E_OUTOFMEM;

    auto* obj = static_cast<BrowseCtxObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(BrowseCtxObj)));
    if (!obj) {
        req.op = micant::abi::MICA_M104_OP_HLINK_CLOSE;
        (void)NtHlinkIcmTxfGpOpMica(&req, sizeof(req));
        return HR_E_OUTOFMEM;
    }
    obj->vtbl        = g_bcVtbl;
    obj->refCount    = 1;
    obj->nextHlid    = 0u;
    obj->currentHlid = 0u;
    obj->regCookie   = 0u;
    obj->r0Handle    = req.handle;
    obj->bwInfo.cbSize = sizeof(HlbwInfo);
    *ppvObj = obj;
    return HR_S_OK;
}

__declspec(dllexport) int32_t HlinkResolveShortcutToString(
    const uint16_t* pwzShortcutFileName, uint16_t** ppwzTarget, uint16_t** ppwzLocation
) noexcept {
    noteHlinkOp();
    if (!pwzShortcutFileName || !ppwzTarget) return HR_E_INVALID;
    *ppwzTarget = dupWideCoTask(pwzShortcutFileName, wlen(pwzShortcutFileName));
    if (ppwzLocation) *ppwzLocation = nullptr;
    return *ppwzTarget ? HR_S_OK : HR_E_OUTOFMEM;
}

__declspec(dllexport) int32_t HlinkQueryCreateFromData(void* piDataObj) noexcept {
    noteHlinkOp();
    return piDataObj ? HR_S_OK : HR_S_FALSE;
}

} // extern "C"
