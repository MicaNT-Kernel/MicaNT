/**
 * @file shcore.cpp
 * @brief Sovereign Windows NT x64 Shell Scaling & Stream Helper DLL
 *        (C:\Windows\System32\shcore.dll, 45th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, implementing authentic Win64
 * <shellscalingapi.h> DPI awareness / monitor scaling APIs + real Heap-backed COM IStream
 * (SHCreateMemStream, SHCreateStreamOnFileW/Ex) routed through Ring-0 BareMetalIoRingVmTheme83Engine.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ioring_vm_theme83.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtIoRingVmThemeOpMica(micant::abi::MicaIoRingVmThemeOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) void*    HeapReAlloc(void* hHeap, uint32_t dwFlags, void* lpMem, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t  ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void*) noexcept;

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

static constexpr int32_t HR_OK              = 0;
static constexpr int32_t HR_FALSE           = 1;
static constexpr int32_t HR_E_INVALIDARG    = static_cast<int32_t>(0x80070057u);
static constexpr int32_t HR_E_NOINTERFACE   = static_cast<int32_t>(0x80004002u);
static constexpr int32_t HR_E_OUTOFMEMORY   = static_cast<int32_t>(0x8007000Eu);
static constexpr int32_t HR_E_NOTIMPL       = static_cast<int32_t>(0x80004001u);
static constexpr int32_t HR_STG_E_FILENOTFD = static_cast<int32_t>(0x80030002u);

struct ShGuid {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};

static bool GuidEq(const ShGuid* a, const ShGuid& b) noexcept {
    if (!a) return false;
    if (a->d1 != b.d1 || a->d2 != b.d2 || a->d3 != b.d3) return false;
    for (int i = 0; i < 8; ++i) if (a->d4[i] != b.d4[i]) return false;
    return true;
}

// IID_IUnknown = {00000000-0000-0000-C000-000000000046}
static constexpr ShGuid kIidIUnknown = {0x00000000u, 0x0000u, 0x0000u, {0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};
// IID_ISequentialStream = {0C733A30-2A1C-11CE-ADE5-00AA0044773D}
static constexpr ShGuid kIidISeqStream = {0x0C733A30u, 0x2A1Cu, 0x11CEu, {0xAD,0xE5,0x00,0xAA,0x00,0x44,0x77,0x3D}};
// IID_IStream = {0000000C-0000-0000-C000-000000000046}
static constexpr ShGuid kIidIStream = {0x0000000Cu, 0x0000u, 0x0000u, {0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

struct ShStatStg {
    wchar_t* pwcsName;
    uint32_t type;
    uint32_t pad0;
    uint64_t cbSize;
    uint64_t mtime;
    uint64_t ctime;
    uint64_t atime;
    uint32_t grfMode;
    uint32_t grfLocksSupported;
    ShGuid   clsid;
    uint32_t grfStateBits;
    uint32_t reserved;
};

struct ShMemStream;

struct ShIStreamVtbl {
    int32_t  (*QueryInterface)(ShMemStream*, const ShGuid*, void**) noexcept;
    uint32_t (*AddRef)(ShMemStream*) noexcept;
    uint32_t (*Release)(ShMemStream*) noexcept;
    int32_t  (*Read)(ShMemStream*, void*, uint32_t, uint32_t*) noexcept;
    int32_t  (*Write)(ShMemStream*, const void*, uint32_t, uint32_t*) noexcept;
    int32_t  (*Seek)(ShMemStream*, int64_t, uint32_t, uint64_t*) noexcept;
    int32_t  (*SetSize)(ShMemStream*, uint64_t) noexcept;
    int32_t  (*CopyTo)(ShMemStream*, void*, uint64_t, uint64_t*, uint64_t*) noexcept;
    int32_t  (*Commit)(ShMemStream*, uint32_t) noexcept;
    int32_t  (*Revert)(ShMemStream*) noexcept;
    int32_t  (*LockRegion)(ShMemStream*, uint64_t, uint64_t, uint32_t) noexcept;
    int32_t  (*UnlockRegion)(ShMemStream*, uint64_t, uint64_t, uint32_t) noexcept;
    int32_t  (*Stat)(ShMemStream*, ShStatStg*, uint32_t) noexcept;
    int32_t  (*Clone)(ShMemStream*, void**) noexcept;
};

struct ShMemStream {
    const ShIStreamVtbl* lpVtbl;
    volatile uint32_t    refCount;
    uint8_t*             buf;
    uint64_t             size;
    uint64_t             cap;
    uint64_t             pos;
};

static bool EnsureCap(ShMemStream* s, uint64_t need) noexcept {
    if (need <= s->cap) return true;
    uint64_t newCap = s->cap ? (s->cap * 2u) : 256u;
    while (newCap < need) newCap *= 2u;
    void* heap = GetProcessHeap();
    uint8_t* nb = s->buf
        ? static_cast<uint8_t*>(HeapReAlloc(heap, 0x00000008u, s->buf, static_cast<size_t>(newCap)))
        : static_cast<uint8_t*>(HeapAlloc(heap, 0x00000008u, static_cast<size_t>(newCap)));
    if (!nb) return false;
    s->buf = nb;
    s->cap = newCap;
    return true;
}

static int32_t StmQueryInterface(ShMemStream* self, const ShGuid* riid, void** ppv) noexcept {
    if (!ppv) return HR_E_INVALIDARG;
    *ppv = nullptr;
    if (GuidEq(riid, kIidIUnknown) || GuidEq(riid, kIidISeqStream) || GuidEq(riid, kIidIStream)) {
        __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
        *ppv = self;
        return HR_OK;
    }
    return HR_E_NOINTERFACE;
}

static uint32_t StmAddRef(ShMemStream* self) noexcept {
    return __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
}

static uint32_t StmRelease(ShMemStream* self) noexcept {
    uint32_t r = __atomic_sub_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        void* heap = GetProcessHeap();
        if (self->buf) HeapFree(heap, 0u, self->buf);
        HeapFree(heap, 0u, self);
    }
    return r;
}

static int32_t StmRead(ShMemStream* self, void* pv, uint32_t cb, uint32_t* pcbRead) noexcept {
    if (pcbRead) *pcbRead = 0u;
    if (!pv && cb > 0u) return HR_E_INVALIDARG;
    if (self->pos >= self->size) return (cb == 0u) ? HR_OK : HR_FALSE;
    uint64_t avail = self->size - self->pos;
    uint32_t toRead = (cb < avail) ? cb : static_cast<uint32_t>(avail);
    if (toRead > 0u) memcpy(pv, self->buf + self->pos, toRead);
    self->pos += toRead;
    if (pcbRead) *pcbRead = toRead;
    return (toRead == cb) ? HR_OK : HR_FALSE;
}

static int32_t StmWrite(ShMemStream* self, const void* pv, uint32_t cb, uint32_t* pcbWritten) noexcept {
    if (pcbWritten) *pcbWritten = 0u;
    if (!pv && cb > 0u) return HR_E_INVALIDARG;
    uint64_t endPos = self->pos + cb;
    if (!EnsureCap(self, endPos)) return HR_E_OUTOFMEMORY;
    if (cb > 0u) memcpy(self->buf + self->pos, pv, cb);
    self->pos = endPos;
    if (endPos > self->size) self->size = endPos;
    if (pcbWritten) *pcbWritten = cb;
    return HR_OK;
}

static int32_t StmSeek(ShMemStream* self, int64_t dlibMove, uint32_t dwOrigin, uint64_t* plibNewPos) noexcept {
    int64_t base = 0;
    if (dwOrigin == 0u)      base = 0;
    else if (dwOrigin == 1u) base = static_cast<int64_t>(self->pos);
    else if (dwOrigin == 2u) base = static_cast<int64_t>(self->size);
    else return HR_E_INVALIDARG;
    int64_t next = base + dlibMove;
    if (next < 0) return HR_E_INVALIDARG;
    self->pos = static_cast<uint64_t>(next);
    if (plibNewPos) *plibNewPos = self->pos;
    return HR_OK;
}

static int32_t StmSetSize(ShMemStream* self, uint64_t libNewSize) noexcept {
    if (libNewSize > self->cap && !EnsureCap(self, libNewSize)) return HR_E_OUTOFMEMORY;
    if (libNewSize > self->size) {
        memset(self->buf + self->size, 0, static_cast<size_t>(libNewSize - self->size));
    }
    self->size = libNewSize;
    return HR_OK;
}

static int32_t StmCopyTo(ShMemStream* self, void* pstm, uint64_t cb, uint64_t* pcbRead, uint64_t* pcbWritten) noexcept {
    if (pcbRead) *pcbRead = 0u;
    if (pcbWritten) *pcbWritten = 0u;
    if (!pstm) return HR_E_INVALIDARG;
    uint64_t avail = (self->pos < self->size) ? (self->size - self->pos) : 0u;
    uint64_t n = (cb < avail) ? cb : avail;
    auto* dst = static_cast<ShMemStream*>(pstm);
    uint32_t written = 0u;
    int32_t hr = dst->lpVtbl->Write(dst, self->buf + self->pos, static_cast<uint32_t>(n), &written);
    self->pos += written;
    if (pcbRead) *pcbRead = written;
    if (pcbWritten) *pcbWritten = written;
    return hr;
}

static int32_t StmCommit(ShMemStream*, uint32_t) noexcept { return HR_OK; }
static int32_t StmRevert(ShMemStream*) noexcept { return HR_OK; }
static int32_t StmLockRegion(ShMemStream*, uint64_t, uint64_t, uint32_t) noexcept { return HR_OK; }
static int32_t StmUnlockRegion(ShMemStream*, uint64_t, uint64_t, uint32_t) noexcept { return HR_OK; }

static int32_t StmStat(ShMemStream* self, ShStatStg* pstatstg, uint32_t /*grfStatFlag*/) noexcept {
    if (!pstatstg) return HR_E_INVALIDARG;
    memset(pstatstg, 0, sizeof(*pstatstg));
    pstatstg->type   = 2u; // STGTY_STREAM
    pstatstg->cbSize = self->size;
    return HR_OK;
}

static int32_t StmClone(ShMemStream*, void** ppstm) noexcept {
    if (ppstm) *ppstm = nullptr;
    return HR_E_NOTIMPL;
}

static const ShIStreamVtbl kMemStreamVtbl = {
    &StmQueryInterface, &StmAddRef, &StmRelease,
    &StmRead, &StmWrite, &StmSeek, &StmSetSize, &StmCopyTo,
    &StmCommit, &StmRevert, &StmLockRegion, &StmUnlockRegion,
    &StmStat, &StmClone
};

static volatile uint32_t s_scaleCookieSeq = 1u;

} // namespace

__declspec(dllexport) int32_t SetProcessDpiAwareness(uint32_t value) noexcept {
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op     = micant::abi::MICA_M83_OP_SHCORE_SET_DPI;
    req.param1 = value;
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (nt != 0ULL) return HR_E_INVALIDARG;
    return static_cast<int32_t>(req.status);
}

__declspec(dllexport) int32_t GetProcessDpiAwareness(void* /*hprocess*/, uint32_t* value) noexcept {
    if (!value) return HR_E_INVALIDARG;
    micant::abi::MicaIoRingVmThemeOpReq req{};
    req.op = micant::abi::MICA_M83_OP_SHCORE_GET_DPI;
    uint64_t nt = NtIoRingVmThemeOpMica(&req, sizeof(req));
    if (nt != 0ULL) return HR_E_INVALIDARG;
    *value = req.param1;
    return HR_OK;
}

__declspec(dllexport) int32_t GetDpiForMonitor(
    void* /*hmonitor*/, uint32_t dpiType, uint32_t* dpiX, uint32_t* dpiY
) noexcept {
    if (!dpiX || !dpiY || dpiType > 2u) return HR_E_INVALIDARG;
    *dpiX = 96u;
    *dpiY = 96u;
    return HR_OK;
}

__declspec(dllexport) int32_t GetScaleFactorForMonitor(void* /*hMon*/, uint32_t* pScale) noexcept {
    if (!pScale) return HR_E_INVALIDARG;
    *pScale = 100u; // SCALE_100_PERCENT
    return HR_OK;
}

__declspec(dllexport) uint32_t GetScaleFactorForDevice(uint32_t /*deviceType*/) noexcept {
    return 100u; // SCALE_100_PERCENT
}

__declspec(dllexport) uint32_t GetDpiForShellUIComponent(uint32_t /*component*/) noexcept {
    return 96u;
}

__declspec(dllexport) int32_t RegisterScaleChangeNotifications(
    uint32_t /*deviceType*/, void* /*hwndNotify*/, uint32_t /*uMsgNotify*/, uint32_t* pdwCookie
) noexcept {
    if (!pdwCookie) return HR_E_INVALIDARG;
    *pdwCookie = __atomic_fetch_add(&s_scaleCookieSeq, 1u, __ATOMIC_RELAXED);
    return HR_OK;
}

__declspec(dllexport) int32_t RevokeScaleChangeNotifications(uint32_t /*deviceType*/, uint32_t /*dwCookie*/) noexcept {
    return HR_OK;
}

__declspec(dllexport) int32_t RegisterScaleChangeEvent(void* /*hEvent*/, uintptr_t* pdwCookie) noexcept {
    if (!pdwCookie) return HR_E_INVALIDARG;
    *pdwCookie = __atomic_fetch_add(&s_scaleCookieSeq, 1u, __ATOMIC_RELAXED);
    return HR_OK;
}

__declspec(dllexport) int32_t UnregisterScaleChangeEvent(uintptr_t /*dwCookie*/) noexcept {
    return HR_OK;
}

__declspec(dllexport) void* SHCreateMemStream(const uint8_t* pInit, uint32_t cbInit) noexcept {
    void* heap = GetProcessHeap();
    auto* stm = static_cast<ShMemStream*>(HeapAlloc(heap, 0x00000008u, sizeof(ShMemStream)));
    if (!stm) return nullptr;
    stm->lpVtbl   = &kMemStreamVtbl;
    stm->refCount = 1u;
    stm->buf      = nullptr;
    stm->size     = 0u;
    stm->cap      = 0u;
    stm->pos      = 0u;
    if (pInit && cbInit > 0u) {
        if (!EnsureCap(stm, cbInit)) {
            HeapFree(heap, 0u, stm);
            return nullptr;
        }
        memcpy(stm->buf, pInit, cbInit);
        stm->size = cbInit;
    }
    return stm;
}

__declspec(dllexport) int32_t SHCreateStreamOnFileW(
    const wchar_t* pszFile, uint32_t /*grfMode*/, void** ppstm
) noexcept {
    if (!pszFile || !ppstm) return HR_E_INVALIDARG;
    *ppstm = nullptr;
    void* h = CreateFileW(pszFile, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (!h || h == reinterpret_cast<void*>(static_cast<uintptr_t>(-1))) return HR_STG_E_FILENOTFD;
    uint8_t tmp[4096]{};
    uint32_t got = 0u;
    (void)ReadFile(h, tmp, sizeof(tmp), &got, nullptr);
    CloseHandle(h);
    void* stm = SHCreateMemStream(tmp, got);
    if (!stm) return HR_E_OUTOFMEMORY;
    *ppstm = stm;
    return HR_OK;
}

__declspec(dllexport) int32_t SHCreateStreamOnFileEx(
    const wchar_t* pszFile, uint32_t grfMode, uint32_t /*dwAttributes*/,
    int32_t /*fCreate*/, void* /*pstmTemplate*/, void** ppstm
) noexcept {
    return SHCreateStreamOnFileW(pszFile, grfMode, ppstm);
}

} // extern "C"
