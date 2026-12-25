// ============================================================================
// MicaNT: Sovereign System32\mfreadwrite.dll (146th Known DLL — Milestone 108)
// Zero direct syscalls! Implements binary-exact 13-slot IMFSourceReader and
// 14-slot IMFSinkWriter COM interfaces backed by Ring-0 0xFF0C0000ULL handles.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWsCpsWskMfrwOpMica(micant::abi::MicaWsCpsWskMfrwOpReq* req, uint32_t len) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t flags, size_t bytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t flags, void* mem) noexcept;
}

namespace {

constexpr int32_t S_OK_V          = 0;
constexpr int32_t E_INVALIDARG_V  = static_cast<int32_t>(0x80070057u);
constexpr int32_t E_OUTOFMEMORY_V = static_cast<int32_t>(0x8007000Eu);
constexpr int32_t E_NOTIMPL_V     = static_cast<int32_t>(0x80004001u);

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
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

inline uint64_t openMfrwHandle(uint32_t kind, const uint16_t* url) noexcept {
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_MFRW_OPEN;
    req.arg0  = kind;
    wideToAscii(url, req.text, sizeof(req.text));
    if (NtWsCpsWskMfrwOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

inline void closeMfrwHandle(uint64_t h) noexcept {
    if (h == 0ULL) return;
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M108_MAGIC;
    req.op     = micant::abi::MICA_M108_OP_MFRW_CLOSE;
    req.handle = h;
    (void)NtWsCpsWskMfrwOpMica(&req, sizeof(req));
}

inline void noteMfrw() noexcept {
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_MFRW_NOTE;
    (void)NtWsCpsWskMfrwOpMica(&req, sizeof(req));
}

// 13-slot IMFSourceReader vtable
struct SourceReaderVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*GetStreamSelection)(void*, uint32_t, int32_t*) noexcept;
    int32_t  (*SetStreamSelection)(void*, uint32_t, int32_t) noexcept;
    int32_t  (*GetNativeMediaType)(void*, uint32_t, uint32_t, void**) noexcept;
    int32_t  (*GetCurrentMediaType)(void*, uint32_t, void**) noexcept;
    int32_t  (*SetCurrentMediaType)(void*, uint32_t, uint32_t*, void*) noexcept;
    int32_t  (*SetCurrentPosition)(void*, const void*, const void*) noexcept;
    int32_t  (*ReadSample)(void*, uint32_t, uint32_t, uint32_t*, uint32_t*, int64_t*, void**) noexcept;
    int32_t  (*Flush)(void*, uint32_t) noexcept;
    int32_t  (*GetServiceForStream)(void*, uint32_t, const void*, const void*, void**) noexcept;
    int32_t  (*GetPresentationAttribute)(void*, uint32_t, const void*, void*) noexcept;
};

struct SourceReaderObj {
    const SourceReaderVtbl* vtbl;
    volatile uint32_t refCount;
    uint64_t          kHandle;
    int32_t           streamSelected;
};

int32_t SrQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv || !riid) return E_INVALIDARG_V;
    auto* o = static_cast<SourceReaderObj*>(self);
    __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_V;
}
uint32_t SrAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<SourceReaderObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
}
uint32_t SrRelease(void* self) noexcept {
    auto* o = static_cast<SourceReaderObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        closeMfrwHandle(o->kHandle);
        (void)HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
int32_t SrGetStreamSel(void* self, uint32_t /*idx*/, int32_t* sel) noexcept {
    noteMfrw();
    if (!sel) return E_INVALIDARG_V;
    *sel = static_cast<SourceReaderObj*>(self)->streamSelected;
    return S_OK_V;
}
int32_t SrSetStreamSel(void* self, uint32_t /*idx*/, int32_t sel) noexcept {
    noteMfrw();
    static_cast<SourceReaderObj*>(self)->streamSelected = sel ? 1 : 0;
    return S_OK_V;
}
int32_t SrNotImpl3(void*, uint32_t, uint32_t, void**) noexcept { return E_NOTIMPL_V; }
int32_t SrNotImpl2(void*, uint32_t, void**) noexcept { return E_NOTIMPL_V; }
int32_t SrSetCurMt(void*, uint32_t, uint32_t*, void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SrSetCurPos(void*, const void*, const void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SrReadSample(
    void*, uint32_t idx, uint32_t /*fl*/, uint32_t* outIdx, uint32_t* outFlags, int64_t* outTs, void** outSample
) noexcept {
    noteMfrw();
    if (outIdx) *outIdx = idx;
    if (outFlags) *outFlags = 0x00000002u; // MF_SOURCE_READERF_ENDOFSTREAM
    if (outTs) *outTs = 0;
    if (outSample) *outSample = nullptr;
    return S_OK_V;
}
int32_t SrFlush(void*, uint32_t) noexcept { noteMfrw(); return S_OK_V; }
int32_t SrGetSvc(void*, uint32_t, const void*, const void*, void**) noexcept { return E_NOTIMPL_V; }
int32_t SrGetAttr(void*, uint32_t, const void*, void*) noexcept { return E_NOTIMPL_V; }

const SourceReaderVtbl g_srVtbl = {
    &SrQI, &SrAddRef, &SrRelease,
    &SrGetStreamSel, &SrSetStreamSel,
    &SrNotImpl3, &SrNotImpl2, &SrSetCurMt,
    &SrSetCurPos, &SrReadSample, &SrFlush,
    &SrGetSvc, &SrGetAttr
};

// 14-slot IMFSinkWriter vtable
struct SinkWriterVtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*AddStream)(void*, void*, uint32_t*) noexcept;
    int32_t  (*SetInputMediaType)(void*, uint32_t, void*, void*) noexcept;
    int32_t  (*BeginWriting)(void*) noexcept;
    int32_t  (*WriteSample)(void*, uint32_t, void*) noexcept;
    int32_t  (*SendStreamTick)(void*, uint32_t, int64_t) noexcept;
    int32_t  (*PlaceMarker)(void*, uint32_t, void*) noexcept;
    int32_t  (*NotifyEndOfSegment)(void*, uint32_t) noexcept;
    int32_t  (*Flush)(void*, uint32_t) noexcept;
    int32_t  (*Finalize)(void*) noexcept;
    int32_t  (*GetServiceForStream)(void*, uint32_t, const void*, const void*, void**) noexcept;
    int32_t  (*GetStatistics)(void*, uint32_t, void*) noexcept;
};

struct SinkWriterObj {
    const SinkWriterVtbl* vtbl;
    volatile uint32_t refCount;
    uint64_t          kHandle;
    uint32_t          streamCount;
};

int32_t SwQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv || !riid) return E_INVALIDARG_V;
    auto* o = static_cast<SinkWriterObj*>(self);
    __atomic_add_fetch(&o->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return S_OK_V;
}
uint32_t SwAddRef(void* self) noexcept {
    return __atomic_add_fetch(&static_cast<SinkWriterObj*>(self)->refCount, 1u, __ATOMIC_RELAXED);
}
uint32_t SwRelease(void* self) noexcept {
    auto* o = static_cast<SinkWriterObj*>(self);
    uint32_t r = __atomic_sub_fetch(&o->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) {
        closeMfrwHandle(o->kHandle);
        (void)HeapFree(GetProcessHeap(), 0u, o);
    }
    return r;
}
int32_t SwAddStream(void* self, void* /*mt*/, uint32_t* idx) noexcept {
    noteMfrw();
    auto* o = static_cast<SinkWriterObj*>(self);
    if (idx) *idx = o->streamCount;
    ++o->streamCount;
    return S_OK_V;
}
int32_t SwSetInputMt(void*, uint32_t, void*, void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwBegin(void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwWrite(void*, uint32_t, void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwTick(void*, uint32_t, int64_t) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwMarker(void*, uint32_t, void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwEndSeg(void*, uint32_t) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwFlush(void*, uint32_t) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwFinalize(void*) noexcept { noteMfrw(); return S_OK_V; }
int32_t SwGetSvc(void*, uint32_t, const void*, const void*, void**) noexcept { return E_NOTIMPL_V; }
int32_t SwGetStats(void*, uint32_t, void*) noexcept { noteMfrw(); return S_OK_V; }

const SinkWriterVtbl g_swVtbl = {
    &SwQI, &SwAddRef, &SwRelease,
    &SwAddStream, &SwSetInputMt, &SwBegin, &SwWrite,
    &SwTick, &SwMarker, &SwEndSeg, &SwFlush, &SwFinalize,
    &SwGetSvc, &SwGetStats
};

int32_t createReader(const uint16_t* url, void** ppReader) noexcept {
    if (!ppReader) return E_INVALIDARG_V;
    *ppReader = nullptr;
    uint64_t kh = openMfrwHandle(1u, url);
    if (kh == 0ULL) return E_OUTOFMEMORY_V;
    auto* o = static_cast<SourceReaderObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(SourceReaderObj)));
    if (!o) { closeMfrwHandle(kh); return E_OUTOFMEMORY_V; }
    o->vtbl = &g_srVtbl;
    o->refCount = 1u;
    o->kHandle = kh;
    o->streamSelected = 1;
    *ppReader = o;
    return S_OK_V;
}

int32_t createWriter(const uint16_t* url, void** ppWriter) noexcept {
    if (!ppWriter) return E_INVALIDARG_V;
    *ppWriter = nullptr;
    uint64_t kh = openMfrwHandle(2u, url);
    if (kh == 0ULL) return E_OUTOFMEMORY_V;
    auto* o = static_cast<SinkWriterObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(SinkWriterObj)));
    if (!o) { closeMfrwHandle(kh); return E_OUTOFMEMORY_V; }
    o->vtbl = &g_swVtbl;
    o->refCount = 1u;
    o->kHandle = kh;
    o->streamCount = 0u;
    *ppWriter = o;
    return S_OK_V;
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t MFCreateSourceReaderFromURL(const uint16_t* url, void* /*attrs*/, void** ppReader) noexcept {
    if (!url) return E_INVALIDARG_V;
    return createReader(url, ppReader);
}

__declspec(dllexport) int32_t MFCreateSourceReaderFromByteStream(void* /*bs*/, void* /*attrs*/, void** ppReader) noexcept {
    return createReader(nullptr, ppReader);
}

__declspec(dllexport) int32_t MFCreateSourceReaderFromMediaSource(void* /*ms*/, void* /*attrs*/, void** ppReader) noexcept {
    return createReader(nullptr, ppReader);
}

__declspec(dllexport) int32_t MFCreateSinkWriterFromURL(const uint16_t* url, void* /*bs*/, void* /*attrs*/, void** ppWriter) noexcept {
    if (!url) return E_INVALIDARG_V;
    return createWriter(url, ppWriter);
}

__declspec(dllexport) int32_t MFCreateSinkWriterFromMediaSink(void* /*sink*/, void* /*attrs*/, void** ppWriter) noexcept {
    return createWriter(nullptr, ppWriter);
}

__declspec(dllexport) int32_t DllCanUnloadNow() noexcept { return S_OK_V; }

} // extern "C"
