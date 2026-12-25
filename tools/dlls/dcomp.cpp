// ============================================================================
// MicaNT: Sovereign System32 dcomp.dll (125th Sovereign Known System32 DLL!)
// Zero direct syscalls: routes DirectComposition 0xF6 device & surface handles
// via ntdll!NtDmoDdDcDciOpMica and COM allocation via kernel32!LocalAlloc/Free.
// Binary-exact <dcomp.h> 27-slot IDCompositionDevice & 40B FrameStatistics ABI.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtDmoDdDcDciOpMica(
    micant::abi::MicaDmoDdDcDciOpReq* req,
    uint32_t reqLen
) noexcept;
__declspec(dllimport) void* LocalAlloc(uint32_t uFlags, size_t uBytes) noexcept;
__declspec(dllimport) void* LocalFree(void* hMem) noexcept;
}

namespace {

struct DCompFrameStats {
    int64_t  lastFrameTime;            // 0
    uint32_t currentRateNum;           // 8
    uint32_t currentRateDen;           // 12
    int64_t  currentTime;              // 16
    int64_t  timeFrequency;            // 24
    int64_t  nextEstimatedFrameTime;   // 32
};
static_assert(sizeof(DCompFrameStats) == 40u, "DCOMPOSITION_FRAME_STATISTICS must be 40 bytes");

uint64_t openDCompHandle(uint32_t kind, uint32_t flags, const char* lbl) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic = micant::abi::MICA_M103_MAGIC;
    req.op    = micant::abi::MICA_M103_OP_DCOMP_OPEN;
    req.arg0  = kind;
    req.flags = flags;
    if (lbl) {
        size_t i = 0;
        while (lbl[i] && i + 1u < sizeof(req.text)) { req.text[i] = lbl[i]; ++i; }
    }
    if (NtDmoDdDcDciOpMica(&req, sizeof(req)) != 0ULL) return 0ULL;
    return req.handle;
}

void closeDCompHandle(uint64_t h) noexcept {
    if (!h) return;
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic  = micant::abi::MICA_M103_MAGIC;
    req.op     = micant::abi::MICA_M103_OP_DCOMP_CLOSE;
    req.handle = h;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
}

struct MicaDCompDevice;
struct MicaDCompDeviceVtbl {
    // 0..2: IUnknown
    int32_t  (*QueryInterface)(MicaDCompDevice*, const void*, void**) noexcept;
    uint32_t (*AddRef)(MicaDCompDevice*) noexcept;
    uint32_t (*Release)(MicaDCompDevice*) noexcept;
    // 3..26: 24 IDCompositionDevice methods
    int32_t  (*Commit)(MicaDCompDevice*) noexcept;
    int32_t  (*WaitForCommitCompletion)(MicaDCompDevice*) noexcept;
    int32_t  (*GetFrameStatistics)(MicaDCompDevice*, DCompFrameStats*) noexcept;
    int32_t  (*CreateTargetForHwnd)(MicaDCompDevice*, void*, int32_t, void**) noexcept;
    int32_t  (*CreateVisual)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateSurface)(MicaDCompDevice*, uint32_t, uint32_t, uint32_t, uint32_t, void**) noexcept;
    int32_t  (*CreateVirtualSurface)(MicaDCompDevice*, uint32_t, uint32_t, uint32_t, uint32_t, void**) noexcept;
    int32_t  (*CreateSurfaceFromHandle)(MicaDCompDevice*, void*, void**) noexcept;
    int32_t  (*CreateSurfaceFromHwnd)(MicaDCompDevice*, void*, void**) noexcept;
    int32_t  (*CreateTranslateTransform)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateScaleTransform)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateRotateTransform)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateSkewTransform)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateMatrixTransform)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateTransformGroup)(MicaDCompDevice*, void**, uint32_t, void**) noexcept;
    int32_t  (*CreateTranslateTransform3D)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateScaleTransform3D)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateRotateTransform3D)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateMatrixTransform3D)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateTransform3DGroup)(MicaDCompDevice*, void**, uint32_t, void**) noexcept;
    int32_t  (*CreateEffectGroup)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateRectangleClip)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CreateAnimation)(MicaDCompDevice*, void**) noexcept;
    int32_t  (*CheckDeviceState)(MicaDCompDevice*, int32_t*) noexcept;
};
static_assert(sizeof(MicaDCompDeviceVtbl) == 27u * sizeof(void*), "IDCompositionDeviceVtbl must be 27 slots");

struct MicaDCompDevice {
    const MicaDCompDeviceVtbl* lpVtbl;
    volatile uint32_t          refCount;
    uint64_t                   kHandle;
    uint64_t                   commitCount;
};

int32_t dcQI(MicaDCompDevice* self, const void*, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}
uint32_t dcAddRef(MicaDCompDevice* self) noexcept { return __atomic_add_fetch(&self->refCount, 1u, __ATOMIC_RELAXED); }
uint32_t dcRelease(MicaDCompDevice* self) noexcept {
    uint32_t r = __atomic_sub_fetch(&self->refCount, 1u, __ATOMIC_ACQ_REL);
    if (r == 0u) { closeDCompHandle(self->kHandle); LocalFree(self); }
    return r;
}
int32_t dcCommit(MicaDCompDevice* self) noexcept {
    micant::abi::MicaDmoDdDcDciOpReq req{};
    req.magic  = micant::abi::MICA_M103_MAGIC;
    req.op     = micant::abi::MICA_M103_OP_DCOMP_COMMIT;
    req.handle = self->kHandle;
    (void)NtDmoDdDcDciOpMica(&req, sizeof(req));
    self->commitCount = req.result0;
    return 0;
}
int32_t dcWaitCommit(MicaDCompDevice*) noexcept { return 0; }
int32_t dcFrameStats(MicaDCompDevice* self, DCompFrameStats* st) noexcept {
    if (!st) return static_cast<int32_t>(0x80004003u);
    st->lastFrameTime          = static_cast<int64_t>(self->commitCount * 166667ULL);
    st->currentRateNum         = 60u;
    st->currentRateDen         = 1u;
    st->currentTime            = st->lastFrameTime + 1000LL;
    st->timeFrequency          = 10000000LL;
    st->nextEstimatedFrameTime = st->lastFrameTime + 166667LL;
    return 0;
}
int32_t dcCheckState(MicaDCompDevice*, int32_t* pfValid) noexcept {
    if (!pfValid) return static_cast<int32_t>(0x80004003u);
    *pfValid = 1;
    return 0;
}
int32_t dcStubNotImpl(MicaDCompDevice*, ...) noexcept { return static_cast<int32_t>(0x80004001u); }

static const MicaDCompDeviceVtbl kDCompDevVtbl {
    &dcQI, &dcAddRef, &dcRelease,
    &dcCommit, &dcWaitCommit, &dcFrameStats,
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void*, int32_t, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, uint32_t, uint32_t, uint32_t, uint32_t, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, uint32_t, uint32_t, uint32_t, uint32_t, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**, uint32_t, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**, uint32_t, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    reinterpret_cast<int32_t(*)(MicaDCompDevice*, void**) noexcept>(&dcStubNotImpl),
    &dcCheckState
};

int32_t createDCompDeviceImpl(void** ppDev, uint32_t ver) noexcept {
    if (!ppDev) return static_cast<int32_t>(0x80004003u);
    *ppDev = nullptr;
    uint64_t kh = openDCompHandle(1u, ver, "DCompDevice");
    if (!kh) return static_cast<int32_t>(0x8007000Eu);
    auto* obj = static_cast<MicaDCompDevice*>(LocalAlloc(0x0040u, sizeof(MicaDCompDevice)));
    if (!obj) { closeDCompHandle(kh); return static_cast<int32_t>(0x8007000Eu); }
    obj->lpVtbl      = &kDCompDevVtbl;
    obj->refCount    = 1u;
    obj->kHandle     = kh;
    obj->commitCount = 0ULL;
    *ppDev = obj;
    return 0;
}

} // namespace

extern "C" {

int32_t DllMain(void*, uint32_t, void*) noexcept {
    return 1;
}

__declspec(dllexport) int32_t DCompositionCreateDevice(void* /*dxgiDev*/, const void* /*iid*/, void** dcompDev) noexcept {
    return createDCompDeviceImpl(dcompDev, 1u);
}

__declspec(dllexport) int32_t DCompositionCreateDevice2(void* /*rendDev*/, const void* /*iid*/, void** dcompDev) noexcept {
    return createDCompDeviceImpl(dcompDev, 2u);
}

__declspec(dllexport) int32_t DCompositionCreateDevice3(void* /*rendDev*/, const void* /*iid*/, void** dcompDev) noexcept {
    return createDCompDeviceImpl(dcompDev, 3u);
}

__declspec(dllexport) int32_t DCompositionCreateSurfaceHandle(
    uint32_t desiredAccess,
    void* /*securityAttributes*/,
    void** surfaceHandle
) noexcept {
    if (!surfaceHandle) return static_cast<int32_t>(0x80004003u);
    *surfaceHandle = nullptr;
    uint64_t kh = openDCompHandle(2u, desiredAccess, "DCompSurface");
    if (!kh) return static_cast<int32_t>(0x8007000Eu);
    *surfaceHandle = reinterpret_cast<void*>(kh);
    return 0;
}

__declspec(dllexport) int32_t DCompositionAttachMouseWheelToHwnd(void* /*visual*/, void* /*hwnd*/, int32_t /*enable*/) noexcept {
    return 0;
}

__declspec(dllexport) int32_t DCompositionAttachMouseDragToHwnd(void* /*visual*/, void* /*hwnd*/, int32_t /*enable*/) noexcept {
    return 0;
}

__declspec(dllexport) int32_t DwmFlush() noexcept {
    return 0;
}

__declspec(dllexport) int32_t DwmEnableMMCSS(int32_t /*fEnableMMCSS*/) noexcept {
    return 0;
}

} // extern "C"
