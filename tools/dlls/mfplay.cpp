// ============================================================================
// MicaNT: Sovereign C:\Windows\System32\mfplay.dll (216th Known DLL!)
// Media Foundation MFPlay Player COM Engine (39-slot IMFPMediaPlayer)
// Disjoint Extended 16-Bit Handle Tag: 0xFF410000ULL (MICA_MFPLAY_HANDLE_TAG)
// Zero direct syscalls (routes via ntdll.dll & kernel32.dll IAT).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtDx938MfpBcprimXiuapOpMica(micant::abi::MicaDx938MfpBcprimXiuapOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;

namespace {

struct MfpPlayerObj {
    void**   lpVtbl;
    uint64_t kHandle;
    uint32_t refCount;
    uint32_t state; // 0=Empty, 1=Stopped, 2=Playing, 3=Paused, 4=Shutdown
};

static void noteMfp(uint32_t arg0) noexcept {
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_MFP_NOTE;
    req.arg0  = arg0;
    (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
}

static int32_t Mfp_QI(void* self, const void* /*riid*/, void** ppv) noexcept {
    if (!self || !ppv) return static_cast<int32_t>(0x80004003u);
    auto* p = static_cast<MfpPlayerObj*>(self);
    __atomic_add_fetch(&p->refCount, 1u, __ATOMIC_RELAXED);
    *ppv = self;
    return 0;
}

static uint32_t Mfp_AddRef(void* self) noexcept {
    if (!self) return 0u;
    auto* p = static_cast<MfpPlayerObj*>(self);
    return __atomic_add_fetch(&p->refCount, 1u, __ATOMIC_RELAXED);
}

static uint32_t Mfp_Release(void* self) noexcept {
    if (!self) return 0u;
    auto* p = static_cast<MfpPlayerObj*>(self);
    uint32_t rem = __atomic_sub_fetch(&p->refCount, 1u, __ATOMIC_ACQ_REL);
    if (rem == 0u) {
        if (p->kHandle != 0ULL) {
            micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
            req.magic  = micant::abi::MICA_M126_MAGIC;
            req.op     = micant::abi::MICA_M126_OP_MFP_CLOSE;
            req.handle = p->kHandle;
            (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
            p->kHandle = 0ULL;
        }
        HeapFree(GetProcessHeap(), 0u, p);
    }
    return rem;
}

static int32_t Mfp_Play(void* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    static_cast<MfpPlayerObj*>(self)->state = 2u;
    noteMfp(1u);
    return 0;
}

static int32_t Mfp_Pause(void* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    static_cast<MfpPlayerObj*>(self)->state = 3u;
    noteMfp(2u);
    return 0;
}

static int32_t Mfp_Stop(void* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    static_cast<MfpPlayerObj*>(self)->state = 1u;
    noteMfp(3u);
    return 0;
}

static int32_t Mfp_GetState(void* self, uint32_t* outState) noexcept {
    if (!self || !outState) return static_cast<int32_t>(0x80070057u);
    *outState = static_cast<MfpPlayerObj*>(self)->state;
    noteMfp(4u);
    return 0;
}

static int32_t Mfp_Shutdown(void* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    static_cast<MfpPlayerObj*>(self)->state = 4u;
    noteMfp(5u);
    return 0;
}

static int32_t Mfp_StubOk(void* /*self*/) noexcept {
    noteMfp(0xFFu);
    return 0;
}

// 39-slot IMFPMediaPlayer COM vtable matching <mfplay.h> (slots 0..38)
static void* g_mfpVtbl[39] = {
    reinterpret_cast<void*>(&Mfp_QI),       // 0: QueryInterface
    reinterpret_cast<void*>(&Mfp_AddRef),   // 1: AddRef
    reinterpret_cast<void*>(&Mfp_Release),  // 2: Release
    reinterpret_cast<void*>(&Mfp_Play),     // 3: Play
    reinterpret_cast<void*>(&Mfp_Pause),    // 4: Pause
    reinterpret_cast<void*>(&Mfp_Stop),     // 5: Stop
    reinterpret_cast<void*>(&Mfp_StubOk),   // 6: FrameStep
    reinterpret_cast<void*>(&Mfp_StubOk),   // 7: SetPosition
    reinterpret_cast<void*>(&Mfp_StubOk),   // 8: GetPosition
    reinterpret_cast<void*>(&Mfp_StubOk),   // 9: GetDuration
    reinterpret_cast<void*>(&Mfp_StubOk),   // 10: SetRate
    reinterpret_cast<void*>(&Mfp_StubOk),   // 11: GetRate
    reinterpret_cast<void*>(&Mfp_StubOk),   // 12: GetSupportedRates
    reinterpret_cast<void*>(&Mfp_GetState), // 13: GetState
    reinterpret_cast<void*>(&Mfp_StubOk),   // 14: CreateMediaItemFromURL
    reinterpret_cast<void*>(&Mfp_StubOk),   // 15: CreateMediaItemFromObject
    reinterpret_cast<void*>(&Mfp_StubOk),   // 16: SetMediaItem
    reinterpret_cast<void*>(&Mfp_StubOk),   // 17: ClearMediaItem
    reinterpret_cast<void*>(&Mfp_StubOk),   // 18: GetMediaItem
    reinterpret_cast<void*>(&Mfp_StubOk),   // 19: GetVolume
    reinterpret_cast<void*>(&Mfp_StubOk),   // 20: SetVolume
    reinterpret_cast<void*>(&Mfp_StubOk),   // 21: GetBalance
    reinterpret_cast<void*>(&Mfp_StubOk),   // 22: SetBalance
    reinterpret_cast<void*>(&Mfp_StubOk),   // 23: GetMute
    reinterpret_cast<void*>(&Mfp_StubOk),   // 24: SetMute
    reinterpret_cast<void*>(&Mfp_StubOk),   // 25: GetNativeVideoSize
    reinterpret_cast<void*>(&Mfp_StubOk),   // 26: GetIdealVideoSize
    reinterpret_cast<void*>(&Mfp_StubOk),   // 27: SetVideoSourceRect
    reinterpret_cast<void*>(&Mfp_StubOk),   // 28: GetVideoSourceRect
    reinterpret_cast<void*>(&Mfp_StubOk),   // 29: SetAspectRatioMode
    reinterpret_cast<void*>(&Mfp_StubOk),   // 30: GetAspectRatioMode
    reinterpret_cast<void*>(&Mfp_StubOk),   // 31: GetVideoWindow
    reinterpret_cast<void*>(&Mfp_StubOk),   // 32: UpdateVideo
    reinterpret_cast<void*>(&Mfp_StubOk),   // 33: SetBorderColor
    reinterpret_cast<void*>(&Mfp_StubOk),   // 34: GetBorderColor
    reinterpret_cast<void*>(&Mfp_StubOk),   // 35: InsertEffect
    reinterpret_cast<void*>(&Mfp_StubOk),   // 36: RemoveEffect
    reinterpret_cast<void*>(&Mfp_StubOk),   // 37: RemoveAllEffects
    reinterpret_cast<void*>(&Mfp_Shutdown), // 38: Shutdown
};

} // namespace

__declspec(dllexport) int32_t MFPCreateMediaPlayer(
    const uint16_t* /*pwszURL*/, int32_t fStartPlayback, uint32_t creationOptions,
    void* /*pCallback*/, void* /*hWnd*/, void** ppMediaPlayer
) noexcept {
    if (!ppMediaPlayer) return static_cast<int32_t>(0x80070057u);
    micant::abi::MicaDx938MfpBcprimXiuapOpReq req{};
    req.magic = micant::abi::MICA_M126_MAGIC;
    req.op    = micant::abi::MICA_M126_OP_MFP_OPEN;
    req.val64 = creationOptions;
    uint64_t st = NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
    if (st != 0ULL || req.handle == 0ULL) return static_cast<int32_t>(0x8007000Eu);

    auto* p = static_cast<MfpPlayerObj*>(HeapAlloc(GetProcessHeap(), 0x00000008u, sizeof(MfpPlayerObj)));
    if (!p) {
        req.op = micant::abi::MICA_M126_OP_MFP_CLOSE;
        (void)NtDx938MfpBcprimXiuapOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    p->lpVtbl   = g_mfpVtbl;
    p->kHandle  = req.handle;
    p->refCount = 1u;
    p->state    = fStartPlayback ? 2u : 1u;
    *ppMediaPlayer = p;
    return 0;
}

__declspec(dllexport) int32_t MFPCreateMediaPlayerA(
    const char* /*pszURL*/, int32_t fStartPlayback, uint32_t creationOptions,
    void* pCallback, void* hWnd, void** ppMediaPlayer
) noexcept {
    return MFPCreateMediaPlayer(nullptr, fStartPlayback, creationOptions, pCallback, hWnd, ppMediaPlayer);
}

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept {
    return 1;
}

} // extern "C"
