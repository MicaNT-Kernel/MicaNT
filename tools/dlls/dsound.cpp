/**
 * @file dsound.cpp
 * @brief Sovereign Windows NT x64 DirectSound 8 Hardware Audio COM DLL
 *        (C:\Windows\System32\dsound.dll, 58th Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct syscall instructions (-Wall -Wextra -Werror):
 * Dynamically imports ONLY ntdll.dll & kernel32.dll via PE32+ IAT, providing binary-exact
 * <dsound.h> COM vtables for IDirectSound8 (12 slots) and IDirectSoundBuffer8 (24 slots)
 * backed by Ring-0 BareMetalM86Engine (handle tag 0x90, SSN 0x11C) and live heap PCM buffers.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtCabMprXInputDsoundOpMica(micant::abi::MicaCabMprXInputDsoundOpReq* req, uint32_t reqLen) noexcept;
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

inline constexpr int32_t DS_OK                 = 0;
inline constexpr int32_t DSERR_INVALIDPARAM    = static_cast<int32_t>(0x80070057u);
inline constexpr int32_t DSERR_OUTOFMEMORY     = static_cast<int32_t>(0x8007000Eu);
inline constexpr int32_t DSERR_GENERIC         = static_cast<int32_t>(0x80004005u);
inline constexpr int32_t DSERR_NOINTERFACE     = static_cast<int32_t>(0x80004002u);

struct MicaWaveFormatEx {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
    uint16_t cbSize;
};

struct MicaDsBufferDesc {
    uint32_t          dwSize;
    uint32_t          dwFlags;
    uint32_t          dwBufferBytes;
    uint32_t          dwReserved;
    MicaWaveFormatEx* lpwfxFormat;
    uint8_t           guid3DAlgorithm[16];
};
static_assert(sizeof(MicaDsBufferDesc) == 40, "DSBUFFERDESC must be 40 bytes");

struct MicaDsCaps {
    uint32_t dwSize;
    uint32_t dwFlags;
    uint32_t dwMinSecondarySampleRate;
    uint32_t dwMaxSecondarySampleRate;
    uint32_t dwPrimaryBuffers;
    uint32_t dwMaxHwMixingAllBuffers;
    uint32_t dwMaxHwMixingStaticBuffers;
    uint32_t dwMaxHwMixingStreamingBuffers;
    uint32_t dwFreeHwMixingAllBuffers;
    uint32_t dwFreeHwMixingStaticBuffers;
    uint32_t dwFreeHwMixingStreamingBuffers;
    uint32_t dwMaxHw3DAllBuffers;
    uint32_t dwMaxHw3DStaticBuffers;
    uint32_t dwMaxHw3DStreamingBuffers;
    uint32_t dwFreeHw3DAllBuffers;
    uint32_t dwFreeHw3DStaticBuffers;
    uint32_t dwFreeHw3DStreamingBuffers;
    uint32_t dwTotalHwMemBytes;
    uint32_t dwFreeHwMemBytes;
    uint32_t dwMaxContigFreeHwMemBytes;
    uint32_t dwUnlockTransferRateHwBuffers;
    uint32_t dwPlayCpuOverheadSwBuffers;
    uint32_t dwReserved1;
    uint32_t dwReserved2;
};

struct MicaDsbCaps {
    uint32_t dwSize;
    uint32_t dwFlags;
    uint32_t dwBufferBytes;
    uint32_t dwUnlockTransferRate;
    uint32_t dwPlayCpuOverhead;
};

// Forward declare buffer COM object & vtable
struct MicaDSoundBufObj;
struct MicaDSoundDevObj;

struct MicaIDirectSoundBuffer8Vtbl {
    int32_t  (*QueryInterface)(MicaDSoundBufObj*, const void*, void**) noexcept;      // 0
    uint32_t (*AddRef)(MicaDSoundBufObj*) noexcept;                                    // 1
    uint32_t (*Release)(MicaDSoundBufObj*) noexcept;                                   // 2
    int32_t  (*GetCaps)(MicaDSoundBufObj*, MicaDsbCaps*) noexcept;                     // 3
    int32_t  (*GetCurrentPosition)(MicaDSoundBufObj*, uint32_t*, uint32_t*) noexcept;  // 4
    int32_t  (*GetFormat)(MicaDSoundBufObj*, MicaWaveFormatEx*, uint32_t, uint32_t*) noexcept; // 5
    int32_t  (*GetVolume)(MicaDSoundBufObj*, int32_t*) noexcept;                       // 6
    int32_t  (*GetPan)(MicaDSoundBufObj*, int32_t*) noexcept;                          // 7
    int32_t  (*GetFrequency)(MicaDSoundBufObj*, uint32_t*) noexcept;                   // 8
    int32_t  (*GetStatus)(MicaDSoundBufObj*, uint32_t*) noexcept;                      // 9
    int32_t  (*Initialize)(MicaDSoundBufObj*, void*, const MicaDsBufferDesc*) noexcept;// 10
    int32_t  (*Lock)(MicaDSoundBufObj*, uint32_t, uint32_t, void**, uint32_t*, void**, uint32_t*, uint32_t) noexcept; // 11
    int32_t  (*Play)(MicaDSoundBufObj*, uint32_t, uint32_t, uint32_t) noexcept;        // 12
    int32_t  (*SetCurrentPosition)(MicaDSoundBufObj*, uint32_t) noexcept;              // 13
    int32_t  (*SetFormat)(MicaDSoundBufObj*, const MicaWaveFormatEx*) noexcept;        // 14
    int32_t  (*SetVolume)(MicaDSoundBufObj*, int32_t) noexcept;                        // 15
    int32_t  (*SetPan)(MicaDSoundBufObj*, int32_t) noexcept;                           // 16
    int32_t  (*SetFrequency)(MicaDSoundBufObj*, uint32_t) noexcept;                    // 17
    int32_t  (*Stop)(MicaDSoundBufObj*) noexcept;                                      // 18
    int32_t  (*Unlock)(MicaDSoundBufObj*, void*, uint32_t, void*, uint32_t) noexcept;  // 19
    int32_t  (*Restore)(MicaDSoundBufObj*) noexcept;                                   // 20
    int32_t  (*SetFX)(MicaDSoundBufObj*, uint32_t, void*, uint32_t*) noexcept;         // 21
    int32_t  (*AcquireResources)(MicaDSoundBufObj*, uint32_t, uint32_t, uint32_t*) noexcept; // 22
    int32_t  (*GetObjectInPath)(MicaDSoundBufObj*, const void*, uint32_t, const void*, void**) noexcept; // 23
};

struct MicaDSoundBufObj {
    const MicaIDirectSoundBuffer8Vtbl* lpVtbl;
    uint32_t         refCount;
    uint64_t         kHandle;
    uint32_t         flags;
    uint32_t         bufferBytes;
    int32_t          pan;
    uint32_t         frequency;
    MicaWaveFormatEx fmt;
    uint8_t*         pcmData;
};

struct MicaIDirectSound8Vtbl {
    int32_t  (*QueryInterface)(MicaDSoundDevObj*, const void*, void**) noexcept;       // 0
    uint32_t (*AddRef)(MicaDSoundDevObj*) noexcept;                                    // 1
    uint32_t (*Release)(MicaDSoundDevObj*) noexcept;                                   // 2
    int32_t  (*CreateSoundBuffer)(MicaDSoundDevObj*, const MicaDsBufferDesc*, void**, void*) noexcept; // 3
    int32_t  (*GetCaps)(MicaDSoundDevObj*, MicaDsCaps*) noexcept;                      // 4
    int32_t  (*DuplicateSoundBuffer)(MicaDSoundDevObj*, MicaDSoundBufObj*, void**) noexcept; // 5
    int32_t  (*SetCooperativeLevel)(MicaDSoundDevObj*, void*, uint32_t) noexcept;      // 6
    int32_t  (*Compact)(MicaDSoundDevObj*) noexcept;                                   // 7
    int32_t  (*GetSpeakerConfig)(MicaDSoundDevObj*, uint32_t*) noexcept;               // 8
    int32_t  (*SetSpeakerConfig)(MicaDSoundDevObj*, uint32_t) noexcept;                // 9
    int32_t  (*Initialize)(MicaDSoundDevObj*, const void*) noexcept;                   // 10
    int32_t  (*VerifyCertification)(MicaDSoundDevObj*, uint32_t*) noexcept;            // 11
};

struct MicaDSoundDevObj {
    const MicaIDirectSound8Vtbl* lpVtbl;
    uint32_t refCount;
    uint64_t kHandle;
    uint32_t speakerConfig;
};

// ---------------- IDirectSoundBuffer8 methods ----------------

static uint32_t DsbAddRef(MicaDSoundBufObj* self) noexcept {
    return self ? ++self->refCount : 0u;
}

static int32_t DsbQueryInterface(MicaDSoundBufObj* self, const void* riid, void** ppv) noexcept {
    if (!self || !riid || !ppv) return DSERR_INVALIDPARAM;
    *ppv = self;
    DsbAddRef(self);
    return DS_OK;
}

static uint32_t DsbRelease(MicaDSoundBufObj* self) noexcept {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        micant::abi::MicaCabMprXInputDsoundOpReq req{};
        req.op     = micant::abi::MICA_M86_OP_DSOUND_CLOSE_BUF;
        req.handle = self->kHandle;
        (void)NtCabMprXInputDsoundOpMica(&req, sizeof(req));
        if (self->pcmData) HeapFree(GetProcessHeap(), 0u, self->pcmData);
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

static int32_t DsbGetCaps(MicaDSoundBufObj* self, MicaDsbCaps* caps) noexcept {
    if (!self || !caps || caps->dwSize < sizeof(MicaDsbCaps)) return DSERR_INVALIDPARAM;
    caps->dwFlags              = self->flags;
    caps->dwBufferBytes        = self->bufferBytes;
    caps->dwUnlockTransferRate = 4096u;
    caps->dwPlayCpuOverhead    = 0u;
    return DS_OK;
}

static int32_t DsbGetCurrentPosition(MicaDSoundBufObj* self, uint32_t* pPlay, uint32_t* pWrite) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_GET_POS;
    req.handle = self->kHandle;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_GENERIC;
    if (pPlay)  *pPlay  = req.param1;
    if (pWrite) *pWrite = req.param2;
    return DS_OK;
}

static int32_t DsbGetFormat(MicaDSoundBufObj* self, MicaWaveFormatEx* pFmt, uint32_t szAlloc, uint32_t* pWritten) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    if (pWritten) *pWritten = sizeof(MicaWaveFormatEx);
    if (!pFmt) return DS_OK;
    if (szAlloc < sizeof(MicaWaveFormatEx)) return DSERR_INVALIDPARAM;
    *pFmt = self->fmt;
    return DS_OK;
}

static int32_t DsbGetVolume(MicaDSoundBufObj* self, int32_t* pVol) noexcept {
    if (!self || !pVol) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_GET_VOL;
    req.handle = self->kHandle;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_GENERIC;
    *pVol = static_cast<int32_t>(req.param1);
    return DS_OK;
}

static int32_t DsbGetPan(MicaDSoundBufObj* self, int32_t* pPan) noexcept {
    if (!self || !pPan) return DSERR_INVALIDPARAM;
    *pPan = self->pan;
    return DS_OK;
}

static int32_t DsbGetFrequency(MicaDSoundBufObj* self, uint32_t* pFreq) noexcept {
    if (!self || !pFreq) return DSERR_INVALIDPARAM;
    *pFreq = self->frequency;
    return DS_OK;
}

static int32_t DsbGetStatus(MicaDSoundBufObj* self, uint32_t* pStatus) noexcept {
    if (!self || !pStatus) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_GET_POS;
    req.handle = self->kHandle;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_GENERIC;
    *pStatus = req.param3;
    return DS_OK;
}

static int32_t DsbInitialize(MicaDSoundBufObj*, void*, const MicaDsBufferDesc*) noexcept { return DS_OK; }

static int32_t DsbLock(
    MicaDSoundBufObj* self,
    uint32_t dwOffset, uint32_t dwBytes,
    void** ppvAudioPtr1, uint32_t* pdwAudioBytes1,
    void** ppvAudioPtr2, uint32_t* pdwAudioBytes2,
    uint32_t dwFlags
) noexcept {
    if (!self || !self->pcmData || !ppvAudioPtr1 || !pdwAudioBytes1) return DSERR_INVALIDPARAM;
    if ((dwFlags & 0x00000002u) != 0u) { // DSBLOCK_ENTIREBUFFER
        dwOffset = 0u;
        dwBytes  = self->bufferBytes;
    }
    if (dwOffset >= self->bufferBytes || dwBytes == 0u || dwBytes > self->bufferBytes) {
        return DSERR_INVALIDPARAM;
    }
    uint32_t first = self->bufferBytes - dwOffset;
    if (first > dwBytes) first = dwBytes;
    *ppvAudioPtr1    = self->pcmData + dwOffset;
    *pdwAudioBytes1  = first;
    uint32_t rem = dwBytes - first;
    if (ppvAudioPtr2) *ppvAudioPtr2 = (rem > 0u) ? self->pcmData : nullptr;
    if (pdwAudioBytes2) *pdwAudioBytes2 = rem;
    return DS_OK;
}

static int32_t DsbPlay(MicaDSoundBufObj* self, uint32_t /*dwReserved1*/, uint32_t dwPriority, uint32_t dwFlags) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_PLAY;
    req.handle = self->kHandle;
    req.param1 = dwPriority;
    req.flags  = dwFlags;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_GENERIC;
    return DS_OK;
}

static int32_t DsbSetCurrentPosition(MicaDSoundBufObj* self, uint32_t pos) noexcept {
    if (!self || pos >= self->bufferBytes) return DSERR_INVALIDPARAM;
    return DS_OK;
}

static int32_t DsbSetFormat(MicaDSoundBufObj* self, const MicaWaveFormatEx* pFmt) noexcept {
    if (!self || !pFmt) return DSERR_INVALIDPARAM;
    self->fmt       = *pFmt;
    self->frequency = pFmt->nSamplesPerSec;
    return DS_OK;
}

static int32_t DsbSetVolume(MicaDSoundBufObj* self, int32_t lVolume) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_SET_VOL;
    req.handle = self->kHandle;
    req.param1 = static_cast<uint32_t>(lVolume);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_INVALIDPARAM;
    return DS_OK;
}

static int32_t DsbSetPan(MicaDSoundBufObj* self, int32_t lPan) noexcept {
    if (!self || lPan < -10000 || lPan > 10000) return DSERR_INVALIDPARAM;
    self->pan = lPan;
    return DS_OK;
}

static int32_t DsbSetFrequency(MicaDSoundBufObj* self, uint32_t dwFreq) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    self->frequency = dwFreq ? dwFreq : self->fmt.nSamplesPerSec;
    return DS_OK;
}

static int32_t DsbStop(MicaDSoundBufObj* self) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_STOP;
    req.handle = self->kHandle;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_GENERIC;
    return DS_OK;
}

static int32_t DsbUnlock(
    MicaDSoundBufObj* self,
    void* pvAudioPtr1, uint32_t dwAudioBytes1,
    void* pvAudioPtr2, uint32_t dwAudioBytes2
) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    uint32_t sum = 0x811C9DC5u;
    if (pvAudioPtr1) {
        const auto* p = static_cast<const uint8_t*>(pvAudioPtr1);
        for (uint32_t i = 0u; i < dwAudioBytes1; ++i) sum = (sum ^ p[i]) * 16777619u;
    }
    if (pvAudioPtr2) {
        const auto* p = static_cast<const uint8_t*>(pvAudioPtr2);
        for (uint32_t i = 0u; i < dwAudioBytes2; ++i) sum = (sum ^ p[i]) * 16777619u;
    }
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_COMMIT_PCM;
    req.handle = self->kHandle;
    req.param2 = dwAudioBytes1 + dwAudioBytes2;
    req.param3 = sum;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_GENERIC;
    return DS_OK;
}

static int32_t DsbRestore(MicaDSoundBufObj* self) noexcept { return self ? DS_OK : DSERR_INVALIDPARAM; }
static int32_t DsbSetFX(MicaDSoundBufObj* self, uint32_t, void*, uint32_t*) noexcept { return self ? DS_OK : DSERR_INVALIDPARAM; }
static int32_t DsbAcquireResources(MicaDSoundBufObj* self, uint32_t, uint32_t, uint32_t*) noexcept { return self ? DS_OK : DSERR_INVALIDPARAM; }
static int32_t DsbGetObjectInPath(MicaDSoundBufObj*, const void*, uint32_t, const void*, void** ppv) noexcept {
    if (ppv) *ppv = nullptr;
    return DSERR_NOINTERFACE;
}

static const MicaIDirectSoundBuffer8Vtbl g_dsb8Vtbl = {
    &DsbQueryInterface,
    &DsbAddRef,
    &DsbRelease,
    &DsbGetCaps,
    &DsbGetCurrentPosition,
    &DsbGetFormat,
    &DsbGetVolume,
    &DsbGetPan,
    &DsbGetFrequency,
    &DsbGetStatus,
    &DsbInitialize,
    &DsbLock,
    &DsbPlay,
    &DsbSetCurrentPosition,
    &DsbSetFormat,
    &DsbSetVolume,
    &DsbSetPan,
    &DsbSetFrequency,
    &DsbStop,
    &DsbUnlock,
    &DsbRestore,
    &DsbSetFX,
    &DsbAcquireResources,
    &DsbGetObjectInPath,
};

// ---------------- IDirectSound8 methods ----------------

static uint32_t DsAddRef(MicaDSoundDevObj* self) noexcept {
    return self ? ++self->refCount : 0u;
}

static int32_t DsQueryInterface(MicaDSoundDevObj* self, const void* riid, void** ppv) noexcept {
    if (!self || !riid || !ppv) return DSERR_INVALIDPARAM;
    *ppv = self;
    DsAddRef(self);
    return DS_OK;
}

static uint32_t DsRelease(MicaDSoundDevObj* self) noexcept {
    if (!self) return 0u;
    uint32_t r = --self->refCount;
    if (r == 0u) {
        micant::abi::MicaCabMprXInputDsoundOpReq req{};
        req.op     = micant::abi::MICA_M86_OP_DSOUND_CLOSE_DEV;
        req.handle = self->kHandle;
        (void)NtCabMprXInputDsoundOpMica(&req, sizeof(req));
        HeapFree(GetProcessHeap(), 0u, self);
    }
    return r;
}

static int32_t DsCreateSoundBuffer(
    MicaDSoundDevObj* self,
    const MicaDsBufferDesc* pcDSBufferDesc,
    void** ppDSBuffer,
    void* pUnkOuter
) noexcept {
    if (!self || !pcDSBufferDesc || !ppDSBuffer || pUnkOuter != nullptr) return DSERR_INVALIDPARAM;
    *ppDSBuffer = nullptr;
    uint32_t bufBytes = pcDSBufferDesc->dwBufferBytes ? pcDSBufferDesc->dwBufferBytes : 4096u;
    MicaWaveFormatEx fmt{};
    if (pcDSBufferDesc->lpwfxFormat) {
        fmt = *pcDSBufferDesc->lpwfxFormat;
    } else {
        fmt.wFormatTag      = 1u;
        fmt.nChannels       = 2u;
        fmt.nSamplesPerSec  = 44100u;
        fmt.wBitsPerSample  = 16u;
        fmt.nBlockAlign     = 4u;
        fmt.nAvgBytesPerSec = 176400u;
    }

    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op     = micant::abi::MICA_M86_OP_DSOUND_CREATE_BUF;
    req.handle = self->kHandle;
    req.flags  = pcDSBufferDesc->dwFlags;
    req.param1 = bufBytes;
    req.param2 = fmt.nSamplesPerSec;
    req.param3 = static_cast<uint32_t>(fmt.nChannels) | (static_cast<uint32_t>(fmt.wBitsPerSample) << 16);
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle2 == 0ULL) {
        return DSERR_GENERIC;
    }

    auto* obj = static_cast<MicaDSoundBufObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MicaDSoundBufObj)));
    if (!obj) {
        micant::abi::MicaCabMprXInputDsoundOpReq cl{};
        cl.op     = micant::abi::MICA_M86_OP_DSOUND_CLOSE_BUF;
        cl.handle = req.handle2;
        (void)NtCabMprXInputDsoundOpMica(&cl, sizeof(cl));
        return DSERR_OUTOFMEMORY;
    }
    auto* pcm = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 8u, bufBytes));
    if (!pcm) {
        HeapFree(GetProcessHeap(), 0u, obj);
        micant::abi::MicaCabMprXInputDsoundOpReq cl{};
        cl.op     = micant::abi::MICA_M86_OP_DSOUND_CLOSE_BUF;
        cl.handle = req.handle2;
        (void)NtCabMprXInputDsoundOpMica(&cl, sizeof(cl));
        return DSERR_OUTOFMEMORY;
    }

    obj->lpVtbl      = &g_dsb8Vtbl;
    obj->refCount    = 1u;
    obj->kHandle     = req.handle2;
    obj->flags       = pcDSBufferDesc->dwFlags;
    obj->bufferBytes = bufBytes;
    obj->pan         = 0;
    obj->frequency   = fmt.nSamplesPerSec;
    obj->fmt         = fmt;
    obj->pcmData     = pcm;
    *ppDSBuffer = obj;
    return DS_OK;
}

static int32_t DsGetCaps(MicaDSoundDevObj* self, MicaDsCaps* caps) noexcept {
    if (!self || !caps || caps->dwSize < sizeof(MicaDsCaps)) return DSERR_INVALIDPARAM;
    uint32_t sz = caps->dwSize;
    memset(caps, 0, sz);
    caps->dwSize                         = sz;
    caps->dwFlags                        = 0x00000F1Fu; // Primary + Secondary 16-bit Stereo + ContinuousRate
    caps->dwMinSecondarySampleRate       = 8000u;
    caps->dwMaxSecondarySampleRate       = 192000u;
    caps->dwPrimaryBuffers               = 1u;
    caps->dwMaxHwMixingAllBuffers        = 32u;
    caps->dwMaxHwMixingStaticBuffers     = 16u;
    caps->dwMaxHwMixingStreamingBuffers  = 16u;
    caps->dwFreeHwMixingAllBuffers       = 30u;
    caps->dwFreeHwMixingStaticBuffers    = 15u;
    caps->dwFreeHwMixingStreamingBuffers = 15u;
    caps->dwTotalHwMemBytes              = 16u * 1024u * 1024u;
    caps->dwFreeHwMemBytes               = 15u * 1024u * 1024u;
    return DS_OK;
}

static int32_t DsDuplicateSoundBuffer(MicaDSoundDevObj* self, MicaDSoundBufObj* src, void** ppDst) noexcept {
    if (!self || !src || !ppDst) return DSERR_INVALIDPARAM;
    MicaDsBufferDesc desc{};
    desc.dwSize        = sizeof(desc);
    desc.dwFlags       = src->flags;
    desc.dwBufferBytes = src->bufferBytes;
    desc.lpwfxFormat   = &src->fmt;
    int32_t hr = DsCreateSoundBuffer(self, &desc, ppDst, nullptr);
    if (hr == DS_OK && *ppDst) {
        auto* dst = static_cast<MicaDSoundBufObj*>(*ppDst);
        if (dst->pcmData && src->pcmData) memcpy(dst->pcmData, src->pcmData, src->bufferBytes);
    }
    return hr;
}

static int32_t DsSetCooperativeLevel(MicaDSoundDevObj* self, void* hwnd, uint32_t dwLevel) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op      = micant::abi::MICA_M86_OP_DSOUND_SET_COOP;
    req.handle  = self->kHandle;
    req.handle2 = reinterpret_cast<uint64_t>(hwnd);
    req.param1  = dwLevel;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u) return DSERR_INVALIDPARAM;
    return DS_OK;
}

static int32_t DsCompact(MicaDSoundDevObj* self) noexcept { return self ? DS_OK : DSERR_INVALIDPARAM; }

static int32_t DsGetSpeakerConfig(MicaDSoundDevObj* self, uint32_t* pCfg) noexcept {
    if (!self || !pCfg) return DSERR_INVALIDPARAM;
    *pCfg = self->speakerConfig;
    return DS_OK;
}

static int32_t DsSetSpeakerConfig(MicaDSoundDevObj* self, uint32_t cfg) noexcept {
    if (!self) return DSERR_INVALIDPARAM;
    self->speakerConfig = cfg;
    return DS_OK;
}

static int32_t DsInitialize(MicaDSoundDevObj*, const void*) noexcept { return DS_OK; }

static int32_t DsVerifyCertification(MicaDSoundDevObj* self, uint32_t* pCert) noexcept {
    if (!self || !pCert) return DSERR_INVALIDPARAM;
    *pCert = 0u; // DS_CERTIFIED
    return DS_OK;
}

static const MicaIDirectSound8Vtbl g_ds8Vtbl = {
    &DsQueryInterface,
    &DsAddRef,
    &DsRelease,
    &DsCreateSoundBuffer,
    &DsGetCaps,
    &DsDuplicateSoundBuffer,
    &DsSetCooperativeLevel,
    &DsCompact,
    &DsGetSpeakerConfig,
    &DsSetSpeakerConfig,
    &DsInitialize,
    &DsVerifyCertification,
};

} // namespace

__declspec(dllexport) int32_t DirectSoundCreate8(
    const void* /*pcGuidDevice*/,
    void** ppDS8,
    void* pUnkOuter
) noexcept {
    if (!ppDS8 || pUnkOuter != nullptr) return DSERR_INVALIDPARAM;
    *ppDS8 = nullptr;
    micant::abi::MicaCabMprXInputDsoundOpReq req{};
    req.op = micant::abi::MICA_M86_OP_DSOUND_CREATE_DEV;
    if (NtCabMprXInputDsoundOpMica(&req, sizeof(req)) != 0ULL || req.status != 0u || req.handle == 0ULL) {
        return DSERR_GENERIC;
    }
    auto* dev = static_cast<MicaDSoundDevObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(MicaDSoundDevObj)));
    if (!dev) {
        micant::abi::MicaCabMprXInputDsoundOpReq cl{};
        cl.op     = micant::abi::MICA_M86_OP_DSOUND_CLOSE_DEV;
        cl.handle = req.handle;
        (void)NtCabMprXInputDsoundOpMica(&cl, sizeof(cl));
        return DSERR_OUTOFMEMORY;
    }
    dev->lpVtbl        = &g_ds8Vtbl;
    dev->refCount      = 1u;
    dev->kHandle       = req.handle;
    dev->speakerConfig = 0x00000005u; // DSSPEAKER_STEREO
    *ppDS8 = dev;
    SetLastError(0u);
    return DS_OK;
}

__declspec(dllexport) int32_t DirectSoundCreate(
    const void* pcGuidDevice,
    void** ppDS,
    void* pUnkOuter
) noexcept {
    return DirectSoundCreate8(pcGuidDevice, ppDS, pUnkOuter);
}

__declspec(dllexport) int32_t DirectSoundEnumerateW(void* pDSEnumCallback, void* pContext) noexcept {
    if (!pDSEnumCallback) return DSERR_INVALIDPARAM;
    using EnumCbW = int32_t (*)(void*, const wchar_t*, const wchar_t*, void*);
    auto cb = reinterpret_cast<EnumCbW>(pDSEnumCallback);
    cb(nullptr, L"MicaNT Sovereign HD Audio", L"hdaudio.sys", pContext);
    return DS_OK;
}

__declspec(dllexport) int32_t DirectSoundEnumerateA(void* pDSEnumCallback, void* pContext) noexcept {
    if (!pDSEnumCallback) return DSERR_INVALIDPARAM;
    using EnumCbA = int32_t (*)(void*, const char*, const char*, void*);
    auto cb = reinterpret_cast<EnumCbA>(pDSEnumCallback);
    cb(nullptr, "MicaNT Sovereign HD Audio", "hdaudio.sys", pContext);
    return DS_OK;
}

__declspec(dllexport) int32_t DirectSoundCaptureCreate8(
    const void* pcGuidDevice,
    void** ppDSC8,
    void* pUnkOuter
) noexcept {
    return DirectSoundCreate8(pcGuidDevice, ppDSC8, pUnkOuter);
}

} // extern "C"
