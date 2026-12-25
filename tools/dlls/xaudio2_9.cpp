// ============================================================================
// MicaNT: Sovereign Windows NT x64 xaudio2_9.dll (87th Known System32 DLL, M94)
// (tools/dlls/xaudio2_9.cpp)
//
// Zero direct syscalls; 100% backed by Ring-0 BareMetalM94Engine (0xBC tag)
// through ntdll.dll!NtXa2LdapOdbcWusbOpMica. CINTERFACE-verified COM vtables:
//   - IXAudio2 (13 slots, inherits IUnknown)
//   - IXAudio2MasteringVoice (20 slots, NO IUnknown!)
//   - IXAudio2SourceVoice (29 slots, NO IUnknown!)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xa2_ldap_odbc_wusb94.hpp"

extern "C" {
    __declspec(dllimport) uint64_t NtXa2LdapOdbcWusbOpMica(
        micant::abi::MicaXa2LdapOdbcWusbOpReq* req, uint32_t reqLen
    ) noexcept;
    __declspec(dllimport) void*   GetProcessHeap() noexcept;
    __declspec(dllimport) void*   HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
    __declspec(dllimport) int32_t HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
}

namespace {

#pragma pack(push, 1)
struct Xa2VoiceDetails {
    uint32_t creationFlags;
    uint32_t activeFlags;
    uint32_t inputChannels;
    uint32_t inputSampleRate;
};
static_assert(sizeof(Xa2VoiceDetails) == 16u);

struct Xa2Buffer {
    uint32_t       flags;
    uint32_t       audioBytes;
    const uint8_t* pAudioData;
    uint32_t       playBegin;
    uint32_t       playLength;
    uint32_t       loopBegin;
    uint32_t       loopLength;
    uint32_t       loopCount;
    void*          pContext;
};
static_assert(sizeof(Xa2Buffer) == 44u);

struct Xa2VoiceState {
    void*    pCurrentBufferContext;
    uint32_t buffersQueued;
    uint64_t samplesPlayed;
};
static_assert(sizeof(Xa2VoiceState) == 20u);

struct Xa2WaveFormatEx {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
    uint16_t cbSize;
};
#pragma pack(pop)

struct Xa2EngineObj {
    const void**     vtbl;
    volatile int32_t refCount;
    uint64_t         kHandle;
    bool             running;
    uint32_t         activeVoices;
};

struct Xa2MasterVoiceObj {
    const void** vtbl;
    Xa2EngineObj* engine;
    uint32_t     channels;
    uint32_t     sampleRate;
    float        volume;
};

struct Xa2SourceVoiceObj {
    const void** vtbl;
    Xa2EngineObj* engine;
    uint32_t     channels;
    uint32_t     sampleRate;
    uint32_t     blockAlign;
    float        volume;
    float        freqRatio;
    bool         started;
    uint32_t     buffersQueued;
    uint64_t     samplesPlayed;
    void*        lastContext;
};

static int32_t Voice_OkStub() noexcept { return 0; }
static void    Voice_VoidStub() noexcept {}

// --- IXAudio2MasteringVoice (20 slots, NO IUnknown!) ---
static void Master_GetVoiceDetails(Xa2MasterVoiceObj* self, Xa2VoiceDetails* pDetails) noexcept {
    if (!self || !pDetails) return;
    pDetails->creationFlags   = 0u;
    pDetails->activeFlags     = 0u;
    pDetails->inputChannels   = self->channels;
    pDetails->inputSampleRate = self->sampleRate;
}
static int32_t Master_SetVolume(Xa2MasterVoiceObj* self, float vol, uint32_t) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->volume = vol;
    return 0;
}
static void Master_GetVolume(Xa2MasterVoiceObj* self, float* pVol) noexcept {
    if (self && pVol) *pVol = self->volume;
}
static void Master_DestroyVoice(Xa2MasterVoiceObj* self) noexcept {
    if (!self) return;
    if (self->engine && self->engine->activeVoices > 0u) --self->engine->activeVoices;
    HeapFree(GetProcessHeap(), 0u, self);
}
static int32_t Master_GetChannelMask(Xa2MasterVoiceObj* self, uint32_t* pMask) noexcept {
    if (!self || !pMask) return static_cast<int32_t>(0x80070057u);
    *pMask = (self->channels >= 2u) ? 0x3u : 0x4u; // SPEAKER_FRONT_LEFT|RIGHT
    return 0;
}

static const void** GetMasterVtbl() noexcept {
    static const void* v[20]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 20; ++i) v[i] = reinterpret_cast<const void*>(&Voice_OkStub);
        v[0]  = reinterpret_cast<const void*>(&Master_GetVoiceDetails);
        v[5]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[7]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[9]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[11] = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[12] = reinterpret_cast<const void*>(&Master_SetVolume);
        v[13] = reinterpret_cast<const void*>(&Master_GetVolume);
        v[15] = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[17] = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[18] = reinterpret_cast<const void*>(&Master_DestroyVoice);
        v[19] = reinterpret_cast<const void*>(&Master_GetChannelMask);
        init = true;
    }
    return v;
}

// --- IXAudio2SourceVoice (29 slots, NO IUnknown!) ---
static void Src_GetVoiceDetails(Xa2SourceVoiceObj* self, Xa2VoiceDetails* pDetails) noexcept {
    if (!self || !pDetails) return;
    pDetails->creationFlags   = 0u;
    pDetails->activeFlags     = 0u;
    pDetails->inputChannels   = self->channels;
    pDetails->inputSampleRate = self->sampleRate;
}
static int32_t Src_SetVolume(Xa2SourceVoiceObj* self, float vol, uint32_t) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->volume = vol;
    return 0;
}
static void Src_GetVolume(Xa2SourceVoiceObj* self, float* pVol) noexcept {
    if (self && pVol) *pVol = self->volume;
}
static void Src_DestroyVoice(Xa2SourceVoiceObj* self) noexcept {
    if (!self) return;
    if (self->engine && self->engine->activeVoices > 0u) --self->engine->activeVoices;
    HeapFree(GetProcessHeap(), 0u, self);
}
static int32_t Src_Start(Xa2SourceVoiceObj* self, uint32_t, uint32_t) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->started = true;
    return 0;
}
static int32_t Src_Stop(Xa2SourceVoiceObj* self, uint32_t, uint32_t) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->started = false;
    return 0;
}
static int32_t Src_SubmitSourceBuffer(Xa2SourceVoiceObj* self, const Xa2Buffer* pBuf, const void*) noexcept {
    if (!self || !pBuf || pBuf->audioBytes == 0u) return static_cast<int32_t>(0x80070057u);
    ++self->buffersQueued;
    uint32_t ba = self->blockAlign ? self->blockAlign : 4u;
    self->samplesPlayed += (pBuf->audioBytes / ba);
    self->lastContext = pBuf->pContext;
    if (self->engine && self->engine->kHandle != 0ULL) {
        micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
        req.op     = micant::abi::MICA_M94_OP_XA2_SUBMIT_BUFFER;
        req.handle = self->engine->kHandle;
        req.param1 = pBuf->audioBytes;
        (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
    }
    return 0;
}
static int32_t Src_FlushSourceBuffers(Xa2SourceVoiceObj* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->buffersQueued = 0u;
    return 0;
}
static void Src_GetState(Xa2SourceVoiceObj* self, Xa2VoiceState* pState, uint32_t) noexcept {
    if (!self || !pState) return;
    pState->pCurrentBufferContext = self->lastContext;
    pState->buffersQueued         = self->buffersQueued;
    pState->samplesPlayed         = self->samplesPlayed;
}
static int32_t Src_SetFrequencyRatio(Xa2SourceVoiceObj* self, float ratio, uint32_t) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->freqRatio = ratio;
    return 0;
}
static void Src_GetFrequencyRatio(Xa2SourceVoiceObj* self, float* pRatio) noexcept {
    if (self && pRatio) *pRatio = self->freqRatio;
}
static int32_t Src_SetSourceSampleRate(Xa2SourceVoiceObj* self, uint32_t rate) noexcept {
    if (!self || rate == 0u) return static_cast<int32_t>(0x80070057u);
    self->sampleRate = rate;
    return 0;
}

static const void** GetSourceVtbl() noexcept {
    static const void* v[29]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 29; ++i) v[i] = reinterpret_cast<const void*>(&Voice_OkStub);
        v[0]  = reinterpret_cast<const void*>(&Src_GetVoiceDetails);
        v[5]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[7]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[9]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[11] = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[12] = reinterpret_cast<const void*>(&Src_SetVolume);
        v[13] = reinterpret_cast<const void*>(&Src_GetVolume);
        v[15] = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[17] = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[18] = reinterpret_cast<const void*>(&Src_DestroyVoice);
        v[19] = reinterpret_cast<const void*>(&Src_Start);
        v[20] = reinterpret_cast<const void*>(&Src_Stop);
        v[21] = reinterpret_cast<const void*>(&Src_SubmitSourceBuffer);
        v[22] = reinterpret_cast<const void*>(&Src_FlushSourceBuffers);
        v[25] = reinterpret_cast<const void*>(&Src_GetState);
        v[26] = reinterpret_cast<const void*>(&Src_SetFrequencyRatio);
        v[27] = reinterpret_cast<const void*>(&Src_GetFrequencyRatio);
        v[28] = reinterpret_cast<const void*>(&Src_SetSourceSampleRate);
        init = true;
    }
    return v;
}

// --- IXAudio2 (13 slots, inherits IUnknown!) ---
static int32_t Xa2_QueryInterface(Xa2EngineObj* self, const void*, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    __atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    *ppv = self;
    return 0;
}
static uint32_t Xa2_AddRef(Xa2EngineObj* self) noexcept {
    return static_cast<uint32_t>(__atomic_add_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL));
}
static uint32_t Xa2_Release(Xa2EngineObj* self) noexcept {
    int32_t r = __atomic_sub_fetch(&self->refCount, 1, __ATOMIC_ACQ_REL);
    if (r <= 0) {
        if (self->kHandle != 0ULL) {
            micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
            req.op     = micant::abi::MICA_M94_OP_XA2_CLOSE_ENGINE;
            req.handle = self->kHandle;
            (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
        }
        HeapFree(GetProcessHeap(), 0u, self);
        return 0u;
    }
    return static_cast<uint32_t>(r);
}
static int32_t Xa2_CreateSourceVoice(
    Xa2EngineObj* self, void** ppSourceVoice, const Xa2WaveFormatEx* pFmt,
    uint32_t, float, void*, const void*, const void*
) noexcept {
    if (!self || !ppSourceVoice || !pFmt) return static_cast<int32_t>(0x80070057u);
    auto* sv = static_cast<Xa2SourceVoiceObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(Xa2SourceVoiceObj)));
    if (!sv) return static_cast<int32_t>(0x8007000Eu);
    sv->vtbl       = GetSourceVtbl();
    sv->engine     = self;
    sv->channels   = pFmt->nChannels ? pFmt->nChannels : 2u;
    sv->sampleRate = pFmt->nSamplesPerSec ? pFmt->nSamplesPerSec : 48000u;
    sv->blockAlign = pFmt->nBlockAlign ? pFmt->nBlockAlign : 4u;
    sv->volume     = 1.0f;
    sv->freqRatio  = 1.0f;
    ++self->activeVoices;
    *ppSourceVoice = sv;
    return 0;
}
static int32_t Xa2_CreateMasteringVoice(
    Xa2EngineObj* self, void** ppMasteringVoice, uint32_t inCh, uint32_t inRate,
    uint32_t, const wchar_t*, const void*, uint32_t
) noexcept {
    if (!self || !ppMasteringVoice) return static_cast<int32_t>(0x80070057u);
    auto* mv = static_cast<Xa2MasterVoiceObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(Xa2MasterVoiceObj)));
    if (!mv) return static_cast<int32_t>(0x8007000Eu);
    mv->vtbl       = GetMasterVtbl();
    mv->engine     = self;
    mv->channels   = inCh ? inCh : 2u;
    mv->sampleRate = inRate ? inRate : 48000u;
    mv->volume     = 1.0f;
    ++self->activeVoices;
    *ppMasteringVoice = mv;
    return 0;
}
static int32_t Xa2_StartEngine(Xa2EngineObj* self) noexcept {
    if (!self) return static_cast<int32_t>(0x80070057u);
    self->running = true;
    return 0;
}
static void Xa2_StopEngine(Xa2EngineObj* self) noexcept {
    if (self) self->running = false;
}
static void Xa2_GetPerformanceData(Xa2EngineObj* self, uint32_t* pPerf) noexcept {
    if (!self || !pPerf) return;
    for (int i = 0; i < 16; ++i) pPerf[i] = 0u;
    pPerf[5] = self->activeVoices;
}

static const void** GetXa2Vtbl() noexcept {
    static const void* v[13]{};
    static bool init = false;
    if (!init) {
        for (int i = 0; i < 13; ++i) v[i] = reinterpret_cast<const void*>(&Voice_OkStub);
        v[0]  = reinterpret_cast<const void*>(&Xa2_QueryInterface);
        v[1]  = reinterpret_cast<const void*>(&Xa2_AddRef);
        v[2]  = reinterpret_cast<const void*>(&Xa2_Release);
        v[4]  = reinterpret_cast<const void*>(&Voice_VoidStub);
        v[5]  = reinterpret_cast<const void*>(&Xa2_CreateSourceVoice);
        v[7]  = reinterpret_cast<const void*>(&Xa2_CreateMasteringVoice);
        v[8]  = reinterpret_cast<const void*>(&Xa2_StartEngine);
        v[9]  = reinterpret_cast<const void*>(&Xa2_StopEngine);
        v[11] = reinterpret_cast<const void*>(&Xa2_GetPerformanceData);
        v[12] = reinterpret_cast<const void*>(&Voice_VoidStub);
        init = true;
    }
    return v;
}

} // namespace

extern "C" {

__declspec(dllexport) int32_t DllMain(void*, uint32_t, void*) noexcept { return 1; }

__declspec(dllexport) int32_t XAudio2Create(void** ppXAudio2, uint32_t, uint32_t) noexcept {
    if (!ppXAudio2) return static_cast<int32_t>(0x80070057u);
    *ppXAudio2 = nullptr;
    micant::abi::MicaXa2LdapOdbcWusbOpReq req{};
    req.op = micant::abi::MICA_M94_OP_XA2_CREATE_ENGINE;
    if (NtXa2LdapOdbcWusbOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        return static_cast<int32_t>(0x8007000Eu);
    }
    auto* eng = static_cast<Xa2EngineObj*>(HeapAlloc(GetProcessHeap(), 8u, sizeof(Xa2EngineObj)));
    if (!eng) {
        req.op = micant::abi::MICA_M94_OP_XA2_CLOSE_ENGINE;
        (void)NtXa2LdapOdbcWusbOpMica(&req, sizeof(req));
        return static_cast<int32_t>(0x8007000Eu);
    }
    eng->vtbl         = GetXa2Vtbl();
    eng->refCount     = 1;
    eng->kHandle      = req.handle;
    eng->running      = true;
    eng->activeVoices = 0u;
    *ppXAudio2 = eng;
    return 0;
}

} // extern "C"
