/**
 * @file winmm.cpp
 * @brief Sovereign Win32 Multimedia Audio & WASAPI DLL (C:\Windows\System32\winmm.dll — Milestone 61).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Dynamically imports native NtAudio* from ntdll.dll & Win32 Heap/File/Timer from kernel32.dll:
 *   App -> winmm.dll (IAT) -> kernel32.dll + ntdll.dll -> Ring-0 Intel ICH9 HDA / AC'97 PCIe DMA!
 *
 * Exports authentic Win32 Waveform Audio, Multimedia Timer, PlaySound & COM-ABI WASAPI APIs:
 *   waveOutGetNumDevs, waveOutGetDevCapsA/W, waveOutOpen, waveOutPrepareHeader, waveOutWrite,
 *   waveOutUnprepareHeader, waveOutClose, waveOutGetVolume, waveOutSetVolume, waveOutGetPosition,
 *   waveOutReset, waveOutPause, waveOutRestart,
 *   waveInGetNumDevs, waveInOpen, waveInPrepareHeader, waveInAddBuffer, waveInStart, waveInStop,
 *   waveInUnprepareHeader, waveInClose,
 *   PlaySoundA, PlaySoundW, timeGetTime, timeBeginPeriod, timeEndPeriod,
 *   MicaWasapiCreateClient (3-slot IUnknown IAudioClient / IAudioRenderClient COM vtables!),
 *   QueryAudioDeviceMica, PlayToneMica.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/audio_usb.hpp"

extern "C" {

// ntdll.dll IAT imports
__declspec(dllimport) uint64_t NtAudioQueryDevice(void* outInfoBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) uint64_t NtAudioOpenStream(void** outStreamHandle, uint32_t sampleRate, uint32_t channels, uint32_t bitsPerSample) noexcept;
__declspec(dllimport) int32_t  NtAudioWritePcm(void* hStream, const void* pcmBuf, uint32_t byteLen) noexcept;
__declspec(dllimport) uint64_t NtAudioCloseStream(void* hStream) noexcept;
__declspec(dllimport) uint64_t NtAudioControlMica(micant::abi::MicaAudioControlReq* req) noexcept;

// kernel32.dll IAT imports
__declspec(dllimport) void*    GetProcessHeap() noexcept;
__declspec(dllimport) void*    HeapAlloc(void* hHeap, uint32_t dwFlags, size_t dwBytes) noexcept;
__declspec(dllimport) int32_t  HeapFree(void* hHeap, uint32_t dwFlags, void* lpMem) noexcept;
__declspec(dllimport) void*    CreateFileW(const wchar_t* name, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t attr, void* tmpl) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObj) noexcept;
__declspec(dllimport) uint64_t GetTickCount64() noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

#pragma pack(push, 1)
struct WaveFormatEx {
    uint16_t wFormatTag;      // 1 = WAVE_FORMAT_PCM
    uint16_t nChannels;       // 2 = Stereo
    uint32_t nSamplesPerSec;  // 48000 Hz
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;  // 16-bit
    uint16_t cbSize;
};

struct WaveHdr {
    char*    lpData;
    uint32_t dwBufferLength;
    uint32_t dwBytesRecorded;
    uint64_t dwUser;
    uint32_t dwFlags;
    uint32_t dwLoops;
    WaveHdr* lpNext;
    uint64_t reserved;
};

struct WaveOutCapsA {
    uint16_t wMid;
    uint16_t wPid;
    uint32_t vDriverVersion;
    char     szPname[32];
    uint32_t dwFormats;
    uint16_t wChannels;
    uint16_t wReserved1;
    uint32_t dwSupport;
};

struct WaveOutCapsW {
    uint16_t wMid;
    uint16_t wPid;
    uint32_t vDriverVersion;
    wchar_t  szPname[32];
    uint32_t dwFormats;
    uint16_t wChannels;
    uint16_t wReserved1;
    uint32_t dwSupport;
};

struct MmTime {
    uint32_t wType;    // 2 = TIME_SAMPLES, 4 = TIME_BYTES
    uint32_t uValue;   // Sample count or byte count
    uint32_t extra[2];
};

struct NtAudioDeviceInfo {
    uint32_t present;
    uint32_t sampleRate;
    uint16_t vendorId;
    uint16_t deviceId;
    uint8_t  pciBus;
    uint8_t  pciDev;
    uint8_t  pciFunc;
    uint8_t  channels;
    uint16_t bitsPerSample;
    uint16_t nambarPort;
    uint16_t nabmbarPort;
    uint16_t vraSupported;
    uint64_t dmaBuffersCompleted;
    uint64_t totalFramesPlayed;
    uint64_t totalBytesDma;
    char     controllerName[48];
};
#pragma pack(pop)

namespace {

// Quarter-wave 65-entry fixed-point sine table (0..pi/2 scaled to 0..16384)
static const int16_t kQuarterSin[65] = {
        0,   402,   804,  1205,  1606,  2006,  2404,  2801,
     3196,  3590,  3981,  4370,  4756,  5139,  5520,  5897,
     6270,  6639,  7005,  7366,  7723,  8076,  8423,  8765,
     9102,  9434,  9760, 10080, 10394, 10702, 11003, 11297,
    11585, 11866, 12140, 12406, 12665, 12916, 13160, 13395,
    13623, 13842, 14053, 14256, 14449, 14635, 14811, 14978,
    15137, 15286, 15426, 15557, 15679, 15791, 15893, 15986,
    16069, 16143, 16207, 16261, 16305, 16340, 16364, 16379,
    16384
};

static int16_t fastSin256(uint32_t phase256) noexcept {
    uint32_t idx = phase256 & 255u;
    if (idx <= 64u)  return kQuarterSin[idx];
    if (idx <= 128u) return kQuarterSin[128u - idx];
    if (idx <= 192u) return static_cast<int16_t>(-kQuarterSin[idx - 128u]);
    return static_cast<int16_t>(-kQuarterSin[256u - idx]);
}

static uint16_t rdU16Le(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

static uint32_t rdU32Le(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

static constexpr uint64_t WAVEIN_MAGIC = 0x57415645494E3631ULL; // "WAVEIN61"

struct WaveInHandle {
    uint64_t magic;
    uint32_t sampleRate;
    uint16_t channels;
    uint16_t bitsPerSample;
    uint32_t running;
    WaveHdr* queuedHdr;
};

static uint32_t s_timerPeriodMs = 1u;

// --- Authentic 3-Slot COM-ABI WASAPI IAudioClient / IAudioRenderClient ---
struct WasapiGuid {
    uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8];
};

static constexpr WasapiGuid IID_IUNKNOWN_W = {
    0x00000000u, 0x0000u, 0x0000u, {0xC0u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x00u, 0x46u}
};
static constexpr WasapiGuid IID_IAUDIOCLIENT_W = {
    0x1CB9AD4Cu, 0xDBFAu, 0x4C32u, {0xB1u, 0x78u, 0xC2u, 0xF5u, 0x68u, 0xA7u, 0x03u, 0xB2u}
};
static constexpr WasapiGuid IID_IAUDIORENDERCLIENT_W = {
    0xF294ACFCu, 0x3146u, 0x4483u, {0xA7u, 0xBFu, 0xADu, 0xDCu, 0xA7u, 0xC2u, 0x60u, 0xE2u}
};

static bool guidEqW(const void* a, const WasapiGuid& b) noexcept {
    if (!a) return false;
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = reinterpret_cast<const uint8_t*>(&b);
    for (size_t i = 0u; i < 16u; ++i) if (pa[i] != pb[i]) return false;
    return true;
}

struct IAudioClientVtbl {
    int32_t  (*QueryInterface)(void* self, const void* riid, void** ppv);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*Initialize)(void* self, uint32_t shareMode, uint32_t streamFlags, int64_t hnsDur, int64_t hnsPer, const WaveFormatEx* pFmt);
    int32_t  (*GetBufferSize)(void* self, uint32_t* pNumBufferFrames);
    int32_t  (*GetCurrentPadding)(void* self, uint32_t* pNumPaddingFrames);
    int32_t  (*Start)(void* self);
    int32_t  (*Stop)(void* self);
    int32_t  (*Reset)(void* self);
    int32_t  (*GetService)(void* self, const void* riid, void** ppv);
};

struct IAudioRenderClientVtbl {
    int32_t  (*QueryInterface)(void* self, const void* riid, void** ppv);
    uint32_t (*AddRef)(void* self);
    uint32_t (*Release)(void* self);
    int32_t  (*GetBuffer)(void* self, uint32_t numFramesRequested, uint8_t** ppData);
    int32_t  (*ReleaseBuffer)(void* self, uint32_t numFramesWritten, uint32_t dwFlags);
};

struct MicaWasapiClientObj;

struct MicaWasapiRenderObj {
    const IAudioRenderClientVtbl* lpVtbl;
    uint32_t                      refCount;
    MicaWasapiClientObj*          parent;
};

struct MicaWasapiClientObj {
    const IAudioClientVtbl* lpVtbl;
    uint32_t                refCount;
    bool                    initialized;
    bool                    started;
    uint32_t                bufferFrames;
    uint32_t                blockAlign;
    void*                   hStream;
    uint8_t*                renderBuf;
    uint32_t                renderBufBytes;
    MicaWasapiRenderObj     renderSub;
};

static int32_t wasapiClientQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (guidEqW(riid, IID_IUNKNOWN_W) || guidEqW(riid, IID_IAUDIOCLIENT_W)) {
        c->refCount++;
        *ppv = c;
        return 0;
    }
    *ppv = nullptr;
    return static_cast<int32_t>(0x80004002u);
}

static uint32_t wasapiClientAddRef(void* self) noexcept {
    return ++static_cast<MicaWasapiClientObj*>(self)->refCount;
}

static uint32_t wasapiClientRelease(void* self) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    uint32_t r = --c->refCount;
    if (r == 0u) {
        if (c->hStream) { (void)NtAudioCloseStream(c->hStream); c->hStream = nullptr; }
        if (c->renderBuf) { (void)HeapFree(GetProcessHeap(), 0u, c->renderBuf); c->renderBuf = nullptr; }
        (void)HeapFree(GetProcessHeap(), 0u, c);
    }
    return r;
}

static int32_t wasapiClientInit(
    void* self, uint32_t /*shareMode*/, uint32_t /*flags*/, int64_t hnsDur, int64_t /*hnsPer*/, const WaveFormatEx* pFmt
) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!pFmt || pFmt->wFormatTag != 1u || pFmt->nChannels != 2u || pFmt->wBitsPerSample != 16u) {
        return static_cast<int32_t>(0x80070057u);
    }
    if (c->initialized) return static_cast<int32_t>(0x88890002u); // AUDCLNT_E_ALREADY_INITIALIZED
    void* hs = nullptr;
    if (NtAudioOpenStream(&hs, pFmt->nSamplesPerSec, pFmt->nChannels, pFmt->wBitsPerSample) != 0ULL || !hs) {
        return static_cast<int32_t>(0x88890004u); // AUDCLNT_E_DEVICE_INVALIDATED
    }
    uint32_t frames = (hnsDur > 0) ? static_cast<uint32_t>((static_cast<uint64_t>(hnsDur) * pFmt->nSamplesPerSec) / 10000000ULL) : 1024u;
    if (frames < 256u) frames = 256u;
    if (frames > 8192u) frames = 8192u;
    uint32_t bytes = frames * 4u;
    auto* buf = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0x08u, bytes));
    if (!buf) {
        (void)NtAudioCloseStream(hs);
        return static_cast<int32_t>(0x8007000Eu);
    }
    c->hStream        = hs;
    c->bufferFrames   = frames;
    c->blockAlign     = 4u;
    c->renderBuf      = buf;
    c->renderBufBytes = bytes;
    c->initialized    = true;
    return 0;
}

static int32_t wasapiClientGetBufSz(void* self, uint32_t* pFrames) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!pFrames) return static_cast<int32_t>(0x80004003u);
    if (!c->initialized) return static_cast<int32_t>(0x88890001u);
    *pFrames = c->bufferFrames;
    return 0;
}

static int32_t wasapiClientGetPadding(void* self, uint32_t* pPad) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!pPad) return static_cast<int32_t>(0x80004003u);
    if (!c->initialized) return static_cast<int32_t>(0x88890001u);
    *pPad = 0u;
    return 0;
}

static int32_t wasapiClientStart(void* self) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!c->initialized) return static_cast<int32_t>(0x88890001u);
    c->started = true;
    return 0;
}

static int32_t wasapiClientStop(void* self) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!c->initialized) return static_cast<int32_t>(0x88890001u);
    c->started = false;
    return 0;
}

static int32_t wasapiClientReset(void* self) noexcept {
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!c->initialized) return static_cast<int32_t>(0x88890001u);
    micant::abi::MicaAudioControlReq req{};
    req.op = micant::abi::MICA_AUDIO_OP_RESET_STREAM;
    req.streamHandle = reinterpret_cast<uint64_t>(c->hStream);
    (void)NtAudioControlMica(&req);
    return 0;
}

static int32_t wasapiRenderQI(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    auto* r = static_cast<MicaWasapiRenderObj*>(self);
    if (guidEqW(riid, IID_IUNKNOWN_W) || guidEqW(riid, IID_IAUDIORENDERCLIENT_W)) {
        r->parent->refCount++;
        *ppv = r;
        return 0;
    }
    *ppv = nullptr;
    return static_cast<int32_t>(0x80004002u);
}

static uint32_t wasapiRenderAddRef(void* self) noexcept {
    return ++static_cast<MicaWasapiRenderObj*>(self)->parent->refCount;
}

static uint32_t wasapiRenderRelease(void* self) noexcept {
    return wasapiClientRelease(static_cast<MicaWasapiRenderObj*>(self)->parent);
}

static int32_t wasapiRenderGetBuf(void* self, uint32_t numFrames, uint8_t** ppData) noexcept {
    if (!ppData) return static_cast<int32_t>(0x80004003u);
    auto* c = static_cast<MicaWasapiRenderObj*>(self)->parent;
    if (!c->initialized || numFrames == 0u || numFrames > c->bufferFrames) {
        return static_cast<int32_t>(0x88890006u); // AUDCLNT_E_BUFFER_TOO_LARGE
    }
    *ppData = c->renderBuf;
    return 0;
}

static int32_t wasapiRenderRelBuf(void* self, uint32_t numFrames, uint32_t dwFlags) noexcept {
    auto* c = static_cast<MicaWasapiRenderObj*>(self)->parent;
    if (!c->initialized || numFrames > c->bufferFrames) return static_cast<int32_t>(0x80070057u);
    if (numFrames == 0u) return 0;
    uint32_t bytes = numFrames * c->blockAlign;
    if ((dwFlags & 0x02u /*AUDCLNT_BUFFERFLAGS_SILENT*/) != 0u) {
        memset(c->renderBuf, 0, bytes);
    }
    int32_t w = NtAudioWritePcm(c->hStream, c->renderBuf, bytes);
    return (w > 0) ? 0 : static_cast<int32_t>(0x80004005u);
}

static const IAudioRenderClientVtbl g_wasapiRenderVtbl = {
    &wasapiRenderQI, &wasapiRenderAddRef, &wasapiRenderRelease,
    &wasapiRenderGetBuf, &wasapiRenderRelBuf
};

static int32_t wasapiClientGetService(void* self, const void* riid, void** ppv) noexcept {
    if (!ppv) return static_cast<int32_t>(0x80004003u);
    *ppv = nullptr;
    auto* c = static_cast<MicaWasapiClientObj*>(self);
    if (!c->initialized) return static_cast<int32_t>(0x88890001u);
    if (guidEqW(riid, IID_IAUDIORENDERCLIENT_W)) {
        c->refCount++;
        *ppv = &c->renderSub;
        return 0;
    }
    return static_cast<int32_t>(0x80004002u);
}

static const IAudioClientVtbl g_wasapiClientVtbl = {
    &wasapiClientQI, &wasapiClientAddRef, &wasapiClientRelease,
    &wasapiClientInit, &wasapiClientGetBufSz, &wasapiClientGetPadding,
    &wasapiClientStart, &wasapiClientStop, &wasapiClientReset, &wasapiClientGetService
};

} // namespace

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

// ============================================================================
// 1. Waveform Output APIs (waveOut*)
// ============================================================================

__declspec(dllexport) uint32_t waveOutGetNumDevs() noexcept {
    NtAudioDeviceInfo info{};
    if (NtAudioQueryDevice(&info, sizeof(info)) == 0 && info.present) return 1u;
    return 0u;
}

__declspec(dllexport) uint32_t waveOutGetDevCapsA(uintptr_t uDeviceID, WaveOutCapsA* pwoc, uint32_t cbwoc) noexcept {
    if (!pwoc || cbwoc < sizeof(WaveOutCapsA)) return 11u;
    if (uDeviceID != 0u && uDeviceID != static_cast<uintptr_t>(-1)) return 2u; // MMSYSERR_BADDEVICEID
    NtAudioDeviceInfo info{};
    if (NtAudioQueryDevice(&info, sizeof(info)) != 0 || !info.present) return 2u;
    memset(pwoc, 0, sizeof(WaveOutCapsA));
    pwoc->wMid           = info.vendorId;
    pwoc->wPid           = info.deviceId;
    pwoc->vDriverVersion = 0x00010000u;
    pwoc->dwFormats      = 0x00000FFFu; // 11/22/44/48 kHz 8/16-bit Mono/Stereo
    pwoc->wChannels      = 2u;
    pwoc->dwSupport      = 0x0000000Cu; // WAVECAPS_VOLUME | WAVECAPS_LRVOLUME
    size_t i = 0u;
    while (info.controllerName[i] && i + 1u < sizeof(pwoc->szPname)) {
        pwoc->szPname[i] = info.controllerName[i];
        ++i;
    }
    pwoc->szPname[i] = '\0';
    return 0u;
}

__declspec(dllexport) uint32_t waveOutGetDevCapsW(uintptr_t uDeviceID, WaveOutCapsW* pwoc, uint32_t cbwoc) noexcept {
    if (!pwoc || cbwoc < sizeof(WaveOutCapsW)) return 11u;
    WaveOutCapsA ca{};
    uint32_t r = waveOutGetDevCapsA(uDeviceID, &ca, sizeof(ca));
    if (r != 0u) return r;
    memset(pwoc, 0, sizeof(WaveOutCapsW));
    pwoc->wMid           = ca.wMid;
    pwoc->wPid           = ca.wPid;
    pwoc->vDriverVersion = ca.vDriverVersion;
    pwoc->dwFormats      = ca.dwFormats;
    pwoc->wChannels      = ca.wChannels;
    pwoc->dwSupport      = ca.dwSupport;
    for (size_t i = 0u; ca.szPname[i] && i + 1u < 32u; ++i) {
        pwoc->szPname[i] = static_cast<wchar_t>(static_cast<unsigned char>(ca.szPname[i]));
    }
    return 0u;
}

__declspec(dllexport) uint32_t waveOutOpen(
    void** phwo, uint32_t /*uDeviceID*/, const WaveFormatEx* pwfx,
    uint64_t /*dwCallback*/, uint64_t /*dwInstance*/, uint32_t /*fdwOpen*/
) noexcept {
    if (!phwo || !pwfx || pwfx->wFormatTag != 1u) return 11u;
    void* h = nullptr;
    uint64_t st = NtAudioOpenStream(&h, pwfx->nSamplesPerSec, pwfx->nChannels, pwfx->wBitsPerSample);
    if (st != 0ULL || !h) { *phwo = nullptr; return 1u; }
    *phwo = h;
    return 0u;
}

__declspec(dllexport) uint32_t waveOutPrepareHeader(void* hwo, WaveHdr* pwh, uint32_t /*cbwh*/) noexcept {
    if (!hwo || !pwh || !pwh->lpData) return 11u;
    pwh->dwFlags |= 0x00000002u; // WHDR_PREPARED
    return 0u;
}

__declspec(dllexport) uint32_t waveOutWrite(void* hwo, WaveHdr* pwh, uint32_t /*cbwh*/) noexcept {
    if (!hwo || !pwh || !pwh->lpData || pwh->dwBufferLength < 4u) return 11u;
    int32_t written = NtAudioWritePcm(hwo, pwh->lpData, pwh->dwBufferLength);
    if (written <= 0) return 1u;
    pwh->dwFlags |= 0x00000001u; // WHDR_DONE
    return 0u;
}

__declspec(dllexport) uint32_t waveOutUnprepareHeader(void* hwo, WaveHdr* pwh, uint32_t /*cbwh*/) noexcept {
    if (!hwo || !pwh) return 11u;
    pwh->dwFlags &= ~0x00000002u;
    return 0u;
}

__declspec(dllexport) uint32_t waveOutClose(void* hwo) noexcept {
    if (!hwo) return 5u;
    return (NtAudioCloseStream(hwo) == 0ULL) ? 0u : 1u;
}

__declspec(dllexport) uint32_t waveOutSetVolume(void* hwo, uint32_t dwVolume) noexcept {
    micant::abi::MicaAudioControlReq req{};
    req.op           = micant::abi::MICA_AUDIO_OP_SET_VOLUME;
    req.streamHandle = reinterpret_cast<uint64_t>(hwo);
    req.value        = dwVolume;
    return (NtAudioControlMica(&req) == 0ULL) ? 0u : 5u;
}

__declspec(dllexport) uint32_t waveOutGetVolume(void* hwo, uint32_t* pdwVolume) noexcept {
    if (!pdwVolume) return 11u;
    micant::abi::MicaAudioControlReq req{};
    req.op           = micant::abi::MICA_AUDIO_OP_GET_VOLUME;
    req.streamHandle = reinterpret_cast<uint64_t>(hwo);
    if (NtAudioControlMica(&req) != 0ULL) return 5u;
    *pdwVolume = static_cast<uint32_t>(req.outValue & 0xFFFFFFFFULL);
    return 0u;
}

__declspec(dllexport) uint32_t waveOutGetPosition(void* hwo, MmTime* pmmt, uint32_t cbmmt) noexcept {
    if (!hwo || !pmmt || cbmmt < sizeof(MmTime)) return 11u;
    micant::abi::MicaAudioControlReq req{};
    req.op           = micant::abi::MICA_AUDIO_OP_GET_POSITION;
    req.streamHandle = reinterpret_cast<uint64_t>(hwo);
    if (NtAudioControlMica(&req) != 0ULL) return 5u;
    if (pmmt->wType == 2u /*TIME_SAMPLES*/) {
        pmmt->uValue = static_cast<uint32_t>(req.outValue / 4ULL);
    } else {
        pmmt->wType  = 4u; // TIME_BYTES
        pmmt->uValue = static_cast<uint32_t>(req.outValue & 0xFFFFFFFFULL);
    }
    return 0u;
}

__declspec(dllexport) uint32_t waveOutReset(void* hwo) noexcept {
    if (!hwo) return 5u;
    micant::abi::MicaAudioControlReq req{};
    req.op           = micant::abi::MICA_AUDIO_OP_RESET_STREAM;
    req.streamHandle = reinterpret_cast<uint64_t>(hwo);
    return (NtAudioControlMica(&req) == 0ULL) ? 0u : 5u;
}

__declspec(dllexport) uint32_t waveOutPause(void* hwo) noexcept {
    if (!hwo) return 5u;
    micant::abi::MicaAudioControlReq req{};
    req.op           = micant::abi::MICA_AUDIO_OP_PAUSE_STREAM;
    req.streamHandle = reinterpret_cast<uint64_t>(hwo);
    req.value        = 1u;
    return (NtAudioControlMica(&req) == 0ULL) ? 0u : 5u;
}

__declspec(dllexport) uint32_t waveOutRestart(void* hwo) noexcept {
    if (!hwo) return 5u;
    micant::abi::MicaAudioControlReq req{};
    req.op           = micant::abi::MICA_AUDIO_OP_PAUSE_STREAM;
    req.streamHandle = reinterpret_cast<uint64_t>(hwo);
    req.value        = 0u;
    return (NtAudioControlMica(&req) == 0ULL) ? 0u : 5u;
}

// ============================================================================
// 2. Full-Duplex Waveform Input / Capture APIs (waveIn*)
// ============================================================================

__declspec(dllexport) uint32_t waveInGetNumDevs() noexcept {
    return waveOutGetNumDevs();
}

__declspec(dllexport) uint32_t waveInOpen(
    void** phwi, uint32_t /*uDev*/, const WaveFormatEx* pwfx,
    uint64_t /*cb*/, uint64_t /*inst*/, uint32_t /*flags*/
) noexcept {
    if (!phwi || !pwfx || pwfx->wFormatTag != 1u) return 11u;
    auto* wi = static_cast<WaveInHandle*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(WaveInHandle)));
    if (!wi) return 7u; // MMSYSERR_NOMEM
    wi->magic         = WAVEIN_MAGIC;
    wi->sampleRate    = pwfx->nSamplesPerSec;
    wi->channels      = pwfx->nChannels;
    wi->bitsPerSample = pwfx->wBitsPerSample;
    wi->running       = 0u;
    wi->queuedHdr     = nullptr;
    *phwi = wi;
    return 0u;
}

__declspec(dllexport) uint32_t waveInPrepareHeader(void* hwi, WaveHdr* pwh, uint32_t /*cbwh*/) noexcept {
    auto* wi = static_cast<WaveInHandle*>(hwi);
    if (!wi || wi->magic != WAVEIN_MAGIC || !pwh || !pwh->lpData) return 11u;
    pwh->dwFlags |= 0x00000002u;
    pwh->dwBytesRecorded = 0u;
    return 0u;
}

__declspec(dllexport) uint32_t waveInAddBuffer(void* hwi, WaveHdr* pwh, uint32_t /*cbwh*/) noexcept {
    auto* wi = static_cast<WaveInHandle*>(hwi);
    if (!wi || wi->magic != WAVEIN_MAGIC || !pwh || !pwh->lpData) return 11u;
    wi->queuedHdr = pwh;
    if (wi->running) {
        micant::abi::MicaAudioControlReq req{};
        req.op         = micant::abi::MICA_AUDIO_OP_CAPTURE_PCM;
        req.userBufVa  = reinterpret_cast<uint64_t>(pwh->lpData);
        req.userBufLen = pwh->dwBufferLength;
        if (NtAudioControlMica(&req) == 0ULL) {
            pwh->dwBytesRecorded = static_cast<uint32_t>(req.outValue);
            pwh->dwFlags |= 0x00000001u; // WHDR_DONE
            wi->queuedHdr = nullptr;
        }
    }
    return 0u;
}

__declspec(dllexport) uint32_t waveInStart(void* hwi) noexcept {
    auto* wi = static_cast<WaveInHandle*>(hwi);
    if (!wi || wi->magic != WAVEIN_MAGIC) return 5u;
    wi->running = 1u;
    if (wi->queuedHdr && wi->queuedHdr->lpData) {
        WaveHdr* pwh = wi->queuedHdr;
        wi->queuedHdr = nullptr;
        micant::abi::MicaAudioControlReq req{};
        req.op         = micant::abi::MICA_AUDIO_OP_CAPTURE_PCM;
        req.userBufVa  = reinterpret_cast<uint64_t>(pwh->lpData);
        req.userBufLen = pwh->dwBufferLength;
        if (NtAudioControlMica(&req) == 0ULL) {
            pwh->dwBytesRecorded = static_cast<uint32_t>(req.outValue);
            pwh->dwFlags |= 0x00000001u;
        }
    }
    return 0u;
}

__declspec(dllexport) uint32_t waveInStop(void* hwi) noexcept {
    auto* wi = static_cast<WaveInHandle*>(hwi);
    if (!wi || wi->magic != WAVEIN_MAGIC) return 5u;
    wi->running = 0u;
    return 0u;
}

__declspec(dllexport) uint32_t waveInUnprepareHeader(void* hwi, WaveHdr* pwh, uint32_t /*cbwh*/) noexcept {
    auto* wi = static_cast<WaveInHandle*>(hwi);
    if (!wi || wi->magic != WAVEIN_MAGIC || !pwh) return 11u;
    pwh->dwFlags &= ~0x00000002u;
    return 0u;
}

__declspec(dllexport) uint32_t waveInClose(void* hwi) noexcept {
    auto* wi = static_cast<WaveInHandle*>(hwi);
    if (!wi || wi->magic != WAVEIN_MAGIC) return 5u;
    wi->magic = 0ULL;
    (void)HeapFree(GetProcessHeap(), 0u, wi);
    return 0u;
}

// ============================================================================
// 3. PlaySoundW / PlaySoundA, Multimedia Timers, WASAPI & Legacy Helpers
// ============================================================================

__declspec(dllexport) int32_t PlaySoundW(const wchar_t* pszSound, void* /*hmod*/, uint32_t /*fdwSound*/) noexcept {
    if (!pszSound || !pszSound[0]) return 1;
    void* hFile = CreateFileW(pszSound, 0x80000000u, 1u, nullptr, 3u, 0x80u, nullptr);
    if (!hFile || hFile == reinterpret_cast<void*>(-1)) return 0;

    constexpr uint32_t kMaxWav = 262144u;
    auto* buf = static_cast<uint8_t*>(HeapAlloc(GetProcessHeap(), 0u, kMaxWav));
    if (!buf) { CloseHandle(hFile); return 0; }

    uint32_t tot = 0u;
    while (tot < kMaxWav) {
        uint32_t got = 0u;
        if (!ReadFile(hFile, buf + tot, kMaxWav - tot, &got, nullptr) || got == 0u) break;
        tot += got;
    }
    CloseHandle(hFile);

    if (tot < 44u || buf[0] != 'R' || buf[1] != 'I' || buf[2] != 'F' || buf[3] != 'F' ||
        buf[8] != 'W' || buf[9] != 'A' || buf[10] != 'V' || buf[11] != 'E') {
        (void)HeapFree(GetProcessHeap(), 0u, buf);
        return 0;
    }

    WaveFormatEx fmt{};
    const uint8_t* pcmPtr = nullptr;
    uint32_t pcmLen = 0u;
    uint32_t pos = 12u;
    while (pos + 8u <= tot) {
        uint32_t cid = rdU32Le(buf + pos);
        uint32_t csz = rdU32Le(buf + pos + 4u);
        pos += 8u;
        if (pos + csz > tot) csz = tot - pos;
        if (cid == 0x20746D66u && csz >= 16u) { // "fmt "
            fmt.wFormatTag      = rdU16Le(buf + pos);
            fmt.nChannels       = rdU16Le(buf + pos + 2u);
            fmt.nSamplesPerSec  = rdU32Le(buf + pos + 4u);
            fmt.nAvgBytesPerSec = rdU32Le(buf + pos + 8u);
            fmt.nBlockAlign     = rdU16Le(buf + pos + 12u);
            fmt.wBitsPerSample  = rdU16Le(buf + pos + 14u);
        } else if (cid == 0x61746164u) { // "data"
            pcmPtr = buf + pos;
            pcmLen = csz;
        }
        pos += csz + (csz & 1u);
    }

    int32_t ok = 0;
    if (pcmPtr && pcmLen >= 4u && fmt.wFormatTag == 1u) {
        void* hwo = nullptr;
        if (waveOutOpen(&hwo, 0u, &fmt, 0u, 0u, 0u) == 0u && hwo) {
            WaveHdr hdr{};
            hdr.lpData = const_cast<char*>(reinterpret_cast<const char*>(pcmPtr));
            hdr.dwBufferLength = pcmLen;
            waveOutPrepareHeader(hwo, &hdr, sizeof(hdr));
            if (waveOutWrite(hwo, &hdr, sizeof(hdr)) == 0u) ok = 1;
            waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr));
            waveOutClose(hwo);
        }
    }
    (void)HeapFree(GetProcessHeap(), 0u, buf);
    return ok;
}

__declspec(dllexport) int32_t PlaySoundA(const char* pszSound, void* hmod, uint32_t fdwSound) noexcept {
    if (!pszSound) return 1;
    wchar_t wpath[260]{};
    size_t i = 0u;
    while (pszSound[i] && i + 1u < 260u) {
        wpath[i] = static_cast<wchar_t>(static_cast<unsigned char>(pszSound[i]));
        ++i;
    }
    wpath[i] = 0;
    return PlaySoundW(wpath, hmod, fdwSound);
}

__declspec(dllexport) uint32_t timeGetTime() noexcept {
    return static_cast<uint32_t>(GetTickCount64() & 0xFFFFFFFFULL);
}

__declspec(dllexport) uint32_t timeBeginPeriod(uint32_t uPeriod) noexcept {
    if (uPeriod == 0u || uPeriod > 1000u) return 97u; // TIMERR_NOCANDO
    s_timerPeriodMs = uPeriod;
    return 0u;
}

__declspec(dllexport) uint32_t timeEndPeriod(uint32_t uPeriod) noexcept {
    if (uPeriod == 0u) return 97u;
    s_timerPeriodMs = 1u;
    return 0u;
}

__declspec(dllexport) int32_t MicaWasapiCreateClient(void** ppAudioClient) noexcept {
    if (!ppAudioClient) return static_cast<int32_t>(0x80004003u);
    *ppAudioClient = nullptr;
    auto* c = static_cast<MicaWasapiClientObj*>(HeapAlloc(GetProcessHeap(), 0x08u, sizeof(MicaWasapiClientObj)));
    if (!c) return static_cast<int32_t>(0x8007000Eu);
    c->lpVtbl           = &g_wasapiClientVtbl;
    c->refCount         = 1u;
    c->renderSub.lpVtbl = &g_wasapiRenderVtbl;
    c->renderSub.parent = c;
    *ppAudioClient      = c;
    return 0;
}

__declspec(dllexport) int32_t QueryAudioDeviceMica(void* outInfoBuf, uint32_t bufLen) noexcept {
    return (NtAudioQueryDevice(outInfoBuf, bufLen) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t PlayToneMica(uint32_t freqHz, uint32_t durationMs) noexcept {
    if (freqHz < 50u || freqHz > 16000u || durationMs == 0u) return 0;
    if (durationMs > 950u) durationMs = 950u;
    constexpr uint32_t kRate = 48000u;
    uint32_t frames = (kRate * durationMs) / 1000u;
    if (frames > 48000u) frames = 48000u;

    auto* pcmBuf = static_cast<int16_t*>(HeapAlloc(GetProcessHeap(), 0u, static_cast<size_t>(frames) * 4u));
    if (!pcmBuf) return 0;

    uint64_t phaseInc = (static_cast<uint64_t>(freqHz) * 256ULL * 65536ULL) / kRate;
    uint64_t phase = 0ULL;
    for (uint32_t i = 0u; i < frames; ++i) {
        int32_t s = fastSin256(static_cast<uint32_t>(phase >> 16));
        uint32_t env = 480u;
        if (i < 480u) env = i;
        else if (i + 480u > frames) env = frames - i;
        int16_t sample = static_cast<int16_t>((s * static_cast<int32_t>(env)) / 480);
        pcmBuf[i * 2u]     = sample;
        pcmBuf[i * 2u + 1] = sample;
        phase += phaseInc;
    }

    WaveFormatEx fmt{};
    fmt.wFormatTag      = 1u;
    fmt.nChannels       = 2u;
    fmt.nSamplesPerSec  = kRate;
    fmt.wBitsPerSample  = 16u;
    fmt.nBlockAlign     = 4u;
    fmt.nAvgBytesPerSec = kRate * 4u;

    void* hwo = nullptr;
    if (waveOutOpen(&hwo, 0u, &fmt, 0u, 0u, 0u) != 0u) {
        (void)HeapFree(GetProcessHeap(), 0u, pcmBuf);
        return 0;
    }

    WaveHdr hdr{};
    hdr.lpData = reinterpret_cast<char*>(pcmBuf);
    hdr.dwBufferLength = frames * 4u;
    waveOutPrepareHeader(hwo, &hdr, sizeof(hdr));
    uint32_t wr = waveOutWrite(hwo, &hdr, sizeof(hdr));
    waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr));
    waveOutClose(hwo);
    (void)HeapFree(GetProcessHeap(), 0u, pcmBuf);
    return (wr == 0u) ? static_cast<int32_t>(frames) : 0;
}

} // extern "C"
