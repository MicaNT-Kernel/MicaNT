/**
 * @file win32_audio_usb_test.cpp
 * @brief Milestone 61 Live Hardware Verification Suite:
 *        100% Clean-Room Windows NT x64 Audio/Multimedia (Intel ICH9 HDA, CORB/RIRB,
 *        PortCls WaveRT, Full-Duplex WinMM + COM-ABI WASAPI) & USB 3.0 xHCI Stack
 *        (Multi-Port Root Hub, Live 3-Stage URBs, HID Interrupt Rings, Dynamic
 *        hdaudio.sys + xhci.sys + usbhub.sys, & 130-Export WDK)!
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll + WINMM.dll + USER32.dll IAT!
 *
 * Tests (8/8):
 *   [Test 1] Intel ICH9 High Definition Audio Hardware, CORB/RIRB Verbs & Codec Widget Graph
 *   [Test 2] WinMM waveOut* (Caps, Volume, Pause/Restart, 48kHz DMA, Position) & PlaySoundW(startup.wav)
 *   [Test 3] Full-Duplex waveIn* Capture Loopback, COM-ABI WASAPI IAudioClient/IAudioRenderClient & HPET Timers
 *   [Test 4] USB 3.0 xHCI Host Controller, Multi-Port Root Hub Enumeration & Live 3-Stage GET_DESCRIPTOR URBs
 *   [Test 5] Live USB HID Interrupt IN Pipeline (usb-kbd + usb-tablet Rings, Events & User32 Cursor)
 *   [Test 6] Dynamic Ring-0 PE32+ hdaudio.sys (\Device\HdAudio) Live PortCls Subdevice & PCM DMA Audit
 *   [Test 7] Dynamic Ring-0 PE32+ xhci.sys (\Device\UsbXhci) & usbhub.sys (\Device\UsbHub) Live USB Audit
 *   [Test 8] 130-Export WDK Audit (\Device\MicaDiag 0x002200B0) + Child-Exit Stream Leak Auto-Reclamation
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/audio_usb.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

#pragma pack(push, 1)
struct WaveFormatEx {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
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
    uint32_t wType;
    uint32_t uValue;
    uint32_t extra[2];
};

struct Point {
    int32_t x;
    int32_t y;
};
#pragma pack(pop)

struct WasapiGuid {
    uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8];
};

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

struct IAudioClient {
    const IAudioClientVtbl* lpVtbl;
};

struct IAudioRenderClient {
    const IAudioRenderClientVtbl* lpVtbl;
};

// KERNEL32.dll IAT imports
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;
__declspec(dllimport) int32_t     AudioControlMica(micant::abi::MicaAudioControlReq* req) noexcept;
__declspec(dllimport) int32_t     UsbStackOpMica(micant::abi::MicaUsbStackReq* req) noexcept;

// WINMM.dll IAT imports
__declspec(dllimport) uint32_t    waveOutGetNumDevs() noexcept;
__declspec(dllimport) uint32_t    waveOutGetDevCapsA(uintptr_t uDeviceID, WaveOutCapsA* pwoc, uint32_t cbwoc) noexcept;
__declspec(dllimport) uint32_t    waveOutGetDevCapsW(uintptr_t uDeviceID, WaveOutCapsW* pwoc, uint32_t cbwoc) noexcept;
__declspec(dllimport) uint32_t    waveOutOpen(void** phwo, uint32_t uDev, const WaveFormatEx* pwfx, uint64_t cb, uint64_t inst, uint32_t flags) noexcept;
__declspec(dllimport) uint32_t    waveOutPrepareHeader(void* hwo, WaveHdr* pwh, uint32_t cbwh) noexcept;
__declspec(dllimport) uint32_t    waveOutWrite(void* hwo, WaveHdr* pwh, uint32_t cbwh) noexcept;
__declspec(dllimport) uint32_t    waveOutUnprepareHeader(void* hwo, WaveHdr* pwh, uint32_t cbwh) noexcept;
__declspec(dllimport) uint32_t    waveOutClose(void* hwo) noexcept;
__declspec(dllimport) uint32_t    waveOutSetVolume(void* hwo, uint32_t dwVolume) noexcept;
__declspec(dllimport) uint32_t    waveOutGetVolume(void* hwo, uint32_t* pdwVolume) noexcept;
__declspec(dllimport) uint32_t    waveOutGetPosition(void* hwo, MmTime* pmmt, uint32_t cbmmt) noexcept;
__declspec(dllimport) uint32_t    waveOutReset(void* hwo) noexcept;
__declspec(dllimport) uint32_t    waveOutPause(void* hwo) noexcept;
__declspec(dllimport) uint32_t    waveOutRestart(void* hwo) noexcept;

__declspec(dllimport) uint32_t    waveInGetNumDevs() noexcept;
__declspec(dllimport) uint32_t    waveInOpen(void** phwi, uint32_t uDev, const WaveFormatEx* pwfx, uint64_t cb, uint64_t inst, uint32_t flags) noexcept;
__declspec(dllimport) uint32_t    waveInPrepareHeader(void* hwi, WaveHdr* pwh, uint32_t cbwh) noexcept;
__declspec(dllimport) uint32_t    waveInAddBuffer(void* hwi, WaveHdr* pwh, uint32_t cbwh) noexcept;
__declspec(dllimport) uint32_t    waveInStart(void* hwi) noexcept;
__declspec(dllimport) uint32_t    waveInStop(void* hwi) noexcept;
__declspec(dllimport) uint32_t    waveInUnprepareHeader(void* hwi, WaveHdr* pwh, uint32_t cbwh) noexcept;
__declspec(dllimport) uint32_t    waveInClose(void* hwi) noexcept;

__declspec(dllimport) int32_t     PlaySoundW(const wchar_t* pszSound, void* hmod, uint32_t fdwSound) noexcept;
__declspec(dllimport) uint32_t    timeGetTime() noexcept;
__declspec(dllimport) uint32_t    timeBeginPeriod(uint32_t uPeriod) noexcept;
__declspec(dllimport) uint32_t    timeEndPeriod(uint32_t uPeriod) noexcept;
__declspec(dllimport) int32_t     MicaWasapiCreateClient(void** ppAudioClient) noexcept;

// USER32.dll IAT import
__declspec(dllimport) int32_t     GetCursorPos(Point* lpPoint) noexcept;

void WinMainEntry() noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

void*    g_hOut = nullptr;
uint32_t g_passed = 0u;
uint32_t g_failed = 0u;
char     g_lineBuf[512]{};
uint32_t g_lineLen = 0u;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    uint32_t wr = 0u;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &wr, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!s || !g_hOut) return;
    for (uint32_t i = 0u; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[24]{};
    int pos = 0;
    if (v == 0ULL) {
        buf[pos++] = '0';
    } else {
        char rev[24]{};
        int r = 0;
        while (v > 0ULL) { rev[r++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
        while (r > 0) buf[pos++] = rev[--r];
    }
    buf[pos] = '\0';
    printStr(buf);
}

void printHex16(uint16_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[6]{};
    for (int i = 0; i < 4; ++i) b[i] = kHex[(v >> ((3 - i) * 4)) & 0xFu];
    b[4] = '\0';
    printStr(b);
}

void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[10]{};
    for (int i = 0; i < 8; ++i) b[i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    b[8] = '\0';
    printStr(b);
}

void printHex64(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char b[18]{};
    for (int i = 0; i < 16; ++i) b[i] = kHex[(v >> ((15 - i) * 4)) & 0xFu];
    b[16] = '\0';
    printStr(b);
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool queryAudioTelemetry(micant::abi::MicaAudioTelemetry& tel) noexcept {
    memset(&tel, 0, sizeof(tel));
    micant::abi::MicaAudioControlReq req{};
    req.op         = micant::abi::MICA_AUDIO_OP_QUERY_TELEMETRY;
    req.userBufVa  = reinterpret_cast<uint64_t>(&tel);
    req.userBufLen = sizeof(tel);
    return AudioControlMica(&req) != 0;
}

bool queryUsbTelemetry(micant::abi::MicaUsbTelemetry& tel) noexcept {
    memset(&tel, 0, sizeof(tel));
    micant::abi::MicaUsbStackReq req{};
    req.op         = micant::abi::MICA_USB_OP_QUERY_TELEMETRY;
    req.userOutVa  = reinterpret_cast<uint64_t>(&tel);
    req.userOutCap = sizeof(tel);
    return UsbStackOpMica(&req) != 0;
}

bool sendDevIoctl(const char* devPath, uint32_t ioctl, void* outBuf, uint32_t outCap) noexcept {
    micant::abi::MicaDeviceIoControlReq req{};
    size_t i = 0u;
    while (devPath[i] && i + 1u < sizeof(req.deviceName)) { req.deviceName[i] = devPath[i]; ++i; }
    req.deviceName[i] = '\0';
    req.ioControlCode = ioctl;
    req.inputPtr      = 0ULL;
    req.inputLength   = 0u;
    req.outputPtr     = reinterpret_cast<uint64_t>(outBuf);
    req.outputLength  = outCap;
    return DeviceIoControlMica(&req) != 0 && req.outBytesReturned >= outCap;
}

WaveFormatEx makePcm48kStereo() noexcept {
    WaveFormatEx fmt{};
    fmt.wFormatTag      = 1u;
    fmt.nChannels       = 2u;
    fmt.nSamplesPerSec  = 48000u;
    fmt.wBitsPerSample  = 16u;
    fmt.nBlockAlign     = 4u;
    fmt.nAvgBytesPerSec = 48000u * 4u;
    fmt.cbSize          = 0u;
    return fmt;
}

static constexpr WasapiGuid IID_IAUDIORENDERCLIENT_TEST = {
    0xF294ACFCu, 0x3146u, 0x4483u, {0xA7u, 0xBFu, 0xADu, 0xDCu, 0xA7u, 0xC2u, 0x60u, 0xE2u}
};

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);

    // Child sub-mode: open a live WinMM waveOut stream and ExitProcess WITHOUT closing it!
    // Verifies Ring-0 per-PID automatic audio stream reclamation at process exit.
    const char* cmdLine = GetCommandLineA();
    if (cmdLine && strContains(cmdLine, "--child-leak-stream")) {
        WaveFormatEx fmt = makePcm48kStereo();
        void* hLeaked = nullptr;
        uint32_t r = waveOutOpen(&hLeaked, 0u, &fmt, 0u, 0u, 0u);
        ExitProcess((r == 0u && hLeaked != nullptr) ? 0x6101u : 0x61FEu);
    }

    printStr("=================================================================\r\n");
    printStr("  MicaNT Milestone 61: Audio/Multimedia & USB 3.0 xHCI Suite (8)\r\n");
    printStr("  Intel HDA + PortCls + WASAPI + QEMU xHCI + 3 Drivers + 130-WDK\r\n");
    printStr("=================================================================\r\n");

    // ------------------------------------------------------------------------
    // [Test 1] Intel ICH9 HD Audio Hardware, CORB/RIRB & Codec Widget Graph
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaAudioTelemetry tel{};
        bool qOk = queryAudioTelemetry(tel);
        bool ok = qOk &&
                  tel.present == 1u &&
                  tel.controllerKind == micant::abi::MICA_AUDIO_CTRL_HDA &&
                  tel.pciVendorId == 0x8086u &&
                  tel.pciDeviceId == 0x293Eu &&
                  tel.codecVendorDevice != 0u &&
                  tel.corbVerbsSent >= 8u &&
                  tel.rirbResponses >= 8u &&
                  tel.afgNid != 0u &&
                  tel.dacNid != 0u &&
                  tel.outPinNid != 0u;
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 1: Intel ICH9 HDA (");
            printHex16(tel.pciVendorId); printStr(":"); printHex16(tel.pciDeviceId);
            printStr(") Codec=0x"); printHex32(tel.codecVendorDevice);
            printStr(" CORB/RIRB="); printDec(tel.corbVerbsSent); printStr("/"); printDec(tel.rirbResponses);
            printStr(" NID(AFG/DAC/Pin)="); printDec(tel.afgNid); printStr("/"); printDec(tel.dacNid); printStr("/"); printDec(tel.outPinNid);
            printStr("\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 1: HDA qOk="); printDec(qOk);
            printStr(" kind="); printDec(tel.controllerKind);
            printStr(" vid="); printHex16(tel.pciVendorId);
            printStr(" did="); printHex16(tel.pciDeviceId);
            printStr(" codec=0x"); printHex32(tel.codecVendorDevice);
            printStr(" corb="); printDec(tel.corbVerbsSent);
            printStr(" rirb="); printDec(tel.rirbResponses);
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 2] WinMM waveOut* (Caps, Volume, Pause, DMA, Position) + PlaySoundW
    // ------------------------------------------------------------------------
    {
        uint32_t nDevs = waveOutGetNumDevs();
        WaveOutCapsA capsA{};
        WaveOutCapsW capsW{};
        bool capsOk = (waveOutGetDevCapsA(0u, &capsA, sizeof(capsA)) == 0u) &&
                      (capsA.szPname[0] != '\0') &&
                      (waveOutGetDevCapsW(0u, &capsW, sizeof(capsW)) == 0u) &&
                      (capsW.szPname[0] != 0);

        WaveFormatEx fmt = makePcm48kStereo();
        void* hwo = nullptr;
        uint32_t openR = waveOutOpen(&hwo, 0u, &fmt, 0u, 0u, 0u);
        uint32_t volRead = 0u;
        bool volOk = false;
        bool pauseOk = false;
        bool writeOk = false;
        uint32_t posBytes = 0u;
        bool closeOk = false;

        if (openR == 0u && hwo != nullptr) {
            uint32_t sv1 = waveOutSetVolume(hwo, 0x80008000u);
            uint32_t gv1 = waveOutGetVolume(hwo, &volRead);
            uint32_t sv2 = waveOutSetVolume(hwo, 0xFFFFFFFFu);
            volOk = (sv1 == 0u && gv1 == 0u && volRead == 0x80008000u && sv2 == 0u);

            pauseOk = (waveOutPause(hwo) == 0u) && (waveOutRestart(hwo) == 0u);

            static int16_t s_pcm[1024]; // 512 stereo frames = 2048 bytes
            for (uint32_t i = 0u; i < 512u; ++i) {
                int16_t s = static_cast<int16_t>(((i & 31u) < 16u) ? 14000 : -14000);
                s_pcm[i * 2u]     = s;
                s_pcm[i * 2u + 1] = s;
            }
            WaveHdr hdr{};
            hdr.lpData = reinterpret_cast<char*>(s_pcm);
            hdr.dwBufferLength = sizeof(s_pcm);
            uint32_t pr = waveOutPrepareHeader(hwo, &hdr, sizeof(hdr));
            uint32_t wr = waveOutWrite(hwo, &hdr, sizeof(hdr));
            MmTime mmt{};
            mmt.wType = 4u; // TIME_BYTES
            uint32_t gp = waveOutGetPosition(hwo, &mmt, sizeof(mmt));
            posBytes = mmt.uValue;
            uint32_t rst = waveOutReset(hwo);
            uint32_t unp = waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr));
            writeOk = (pr == 0u && wr == 0u && ((hdr.dwFlags & 1u) != 0u) && gp == 0u && posBytes == 2048u && rst == 0u && unp == 0u);
            closeOk = (waveOutClose(hwo) == 0u);
        }

        int32_t psOk = PlaySoundW(L"C:\\Windows\\Media\\startup.wav", nullptr, 0u);
        micant::abi::MicaAudioTelemetry tel{};
        (void)queryAudioTelemetry(tel);

        bool ok = (nDevs >= 1u) && capsOk && volOk && pauseOk && writeOk && closeOk &&
                  (psOk == 1) && (tel.totalFramesPlayed >= 15360ULL) && (tel.lastLpib > 0u);
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 2: WinMM waveOut + PlaySoundW(startup.wav) Caps='");
            printStr(capsA.szPname);
            printStr("' Pos="); printDec(posBytes);
            printStr("B Frames="); printDec(tel.totalFramesPlayed);
            printStr(" LPIB="); printDec(tel.lastLpib);
            printStr("\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 2: devs="); printDec(nDevs);
            printStr(" caps="); printDec(capsOk);
            printStr(" vol="); printDec(volOk);
            printStr(" pause="); printDec(pauseOk);
            printStr(" wr="); printDec(writeOk);
            printStr(" ps="); printDec(static_cast<uint64_t>(psOk));
            printStr(" frames="); printDec(tel.totalFramesPlayed);
            printStr(" lpib="); printDec(tel.lastLpib);
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 3] Full-Duplex waveIn* Capture, COM-ABI WASAPI & HPET Timers
    // ------------------------------------------------------------------------
    {
        uint32_t inDevs = waveInGetNumDevs();
        WaveFormatEx fmt = makePcm48kStereo();
        void* hwi = nullptr;
        bool waveInOk = false;
        uint32_t recBytes = 0u;
        uint32_t nonZeroSamples = 0u;
        if (waveInOpen(&hwi, 0u, &fmt, 0u, 0u, 0u) == 0u && hwi != nullptr) {
            static int16_t s_capBuf[512]; // 1024 bytes
            memset(s_capBuf, 0, sizeof(s_capBuf));
            WaveHdr wh{};
            wh.lpData = reinterpret_cast<char*>(s_capBuf);
            wh.dwBufferLength = sizeof(s_capBuf);
            uint32_t p1 = waveInPrepareHeader(hwi, &wh, sizeof(wh));
            uint32_t a1 = waveInAddBuffer(hwi, &wh, sizeof(wh));
            uint32_t s1 = waveInStart(hwi);
            uint32_t st = waveInStop(hwi);
            uint32_t u1 = waveInUnprepareHeader(hwi, &wh, sizeof(wh));
            uint32_t c1 = waveInClose(hwi);
            recBytes = wh.dwBytesRecorded;
            for (uint32_t i = 0u; i < recBytes / 2u && i < 512u; ++i) {
                if (s_capBuf[i] != 0) nonZeroSamples++;
            }
            waveInOk = (p1 == 0u && a1 == 0u && s1 == 0u && st == 0u && u1 == 0u && c1 == 0u &&
                        recBytes > 0u && ((wh.dwFlags & 1u) != 0u) && nonZeroSamples > 0u);
        }

        // Authentic 3-Slot COM-ABI WASAPI IAudioClient / IAudioRenderClient
        void* pRawClient = nullptr;
        bool wasapiOk = false;
        uint32_t wasapiBufFrames = 0u;
        if (MicaWasapiCreateClient(&pRawClient) == 0 && pRawClient != nullptr) {
            auto* pClient = static_cast<IAudioClient*>(pRawClient);
            int32_t hrInit = pClient->lpVtbl->Initialize(pClient, 0u, 0u, 100000LL, 0LL, &fmt);
            int32_t hrSz   = pClient->lpVtbl->GetBufferSize(pClient, &wasapiBufFrames);
            void* pRawRender = nullptr;
            int32_t hrSvc  = pClient->lpVtbl->GetService(pClient, &IID_IAUDIORENDERCLIENT_TEST, &pRawRender);
            if (hrInit == 0 && hrSz == 0 && wasapiBufFrames >= 256u && hrSvc == 0 && pRawRender != nullptr) {
                auto* pRender = static_cast<IAudioRenderClient*>(pRawRender);
                int32_t hrStart = pClient->lpVtbl->Start(pClient);
                uint8_t* pData = nullptr;
                int32_t hrGet = pRender->lpVtbl->GetBuffer(pRender, 256u, &pData);
                if (hrGet == 0 && pData != nullptr) {
                    auto* s16 = reinterpret_cast<int16_t*>(pData);
                    for (uint32_t i = 0u; i < 256u; ++i) {
                        int16_t v = static_cast<int16_t>(((i & 15u) < 8u) ? 9000 : -9000);
                        s16[i * 2u] = v; s16[i * 2u + 1] = v;
                    }
                }
                int32_t hrRel  = pRender->lpVtbl->ReleaseBuffer(pRender, 256u, 0u);
                int32_t hrStop = pClient->lpVtbl->Stop(pClient);
                uint32_t rc1   = pRender->lpVtbl->Release(pRender);
                uint32_t rc2   = pClient->lpVtbl->Release(pClient);
                wasapiOk = (hrStart == 0 && hrGet == 0 && pData != nullptr && hrRel == 0 && hrStop == 0 && rc1 == 1u && rc2 == 0u);
            } else {
                if (pRawRender) static_cast<IAudioRenderClient*>(pRawRender)->lpVtbl->Release(pRawRender);
                pClient->lpVtbl->Release(pClient);
            }
        }

        // HPET Multimedia Timer verification
        uint32_t tb = timeBeginPeriod(1u);
        uint32_t t0 = timeGetTime();
        Sleep(12u);
        uint32_t t1 = timeGetTime();
        uint32_t te = timeEndPeriod(1u);
        bool timerOk = (tb == 0u && te == 0u && t1 >= t0);

        bool ok = (inDevs >= 1u) && waveInOk && wasapiOk && timerOk;
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 3: waveIn Capture="); printDec(recBytes);
            printStr("B (nonZero="); printDec(nonZeroSamples);
            printStr(") | WASAPI COM BufFrames="); printDec(wasapiBufFrames);
            printStr(" | timeGetTime delta="); printDec(t1 - t0); printStr("ms\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 3: inDevs="); printDec(inDevs);
            printStr(" waveInOk="); printDec(waveInOk);
            printStr(" recB="); printDec(recBytes);
            printStr(" nz="); printDec(nonZeroSamples);
            printStr(" wasapiOk="); printDec(wasapiOk);
            printStr(" timerOk="); printDec(timerOk);
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 4] USB 3.0 xHCI Host Controller, Root Hub Enum & 3-Stage URBs
    // ------------------------------------------------------------------------
    micant::abi::MicaUsbDeviceInfo usbDevs[micant::abi::MICA_USB_MAX_DEVICES]{};
    uint32_t usbDevCount = 0u;
    {
        micant::abi::MicaUsbTelemetry utel{};
        bool qOk = queryUsbTelemetry(utel);

        micant::abi::MicaUsbStackReq ereq{};
        ereq.op         = micant::abi::MICA_USB_OP_ENUM_DEVICES;
        ereq.userOutVa  = reinterpret_cast<uint64_t>(usbDevs);
        ereq.userOutCap = sizeof(usbDevs);
        bool eOk = UsbStackOpMica(&ereq) != 0;
        usbDevCount = ereq.outBytesReturned / sizeof(micant::abi::MicaUsbDeviceInfo);

        bool foundKbd = false, foundPtr = false, stringsOk = false;
        uint32_t firstSlot = 0u;
        for (uint32_t i = 0u; i < usbDevCount && i < micant::abi::MICA_USB_MAX_DEVICES; ++i) {
            if (firstSlot == 0u && usbDevs[i].slotId != 0u) firstSlot = usbDevs[i].slotId;
            if (usbDevs[i].interfaceClass == 0x03u && usbDevs[i].interfaceProtocol == 0x01u) foundKbd = true;
            if (usbDevs[i].interfaceClass == 0x03u && usbDevs[i].interfaceProtocol != 0x01u) foundPtr = true;
            if (strContains(usbDevs[i].manufacturer, "QEMU") && usbDevs[i].product[0] != '\0') stringsOk = true;
        }

        // Live 3-stage GET_DESCRIPTOR(DEVICE) & GET_DESCRIPTOR(CONFIGURATION) URBs from Ring 3!
        uint8_t devDesc[18]{};
        micant::abi::MicaUsbStackReq dreq{};
        dreq.op          = micant::abi::MICA_USB_OP_GET_DESCRIPTOR;
        dreq.slotOrIndex = firstSlot;
        dreq.descType    = micant::abi::MICA_USB_DESC_DEVICE;
        dreq.descIndex   = 0u;
        dreq.userOutVa   = reinterpret_cast<uint64_t>(devDesc);
        dreq.userOutCap  = sizeof(devDesc);
        bool ddOk = UsbStackOpMica(&dreq) != 0 && dreq.outBytesReturned >= 18u && devDesc[0] == 18u && devDesc[1] == 1u;

        uint8_t cfgDesc[64]{};
        micant::abi::MicaUsbStackReq creq{};
        creq.op          = micant::abi::MICA_USB_OP_GET_DESCRIPTOR;
        creq.slotOrIndex = firstSlot;
        creq.descType    = micant::abi::MICA_USB_DESC_CONFIGURATION;
        creq.descIndex   = 0u;
        creq.userOutVa   = reinterpret_cast<uint64_t>(cfgDesc);
        creq.userOutCap  = sizeof(cfgDesc);
        bool cdOk = UsbStackOpMica(&creq) != 0 && creq.outBytesReturned >= 9u && cfgDesc[1] == 2u;

        bool ok = qOk && utel.present == 1u &&
                  utel.pciVendorId == 0x1B36u && utel.pciDeviceId == 0x000Du &&
                  utel.activeDevices >= 2u && utel.hidKeyboards >= 1u && utel.hidPointers >= 1u &&
                  eOk && usbDevCount >= 2u && foundKbd && foundPtr && stringsOk && ddOk && cdOk;
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 4: xHCI ("); printHex16(utel.pciVendorId); printStr(":"); printHex16(utel.pciDeviceId);
            printStr(") Devs="); printDec(usbDevCount);
            printStr(" ["); printStr(usbDevs[0].manufacturer); printStr(" '"); printStr(usbDevs[0].product);
            printStr("', '"); printStr(usbDevs[1].product);
            printStr("'] URBs="); printDec(utel.controlUrbsTotal);
            printStr(" Cfg="); printDec(creq.outBytesReturned); printStr("B\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 4: qOk="); printDec(qOk);
            printStr(" vid="); printHex16(utel.pciVendorId);
            printStr(" did="); printHex16(utel.pciDeviceId);
            printStr(" devs="); printDec(usbDevCount);
            printStr(" kbd="); printDec(foundKbd);
            printStr(" ptr="); printDec(foundPtr);
            printStr(" str="); printDec(stringsOk);
            printStr(" dd="); printDec(ddOk);
            printStr(" cd="); printDec(cdOk);
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 5] Live USB HID Interrupt IN Pipeline & User32 Pointer Check
    // ------------------------------------------------------------------------
    {
        uint32_t armedHid = 0u;
        for (uint32_t i = 0u; i < usbDevCount && i < micant::abi::MICA_USB_MAX_DEVICES; ++i) {
            if (usbDevs[i].epInArmed == 1u && usbDevs[i].epInDci >= 3u) armedHid++;
        }
        micant::abi::MicaUsbStackReq preq{};
        preq.op = micant::abi::MICA_USB_OP_POLL_HID;
        bool pollOk = UsbStackOpMica(&preq) != 0;

        micant::abi::MicaUsbTelemetry utel{};
        (void)queryUsbTelemetry(utel);

        Point pt{};
        int32_t curOk = GetCursorPos(&pt);

        bool ok = (armedHid >= 2u) && pollOk && (utel.interruptEventsTotal > 0u) && (curOk != 0);
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 5: USB HID Interrupt Rings Armed="); printDec(armedHid);
            printStr(" LiveIntEvents="); printDec(utel.interruptEventsTotal);
            printStr(" Cursor=("); printDec(static_cast<uint64_t>(pt.x)); printStr(","); printDec(static_cast<uint64_t>(pt.y));
            printStr(")\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 5: armed="); printDec(armedHid);
            printStr(" poll="); printDec(pollOk);
            printStr(" intEvts="); printDec(utel.interruptEventsTotal);
            printStr(" cur="); printDec(static_cast<uint64_t>(curOk));
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 6] Dynamic Ring-0 PE32+ hdaudio.sys Load / IOCTL / Unload
    // ------------------------------------------------------------------------
    {
        int32_t ld = LoadDriverMica("\\Windows\\System32\\drivers\\hdaudio.sys", "hdaudio.sys");
        micant::abi::MicaHdAudioDriverAuditReply rep{};
        bool ioOk = (ld != 0) && sendDevIoctl("\\Device\\HdAudio", micant::abi::MICA_IOCTL_HDAUDIO_AUDIT, &rep, sizeof(rep));
        int32_t un = (ld != 0) ? UnloadDriverMica("hdaudio.sys") : 0;

        bool ok = (ld != 0) && ioOk && (un != 0) &&
                  rep.magic == 0x48443631u &&
                  rep.subdevRegOk == 1u &&
                  rep.pcmSubmitOk == 1u &&
                  rep.pcmBytesSubmitted == 1024u &&
                  rep.driverSelfBaseVa >= 0xFFFFFA8000000000ULL;
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 6: Dynamic hdaudio.sys Subdev="); printDec(rep.subdevId);
            printStr(" PCM="); printDec(rep.pcmBytesSubmitted);
            printStr("B Base=0x"); printHex64(rep.driverSelfBaseVa);
            printStr(" (Unloaded cleanly)\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 6: ld="); printDec(static_cast<uint64_t>(ld));
            printStr(" io="); printDec(ioOk);
            printStr(" un="); printDec(static_cast<uint64_t>(un));
            printStr(" magic=0x"); printHex32(rep.magic);
            printStr(" sub="); printDec(rep.subdevRegOk);
            printStr(" pcm="); printDec(rep.pcmSubmitOk);
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 7] Dynamic Ring-0 PE32+ xhci.sys & usbhub.sys Load / IOCTL / Unload
    // ------------------------------------------------------------------------
    {
        int32_t ldX = LoadDriverMica("\\Windows\\System32\\drivers\\xhci.sys", "xhci.sys");
        int32_t ldH = LoadDriverMica("\\Windows\\System32\\drivers\\usbhub.sys", "usbhub.sys");

        micant::abi::MicaXhciDriverAuditReply xrep{};
        bool xIo = (ldX != 0) && sendDevIoctl("\\Device\\UsbXhci", micant::abi::MICA_IOCTL_XHCI_AUDIT, &xrep, sizeof(xrep));

        micant::abi::MicaUsbHubAuditReply hrep{};
        bool hIo = (ldH != 0) && sendDevIoctl("\\Device\\UsbHub", micant::abi::MICA_IOCTL_USBHUB_AUDIT, &hrep, sizeof(hrep));

        int32_t unH = (ldH != 0) ? UnloadDriverMica("usbhub.sys") : 0;
        int32_t unX = (ldX != 0) ? UnloadDriverMica("xhci.sys") : 0;

        bool ok = (ldX != 0) && (ldH != 0) && xIo && hIo && (unH != 0) && (unX != 0) &&
                  xrep.magic == 0x58483631u && xrep.hcRegOk == 1u && xrep.urbSubmitOk == 1u &&
                  xrep.dev0VendorId != 0u && xrep.dev0DescType == 1u &&
                  xrep.driverSelfBaseVa >= 0xFFFFFA8000000000ULL &&
                  hrep.magic == 0x55483631u && hrep.portsEnumerated >= 2u && hrep.hidDevicesFound >= 2u &&
                  hrep.dev0Vid != 0u && hrep.dev1Vid != 0u &&
                  hrep.driverSelfBaseVa >= 0xFFFFFA8000000000ULL;
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 7: Dynamic xhci.sys (HC="); printDec(xrep.hcId);
            printStr(" Dev0="); printHex16(xrep.dev0VendorId); printStr(":"); printHex16(xrep.dev0ProductId);
            printStr(") + usbhub.sys (Ports="); printDec(hrep.portsEnumerated);
            printStr(" HID="); printDec(hrep.hidDevicesFound);
            printStr(") Loaded/Audited/Unloaded\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 7: ldX="); printDec(static_cast<uint64_t>(ldX));
            printStr(" ldH="); printDec(static_cast<uint64_t>(ldH));
            printStr(" xIo="); printDec(xIo);
            printStr(" hIo="); printDec(hIo);
            printStr(" xMag=0x"); printHex32(xrep.magic);
            printStr(" hMag=0x"); printHex32(hrep.magic);
            printStr(" ports="); printDec(hrep.portsEnumerated);
            printStr("\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // [Test 8] 130-Export WDK Audit (micadiag.sys) + Child Stream Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaAudioTelemetry atBefore{};
        (void)queryAudioTelemetry(atBefore);

        // 8a. Verify all 6 new Milestone 61 WDK exports (Pc* x3 + Usb* x3 -> 130 total!) via boot-start micadiag.sys
        //     (Do NOT unload boot-start micadiag.sys so downstream diagnostic suites remain armed!)
        micant::abi::MicaAudioUsbWdkAuditReply wrep{};
        bool wIo = sendDevIoctl("\\Device\\MicaDiag", micant::abi::MICA_IOCTL_DIAG_AUDIO_USB_AUDIT, &wrep, sizeof(wrep));

        bool wdkOk = wIo &&
                     wrep.magic == 0x41553631u &&
                     wrep.wdkExportsVerified == 6u &&
                     wrep.pcRegUnregOk == 1u &&
                     wrep.pcSubmitOk == 1u &&
                     wrep.usbRegUnregOk == 1u &&
                     wrep.usbUrbOk == 1u;

        // 8b. Spawn child process that opens an audio stream and exits without closing it!
        wchar_t childCmd[] = L"C:\\Windows\\System32\\win32_audio_usb_test.exe --child-leak-stream";
        ProcessInformation pi{};
        uint32_t childExit = 0u;
        bool childOk = false;
        if (CreateProcessW(
                L"C:\\Windows\\System32\\win32_audio_usb_test.exe",
                childCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, nullptr, &pi) != 0) {
            (void)WaitForSingleObject(pi.hProcess, 5000u);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            childOk = (childExit == 0x6101u);
        }

        micant::abi::MicaAudioTelemetry atAfter{};
        (void)queryAudioTelemetry(atAfter);
        micant::abi::MicaUsbTelemetry utAfter{};
        (void)queryUsbTelemetry(utAfter);

        bool reclaimOk = childOk &&
                         (atAfter.streamsReclaimed > atBefore.streamsReclaimed) &&
                         (atAfter.activeStreams == 0u) &&
                         (atAfter.portClsSubdevices == 0u) &&
                         (utAfter.registeredHcs == 0u);

        bool ok = wdkOk && reclaimOk;
        if (ok) {
            g_passed++;
            printStr("[PASS] Test 8: 130-Export WDK (Pc*x3+Usb*x3=6/6) + Child Stream Auto-Reclaimed (Reclaimed=");
            printDec(atAfter.streamsReclaimed);
            printStr(" ActiveStreams=0 Subdevs=0 HCs=0)\r\n");
        } else {
            g_failed++;
            printStr("[FAIL] Test 8: wdkOk="); printDec(wdkOk);
            printStr(" wMag=0x"); printHex32(wrep.magic);
            printStr(" childOk="); printDec(childOk);
            printStr(" exit=0x"); printHex32(childExit);
            printStr(" recl="); printDec(atAfter.streamsReclaimed);
            printStr(" act="); printDec(atAfter.activeStreams);
            printStr(" sub="); printDec(atAfter.portClsSubdevices);
            printStr(" hcs="); printDec(utAfter.registeredHcs);
            printStr("\r\n");
        }
    }

    printStr("=================================================================\r\n");
    printStr("  Milestone 61 Audio & USB xHCI Suite Summary: ");
    printDec(g_passed); printStr("/"); printDec(g_passed + g_failed);
    printStr(g_failed == 0u ? " PASSED\r\n" : " FAILED\r\n");
    printStr("=================================================================\r\n");
    flushLine();
    ExitProcess(g_failed == 0u ? 0u : 1u);
}
