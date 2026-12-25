/**
 * @file win32_m86_test.cpp
 * @brief Milestone 86 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        58 Sovereign Known System32 DLLs:
 *          - cabinet.dll   (55th): CreateCompressor/Compress/CreateDecompressor/Decompress/QueryInfo/Reset
 *          - mpr.dll       (56th): WNetAddConnection2/WNetGetConnection/WNetOpenEnum/WNetEnumResource/Cancel/GetUser
 *          - xinput1_4.dll (57th): XInputGetState/SetState/GetCapabilities/GetBatteryInformation/Enable/GetKeystroke
 *          - dsound.dll    (58th): DirectSoundCreate8 + IDirectSound8/IDirectSoundBuffer8 COM Vtables & PCM Lock/Play
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x86),
 *        4-Core AP Concurrency & Triple 0x8C/0x8E/0x90 Exit Auto-Reclaim,
 *        Landmark 320-Export Unique WDK Audit (micadiag.sys 316 IAT, IOCTL 0x00220120),
 *        and Zero-Leak M86 Ring-0 Telemetry (58 Known DLLs, 73 API-Sets, 320 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/cab_mpr_xinput_dsound86.hpp"

extern "C" {

static constexpr uint32_t STD_OUT_H      = static_cast<uint32_t>(-11);
static constexpr uint32_t STARTF_STDHAND = 0x00000100u;
static constexpr uint32_t WAIT_INF       = 0xFFFFFFFFu;

struct SecurityAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb; uint32_t pad0; wchar_t* lpReserved; wchar_t* lpDesktop; wchar_t* lpTitle;
    uint32_t dwX; uint32_t dwY; uint32_t dwXSize; uint32_t dwYSize;
    uint32_t dwXCountChars; uint32_t dwYCountChars; uint32_t dwFillAttribute; uint32_t dwFlags;
    uint16_t wShowWindow; uint16_t cbReserved2; uint32_t pad1; uint8_t* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct TestNetResW {
    uint32_t dwScope; uint32_t dwType; uint32_t dwDisplayType; uint32_t dwUsage;
    wchar_t* lpLocalName; wchar_t* lpRemoteName; wchar_t* lpComment; wchar_t* lpProvider;
};
static_assert(sizeof(TestNetResW) == 48u);

struct TestXGamepad {
    uint16_t wButtons; uint8_t bLeftTrigger; uint8_t bRightTrigger;
    int16_t sThumbLX; int16_t sThumbLY; int16_t sThumbRX; int16_t sThumbRY;
};
struct TestXState { uint32_t dwPacketNumber; TestXGamepad Gamepad; };
struct TestXVib { uint16_t wLeftMotorSpeed; uint16_t wRightMotorSpeed; };
struct TestXCaps { uint8_t Type; uint8_t SubType; uint16_t Flags; TestXGamepad Gamepad; TestXVib Vibration; };
struct TestXBatt { uint8_t BatteryType; uint8_t BatteryLevel; };

struct TestWaveFmt {
    uint16_t wFormatTag; uint16_t nChannels; uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec; uint16_t nBlockAlign; uint16_t wBitsPerSample; uint16_t cbSize;
};
struct TestDsBufDesc {
    uint32_t dwSize; uint32_t dwFlags; uint32_t dwBufferBytes; uint32_t dwReserved;
    TestWaveFmt* lpwfxFormat; uint8_t guid3DAlgorithm[16];
};
static_assert(sizeof(TestDsBufDesc) == 40u);

struct TestDsb8Vtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*GetCaps)(void*, void*) noexcept;
    int32_t  (*GetCurrentPosition)(void*, uint32_t*, uint32_t*) noexcept;
    int32_t  (*GetFormat)(void*, TestWaveFmt*, uint32_t, uint32_t*) noexcept;
    int32_t  (*GetVolume)(void*, int32_t*) noexcept;
    int32_t  (*GetPan)(void*, int32_t*) noexcept;
    int32_t  (*GetFrequency)(void*, uint32_t*) noexcept;
    int32_t  (*GetStatus)(void*, uint32_t*) noexcept;
    int32_t  (*Initialize)(void*, void*, const TestDsBufDesc*) noexcept;
    int32_t  (*Lock)(void*, uint32_t, uint32_t, void**, uint32_t*, void**, uint32_t*, uint32_t) noexcept;
    int32_t  (*Play)(void*, uint32_t, uint32_t, uint32_t) noexcept;
    int32_t  (*SetCurrentPosition)(void*, uint32_t) noexcept;
    int32_t  (*SetFormat)(void*, const TestWaveFmt*) noexcept;
    int32_t  (*SetVolume)(void*, int32_t) noexcept;
    int32_t  (*SetPan)(void*, int32_t) noexcept;
    int32_t  (*SetFrequency)(void*, uint32_t) noexcept;
    int32_t  (*Stop)(void*) noexcept;
    int32_t  (*Unlock)(void*, void*, uint32_t, void*, uint32_t) noexcept;
    int32_t  (*Restore)(void*) noexcept;
    int32_t  (*SetFX)(void*, uint32_t, void*, uint32_t*) noexcept;
    int32_t  (*AcquireResources)(void*, uint32_t, uint32_t, uint32_t*) noexcept;
    int32_t  (*GetObjectInPath)(void*, const void*, uint32_t, const void*, void**) noexcept;
};
struct TestDsb8 { const TestDsb8Vtbl* lpVtbl; };

struct TestDs8Vtbl {
    int32_t  (*QueryInterface)(void*, const void*, void**) noexcept;
    uint32_t (*AddRef)(void*) noexcept;
    uint32_t (*Release)(void*) noexcept;
    int32_t  (*CreateSoundBuffer)(void*, const TestDsBufDesc*, void**, void*) noexcept;
    int32_t  (*GetCaps)(void*, void*) noexcept;
    int32_t  (*DuplicateSoundBuffer)(void*, void*, void**) noexcept;
    int32_t  (*SetCooperativeLevel)(void*, void*, uint32_t) noexcept;
    int32_t  (*Compact)(void*) noexcept;
    int32_t  (*GetSpeakerConfig)(void*, uint32_t*) noexcept;
    int32_t  (*SetSpeakerConfig)(void*, uint32_t) noexcept;
    int32_t  (*Initialize)(void*, const void*) noexcept;
    int32_t  (*VerifyCertification)(void*, uint32_t*) noexcept;
};
struct TestDs8 { const TestDs8Vtbl* lpVtbl; };

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll imports
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecurityAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inherit,
    uint32_t flags, void* env, const wchar_t* cwd, StartupInfoW* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadStartFn fn, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryM86TelemetryMica(micant::abi::MicaM86Telemetry* outTel) noexcept;

// Sovereign cabinet.dll (55th Known DLL)
__declspec(dllimport) int32_t CreateCompressor(uint32_t alg, void* alloc, void** h) noexcept;
__declspec(dllimport) int32_t Compress(void* h, const void* in, size_t inSz, void* out, size_t outSz, size_t* outNeed) noexcept;
__declspec(dllimport) int32_t CloseCompressor(void* h) noexcept;
__declspec(dllimport) int32_t CreateDecompressor(uint32_t alg, void* alloc, void** h) noexcept;
__declspec(dllimport) int32_t Decompress(void* h, const void* in, size_t inSz, void* out, size_t outSz, size_t* outNeed) noexcept;
__declspec(dllimport) int32_t CloseDecompressor(void* h) noexcept;
__declspec(dllimport) int32_t QueryCompressorInformation(void* h, uint32_t cls, void* buf, size_t sz) noexcept;
__declspec(dllimport) int32_t ResetCompressor(void* h) noexcept;

// Sovereign mpr.dll (56th Known DLL)
__declspec(dllimport) uint32_t WNetAddConnection2W(const TestNetResW* nr, const wchar_t* pw, const wchar_t* usr, uint32_t fl) noexcept;
__declspec(dllimport) uint32_t WNetCancelConnection2W(const wchar_t* name, uint32_t fl, int32_t force) noexcept;
__declspec(dllimport) uint32_t WNetGetConnectionW(const wchar_t* loc, wchar_t* rem, uint32_t* len) noexcept;
__declspec(dllimport) uint32_t WNetGetUserW(const wchar_t* name, wchar_t* usr, uint32_t* len) noexcept;
__declspec(dllimport) uint32_t WNetOpenEnumW(uint32_t sc, uint32_t tp, uint32_t us, const TestNetResW* nr, void** h) noexcept;
__declspec(dllimport) uint32_t WNetEnumResourceW(void* h, uint32_t* cnt, void* buf, uint32_t* bsz) noexcept;
__declspec(dllimport) uint32_t WNetCloseEnum(void* h) noexcept;

// Sovereign xinput1_4.dll (57th Known DLL)
__declspec(dllimport) uint32_t XInputGetState(uint32_t idx, TestXState* st) noexcept;
__declspec(dllimport) uint32_t XInputSetState(uint32_t idx, const TestXVib* vib) noexcept;
__declspec(dllimport) uint32_t XInputGetCapabilities(uint32_t idx, uint32_t fl, TestXCaps* caps) noexcept;
__declspec(dllimport) uint32_t XInputGetBatteryInformation(uint32_t idx, uint8_t dt, TestXBatt* batt) noexcept;
__declspec(dllimport) void     XInputEnable(int32_t en) noexcept;

// Sovereign dsound.dll (58th Known DLL)
__declspec(dllimport) int32_t DirectSoundCreate8(const void* guid, void** ppDS8, void* outer) noexcept;
__declspec(dllimport) int32_t DirectSoundEnumerateW(void* cb, void* ctx) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void FlushLine() noexcept {
    if (g_hOut && g_lineLen > 0u) {
        uint32_t wr = 0u;
        (void)WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &wr, nullptr);
        g_lineLen = 0u;
    }
}
static void AppCh(char c) noexcept {
    if (g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = c;
    if (c == '\n') FlushLine();
}
static void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s) AppCh(*s++);
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{};
    int n = 0;
    if (v == 0u) { AppCh('0'); return; }
    while (v > 0u && n < 23) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    while (n > 0) AppCh(tmp[--n]);
}
static void AppHex32(uint32_t v) noexcept {
    static constexpr char kH[] = "0123456789ABCDEF";
    for (int s = 28; s >= 0; s -= 4) AppCh(kH[(v >> s) & 0xFu]);
}
static bool ContainsAscii(const char* hay, uint32_t hayLen, const char* needle) noexcept {
    uint32_t nLen = 0u;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || nLen > hayLen) return false;
    for (uint32_t i = 0u; i + nLen <= hayLen; ++i) {
        bool eq = true;
        for (uint32_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { eq = false; break; }
        if (eq) return true;
    }
    return false;
}
static bool ContainsWide(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}
static bool RunChildCapture(
    const wchar_t* appPath, wchar_t* cmdLine, uint32_t* outExit,
    char* outBuf, uint32_t outCap, uint32_t* outLen
) noexcept {
    *outExit = 0xFFFFFFFFu;
    *outLen = 0u;
    void* hRd = nullptr; void* hWr = nullptr;
    SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;

    StartupInfoW si{};
    si.cb         = sizeof(si);
    si.dwFlags    = STARTF_STDHAND;
    si.hStdOutput = hWr;
    si.hStdError  = hWr;
    ProcessInfo pi{};
    int32_t ok = CreateProcessW(appPath, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
    (void)CloseHandle(hWr);
    if (!ok) { (void)CloseHandle(hRd); return false; }
    uint32_t tot = 0u;
    while (tot + 1u < outCap) {
        uint32_t got = 0u;
        if (!ReadFile(hRd, outBuf + tot, outCap - 1u - tot, &got, nullptr) || got == 0u) break;
        tot += got;
    }
    outBuf[tot] = '\0';
    *outLen = tot;
    (void)WaitForSingleObject(pi.hProcess, WAIT_INF);
    (void)GetExitCodeProcess(pi.hProcess, outExit);
    (void)CloseHandle(pi.hThread);
    (void)CloseHandle(pi.hProcess);
    (void)CloseHandle(hRd);
    return true;
}

static int32_t TestDsEnumCb(void*, const wchar_t* desc, const wchar_t*, void* ctx) noexcept {
    if (ctx && desc && ContainsWide(desc, L"MicaNT")) {
        *static_cast<uint32_t*>(ctx) += 1u;
    }
    return 1;
}

struct ApWorker86Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM86Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker86Ctx*>(param);
    bool good = true;
    uint8_t src[64]{};
    for (size_t i = 0u; i < 64u; ++i) src[i] = static_cast<uint8_t>('A' + (i / 16u));
    uint8_t comp[128]{};
    uint8_t dec[64]{};
    for (uint32_t iter = 0u; iter < 3u && good; ++iter) {
        void* hc = nullptr; void* hd = nullptr;
        size_t cs = 0u, ds = 0u;
        if (!CreateCompressor(2u, nullptr, &hc) || !CreateDecompressor(2u, nullptr, &hd)) good = false;
        if (good && (!Compress(hc, src, 64u, comp, sizeof(comp), &cs) || !Decompress(hd, comp, cs, dec, sizeof(dec), &ds) || ds != 64u)) good = false;
        if (hd && !CloseDecompressor(hd)) good = false;
        if (hc && !CloseCompressor(hc)) good = false;

        TestXState xs{};
        if (XInputGetState(0u, &xs) != 0u) good = false;

        void* pdsRaw = nullptr;
        if (DirectSoundCreate8(nullptr, &pdsRaw, nullptr) != 0 || !pdsRaw) {
            good = false;
        } else {
            auto* pds = static_cast<TestDs8*>(pdsRaw);
            pds->lpVtbl->Release(pds);
        }
    }
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Leak-reclamation child mode: leaks 1 CAB (0x8C), 1 MPR Conn+Enum (0x8E), and 1 DSound Dev+Buf (0x90)!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m86-leak")) {
        void* hc = nullptr;
        (void)CreateCompressor(2u, nullptr, &hc);
        TestNetResW nr{};
        wchar_t loc[] = L"Y:"; wchar_t rem[] = L"\\\\leak-srv\\s";
        nr.dwType = 1u; nr.lpLocalName = loc; nr.lpRemoteName = rem;
        (void)WNetAddConnection2W(&nr, nullptr, nullptr, 0u);
        void* he = nullptr;
        (void)WNetOpenEnumW(1u, 1u, 0u, nullptr, &he);
        void* pdsRaw = nullptr;
        if (DirectSoundCreate8(nullptr, &pdsRaw, nullptr) == 0 && pdsRaw) {
            auto* pds = static_cast<TestDs8*>(pdsRaw);
            TestDsBufDesc desc{}; desc.dwSize = sizeof(desc); desc.dwBufferBytes = 1024u;
            void* pbufRaw = nullptr;
            (void)pds->lpVtbl->CreateSoundBuffer(pds, &desc, &pbufRaw, nullptr);
        }
        ExitProcess(0x86u);
    }

    AppStr("=== [MILESTONE 86] 58 Known DLLs (cabinet/mpr/xinput1_4/dsound) + 73 API-Sets + Landmark 320-WDK Suite ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign cabinet.dll (55th Known DLL) Lossless Compression API
    // ------------------------------------------------------------------------
    {
        void* hComp = nullptr;
        void* hDecomp = nullptr;
        int32_t c1 = CreateCompressor(2u, nullptr, &hComp);
        int32_t d1 = CreateDecompressor(2u, nullptr, &hDecomp);
        uint32_t blkSz = 0u;
        int32_t q1 = hComp ? QueryCompressorInformation(hComp, 1u, &blkSz, sizeof(blkSz)) : 0;

        uint8_t src[256]{};
        for (size_t i = 0u; i < 256u; ++i) src[i] = static_cast<uint8_t>((i < 120u) ? 'M' : ((i < 200u) ? '8' : '6'));
        src[5] = '!'; src[125] = '?';

        size_t needComp = 0u;
        int32_t probeC = hComp ? Compress(hComp, src, sizeof(src), nullptr, 0u, &needComp) : 1;
        uint32_t errC  = GetLastError();
        uint8_t compBuf[256]{};
        size_t compLen = 0u;
        int32_t doC = hComp ? Compress(hComp, src, sizeof(src), compBuf, sizeof(compBuf), &compLen) : 0;

        size_t needDec = 0u;
        int32_t probeD = hDecomp ? Decompress(hDecomp, compBuf, compLen, nullptr, 0u, &needDec) : 1;
        uint32_t errD  = GetLastError();
        uint8_t decBuf[256]{};
        size_t decLen = 0u;
        int32_t doD = hDecomp ? Decompress(hDecomp, compBuf, compLen, decBuf, sizeof(decBuf), &decLen) : 0;

        bool match = (decLen == sizeof(src));
        for (size_t i = 0u; i < sizeof(src) && match; ++i) if (decBuf[i] != src[i]) match = false;

        int32_t r1 = hComp ? ResetCompressor(hComp) : 0;
        int32_t clD = hDecomp ? CloseDecompressor(hDecomp) : 0;
        int32_t clC = hComp ? CloseCompressor(hComp) : 0;

        bool ok = (c1 == 1 && d1 == 1 && q1 == 1 && blkSz == 65536u &&
                   probeC == 0 && errC == 122u && needComp > 8u && needComp < 64u &&
                   doC == 1 && compLen == needComp &&
                   probeD == 0 && errD == 122u && needDec == 256u &&
                   doD == 1 && match && r1 == 1 && clD == 1 && clC == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign cabinet.dll (55th) Compression Roundtrip (256B->");
        AppDec(compLen); AppStr("B->"); AppDec(decLen); AppStr("B blk="); AppDec(blkSz); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign mpr.dll (56th Known DLL) WNet Provider Router & Enum
    // ------------------------------------------------------------------------
    {
        TestNetResW nr{};
        wchar_t loc[] = L"X:";
        wchar_t rem[] = L"\\\\micant-nas\\vault";
        nr.dwType = 1u; nr.lpLocalName = loc; nr.lpRemoteName = rem;
        uint32_t sAdd = WNetAddConnection2W(&nr, nullptr, nullptr, 0u);
        uint32_t sDup = WNetAddConnection2W(&nr, nullptr, nullptr, 0u);

        wchar_t gotRem[64]{}; uint32_t rLen = 64u;
        uint32_t sGet = WNetGetConnectionW(L"X:", gotRem, &rLen);

        wchar_t usr[32]{}; uint32_t uLen = 32u;
        uint32_t sUsr = WNetGetUserW(nullptr, usr, &uLen);

        void* hEnum = nullptr;
        uint32_t sOpen = WNetOpenEnumW(1u, 1u, 0u, nullptr, &hEnum);
        uint8_t eBuf[1024]{}; uint32_t eCnt = 0xFFFFFFFFu; uint32_t eSz = sizeof(eBuf);
        uint32_t sEn1 = hEnum ? WNetEnumResourceW(hEnum, &eCnt, eBuf, &eSz) : 87u;
        uint32_t eCnt2 = 1u;
        uint32_t sEn2 = hEnum ? WNetEnumResourceW(hEnum, &eCnt2, eBuf, &eSz) : 87u;
        uint32_t sCls = hEnum ? WNetCloseEnum(hEnum) : 6u;
        uint32_t sCan = WNetCancelConnection2W(L"X:", 0u, 1);

        const auto* rec = reinterpret_cast<const TestNetResW*>(eBuf);
        bool ok = (sAdd == 0u && sDup == 85u && sGet == 0u && ContainsWide(gotRem, L"micant-nas") &&
                   sUsr == 0u && ContainsWide(usr, L"MicaUser") &&
                   sOpen == 0u && sEn1 == 0u && eCnt == 1u && rec->lpRemoteName && ContainsWide(rec->lpRemoteName, L"vault") &&
                   sEn2 == 259u && sCls == 0u && sCan == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign mpr.dll (56th) WNet Mapping & Enum (cnt=");
        AppDec(eCnt); AppStr(" dup="); AppDec(sDup); AppStr(" end="); AppDec(sEn2); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign xinput1_4.dll (57th Known DLL) Gamepad & Vibration
    // ------------------------------------------------------------------------
    {
        TestXState s1{}, s2{}, sOff{};
        uint32_t g1 = XInputGetState(0u, &s1);
        uint32_t gDisc = XInputGetState(3u, &s2);
        TestXVib v{ 32000u, 16000u };
        uint32_t sv = XInputSetState(0u, &v);
        uint32_t g2 = XInputGetState(0u, &s2);
        TestXCaps caps{};
        uint32_t gc = XInputGetCapabilities(0u, 1u, &caps);
        TestXBatt batt{};
        uint32_t gb = XInputGetBatteryInformation(0u, 0u, &batt);

        XInputEnable(0);
        uint32_t gOff = XInputGetState(0u, &sOff);
        XInputEnable(1);

        bool ok = (g1 == 0u && (s1.Gamepad.wButtons & 0x1000u) != 0u && gDisc == 1167u &&
                   sv == 0u && g2 == 0u && s2.dwPacketNumber > s1.dwPacketNumber &&
                   gc == 0u && caps.Type == 1u && caps.Vibration.wLeftMotorSpeed == 32000u &&
                   gb == 0u && batt.BatteryLevel == 3u &&
                   gOff == 0u && sOff.Gamepad.wButtons == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign xinput1_4.dll (57th) Gamepad/Motors/Battery (pkt=");
        AppDec(s2.dwPacketNumber); AppStr(" lMotor="); AppDec(caps.Vibration.wLeftMotorSpeed); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign dsound.dll (58th Known DLL) DirectSound8 COM Audio
    // ------------------------------------------------------------------------
    {
        uint32_t enumHits = 0u;
        int32_t hrEnum = DirectSoundEnumerateW(reinterpret_cast<void*>(&TestDsEnumCb), &enumHits);
        void* pdsRaw = nullptr;
        int32_t hrDev = DirectSoundCreate8(nullptr, &pdsRaw, nullptr);
        bool ok = (hrEnum == 0 && enumHits == 1u && hrDev == 0 && pdsRaw != nullptr);
        int32_t volBack = 0;
        uint32_t playPos = 0u, writePos = 0u, dsbStatus = 0u;
        if (ok) {
            auto* pds = static_cast<TestDs8*>(pdsRaw);
            int32_t hrCoop = pds->lpVtbl->SetCooperativeLevel(pds, nullptr, 2u);
            TestWaveFmt wfx{ 1u, 2u, 48000u, 192000u, 4u, 16u, 0u };
            TestDsBufDesc desc{};
            desc.dwSize = sizeof(desc); desc.dwFlags = 0x80u; desc.dwBufferBytes = 2048u; desc.lpwfxFormat = &wfx;
            void* pbufRaw = nullptr;
            int32_t hrBuf = pds->lpVtbl->CreateSoundBuffer(pds, &desc, &pbufRaw, nullptr);
            if (hrCoop != 0 || hrBuf != 0 || !pbufRaw) {
                ok = false;
            } else {
                auto* pbuf = static_cast<TestDsb8*>(pbufRaw);
                void* p1 = nullptr; void* p2 = nullptr; uint32_t b1 = 0u, b2 = 0u;
                int32_t hrLk = pbuf->lpVtbl->Lock(pbuf, 1536u, 1024u, &p1, &b1, &p2, &b2, 0u); // Circular wrap!
                if (hrLk == 0 && p1 && b1 == 512u && p2 && b2 == 512u) {
                    memset(p1, 0x55, b1);
                    memset(p2, 0xAA, b2);
                } else {
                    ok = false;
                }
                int32_t hrUn = pbuf->lpVtbl->Unlock(pbuf, p1, b1, p2, b2);
                int32_t hrSv = pbuf->lpVtbl->SetVolume(pbuf, -1200);
                int32_t hrGv = pbuf->lpVtbl->GetVolume(pbuf, &volBack);
                int32_t hrPl = pbuf->lpVtbl->Play(pbuf, 0u, 0u, 1u);
                int32_t hrGp = pbuf->lpVtbl->GetCurrentPosition(pbuf, &playPos, &writePos);
                int32_t hrGs = pbuf->lpVtbl->GetStatus(pbuf, &dsbStatus);
                int32_t hrSt = pbuf->lpVtbl->Stop(pbuf);
                if (hrUn != 0 || hrSv != 0 || hrGv != 0 || volBack != -1200 ||
                    hrPl != 0 || hrGp != 0 || hrGs != 0 || (dsbStatus & 5u) != 5u || playPos == 0u || hrSt != 0) {
                    ok = false;
                }
                pbuf->lpVtbl->Release(pbuf);
            }
            pds->lpVtbl->Release(pds);
        }
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign dsound.dll (58th) COM IDirectSound8/Buffer8 (vol=");
        if (volBack < 0) { AppCh('-'); AppDec(static_cast<uint64_t>(-volBack)); } else AppDec(static_cast<uint64_t>(volBack));
        AppStr(" play="); AppDec(playPos); AppStr(" stat="); AppDec(dsbStatus); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 4-DLL Utility (ZERO MicaNT Headers!)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_m86_cxx23.exe";
        uint32_t exitCode = 0u, capLen = 0u;
        char capBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_m86_cxx23.exe", cmd, &exitCode, capBuf, sizeof(capBuf), &capLen);
        bool ok = (ran && exitCode == 0x86u && ContainsAscii(capBuf, capLen, "[unmod_m86_cxx23] OK:"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=0x");
        AppHex32(exitCode); AppStr(" out="); AppDec(capLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core Physical AP Concurrency + Triple 0x8C/0x8E/0x90 Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM86Telemetry tBefore{};
        (void)QueryM86TelemetryMica(&tBefore);

        ApWorker86Ctx wctx[3]{ { 1u, 0u }, { 2u, 0u }, { 3u, 0u } };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0u, &ApM86Worker, &wctx[i], 0u, nullptr);
        }
        bool workersOk = true;
        for (int i = 0; i < 3; ++i) {
            if (!hTh[i]) { workersOk = false; continue; }
            (void)WaitForSingleObject(hTh[i], WAIT_INF);
            (void)CloseHandle(hTh[i]);
            if (__atomic_load_n(&wctx[i].ok, __ATOMIC_ACQUIRE) != 1u) workersOk = false;
        }

        wchar_t leakCmd[] = L"win32_m86_test.exe /m86-leak";
        uint32_t leakExit = 0u, leakOutLen = 0u;
        char leakOut[128]{};
        bool leakRan = RunChildCapture(L"C:\\Windows\\System32\\win32_m86_test.exe", leakCmd, &leakExit, leakOut, sizeof(leakOut), &leakOutLen);

        micant::abi::MicaM86Telemetry tAfter{};
        (void)QueryM86TelemetryMica(&tAfter);

        bool ok = (workersOk && leakRan && leakExit == 0x86u &&
                   tAfter.apOpsTotal > tBefore.apOpsTotal &&
                   tAfter.cabHandlesReclaimed >= tBefore.cabHandlesReclaimed + 1u &&
                   tAfter.mprHandlesReclaimed >= tBefore.mprHandlesReclaimed + 2u &&
                   tAfter.dsoundHandlesReclaimed >= tBefore.dsoundHandlesReclaimed + 2u &&
                   tAfter.cabHandlesActive == 0u && tAfter.mprConnsActive == 0u &&
                   tAfter.mprEnumsActive == 0u && tAfter.dsoundHandlesActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: 4-Core AP Concurrency & Triple 0x8C/0x8E/0x90 Reclaim (apOps=");
        AppDec(tAfter.apOpsTotal); AppStr(" recCab="); AppDec(tAfter.cabHandlesReclaimed);
        AppStr(" recMpr="); AppDec(tAfter.mprHandlesReclaimed);
        AppStr(" recDs="); AppDec(tAfter.dsoundHandlesReclaimed); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 320-Export Unique WDK Audit (micadiag.sys 316 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM86WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char devName[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(devName); ++i) req.deviceName[i] = devName[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M86_WDK_AUDIT;
        req.outputLength  = sizeof(rep);
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool ok = (ioOk == 1 && rep.magic == micant::abi::MICA_M86_MAGIC &&
                   rep.wdkExportCount == 320u &&
                   rep.workspaceSizeOk == 1u && rep.compressRatioOk == 1u && rep.decompressExactOk == 1u &&
                   rep.splayRotateOk == 1u && rep.splayPredSuccOk == 1u && rep.splayDeleteOk == 1u &&
                   rep.randomExOk == 1u && rep.randomSample1 != rep.randomSample2);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 320-WDK Compression/Splay/PRNG Audit (comp=");
        AppDec(rep.compressedBytes); AppStr("B/"); AppDec(rep.decompressedBytes);
        AppStr("B splay="); AppDec(rep.splayRotateOk); AppStr(" del="); AppDec(rep.splayDeleteOk);
        AppStr(" rng=0x"); AppHex32(rep.randomSample1); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M86 Ring-0 Telemetry (58 Known DLLs, 73 API-Sets, 320 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM86Telemetry tel{};
        int32_t qOk = QueryM86TelemetryMica(&tel);
        bool ok = (qOk == 1 && tel.magic == micant::abi::MICA_M86_MAGIC &&
                   tel.knownDllCount == 58u && tel.apiSetCount >= 73u && tel.wdkExportCount == 320u &&
                   tel.cabHandlesActive == 0u && tel.mprConnsActive == 0u &&
                   tel.mprEnumsActive == 0u && tel.dsoundHandlesActive == 0u &&
                   tel.cabBytesSaved >= 300u && tel.dsoundPcmBytesCommitted >= 2048u &&
                   tel.xinputPolls >= 10u && tel.wdkCompSplayCalls >= 10u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M86 Telemetry (DLLs=");
        AppDec(tel.knownDllCount); AppStr(" ApiSets="); AppDec(tel.apiSetCount);
        AppStr(" WDK="); AppDec(tel.wdkExportCount);
        AppStr(" savedB="); AppDec(tel.cabBytesSaved);
        AppStr(" pcmB="); AppDec(tel.dsoundPcmBytesCommitted);
        AppStr(" wdkCalls="); AppDec(tel.wdkCompSplayCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 86] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
