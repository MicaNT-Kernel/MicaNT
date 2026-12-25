// ============================================================================
// MicaNT: Milestone 95 Verification Suite — 94 Sovereign Known System32 DLLs
// (msacm32.dll 91st, glu32.dll 92nd, d3d10.dll 93rd, clfsw32.dll 94th),
// 109 API-Set v6 Contracts, Unmodified Retail C++23 4-DLL Utility, 4-Core AP
// Concurrency & Triple 0xC4/0xC6/0xC8 Reclaim, and Landmark 392-Export WDK
// (RTL_ATOM_TABLE, 388 micadiag.sys IAT)!
// (tools/win32_m95_test.cpp)
//
// ZERO direct syscalls; 100% dynamic PE32+ IAT through System32 DLLs.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/acm_glu_d3d10_clfs95.hpp"

struct TestStartupInfoW {
    uint32_t cb;
    void*    r1; void* r2; void* r3;
    uint32_t f[8];
    uint16_t show; uint16_t cbR2;
    void*    lpR2;
    void*    hStdIn;
    void*    hStdOut;
    void*    hStdErr;
};
struct TestProcInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};
struct TestSecAttr {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

#pragma pack(push, 1)
struct TestAcmHdr {
    uint32_t cbStruct;
    uint32_t fdwStatus;
    uint64_t dwUser;
    uint8_t* pbSrc;
    uint32_t cbSrcLength;
    uint32_t cbSrcLengthUsed;
    uint64_t dwSrcUser;
    uint8_t* pbDst;
    uint32_t cbDstLength;
    uint32_t cbDstLengthUsed;
    uint64_t dwDstUser;
    uint32_t dwReservedDriver[15];
};
struct TestWaveFmt {
    uint16_t wFormatTag;
    uint16_t nChannels;
    uint32_t nSamplesPerSec;
    uint32_t nAvgBytesPerSec;
    uint16_t nBlockAlign;
    uint16_t wBitsPerSample;
    uint16_t cbSize;
};
#pragma pack(pop)

struct TestD3d10BufDesc {
    uint32_t byteWidth;
    uint32_t usage;
    uint32_t bindFlags;
    uint32_t cpuAccessFlags;
    uint32_t miscFlags;
};
struct TestD3d10Subres {
    const void* pSysMem;
    uint32_t    pitch;
    uint32_t    slicePitch;
};
struct TestClfsLsn { uint64_t ullOffset; };
struct TestClfsWriteEntry { void* buf; uint32_t len; uint32_t pad; };

extern "C" {
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void*, const void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void*) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void**, void**, TestSecAttr*, uint32_t) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(const wchar_t*, wchar_t*, void*, void*, int32_t, uint32_t, void*, const wchar_t*, TestStartupInfoW*, TestProcInfo*) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void*, uint32_t) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void*, uint32_t*) noexcept;
__declspec(dllimport) void*    CreateThread(void*, size_t, uint32_t(*)(void*), void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryM95TelemetryMica(micant::abi::MicaM95Telemetry* outTel) noexcept;

// Sovereign msacm32.dll (91st)
__declspec(dllimport) uint32_t acmGetVersion() noexcept;
__declspec(dllimport) uint32_t acmMetrics(void*, uint32_t, void*) noexcept;
__declspec(dllimport) uint32_t acmStreamOpen(void**, void*, const void*, const void*, void*, uintptr_t, uintptr_t, uint32_t) noexcept;
__declspec(dllimport) uint32_t acmStreamSize(void*, uint32_t, uint32_t*, uint32_t) noexcept;
__declspec(dllimport) uint32_t acmStreamPrepareHeader(void*, TestAcmHdr*, uint32_t) noexcept;
__declspec(dllimport) uint32_t acmStreamConvert(void*, TestAcmHdr*, uint32_t) noexcept;
__declspec(dllimport) uint32_t acmStreamUnprepareHeader(void*, TestAcmHdr*, uint32_t) noexcept;
__declspec(dllimport) uint32_t acmStreamClose(void*, uint32_t) noexcept;

// Sovereign glu32.dll (92nd)
__declspec(dllimport) const uint8_t* gluGetString(uint32_t) noexcept;
__declspec(dllimport) const uint8_t* gluErrorString(uint32_t) noexcept;
__declspec(dllimport) int32_t gluProject(double, double, double, const double[16], const double[16], const int32_t[4], double*, double*, double*) noexcept;
__declspec(dllimport) int32_t gluUnProject(double, double, double, const double[16], const double[16], const int32_t[4], double*, double*, double*) noexcept;

// Sovereign d3d10.dll (93rd)
__declspec(dllimport) int32_t  D3D10CreateDevice(void*, uint32_t, void*, uint32_t, uint32_t, void**) noexcept;
__declspec(dllimport) int32_t  D3D10CreateBlob(size_t, void**) noexcept;
__declspec(dllimport) uint32_t D3D10GetVersion() noexcept;

// Sovereign clfsw32.dll (94th)
__declspec(dllimport) void*   CreateLogFile(const wchar_t*, uint32_t, uint32_t, void*, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t AddLogContainer(void*, uint64_t*, const wchar_t*, void*) noexcept;
__declspec(dllimport) int32_t CreateLogMarshallingArea(void*, void*, void*, void*, uint32_t, uint32_t, uint32_t, void**) noexcept;
__declspec(dllimport) int32_t DeleteLogMarshallingArea(void*) noexcept;
__declspec(dllimport) int32_t ReserveAndAppendLog(void*, const TestClfsWriteEntry*, uint32_t, const TestClfsLsn*, const TestClfsLsn*, uint32_t, int64_t*, uint32_t, TestClfsLsn*, void*) noexcept;
__declspec(dllimport) uint8_t LsnEqual(const TestClfsLsn*, const TestClfsLsn*) noexcept;
__declspec(dllimport) uint8_t LsnGreater(const TestClfsLsn*, const TestClfsLsn*) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}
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
static void OutStr(const char* s) noexcept {
    while (s && *s) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) FlushLine();
        g_lineBuf[g_lineLen++] = *s++;
        if (g_lineBuf[g_lineLen - 1u] == '\n') FlushLine();
    }
}
static void OutU32(uint32_t v) noexcept {
    char tmp[16]{};
    size_t n = 0;
    do { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u);
    while (n > 0) { char c[2] = { tmp[--n], 0 }; OutStr(c); }
}
static void OutHex32(uint32_t v) noexcept {
    const char* hd = "0123456789ABCDEF";
    char buf[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) buf[9 - i] = hd[(v >> (i * 4)) & 0xFu];
    OutStr(buf);
}
static bool StrContains(const char* hay, const char* ndl) noexcept {
    if (!hay || !ndl) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (ndl[j] && hay[i + j] == ndl[j]) ++j;
        if (!ndl[j]) return true;
    }
    return false;
}
static bool WContains(const wchar_t* hay, const wchar_t* ndl) noexcept {
    if (!hay || !ndl) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (ndl[j] && hay[i + j] == ndl[j]) ++j;
        if (!ndl[j]) return true;
    }
    return false;
}
static const uintptr_t* VtblOf(void* obj) noexcept {
    return *reinterpret_cast<const uintptr_t* const*>(obj);
}
static double FabsD(double x) noexcept { return x < 0.0 ? -x : x; }

struct ApWorkerArg {
    uint32_t tid;
    volatile uint32_t ok;
};

static uint32_t ApWorkerProc(void* p) noexcept {
    auto* a = static_cast<ApWorkerArg*>(p);
    bool allOk = true;
    TestWaveFmt wf{ 1u, 2u, 48000u, 192000u, 4u, 16u, 0u };
    const double ident[16] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 };
    const int32_t vp[4] = { 0, 0, 1920, 1080 };

    for (uint32_t iter = 0u; iter < 2u; ++iter) {
        // MSACM32 stream open + convert + close
        void* hAcm = nullptr;
        if (acmStreamOpen(&hAcm, nullptr, &wf, &wf, nullptr, 0, 0, 0u) == 0u && hAcm) {
            uint8_t s[16]{}, d[16]{};
            s[0] = static_cast<uint8_t>(a->tid + iter + 1u);
            TestAcmHdr hdr{}; hdr.cbStruct = sizeof(hdr); hdr.pbSrc = s; hdr.cbSrcLength = 16u; hdr.pbDst = d; hdr.cbDstLength = 16u;
            if (acmStreamPrepareHeader(hAcm, &hdr, 0u) != 0u ||
                acmStreamConvert(hAcm, &hdr, 0u) != 0u ||
                d[0] != static_cast<uint8_t>(s[0] ^ 0x5Au) ||
                acmStreamUnprepareHeader(hAcm, &hdr, 0u) != 0u ||
                acmStreamClose(hAcm, 0u) != 0u) allOk = false;
        } else allOk = false;

        // GLU32 project on AP core
        double wx = 0, wy = 0, wz = 0;
        if (!gluProject(0.0, 0.0, 0.0, ident, ident, vp, &wx, &wy, &wz) ||
            FabsD(wx - 960.0) > 1e-3 || FabsD(wy - 540.0) > 1e-3) allOk = false;

        // D3D10 create device + draw + release on AP core
        void* dev = nullptr;
        if (D3D10CreateDevice(nullptr, 0u, nullptr, 0u, 29u, &dev) == 0 && dev) {
            const auto* vt = VtblOf(dev);
            using DrawFn = void(*)(void*, uint32_t, uint32_t) noexcept;
            using RelFn  = uint32_t(*)(void*) noexcept;
            reinterpret_cast<DrawFn>(vt[9])(dev, 3u, 0u);
            reinterpret_cast<RelFn>(vt[2])(dev);
        } else allOk = false;

        // CLFSW32 create log + marshal + append + cleanup on AP core
        void* hLog = CreateLogFile(L"log:C:\\AP95.blf", 0xC0000000u, 0u, nullptr, 4u, 0u);
        if (hLog && reinterpret_cast<uintptr_t>(hLog) != static_cast<uintptr_t>(-1)) {
            void* m = nullptr;
            char payload[8] = "M95AP!";
            TestClfsWriteEntry we{ payload, 6u, 0u };
            TestClfsLsn lsn{};
            if (!CreateLogMarshallingArea(hLog, nullptr, nullptr, nullptr, 4096u, 2u, 2u, &m) || !m ||
                !ReserveAndAppendLog(m, &we, 1u, nullptr, nullptr, 0u, nullptr, 0u, &lsn, nullptr) ||
                lsn.ullOffset == 0ULL ||
                !DeleteLogMarshallingArea(m)) allOk = false;
            CloseHandle(hLog);
        } else allOk = false;
    }

    a->ok = allOk ? 1u : 0u;
    return 0u;
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(static_cast<uint32_t>(-11));
    const wchar_t* cmd = GetCommandLineW();

    // Child leak-reclamation probe: intentionally leak 0xC4 (ACM) + 0xC6 (D3D10) + 0xC8 (CLFS x2)!
    if (cmd && WContains(cmd, L"/m95-leak")) {
        TestWaveFmt wf{ 1u, 2u, 48000u, 192000u, 4u, 16u, 0u };
        void* hAcm = nullptr; (void)acmStreamOpen(&hAcm, nullptr, &wf, &wf, nullptr, 0, 0, 0u);
        void* dev = nullptr;  (void)D3D10CreateDevice(nullptr, 0u, nullptr, 0u, 29u, &dev);
        void* hLog = CreateLogFile(L"log:C:\\Leak95.blf", 0xC0000000u, 0u, nullptr, 4u, 0u);
        void* m = nullptr;    (void)CreateLogMarshallingArea(hLog, nullptr, nullptr, nullptr, 4096u, 2u, 2u, &m);
        ExitProcess(0x95u);
    }

    OutStr("=== [MILESTONE 95] 94 Known DLLs (msacm32/glu32/d3d10/clfsw32) + 109 API-Sets + 392-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign msacm32.dll (91st) Audio Compression Manager
    {
        bool ok = false;
        uint32_t ver = acmGetVersion();
        uint32_t cnt = 0u;
        (void)acmMetrics(nullptr, 1u, &cnt);
        TestWaveFmt wf{ 1u, 2u, 48000u, 192000u, 4u, 16u, 0u };
        void* has = nullptr;
        uint32_t outSz = 0u;
        if (acmStreamOpen(&has, nullptr, &wf, &wf, nullptr, 0, 0, 0u) == 0u && has) {
            (void)acmStreamSize(has, 64u, &outSz, 0u);
            uint8_t src[64]{}, dst[64]{};
            for (size_t i = 0; i < 64u; ++i) src[i] = static_cast<uint8_t>(0x10u + i);
            TestAcmHdr hdr{};
            hdr.cbStruct = sizeof(hdr); hdr.pbSrc = src; hdr.cbSrcLength = 64u; hdr.pbDst = dst; hdr.cbDstLength = 64u;
            if (acmStreamPrepareHeader(has, &hdr, 0u) == 0u &&
                acmStreamConvert(has, &hdr, 0u) == 0u &&
                acmStreamUnprepareHeader(has, &hdr, 0u) == 0u) {
                ok = (ver == 0x05000000u && cnt >= 2u && outSz == 64u &&
                      hdr.cbSrcLengthUsed == 64u && hdr.cbDstLengthUsed == 64u &&
                      dst[7] == static_cast<uint8_t>(src[7] ^ 0x5Au));
            }
            if (acmStreamClose(has, 0u) != 0u) ok = false;
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign msacm32.dll (91st) ACM v5 Stream Convert bytes=");
            OutU32(outSz); OutStr("\n");
        } else { OutStr("  [FAIL] Test 1: msacm32.dll\n"); }
    }

    // Test 2: Sovereign glu32.dll (92nd) OpenGL Utility Projection/Unprojection
    {
        const char* vStr = reinterpret_cast<const char*>(gluGetString(100800u));
        const char* eStr = reinterpret_cast<const char*>(gluErrorString(0u));
        const double ident[16] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1 };
        const int32_t vp[4] = { 0, 0, 1920, 1080 };
        double wx = 0, wy = 0, wz = 0, ox = 0, oy = 0, oz = 0;
        bool ok = (vStr && StrContains(vStr, "MicaNT") && eStr && StrContains(eStr, "no error") &&
                   gluProject(0.5, -0.5, 0.25, ident, ident, vp, &wx, &wy, &wz) != 0 &&
                   gluUnProject(wx, wy, wz, ident, ident, vp, &ox, &oy, &oz) != 0 &&
                   FabsD(wx - 1440.0) < 1e-3 && FabsD(wy - 270.0) < 1e-3 &&
                   FabsD(ox - 0.5) < 1e-3 && FabsD(oy + 0.5) < 1e-3 && FabsD(oz - 0.25) < 1e-3);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign glu32.dll (92nd) gluProject/gluUnProject (1440x270 exact)\n");
        } else { OutStr("  [FAIL] Test 2: glu32.dll\n"); }
    }

    // Test 3: Sovereign d3d10.dll (93rd) 98-Slot ID3D10Device + 13-Slot ID3D10Buffer + Blob
    {
        bool ok = false;
        uint32_t d10Ver = D3D10GetVersion();
        void* dev = nullptr;
        if (D3D10CreateDevice(nullptr, 0u, nullptr, 0u, 29u, &dev) == 0 && dev) {
            const auto* vt = VtblOf(dev);
            using CreateBufFn = int32_t(*)(void*, const TestD3d10BufDesc*, const TestD3d10Subres*, void**) noexcept;
            using DrawFn      = void(*)(void*, uint32_t, uint32_t) noexcept;
            using TopoFn      = void(*)(void*, uint32_t) noexcept;
            using RemFn       = int32_t(*)(void*) noexcept;
            using RelFn       = uint32_t(*)(void*) noexcept;
            uint32_t verts[4] = { 0x10101010u, 0x20202020u, 0x30303030u, 0x95959595u };
            TestD3d10BufDesc bd{ sizeof(verts), 2u, 1u, 0x10000u, 0u };
            TestD3d10Subres sr{ verts, 0u, 0u };
            void* buf = nullptr;
            void* blob = nullptr;
            if (reinterpret_cast<CreateBufFn>(vt[71])(dev, &bd, &sr, &buf) == 0 && buf &&
                D3D10CreateBlob(128u, &blob) == 0 && blob) {
                const auto* bvt = VtblOf(buf);
                using MapFn   = int32_t(*)(void*, uint32_t, uint32_t, void**) noexcept;
                using UnmapFn = void(*)(void*) noexcept;
                using DescFn  = void(*)(void*, TestD3d10BufDesc*) noexcept;
                void* ptr = nullptr;
                TestD3d10BufDesc got{};
                reinterpret_cast<DescFn>(bvt[12])(buf, &got);
                int32_t mSt = reinterpret_cast<MapFn>(bvt[10])(buf, 1u, 0u, &ptr);
                bool dataOk = (mSt == 0 && ptr && static_cast<const uint32_t*>(ptr)[3] == 0x95959595u);
                reinterpret_cast<UnmapFn>(bvt[11])(buf);
                reinterpret_cast<TopoFn>(vt[18])(dev, 4u);
                reinterpret_cast<DrawFn>(vt[9])(dev, 6u, 0u);
                ok = (d10Ver == 0x000A0000u && got.byteWidth == 16u && dataOk &&
                      reinterpret_cast<RemFn>(vt[63])(dev) == 0);
            }
            if (blob) reinterpret_cast<RelFn>(VtblOf(blob)[2])(blob);
            if (buf)  reinterpret_cast<RelFn>(VtblOf(buf)[2])(buf);
            reinterpret_cast<RelFn>(vt[2])(dev);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign d3d10.dll (93rd) ID3D10Device(98)+Buffer(13)+Draw\n");
        } else { OutStr("  [FAIL] Test 3: d3d10.dll\n"); }
    }

    // Test 4: Sovereign clfsw32.dll (94th) Common Log File System + Monotonic LSNs
    {
        bool ok = false;
        TestClfsLsn lsn1{}, lsn2{};
        void* hLog = CreateLogFile(L"log:C:\\M95Test.blf", 0xC0000000u, 0u, nullptr, 4u, 0u);
        if (hLog && reinterpret_cast<uintptr_t>(hLog) != static_cast<uintptr_t>(-1)) {
            uint64_t cSz = 524288ULL;
            void* pM = nullptr;
            if (AddLogContainer(hLog, &cSz, L"C:\\M95C0.dat", nullptr) &&
                CreateLogMarshallingArea(hLog, nullptr, nullptr, nullptr, 4096u, 4u, 4u, &pM) && pM) {
                char r1[] = "CLFS-Rec-1";
                char r2[] = "CLFS-Rec-2";
                TestClfsWriteEntry e1{ r1, 10u, 0u };
                TestClfsWriteEntry e2{ r2, 10u, 0u };
                if (ReserveAndAppendLog(pM, &e1, 1u, nullptr, nullptr, 0u, nullptr, 0u, &lsn1, nullptr) &&
                    ReserveAndAppendLog(pM, &e2, 1u, nullptr, nullptr, 0u, nullptr, 0u, &lsn2, nullptr)) {
                    ok = (LsnGreater(&lsn2, &lsn1) == 1u && LsnEqual(&lsn1, &lsn1) == 1u && LsnEqual(&lsn1, &lsn2) == 0u);
                }
                if (!DeleteLogMarshallingArea(pM)) ok = false;
            }
            CloseHandle(hLog);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign clfsw32.dll (94th) CLFS Log/Container/LSN (lsn2>lsn1)\n");
        } else { OutStr("  [FAIL] Test 4: clfsw32.dll\n"); }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m95_cxx23.exe -> Exit=0x95!)
    {
        bool ok = false;
        uint32_t ec = 0u, gotBytes = 0u;
        void* hRd = nullptr; void* hWr = nullptr;
        TestSecAttr sa{ sizeof(TestSecAttr), nullptr, 1 };
        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            TestStartupInfoW si{};
            si.cb = sizeof(si); si.f[7] = 0x00000100u; si.hStdOut = hWr; si.hStdErr = hWr;
            TestProcInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_m95_cxx23.exe";
            if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                GetExitCodeProcess(pi.hProcess, &ec);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                char outBuf[512]{};
                uint32_t r = 0u;
                while (gotBytes + 1u < sizeof(outBuf) && ReadFile(hRd, outBuf + gotBytes, static_cast<uint32_t>(sizeof(outBuf) - 1u - gotBytes), &r, nullptr) && r > 0u) {
                    gotBytes += r;
                }
                outBuf[gotBytes] = '\0';
                ok = (ec == 0x95u && StrContains(outBuf, "acm=1 glu=1 d3d10=1 clfs=1"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m95_cxx23.exe Exit=");
            OutHex32(ec); OutStr(" out="); OutU32(gotBytes); OutStr("B\n");
        } else { OutStr("  [FAIL] Test 5: unmod_m95_cxx23.exe ec="); OutHex32(ec); OutStr("\n"); }
    }

    // Test 6: 4-Core SMP AP Concurrency + Child 3-Tag (0xC4/0xC6/0xC8) Auto-Reclaim
    {
        ApWorkerArg args[4]{};
        void* ths[4]{};
        bool created = true;
        for (uint32_t i = 0u; i < 4u; ++i) {
            args[i].tid = i; args[i].ok = 0u;
            ths[i] = CreateThread(nullptr, 0u, &ApWorkerProc, &args[i], 0u, nullptr);
            if (!ths[i]) created = false;
        }
        bool apOk = created;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (ths[i]) { WaitForSingleObject(ths[i], 10000u); CloseHandle(ths[i]); }
            if (args[i].ok != 1u) apOk = false;
        }

        bool leakOk = false;
        TestStartupInfoW si{}; si.cb = sizeof(si);
        TestProcInfo pi{};
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_m95_test.exe /m95-leak";
        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000u);
            uint32_t ec = 0u;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            leakOk = (ec == 0x95u);
        }
        if (apOk && leakOk) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xC4/0xC6/0xC8 Auto-Reclaim\n");
        } else { OutStr("  [FAIL] Test 6: AP/Reclaim\n"); }
    }

    // Test 7: Landmark 392-Export WDK RTL_ATOM_TABLE Audit (388 micadiag.sys IAT!)
    {
        micant::abi::MicaM95WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M95_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        bool ok = (okIoctl == 1 && rep.magic == micant::abi::MICA_M95_MAGIC &&
                   rep.wdkExportCount == 392u &&
                   rep.createDestroyOk == 1u && rep.addLookupQueryOk == 1u &&
                   rep.pinEmptyProtectOk == 1u && rep.deleteEmptyAllOk == 1u &&
                   rep.atom1Observed >= 0xC000u && rep.atom2Observed > rep.atom1Observed &&
                   rep.refCountObserved == 2u && rep.pinCountObserved == 1u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: Landmark 392-WDK RTL_ATOM_TABLE Audit (a1=");
            OutHex32(rep.atom1Observed); OutStr(" ref="); OutU32(rep.refCountObserved);
            OutStr(" pin="); OutU32(rep.pinCountObserved); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: WDK392\n"); }
    }

    // Test 8: Zero-Leak M95 Telemetry (94 Known DLLs + 109 API-Sets + 392 WDK!)
    {
        micant::abi::MicaM95Telemetry tel{};
        int32_t qOk = QueryM95TelemetryMica(&tel);
        bool ok = (qOk != 0 && tel.magic == micant::abi::MICA_M95_MAGIC &&
                   tel.knownDllCount >= 94u && tel.apiSetCount >= 109u && tel.wdkExportCount >= 392u &&
                   tel.acmStreamsActive == 0u && tel.d3d10DevicesActive == 0u && tel.clfsHandlesActive == 0u &&
                   tel.acmConvertsTotal >= 10u && tel.gluProjectsTotal >= 12u &&
                   tel.d3d10DrawsTotal >= 10u && tel.clfsAppendsTotal >= 12u &&
                   tel.reclaimedAcm >= 1u && tel.reclaimedD3d10 >= 1u && tel.reclaimedClfs >= 2u &&
                   tel.apOpsTotal >= 40u && tel.wdkAtomTableCalls >= 15u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M95 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" acm="); OutU32(tel.acmConvertsTotal); OutStr(" glu="); OutU32(tel.gluProjectsTotal);
            OutStr(" d10="); OutU32(tel.d3d10DrawsTotal); OutStr(" clfs="); OutU32(tel.clfsAppendsTotal);
            OutStr(" wdk="); OutU32(tel.wdkAtomTableCalls); OutStr(" ap="); OutU32(tel.apOpsTotal);
            OutStr(" rec="); OutU32(tel.reclaimedAcm); OutStr("/"); OutU32(tel.reclaimedD3d10);
            OutStr("/"); OutU32(tel.reclaimedClfs); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 8: M95 Telemetry active="); OutU32(tel.acmStreamsActive);
            OutStr("/"); OutU32(tel.d3d10DevicesActive); OutStr("/"); OutU32(tel.clfsHandlesActive);
            OutStr(" rec="); OutU32(tel.reclaimedAcm); OutStr("/"); OutU32(tel.reclaimedD3d10);
            OutStr("/"); OutU32(tel.reclaimedClfs); OutStr(" ap="); OutU32(tel.apOpsTotal);
            OutStr(" wdk="); OutU32(tel.wdkAtomTableCalls); OutStr("\n");
        }
    }

    OutStr("=== [MILESTONE 95] RESULT: "); OutU32(passed); OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
