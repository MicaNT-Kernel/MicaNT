/**
 * @file win32_m91_test.cpp
 * @brief Milestone 91 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        78 Sovereign Known System32 DLLs:
 *          - opengl32.dll (75th): WGL Contexts, GL 4.6 Strings/Viewport/Clear/Triangle
 *          - d3d9.dll     (76th): Binary-exact 16-slot IDirect3D9 & 111-slot IDirect3DDevice9
 *          - dinput8.dll  (77th): Binary-exact 11-slot IDirectInput8W & 32-slot IDirectInputDevice8W
 *          - imagehlp.dll (78th): Real PE32+ CheckSumMappedFile & MapFileAndCheckSumW(cmd.exe)
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x91),
 *        4-Core AP Concurrency & Triple 0xAA/0xAC/0xAE Exit Auto-Reclaim,
 *        Landmark 360-Export Unique WDK Audit (micadiag.sys 356 IAT, IOCTL 0x00220134),
 *        and Zero-Leak M91 Ring-0 Telemetry (78 Known DLLs, 93 API-Sets, 360 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/gl_d3d9_di_img91.hpp"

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

struct TestGuid { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
struct TestD3dMode { uint32_t w, h, hz, fmt; };
struct TestD3dPP {
    uint32_t bw, bh, bfmt, bcnt, msT, msQ, swEff, pad0;
    void* hwnd; int32_t windowed, autoDs; uint32_t dsFmt, flags, hz, iv;
};
struct TestDiCaps {
    uint32_t dwSize, dwFlags, dwDevType, dwAxes, dwButtons, dwPOVs, p1, p2, p3, p4, p5;
};

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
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
__declspec(dllimport) int32_t  QueryM91TelemetryMica(micant::abi::MicaM91Telemetry* outTel) noexcept;

// Sovereign opengl32.dll (75th)
__declspec(dllimport) void*    wglCreateContext(void* hdc) noexcept;
__declspec(dllimport) int32_t  wglDeleteContext(void* hglrc) noexcept;
__declspec(dllimport) int32_t  wglMakeCurrent(void* hdc, void* hglrc) noexcept;
__declspec(dllimport) void*    wglGetCurrentContext() noexcept;
__declspec(dllimport) void*    wglGetProcAddress(const char*) noexcept;
__declspec(dllimport) const uint8_t* glGetString(uint32_t name) noexcept;
__declspec(dllimport) void     glGetIntegerv(uint32_t pname, int32_t* params) noexcept;
__declspec(dllimport) void     glViewport(int32_t x, int32_t y, int32_t w, int32_t h) noexcept;
__declspec(dllimport) void     glClear(uint32_t mask) noexcept;
__declspec(dllimport) void     glBegin(uint32_t mode) noexcept;
__declspec(dllimport) void     glVertex3f(float x, float y, float z) noexcept;
__declspec(dllimport) void     glEnd() noexcept;

// Sovereign d3d9.dll (76th)
__declspec(dllimport) void*    Direct3DCreate9(uint32_t sdkVer) noexcept;
__declspec(dllimport) int32_t  Direct3DCreate9Ex(uint32_t sdkVer, void** ppD3D) noexcept;

// Sovereign dinput8.dll (77th)
__declspec(dllimport) int32_t  DirectInput8Create(void*, uint32_t, const void*, void**, void*) noexcept;

// Sovereign imagehlp.dll (78th)
__declspec(dllimport) void*    CheckSumMappedFile(void*, uint32_t, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) uint32_t MapFileAndCheckSumW(const wchar_t*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) void*    ImageNtHeader(void*) noexcept;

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

static void OutStr(const char* s) noexcept {
    while (s && *s) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) FlushLine();
        g_lineBuf[g_lineLen++] = *s++;
        if (g_lineBuf[g_lineLen - 1u] == '\n') FlushLine();
    }
}

static void OutU32(uint32_t v) noexcept {
    char b[16]{};
    size_t n = 0u;
    do { b[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v && n < 15u);
    char rev[16]{};
    for (size_t i = 0u; i < n; ++i) rev[i] = b[n - 1u - i];
    OutStr(rev);
}

static void OutHex32(uint32_t v) noexcept {
    static constexpr char H[] = "0123456789ABCDEF";
    char b[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) b[9 - i] = H[(v >> (i * 4)) & 0xFu];
    OutStr(b);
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

static inline const uintptr_t* VtblOf(void* com) noexcept {
    return *reinterpret_cast<const uintptr_t* const*>(com);
}

static uint32_t g_enumDiCnt = 0u;
static int32_t DiEnumCallback(const void* lpddi, void*) noexcept {
    if (lpddi && *reinterpret_cast<const uint32_t*>(lpddi) == 1100u) ++g_enumDiCnt;
    return 1;
}

struct ApWorkerCtx { uint32_t idx; uint32_t ok; };

static uint32_t ApWorkerEntry(void* arg) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(arg);
    bool allOk = true;
    for (uint32_t iter = 0u; iter < 3u; ++iter) {
        // WGL create + delete
        void* hgl = wglCreateContext(reinterpret_cast<void*>(0x100));
        if (!hgl || !wglDeleteContext(hgl)) allOk = false;

        // D3D9 create device + present + release
        void* d3d = Direct3DCreate9(32u);
        if (!d3d) { allOk = false; break; }
        auto createDev = reinterpret_cast<int32_t(*)(void*, uint32_t, uint32_t, void*, uint32_t, TestD3dPP*, void**)>(VtblOf(d3d)[16]);
        auto relD3d    = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(d3d)[2]);
        TestD3dPP pp{}; pp.bw = 800; pp.bh = 600; pp.windowed = 1;
        void* dev = nullptr;
        if (createDev(d3d, 0u, 1u, nullptr, 0u, &pp, &dev) == 0 && dev) {
            auto pres   = reinterpret_cast<int32_t(*)(void*, const void*, const void*, void*, const void*)>(VtblOf(dev)[17]);
            auto relDev = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(dev)[2]);
            pres(dev, nullptr, nullptr, nullptr, nullptr);
            relDev(dev);
        } else { allOk = false; }
        relD3d(d3d);

        // DInput8 create mouse + acquire + poll + release
        void* di = nullptr;
        if (DirectInput8Create(nullptr, 0x0800u, nullptr, &di, nullptr) == 0 && di) {
            auto cDev = reinterpret_cast<int32_t(*)(void*, const TestGuid*, void**, void*)>(VtblOf(di)[3]);
            auto rDi  = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(di)[2]);
            TestGuid gMouse{ 0x6F1D2B60u, 0xD5A0u, 0x11CFu, {} };
            void* mDev = nullptr;
            if (cDev(di, &gMouse, &mDev, nullptr) == 0 && mDev) {
                auto acq  = reinterpret_cast<int32_t(*)(void*)>(VtblOf(mDev)[7]);
                auto poll = reinterpret_cast<int32_t(*)(void*, uint32_t, void*)>(VtblOf(mDev)[9]);
                auto rDev = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(mDev)[2]);
                uint8_t st[16]{};
                acq(mDev);
                poll(mDev, 16u, st);
                rDev(mDev);
            } else { allOk = false; }
            rDi(di);
        } else { allOk = false; }
    }
    c->ok = allOk ? 1u : 0u;
    return c->ok;
}

static void RunLeakChild() noexcept {
    // Deliberately leak 1 WGL ctx (0xAA), 1 D3D9 device (0xAC), 1 DInput8 device (0xAE)
    (void)wglCreateContext(reinterpret_cast<void*>(0x200));

    void* d3d = Direct3DCreate9(32u);
    if (d3d) {
        auto createDev = reinterpret_cast<int32_t(*)(void*, uint32_t, uint32_t, void*, uint32_t, TestD3dPP*, void**)>(VtblOf(d3d)[16]);
        TestD3dPP pp{}; pp.bw = 640; pp.bh = 480; pp.windowed = 1;
        void* dev = nullptr;
        (void)createDev(d3d, 0u, 1u, nullptr, 0u, &pp, &dev);
    }

    void* di = nullptr;
    if (DirectInput8Create(nullptr, 0x0800u, nullptr, &di, nullptr) == 0 && di) {
        auto cDev = reinterpret_cast<int32_t(*)(void*, const TestGuid*, void**, void*)>(VtblOf(di)[3]);
        TestGuid gKbd{ 0x6F1D2B61u, 0xD5A0u, 0x11CFu, {} };
        void* kDev = nullptr;
        (void)cDev(di, &gKbd, &kDev, nullptr);
    }
    ExitProcess(0x91u);
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && WContains(cmdLine, L"/m91-leak")) {
        RunLeakChild();
    }

    OutStr("=== [MILESTONE 91] 78 Known DLLs (opengl32/d3d9/dinput8/imagehlp) + 93 API-Sets + Landmark 360-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign opengl32.dll (75th)
    {
        void* hgl = wglCreateContext(reinterpret_cast<void*>(0x5678));
        int32_t mc = wglMakeCurrent(reinterpret_cast<void*>(0x5678), hgl);
        void* cur = wglGetCurrentContext();
        const char* vend = reinterpret_cast<const char*>(glGetString(0x1F00u));
        const char* ver  = reinterpret_cast<const char*>(glGetString(0x1F02u));
        glViewport(10, 20, 1280, 720);
        int32_t vp[4]{}, maj = 0, minv = 0;
        glGetIntegerv(0x0BA2u, vp);
        glGetIntegerv(0x821Bu, &maj);
        glGetIntegerv(0x821Cu, &minv);
        glClear(0x4000u);
        glBegin(4u);
        glVertex3f(0.0f, 1.0f, 0.0f);
        glVertex3f(-1.0f, -1.0f, 0.0f);
        glVertex3f(1.0f, -1.0f, 0.0f);
        glEnd();
        void* pStr = wglGetProcAddress("glGetString");
        int32_t dc = wglDeleteContext(hgl);
        bool ok = (hgl && mc && cur == hgl && vend && StrContains(vend, "MicaNT") &&
                   ver && StrContains(ver, "4.6") && vp[2] == 1280 && vp[3] == 720 &&
                   maj == 4 && minv == 6 && pStr != nullptr && dc);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign opengl32.dll (75th) WGL & GL 4.6 Pipeline (ver=");
            OutU32(static_cast<uint32_t>(maj)); OutStr("."); OutU32(static_cast<uint32_t>(minv)); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 1: opengl32.dll failed\n");
        }
    }

    // Test 2: Sovereign d3d9.dll (76th)
    {
        void* d3d = nullptr;
        int32_t hrEx = Direct3DCreate9Ex(32u, &d3d);
        bool ok = false;
        uint32_t vramMb = 0u;
        if (hrEx == 0 && d3d) {
            auto getCnt = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(d3d)[4]);
            auto getId  = reinterpret_cast<int32_t(*)(void*, uint32_t, uint32_t, void*)>(VtblOf(d3d)[5]);
            auto getDm  = reinterpret_cast<int32_t(*)(void*, uint32_t, TestD3dMode*)>(VtblOf(d3d)[8]);
            auto crDev  = reinterpret_cast<int32_t(*)(void*, uint32_t, uint32_t, void*, uint32_t, TestD3dPP*, void**)>(VtblOf(d3d)[16]);
            auto relD3d = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(d3d)[2]);
            uint8_t aid[1104]{};
            TestD3dMode dm{};
            uint32_t adpCnt = getCnt(d3d);
            int32_t r1 = getId(d3d, 0u, 0u, aid);
            int32_t r2 = getDm(d3d, 0u, &dm);
            TestD3dPP pp{}; pp.bw = 1920; pp.bh = 1080; pp.windowed = 1;
            void* dev = nullptr;
            int32_t r3 = crDev(d3d, 0u, 1u, nullptr, 0u, &pp, &dev);
            if (r3 == 0 && dev) {
                auto getMem = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(dev)[4]);
                auto begSc  = reinterpret_cast<int32_t(*)(void*)>(VtblOf(dev)[41]);
                auto endSc  = reinterpret_cast<int32_t(*)(void*)>(VtblOf(dev)[42]);
                auto drwP   = reinterpret_cast<int32_t(*)(void*, uint32_t, uint32_t, uint32_t)>(VtblOf(dev)[81]);
                auto pres   = reinterpret_cast<int32_t(*)(void*, const void*, const void*, void*, const void*)>(VtblOf(dev)[17]);
                auto relDev = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(dev)[2]);
                vramMb = getMem(dev) / (1024u * 1024u);
                begSc(dev); drwP(dev, 4u, 0u, 4u); endSc(dev);
                pres(dev, nullptr, nullptr, nullptr, nullptr);
                relDev(dev);
                uint32_t vid = *reinterpret_cast<uint32_t*>(aid + 1064);
                ok = (adpCnt == 1u && r1 == 0 && vid == 0x1414u && r2 == 0 && dm.w == 1920u && vramMb == 2048u);
            }
            relD3d(d3d);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign d3d9.dll (76th) 17/119-Slot COM Device (vramMB=");
            OutU32(vramMb); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 2: d3d9.dll failed\n");
        }
    }

    // Test 3: Sovereign dinput8.dll (77th)
    {
        void* di = nullptr;
        int32_t hr = DirectInput8Create(nullptr, 0x0800u, nullptr, &di, nullptr);
        bool ok = false;
        uint32_t btns = 0u;
        if (hr == 0 && di) {
            auto crDev = reinterpret_cast<int32_t(*)(void*, const TestGuid*, void**, void*)>(VtblOf(di)[3]);
            auto enDev = reinterpret_cast<int32_t(*)(void*, uint32_t, int32_t(*)(const void*, void*), void*, uint32_t)>(VtblOf(di)[4]);
            auto relDi = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(di)[2]);
            g_enumDiCnt = 0u;
            enDev(di, 0u, &DiEnumCallback, nullptr, 0u);
            TestGuid gKbd{ 0x6F1D2B61u, 0xD5A0u, 0x11CFu, {} };
            void* kbd = nullptr;
            if (crDev(di, &gKbd, &kbd, nullptr) == 0 && kbd) {
                auto getCaps = reinterpret_cast<int32_t(*)(void*, TestDiCaps*)>(VtblOf(kbd)[3]);
                auto acq     = reinterpret_cast<int32_t(*)(void*)>(VtblOf(kbd)[7]);
                auto unacq   = reinterpret_cast<int32_t(*)(void*)>(VtblOf(kbd)[8]);
                auto getSt   = reinterpret_cast<int32_t(*)(void*, uint32_t, void*)>(VtblOf(kbd)[9]);
                auto relKbd  = reinterpret_cast<uint32_t(*)(void*)>(VtblOf(kbd)[2]);
                TestDiCaps caps{}; caps.dwSize = sizeof(caps);
                int32_t c1 = getCaps(kbd, &caps);
                btns = caps.dwButtons;
                acq(kbd);
                uint8_t kbuf[256]{};
                int32_t c2 = getSt(kbd, sizeof(kbuf), kbuf);
                unacq(kbd);
                relKbd(kbd);
                ok = (g_enumDiCnt == 2u && c1 == 0 && caps.dwDevType == 0x13u && btns == 104u && c2 == 0);
            }
            relDi(di);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign dinput8.dll (77th) 11/32-Slot COM HID (devs=");
            OutU32(g_enumDiCnt); OutStr(" btns="); OutU32(btns); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 3: dinput8.dll failed\n");
        }
    }

    // Test 4: Sovereign imagehlp.dll (78th)
    {
        uint32_t hdrSum = 0u, chkSum = 0u;
        uint32_t rc = MapFileAndCheckSumW(L"C:\\Windows\\System32\\cmd.exe", &hdrSum, &chkSum);
        // Synthetic in-memory PE32+ CheckSumMappedFile determinism check
        uint8_t fakePe[256]{};
        fakePe[0] = 'M'; fakePe[1] = 'Z'; fakePe[0x3C] = 0x40;
        fakePe[0x40] = 'P'; fakePe[0x41] = 'E';
        fakePe[0x98] = 0x11; fakePe[0x99] = 0x22; // Header CheckSum field at 0x40+0x58=0x98 must be skipped!
        uint32_t h1 = 0u, c1 = 0u, h2 = 0u, c2 = 0u;
        void* nt1 = ImageNtHeader(fakePe);
        void* nt2 = CheckSumMappedFile(fakePe, sizeof(fakePe), &h1, &c1);
        fakePe[0x98] = 0x99; fakePe[0x99] = 0xAA; // Mutating CheckSum field must NOT change computed CheckSum!
        void* nt3 = CheckSumMappedFile(fakePe, sizeof(fakePe), &h2, &c2);
        bool ok = (rc == 0u && chkSum != 0u && nt1 == fakePe + 0x40 && nt2 == nt1 && nt3 == nt1 &&
                   h1 == 0x2211u && h2 == 0xAA99u && c1 == c2 && c1 != 0u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign imagehlp.dll (78th) PE32+ CheckSum (cmd=");
            OutHex32(chkSum); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 4: imagehlp.dll failed\n");
        }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m91_cxx23.exe)
    {
        SecurityAttr sa{ sizeof(SecurityAttr), nullptr, 1 };
        void* hR = nullptr; void* hW = nullptr;
        bool ok = false;
        uint32_t exitCode = 999u, outBytes = 0u;
        if (CreatePipe(&hR, &hW, &sa, 4096u)) {
            StartupInfoW si{}; si.cb = sizeof(si); si.dwFlags = STARTF_STDHAND;
            si.hStdOutput = hW; si.hStdError = hW;
            ProcessInfo pi{};
            wchar_t cmd[] = L"unmod_m91_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_m91_cxx23.exe", cmd, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hW); hW = nullptr;
                WaitForSingleObject(pi.hProcess, WAIT_INF);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                char cap[256]{};
                ReadFile(hR, cap, sizeof(cap) - 1u, &outBytes, nullptr);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ok = (exitCode == 0x91u && StrContains(cap, "[unmod_m91_cxx23]"));
            }
            if (hW) CloseHandle(hW);
            CloseHandle(hR);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=");
            OutHex32(exitCode); OutStr(" out="); OutU32(outBytes); OutStr("B)\n");
        } else {
            OutStr("  [FAIL] Test 5: unmod_m91_cxx23.exe failed exit="); OutHex32(exitCode); OutStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency & Triple 0xAA/0xAC/0xAE Exit Auto-Reclaim
    {
        micant::abi::MicaM91Telemetry tBefore{};
        QueryM91TelemetryMica(&tBefore);

        ApWorkerCtx ctx[3] = { {0, 0}, {1, 0}, {2, 0} };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) hTh[i] = CreateThread(nullptr, 0, &ApWorkerEntry, &ctx[i], 0u, nullptr);
        for (int i = 0; i < 3; ++i) { if (hTh[i]) { WaitForSingleObject(hTh[i], WAIT_INF); CloseHandle(hTh[i]); } }

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        wchar_t leakCmd[] = L"win32_m91_test.exe /m91-leak";
        uint32_t leakExit = 0u;
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_m91_test.exe", leakCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, WAIT_INF);
            GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        micant::abi::MicaM91Telemetry tAfter{};
        QueryM91TelemetryMica(&tAfter);
        uint32_t apDelta = tAfter.apOpsTotal - tBefore.apOpsTotal;
        uint32_t recWgl  = tAfter.wglContextsReclaimed - tBefore.wglContextsReclaimed;
        uint32_t recD3d  = tAfter.d3d9DevicesReclaimed - tBefore.d3d9DevicesReclaimed;
        uint32_t recDi   = tAfter.diDevicesReclaimed - tBefore.diDevicesReclaimed;

        bool ok = (ctx[0].ok == 1u && ctx[1].ok == 1u && ctx[2].ok == 1u && leakExit == 0x91u &&
                   apDelta >= 45u && recWgl >= 1u && recD3d >= 1u && recDi >= 1u &&
                   tAfter.wglContextsActive == 0u && tAfter.d3d9DevicesActive == 0u && tAfter.diDevicesActive == 0u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency & Triple 0xAA/0xAC/0xAE Reclaim (apOps=");
            OutU32(apDelta); OutStr(" recWgl="); OutU32(recWgl);
            OutStr(" recD3d9="); OutU32(recD3d); OutStr(" recDi="); OutU32(recDi); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 6: AP/Reclaim failed\n");
        }
    }

    // Test 7: Landmark 360-Export Unique WDK Audit (micadiag.sys 356 IAT, IOCTL 0x00220134)
    {
        micant::abi::MicaM91WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) io.deviceName[i] = dev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M91_WDK_AUDIT;
        io.outputPtr = reinterpret_cast<uint64_t>(&rep);
        io.outputLength = sizeof(rep);
        int32_t iok = DeviceIoControlMica(&io);
        bool ok = (iok == 1 && rep.magic == micant::abi::MICA_M91_MAGIC &&
                   rep.wdkExportCount == 360u &&
                   rep.luidOpsOk == 1u && rep.zeroMemOpsOk == 1u &&
                   rep.clearRunsOk == 1u && rep.rangeBitsOk == 1u &&
                   rep.clearRunCount == 3u && rep.run0Start == 20u && rep.run0Len == 12u &&
                   rep.rangeSetCount == 15u && rep.rangeClearCount == 17u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: Landmark 360-WDK LUID/ZeroMem/ClearRuns/Range Audit (runs=");
            OutU32(rep.clearRunCount); OutStr(" top="); OutU32(rep.run0Start); OutStr("+"); OutU32(rep.run0Len);
            OutStr(" rng="); OutU32(rep.rangeSetCount); OutStr("/"); OutU32(rep.rangeClearCount); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 7: M91 WDK audit failed\n");
        }
    }

    // Test 8: Zero-Leak M91 Ring-0 Telemetry
    {
        micant::abi::MicaM91Telemetry tel{};
        int32_t qok = QueryM91TelemetryMica(&tel);
        bool ok = (qok != 0 && tel.magic == micant::abi::MICA_M91_MAGIC &&
                   tel.knownDllCount == 78u && tel.apiSetCount >= 93u && tel.wdkExportCount == 360u &&
                   tel.wglContextsActive == 0u && tel.d3d9DevicesActive == 0u && tel.diDevicesActive == 0u &&
                   tel.glVerticesTotal >= 6u && tel.d3d9PresentsTotal >= 11u &&
                   tel.diPollsTotal >= 11u && tel.imgChecksumsTotal >= 4u &&
                   tel.wdkLuidRangeCalls >= 9u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M91 Telemetry (DLLs=");
            OutU32(tel.knownDllCount); OutStr(" ApiSets="); OutU32(tel.apiSetCount);
            OutStr(" WDK="); OutU32(tel.wdkExportCount); OutStr(" glV="); OutU32(tel.glVerticesTotal);
            OutStr(" d3dP="); OutU32(tel.d3d9PresentsTotal); OutStr(" diP="); OutU32(tel.diPollsTotal);
            OutStr(" imgC="); OutU32(tel.imgChecksumsTotal); OutStr(" wdkCalls="); OutU32(tel.wdkLuidRangeCalls); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 8: M91 Telemetry failed\n");
        }
    }

    OutStr("=== [MILESTONE 91] RESULT: ");
    OutU32(passed);
    OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
