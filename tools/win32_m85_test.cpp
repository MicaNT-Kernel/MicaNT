/**
 * @file win32_m85_test.cpp
 * @brief Milestone 85 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        54 Sovereign Known System32 DLLs:
 *          - wininet.dll (51st): URL Cracking, HTTP Sessions/Requests/Headers/Body & Cookies
 *          - avrt.dll    (52nd): MMCSS Multimedia Class Scheduler Priority & Responsiveness
 *          - imm32.dll   (53rd): Input Method Manager Contexts, Association & UTF-16LE Composition
 *          - msimg32.dll (54th): GDI AlphaBlend, TransparentBlt & GradientFill Accounting
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x85),
 *        4-Core AP Concurrency & Triple 0x86/0x88/0x8A Exit Auto-Reclaim,
 *        Landmark 312-Export Unique WDK Audit (micadiag.sys 308 IAT, IOCTL 0x0022011C),
 *        and Zero-Leak M85 Ring-0 Telemetry (54 Known DLLs, 69 API-Sets, 312 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/wininet_avrt_imm_msimg85.hpp"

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

struct TestUrlCompW {
    uint32_t dwStructSize; uint32_t pad0;
    wchar_t* lpszScheme; uint32_t dwSchemeLength; int32_t nScheme;
    wchar_t* lpszHostName; uint32_t dwHostNameLength; uint16_t nPort; uint16_t pad1;
    wchar_t* lpszUserName; uint32_t dwUserNameLength; uint32_t pad2;
    wchar_t* lpszPassword; uint32_t dwPasswordLength; uint32_t pad3;
    wchar_t* lpszUrlPath; uint32_t dwUrlPathLength; uint32_t pad4;
    wchar_t* lpszExtraInfo; uint32_t dwExtraInfoLength; uint32_t pad5;
};
static_assert(sizeof(TestUrlCompW) == 104u);

struct TestBlendFn { uint8_t BlendOp; uint8_t BlendFlags; uint8_t SourceConstantAlpha; uint8_t AlphaFormat; };
struct TestTriVertex { int32_t x; int32_t y; uint16_t Red; uint16_t Green; uint16_t Blue; uint16_t Alpha; };
struct TestGradRect { uint32_t UpperLeft; uint32_t LowerRight; };

using ThreadStartFn = uint32_t (*)(void*);

// kernel32.dll imports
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
__declspec(dllimport) int32_t  QueryM85TelemetryMica(micant::abi::MicaM85Telemetry* outTel) noexcept;

// Sovereign wininet.dll (51st Known DLL)
__declspec(dllimport) int32_t InternetGetConnectedState(uint32_t* lpdwFlags, uint32_t dwRes) noexcept;
__declspec(dllimport) int32_t InternetCrackUrlW(const wchar_t* url, uint32_t len, uint32_t flags, TestUrlCompW* uc) noexcept;
__declspec(dllimport) void*   InternetOpenW(const wchar_t* ag, uint32_t at, const wchar_t* px, const wchar_t* bp, uint32_t fl) noexcept;
__declspec(dllimport) void*   InternetConnectW(void* hi, const wchar_t* host, uint16_t port, const wchar_t* u, const wchar_t* p, uint32_t svc, uint32_t fl, uintptr_t ctx) noexcept;
__declspec(dllimport) void*   HttpOpenRequestW(void* hc, const wchar_t* verb, const wchar_t* path, const wchar_t* ver, const wchar_t* ref, const wchar_t** acc, uint32_t fl, uintptr_t ctx) noexcept;
__declspec(dllimport) int32_t HttpSendRequestW(void* hr, const wchar_t* hdrs, uint32_t hlen, void* opt, uint32_t olen) noexcept;
__declspec(dllimport) int32_t HttpQueryInfoW(void* hr, uint32_t lvl, void* buf, uint32_t* blen, uint32_t* idx) noexcept;
__declspec(dllimport) int32_t InternetReadFile(void* hf, void* buf, uint32_t want, uint32_t* got) noexcept;
__declspec(dllimport) int32_t InternetCloseHandle(void* hi) noexcept;
__declspec(dllimport) int32_t InternetSetCookieW(const wchar_t* url, const wchar_t* name, const wchar_t* val) noexcept;
__declspec(dllimport) int32_t InternetGetCookieW(const wchar_t* url, const wchar_t* name, wchar_t* buf, uint32_t* chars) noexcept;

// Sovereign avrt.dll (52nd Known DLL)
__declspec(dllimport) void*   AvSetMmThreadCharacteristicsW(const wchar_t* taskName, uint32_t* taskIdx) noexcept;
__declspec(dllimport) int32_t AvRevertMmThreadCharacteristics(void* h) noexcept;
__declspec(dllimport) int32_t AvSetMmThreadPriority(void* h, int32_t prio) noexcept;
__declspec(dllimport) int32_t AvQuerySystemResponsiveness(void* h, uint32_t* resp) noexcept;

// Sovereign imm32.dll (53rd Known DLL)
__declspec(dllimport) void*   ImmCreateContext() noexcept;
__declspec(dllimport) int32_t ImmDestroyContext(void* hImc) noexcept;
__declspec(dllimport) void*   ImmAssociateContext(void* hWnd, void* hImc) noexcept;
__declspec(dllimport) void*   ImmGetContext(void* hWnd) noexcept;
__declspec(dllimport) int32_t ImmReleaseContext(void* hWnd, void* hImc) noexcept;
__declspec(dllimport) int32_t ImmSetOpenStatus(void* hImc, int32_t fOpen) noexcept;
__declspec(dllimport) int32_t ImmGetOpenStatus(void* hImc) noexcept;
__declspec(dllimport) int32_t ImmSetConversionStatus(void* hImc, uint32_t conv, uint32_t sent) noexcept;
__declspec(dllimport) int32_t ImmGetConversionStatus(void* hImc, uint32_t* conv, uint32_t* sent) noexcept;
__declspec(dllimport) int32_t ImmSetCompositionStringW(void* hImc, uint32_t idx, void* comp, uint32_t clen, void* rd, uint32_t rlen) noexcept;
__declspec(dllimport) int32_t ImmGetCompositionStringW(void* hImc, uint32_t idx, void* buf, uint32_t blen) noexcept;
__declspec(dllimport) int32_t ImmNotifyIME(void* hImc, uint32_t act, uint32_t idx, uint32_t val) noexcept;
__declspec(dllimport) int32_t ImmIsIME(void* hKL) noexcept;

// Sovereign msimg32.dll (54th Known DLL)
__declspec(dllimport) int32_t AlphaBlend(void*, int32_t, int32_t, int32_t, int32_t, void*, int32_t, int32_t, int32_t, int32_t, TestBlendFn) noexcept;
__declspec(dllimport) int32_t TransparentBlt(void*, int32_t, int32_t, int32_t, int32_t, void*, int32_t, int32_t, int32_t, int32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t GradientFill(void*, const TestTriVertex*, uint32_t, const void*, uint32_t, uint32_t) noexcept;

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

struct ApWorker85Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM85Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker85Ctx*>(param);
    bool good = true;
    TestBlendFn bf{ 0u, 0u, 128u, 1u };
    for (uint32_t iter = 0u; iter < 3u && good; ++iter) {
        void* hInet = InternetOpenW(L"ApM85/1.0", 1u, nullptr, nullptr, 0u);
        if (!hInet || !InternetCloseHandle(hInet)) good = false;

        uint32_t tidx = 0u;
        void* hAv = AvSetMmThreadCharacteristicsW(L"Games", &tidx);
        if (!hAv || !AvSetMmThreadPriority(hAv, 1) || !AvRevertMmThreadCharacteristics(hAv)) good = false;

        void* himc = ImmCreateContext();
        if (!himc || !ImmSetOpenStatus(himc, 1) || !ImmDestroyContext(himc)) good = false;

        if (!AlphaBlend(nullptr, 0, 0, 16, 16, nullptr, 0, 0, 16, 16, bf)) good = false;
    }
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Leak-reclamation child mode: leaks 1 WinInet (0x86), 1 AVRT (0x88), and 1 HIMC (0x8A)!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m85-leak")) {
        (void)InternetOpenW(L"LeakM85/1.0", 1u, nullptr, nullptr, 0u);
        uint32_t tidx = 0u;
        (void)AvSetMmThreadCharacteristicsW(L"Pro Audio", &tidx);
        (void)ImmCreateContext();
        ExitProcess(0x85u);
    }

    AppStr("=== [MILESTONE 85] 54 Known DLLs (wininet/avrt/imm32/msimg32) + 69 API-Sets + Landmark 312-WDK Suite ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign wininet.dll (51st Known DLL) URL, HTTP & Cookie Stack
    // ------------------------------------------------------------------------
    {
        uint32_t cf = 0u;
        int32_t okConnSt = InternetGetConnectedState(&cf, 0u);
        TestUrlCompW uc1{}, uc2{};
        wchar_t sch1[16]{}, host1[64]{}, path1[64]{};
        wchar_t sch2[16]{}, host2[64]{}, path2[64]{};
        uc1.dwStructSize = sizeof(uc1); uc1.lpszScheme = sch1; uc1.dwSchemeLength = 16u;
        uc1.lpszHostName = host1; uc1.dwHostNameLength = 64u; uc1.lpszUrlPath = path1; uc1.dwUrlPathLength = 64u;
        uc2.dwStructSize = sizeof(uc2); uc2.lpszScheme = sch2; uc2.dwSchemeLength = 16u;
        uc2.lpszHostName = host2; uc2.dwHostNameLength = 64u; uc2.lpszUrlPath = path2; uc2.dwUrlPathLength = 64u;

        int32_t cr1 = InternetCrackUrlW(L"http://localhost:8080/api/v85", 0u, 0u, &uc1);
        int32_t cr2 = InternetCrackUrlW(L"https://micant.local/status", 0u, 0u, &uc2);

        void* hI = InternetOpenW(L"MicaNT-M85/1.0", 1u, nullptr, nullptr, 0u);
        void* hC = hI ? InternetConnectW(hI, host1, uc1.nPort, nullptr, nullptr, 3u, 0u, 0u) : nullptr;
        void* hR = hC ? HttpOpenRequestW(hC, L"GET", path1, nullptr, nullptr, nullptr, 0u, 0u) : nullptr;
        int32_t sReq = hR ? HttpSendRequestW(hR, nullptr, 0u, nullptr, 0u) : 0;

        uint32_t codeNum = 0u, codeSz = 4u;
        int32_t qCode = hR ? HttpQueryInfoW(hR, 19u | 0x20000000u, &codeNum, &codeSz, nullptr) : 0;
        wchar_t ctype[64]{}; uint32_t ctSz = sizeof(ctype);
        int32_t qType = hR ? HttpQueryInfoW(hR, 1u, ctype, &ctSz, nullptr) : 0;
        char body[192]{}; uint32_t rd = 0u;
        int32_t rOk = hR ? InternetReadFile(hR, body, sizeof(body) - 1u, &rd) : 0;

        int32_t clR = hR ? InternetCloseHandle(hR) : 0;
        int32_t clC = hC ? InternetCloseHandle(hC) : 0;
        int32_t clI = hI ? InternetCloseHandle(hI) : 0;

        int32_t sc = InternetSetCookieW(L"http://localhost/", L"sid", L"mica85");
        wchar_t ck[64]{}; uint32_t ckLen = 64u;
        int32_t gc = InternetGetCookieW(L"http://localhost/", L"sid", ck, &ckLen);

        bool ok = (okConnSt == 1 && (cf & 2u) != 0u &&
                   cr1 == 1 && uc1.nScheme == 3 && uc1.nPort == 8080u && ContainsWide(host1, L"localhost") &&
                   cr2 == 1 && uc2.nScheme == 4 && uc2.nPort == 443u  && ContainsWide(host2, L"micant.local") &&
                   sReq == 1 && qCode == 1 && codeNum == 200u &&
                   qType == 1 && ContainsWide(ctype, L"application/json") &&
                   rOk == 1 && rd > 20u && ContainsAscii(body, rd, "MicaNT-10.0") &&
                   clR == 1 && clC == 1 && clI == 1 &&
                   sc == 1 && gc == 1 && ContainsWide(ck, L"sid=mica85"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign wininet.dll (51st) URL/HTTP/Cookies (http=");
        AppDec(codeNum); AppStr(" port2="); AppDec(uc2.nPort); AppStr(" body="); AppDec(rd); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign avrt.dll (52nd Known DLL) MMCSS Task Scheduling
    // ------------------------------------------------------------------------
    {
        uint32_t idx1 = 0u, idx2 = 0u, idxBad = 0u;
        void* hAudio = AvSetMmThreadCharacteristicsW(L"Pro Audio", &idx1);
        void* hGames = AvSetMmThreadCharacteristicsW(L"Games", &idx2);
        void* hBad   = AvSetMmThreadCharacteristicsW(L"NonExistentTask", &idxBad);
        uint32_t respAudio = 0u, respGames = 0u;
        int32_t p1 = hAudio ? AvSetMmThreadPriority(hAudio, 2) : 0; // AVRT_PRIORITY_CRITICAL
        int32_t q1 = hAudio ? AvQuerySystemResponsiveness(hAudio, &respAudio) : 0;
        int32_t q2 = hGames ? AvQuerySystemResponsiveness(hGames, &respGames) : 0;
        int32_t r1 = hAudio ? AvRevertMmThreadCharacteristics(hAudio) : 0;
        int32_t r2 = hGames ? AvRevertMmThreadCharacteristics(hGames) : 0;

        bool ok = (hAudio != nullptr && idx1 > 0u && hGames != nullptr && idx2 > idx1 &&
                   hBad == nullptr && p1 == 1 && q1 == 1 && respAudio == 10u &&
                   q2 == 1 && respGames == 10u && r1 == 1 && r2 == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign avrt.dll (52nd) MMCSS Priority & Responsiveness (idx=");
        AppDec(idx1); AppStr(","); AppDec(idx2); AppStr(" resp="); AppDec(respAudio); AppStr("%)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign imm32.dll (53rd Known DLL) IME Context & UTF-16LE Comp
    // ------------------------------------------------------------------------
    {
        void* fakeHwnd = reinterpret_cast<void*>(static_cast<uintptr_t>(0x00010085u));
        void* himc = ImmCreateContext();
        (void)ImmAssociateContext(fakeHwnd, himc);
        void* gotImc = ImmGetContext(fakeHwnd);
        int32_t relOk = ImmReleaseContext(fakeHwnd, gotImc);
        int32_t so1 = himc ? ImmSetOpenStatus(himc, 1) : 0;
        int32_t go1 = himc ? ImmGetOpenStatus(himc) : 0;
        int32_t sc1 = himc ? ImmSetConversionStatus(himc, 0x0001u, 0x0004u) : 0;
        uint32_t cv = 0u, sn = 0u;
        int32_t gc1 = himc ? ImmGetConversionStatus(himc, &cv, &sn) : 0;

        wchar_t compIn[8] = { L'M', L'i', L'c', L'a', L'8', L'5', 0, 0 };
        int32_t setC = himc ? ImmSetCompositionStringW(himc, 0x0009u, compIn, 12u, nullptr, 0u) : 0;
        int32_t probeLen = himc ? ImmGetCompositionStringW(himc, 0x0008u, nullptr, 0u) : -1;
        wchar_t compOut[16]{};
        int32_t gotLen = himc ? ImmGetCompositionStringW(himc, 0x0008u, compOut, sizeof(compOut)) : -1;
        int32_t notOk = himc ? ImmNotifyIME(himc, 1u, 0u, 0u) : 0;
        int32_t isIme = ImmIsIME(nullptr);
        (void)ImmAssociateContext(fakeHwnd, nullptr);
        int32_t dOk = himc ? ImmDestroyContext(himc) : 0;

        bool ok = (himc != nullptr && gotImc == himc && relOk == 1 &&
                   so1 == 1 && go1 == 1 && sc1 == 1 && gc1 == 1 && cv == 0x0001u && sn == 0x0004u &&
                   setC == 1 && probeLen == 12 && gotLen == 12 && ContainsWide(compOut, L"Mica85") &&
                   notOk == 1 && isIme == 1 && dOk == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign imm32.dll (53rd) IME Context & UTF-16LE Comp (probe=");
        AppDec(static_cast<uint64_t>(probeLen)); AppStr("B got="); AppDec(static_cast<uint64_t>(gotLen)); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign msimg32.dll (54th Known DLL) Alpha/Trans/Gradient Blts
    // ------------------------------------------------------------------------
    {
        TestBlendFn goodBf{ 0u, 0u, 200u, 1u };
        TestBlendFn badBf{ 9u, 0u, 200u, 1u };
        int32_t abOk  = AlphaBlend(nullptr, 0, 0, 64, 32, nullptr, 0, 0, 64, 32, goodBf);
        int32_t abBad = AlphaBlend(nullptr, 0, 0, 64, 32, nullptr, 0, 0, 64, 32, badBf);
        int32_t tbOk  = TransparentBlt(nullptr, 0, 0, 32, 32, nullptr, 0, 0, 32, 32, 0x00FF00FFu);
        TestTriVertex tv[2] = { {0, 0, 0x1000, 0x4000, 0xF000, 0xFFFF}, {128, 64, 0x8000, 0xF000, 0x2000, 0xFFFF} };
        TestGradRect gr{ 0u, 1u };
        int32_t gfH = GradientFill(nullptr, tv, 2u, &gr, 1u, 0u);
        int32_t gfV = GradientFill(nullptr, tv, 2u, &gr, 1u, 1u);

        bool ok = (abOk == 1 && abBad == 0 && tbOk == 1 && gfH == 1 && gfV == 1);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign msimg32.dll (54th) Alpha/Trans/Gradient Blts (ab=");
        AppDec(static_cast<uint64_t>(abOk)); AppStr(" tb="); AppDec(static_cast<uint64_t>(tbOk));
        AppStr(" gf="); AppDec(static_cast<uint64_t>(gfH + gfV)); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 4-DLL Utility (wininet+avrt+imm32+msimg32, Exit=0x85)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_m85_cxx23.exe";
        uint32_t ec = 0u, outLen = 0u;
        char outBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_m85_cxx23.exe", cmd, &ec, outBuf, sizeof(outBuf), &outLen);
        bool ok  = (ran && ec == 0x85u && ContainsAscii(outBuf, outLen, "ALL_OK") &&
                    ContainsAscii(outBuf, outLen, "http=200") && ContainsAscii(outBuf, outLen, "avrtResp=10") &&
                    ContainsAscii(outBuf, outLen, "immBytes=12"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 4-DLL Utility (exit=0x");
        AppHex32(ec); AppStr(" len="); AppDec(outLen); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core AP Concurrency & Triple 0x86/0x88/0x8A Exit Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM85Telemetry before{};
        (void)QueryM85TelemetryMica(&before);

        ApWorker85Ctx ctx[4]{};
        void* th[4]{};
        for (uint32_t i = 0u; i < 4u; ++i) {
            ctx[i].id = i + 1u;
            th[i] = CreateThread(nullptr, 0u, &ApM85Worker, &ctx[i], 0u, nullptr);
        }
        uint32_t workersOk = 0u;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (th[i]) {
                (void)WaitForSingleObject(th[i], WAIT_INF);
                (void)CloseHandle(th[i]);
            }
            if (__atomic_load_n(&ctx[i].ok, __ATOMIC_ACQUIRE) != 0u) ++workersOk;
        }

        wchar_t leakCmd[] = L"win32_m85_test.exe /m85-leak";
        uint32_t leakEc = 0u, leakLen = 0u;
        char leakOut[64]{};
        bool ranLeak = RunChildCapture(L"C:\\Windows\\System32\\win32_m85_test.exe", leakCmd, &leakEc, leakOut, sizeof(leakOut), &leakLen);

        micant::abi::MicaM85Telemetry after{};
        (void)QueryM85TelemetryMica(&after);

        uint32_t inetR = after.inetHandlesReclaimed - before.inetHandlesReclaimed;
        uint32_t avrtR = after.avrtTasksReclaimed - before.avrtTasksReclaimed;
        uint32_t immR  = after.immCtxReclaimed - before.immCtxReclaimed;
        bool ok = (workersOk == 4u && ranLeak && leakEc == 0x85u &&
                   inetR == 1u && avrtR == 1u && immR == 1u &&
                   after.inetHandlesActive == 0u && after.avrtTasksActive == 0u && after.immCtxActive == 0u &&
                   after.apOpsTotal >= 12u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: 4-Core AP Concurrency & Triple 0x86/0x88/0x8A Reclaim (workers=");
        AppDec(workersOk); AppStr("/4 recl="); AppDec(inetR); AppStr("/"); AppDec(avrtR); AppStr("/"); AppDec(immR);
        AppStr(" apOps="); AppDec(after.apOpsTotal); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 312-Export Unique WDK Audit (micadiag.sys 308 IAT, IOCTL 0x0022011C)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM85WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        static constexpr char kDiagDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(kDiagDev); ++i) req.deviceName[i] = kDiagDev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M85_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);

        int32_t ioOk = DeviceIoControlMica(&req);
        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_M85_MAGIC &&
                   rep.wdkExportCount == 312u &&
                   rep.denyAceOk == 1u && rep.aceCount == 2u &&
                   rep.daclQueryOk == 1u && rep.ownerGroupOk == 1u &&
                   rep.copySidOk == 1u && rep.equalPrefixOk == 1u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 312-WDK SecDesc/DenyACE/SID Audit (wdk=");
        AppDec(rep.wdkExportCount); AppStr(" aces="); AppDec(rep.aceCount);
        AppStr(" dacl="); AppDec(rep.daclQueryOk); AppStr(" og="); AppDec(rep.ownerGroupOk);
        AppStr(" pfx="); AppDec(rep.equalPrefixOk); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M85 Ring-0 Telemetry (54 Known DLLs, 69 API-Sets, 312 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM85Telemetry tel{};
        int32_t qOk = QueryM85TelemetryMica(&tel);
        bool ok = (qOk != 0 &&
                   tel.magic == micant::abi::MICA_M85_MAGIC &&
                   tel.inetHandlesActive == 0u && tel.inetHandlesReclaimed >= 1u && tel.inetRequestsSent >= 2u &&
                   tel.avrtTasksActive == 0u && tel.avrtTasksReclaimed >= 1u && tel.avrtPriorityChanges >= 14u &&
                   tel.immCtxActive == 0u && tel.immCtxReclaimed >= 1u && tel.immCompUpdates >= 2u &&
                   tel.msimgAlphaBlends >= 14u && tel.msimgTransBlts >= 2u && tel.msimgGradFills >= 3u &&
                   tel.msimgPixelsTotal >= 20000u &&
                   tel.apOpsTotal >= 12u && tel.wdkSecDescCalls >= 10u &&
                   tel.wdkExportCount == 312u && tel.knownDllCount == 54u && tel.apiSetCount >= 69u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M85 Telemetry (dlls=");
        AppDec(tel.knownDllCount); AppStr(" apisets="); AppDec(tel.apiSetCount);
        AppStr(" wdk="); AppDec(tel.wdkExportCount); AppStr(" act="); AppDec(tel.inetHandlesActive + tel.avrtTasksActive + tel.immCtxActive);
        AppStr(" px="); AppDec(tel.msimgPixelsTotal); AppStr(" sdCalls="); AppDec(tel.wdkSecDescCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 85] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
