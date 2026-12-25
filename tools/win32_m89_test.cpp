/**
 * @file win32_m89_test.cpp
 * @brief Milestone 89 Hardware Verification Suite (8/8 Tests, 0 Direct Syscalls):
 *        Landmark 70 Sovereign Known System32 DLLs:
 *          - httpapi.dll  (67th): HTTP.SYS v2.0 ServerSession, UrlGroup, Add/RemoveUrl, RequestQueue
 *          - urlmon.dll   (68th): IsValidURL, CoInternetCombineUrl, FindMimeFromData (magic + ext), UserAgent
 *          - credui.dll   (69th): CredUIParseUserNameW/A (DOMAIN\user & UPN), CredPack/UnPack AuthBuffer
 *          - winscard.dll (70th): PC/SC Resource Manager Context, AutoAlloc Readers, ATR Status, ISO 7816-4 APDU
 *        Unmodified Retail C++23 4-DLL Utility (Exit=0x89),
 *        4-Core AP Concurrency & Triple 0x9E/0xA0/0xA2 Exit Auto-Reclaim,
 *        Landmark 344-Export Unique WDK Audit (micadiag.sys 340 IAT, IOCTL 0x0022012C),
 *        and Zero-Leak M89 Ring-0 Telemetry (70 Known DLLs, 85 API-Sets, 344 WDK).
 *
 * Freestanding ISO C++23. Compiled with -Wall -Wextra -Werror. ZERO direct syscalls.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/http_url_cred_scard89.hpp"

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

struct TestHttpVer { uint16_t major; uint16_t minor; };
struct TestSCardPci { uint32_t proto; uint32_t len; };
struct TestSCardStateW { const wchar_t* reader; void* ud; uint32_t cur; uint32_t evt; uint32_t cbAtr; uint8_t atr[36]; };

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
__declspec(dllimport) int32_t  QueryM89TelemetryMica(micant::abi::MicaM89Telemetry* outTel) noexcept;

// ole32.dll
__declspec(dllimport) void     CoTaskMemFree(void* pv) noexcept;

// Sovereign httpapi.dll (67th Known DLL)
__declspec(dllimport) uint32_t HttpInitialize(TestHttpVer ver, uint32_t fl, void* res) noexcept;
__declspec(dllimport) uint32_t HttpTerminate(uint32_t fl, void* res) noexcept;
__declspec(dllimport) uint32_t HttpCreateServerSession(TestHttpVer ver, uint64_t* sid, uint32_t res) noexcept;
__declspec(dllimport) uint32_t HttpCloseServerSession(uint64_t sid) noexcept;
__declspec(dllimport) uint32_t HttpCreateUrlGroup(uint64_t sid, uint64_t* ugid, uint32_t res) noexcept;
__declspec(dllimport) uint32_t HttpCloseUrlGroup(uint64_t ugid) noexcept;
__declspec(dllimport) uint32_t HttpAddUrlToUrlGroup(uint64_t ugid, const wchar_t* url, uint64_t ctx, uint32_t res) noexcept;
__declspec(dllimport) uint32_t HttpRemoveUrlFromUrlGroup(uint64_t ugid, const wchar_t* url, uint32_t fl) noexcept;
__declspec(dllimport) uint32_t HttpCreateRequestQueue(TestHttpVer ver, const wchar_t* nm, void* sa, uint32_t fl, void** ph) noexcept;
__declspec(dllimport) uint32_t HttpCloseRequestQueue(void* h) noexcept;

// Sovereign urlmon.dll (68th Known DLL)
__declspec(dllimport) int32_t  FindMimeFromData(void* bc, const wchar_t* url, const void* buf, uint32_t sz, const wchar_t* prop, uint32_t fl, wchar_t** out, uint32_t res) noexcept;
__declspec(dllimport) int32_t  IsValidURL(void* bc, const wchar_t* url, uint32_t res) noexcept;
__declspec(dllimport) int32_t  CoInternetCombineUrl(const wchar_t* base, const wchar_t* rel, uint32_t fl, wchar_t* res, uint32_t cch, uint32_t* outCch, uint32_t r) noexcept;
__declspec(dllimport) int32_t  UrlMkSetSessionOption(uint32_t opt, void* buf, uint32_t len, uint32_t res) noexcept;
__declspec(dllimport) int32_t  ObtainUserAgentString(uint32_t opt, char* ua, uint32_t* cb) noexcept;

// Sovereign credui.dll (69th Known DLL)
__declspec(dllimport) uint32_t CredUIParseUserNameW(const wchar_t* un, wchar_t* u, uint32_t uc, wchar_t* d, uint32_t dc) noexcept;
__declspec(dllimport) uint32_t CredUIParseUserNameA(const char* un, char* u, uint32_t uc, char* d, uint32_t dc) noexcept;
__declspec(dllimport) int32_t  CredPackAuthenticationBufferW(uint32_t fl, wchar_t* u, wchar_t* p, uint8_t* buf, uint32_t* cb) noexcept;
__declspec(dllimport) int32_t  CredUnPackAuthenticationBufferW(uint32_t fl, void* buf, uint32_t cb, wchar_t* u, uint32_t* uc, wchar_t* d, uint32_t* dc, wchar_t* p, uint32_t* pc) noexcept;
__declspec(dllimport) uint32_t CredUIConfirmCredentialsW(const wchar_t* tgt, int32_t ok) noexcept;

// Sovereign winscard.dll (70th Known DLL — Landmark 70!)
__declspec(dllimport) int32_t  SCardEstablishContext(uint32_t scope, const void* r1, const void* r2, uintptr_t* ctx) noexcept;
__declspec(dllimport) int32_t  SCardReleaseContext(uintptr_t ctx) noexcept;
__declspec(dllimport) int32_t  SCardIsValidContext(uintptr_t ctx) noexcept;
__declspec(dllimport) int32_t  SCardListReadersW(uintptr_t ctx, const wchar_t* grps, wchar_t* rdrs, uint32_t* pcch) noexcept;
__declspec(dllimport) int32_t  SCardGetStatusChangeW(uintptr_t ctx, uint32_t to, TestSCardStateW* st, uint32_t cnt) noexcept;
__declspec(dllimport) int32_t  SCardConnectW(uintptr_t ctx, const wchar_t* rdr, uint32_t sh, uint32_t pp, uintptr_t* card, uint32_t* ap) noexcept;
__declspec(dllimport) int32_t  SCardDisconnect(uintptr_t card, uint32_t disp) noexcept;
__declspec(dllimport) int32_t  SCardTransmit(uintptr_t card, const TestSCardPci* sp, const uint8_t* sb, uint32_t sl, TestSCardPci* rp, uint8_t* rb, uint32_t* rl) noexcept;
__declspec(dllimport) int32_t  SCardFreeMemory(uintptr_t ctx, void* p) noexcept;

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

struct ApWorker89Ctx {
    uint32_t id;
    volatile uint32_t ok;
};

static uint32_t ApM89Worker(void* param) noexcept {
    auto* ctx = static_cast<ApWorker89Ctx*>(param);
    bool good = true;
    TestHttpVer hv{ 2u, 0u };
    for (uint32_t iter = 0u; iter < 3u && good; ++iter) {
        uint64_t sid = 0ULL;
        if (HttpCreateServerSession(hv, &sid, 0u) != 0u || sid == 0ULL || HttpCloseServerSession(sid) != 0u) good = false;

        uintptr_t sc = 0, card = 0; uint32_t ap = 0u;
        if (SCardEstablishContext(0u, nullptr, nullptr, &sc) != 0 || sc == 0 ||
            SCardConnectW(sc, L"MicaNT Sovereign Virtual PIV Reader 0", 2u, 3u, &card, &ap) != 0 || card == 0 ||
            SCardDisconnect(card, 0u) != 0 || SCardReleaseContext(sc) != 0) good = false;
    }
    __atomic_store_n(&ctx->ok, good ? 1u : 0u, __ATOMIC_RELEASE);
    return good ? 0u : 1u;
}

} // namespace

void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(STD_OUT_H);

    // Leak-reclamation child mode: leaks 1 HTTP Session + 1 UrlGroup + 1 Queue (0x9E), 1 SCard Ctx (0xA0), 1 SCard Card (0xA2)!
    const wchar_t* cmdLine = GetCommandLineW();
    if (cmdLine && ContainsWide(cmdLine, L"/m89-leak")) {
        TestHttpVer hv{ 2u, 0u };
        uint64_t sid = 0ULL, ug = 0ULL; void* hQ = nullptr;
        (void)HttpCreateServerSession(hv, &sid, 0u);
        (void)HttpCreateUrlGroup(sid, &ug, 0u);
        (void)HttpCreateRequestQueue(hv, L"LeakQ89", nullptr, 0u, &hQ);
        uintptr_t sc = 0, card = 0; uint32_t ap = 0u;
        (void)SCardEstablishContext(0u, nullptr, nullptr, &sc);
        (void)SCardConnectW(sc, L"MicaNT Sovereign Virtual PIV Reader 0", 2u, 3u, &card, &ap);
        ExitProcess(0x89u);
    }

    AppStr("=== [MILESTONE 89] Landmark 70 Known DLLs (httpapi/urlmon/credui/winscard) + 85 API-Sets + Landmark 344-WDK Suite ===\r\n");
    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign httpapi.dll (67th Known DLL) HTTP.SYS v2.0 Lifecycle
    // ------------------------------------------------------------------------
    {
        TestHttpVer hv{ 2u, 0u };
        uint32_t rIn = HttpInitialize(hv, 1u, nullptr);
        uint64_t sid = 0ULL, ug = 0ULL; void* hQ = nullptr;
        uint32_t rS  = HttpCreateServerSession(hv, &sid, 0u);
        uint32_t rUg = HttpCreateUrlGroup(sid, &ug, 0u);
        uint32_t rA1 = HttpAddUrlToUrlGroup(ug, L"http://localhost:8089/api/", 0ULL, 0u);
        uint32_t rDup = HttpAddUrlToUrlGroup(ug, L"http://localhost:8089/api/", 0ULL, 0u); // 183 ERROR_ALREADY_EXISTS
        uint32_t rQ  = HttpCreateRequestQueue(hv, L"MicaHttpQ89", nullptr, 0u, &hQ);
        uint32_t rRm = HttpRemoveUrlFromUrlGroup(ug, L"http://localhost:8089/api/", 0u);
        uint32_t rCQ = hQ ? HttpCloseRequestQueue(hQ) : 6u;
        uint32_t rCU = ug ? HttpCloseUrlGroup(ug) : 6u;
        uint32_t rCS = sid ? HttpCloseServerSession(sid) : 6u;
        uint32_t rTm = HttpTerminate(1u, nullptr);

        bool ok = (rIn == 0u && rS == 0u && sid != 0ULL && rUg == 0u && ug != 0ULL &&
                   rA1 == 0u && rDup == 183u && rQ == 0u && hQ != nullptr &&
                   rRm == 0u && rCQ == 0u && rCU == 0u && rCS == 0u && rTm == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign httpapi.dll (67th) HTTP.SYS v2.0 Session/UrlGroup/Queue (dup=");
        AppDec(rDup); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign urlmon.dll (68th Known DLL) URL, MIME Sniff & UserAgent
    // ------------------------------------------------------------------------
    {
        int32_t vGood = IsValidURL(nullptr, L"https://micant.local/index.html", 0u);
        int32_t vBad  = IsValidURL(nullptr, L"invalid://bad", 0u);
        wchar_t comb[128]{}; uint32_t combLen = 0u;
        int32_t hrC = CoInternetCombineUrl(L"https://micant.local/v89/docs/home.html", L"api.json", 0u, comb, 128u, &combLen, 0u);

        static constexpr uint8_t kPngMagic[8] = { 0x89u, 'P', 'N', 'G', 0x0Du, 0x0Au, 0x1Au, 0x0Au };
        wchar_t* mPng = nullptr;
        wchar_t* mJson = nullptr;
        int32_t hrM1 = FindMimeFromData(nullptr, nullptr, kPngMagic, sizeof(kPngMagic), nullptr, 0u, &mPng, 0u);
        int32_t hrM2 = FindMimeFromData(nullptr, L"data.json", nullptr, 0u, nullptr, 0u, &mJson, 0u);
        bool mimeOk = (hrM1 == 0 && mPng && ContainsWide(mPng, L"image/png") &&
                       hrM2 == 0 && mJson && ContainsWide(mJson, L"application/json"));
        if (mPng) CoTaskMemFree(mPng);
        if (mJson) CoTaskMemFree(mJson);

        char newUa[] = "MicaNT-Sovereign/89.0";
        int32_t hrSet = UrlMkSetSessionOption(0x10000001u, newUa, 22u, 0u);
        char gotUa[96]{}; uint32_t uaSz = sizeof(gotUa);
        int32_t hrGet = ObtainUserAgentString(0u, gotUa, &uaSz);

        bool ok = (vGood == 0 && vBad == 1 && hrC == 0 && ContainsWide(comb, L"https://micant.local/v89/docs/api.json") &&
                   mimeOk && hrSet == 0 && hrGet == 0 && ContainsAscii(gotUa, uaSz, "MicaNT-Sovereign/89.0"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign urlmon.dll (68th) URL/MIME/UserAgent (combLen=");
        AppDec(combLen); AppStr(" uaLen="); AppDec(uaSz); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign credui.dll (69th Known DLL) Parse & Pack/UnPack AuthBuf
    // ------------------------------------------------------------------------
    {
        wchar_t uW[64]{}, dW[64]{};
        uint32_t rW = CredUIParseUserNameW(L"daniel@micant.local", uW, 64u, dW, 64u);
        char uA[64]{}, dA[64]{};
        uint32_t rA = CredUIParseUserNameA("CORP\\admin", uA, 64u, dA, 64u);

        wchar_t inU[] = L"MICANT\\daniel";
        wchar_t inP[] = L"M89Secret!";
        uint32_t probeSz = 0u;
        int32_t pProbe = CredPackAuthenticationBufferW(0u, inU, inP, nullptr, &probeSz);
        uint8_t packBuf[256]{}; uint32_t packSz = sizeof(packBuf);
        int32_t pOk = CredPackAuthenticationBufferW(0u, inU, inP, packBuf, &packSz);

        wchar_t u2[64]{}, d2[64]{}, p2[64]{};
        uint32_t u2c = 64u, d2c = 64u, p2c = 64u;
        int32_t uOk = CredUnPackAuthenticationBufferW(0u, packBuf, packSz, u2, &u2c, d2, &d2c, p2, &p2c);
        uint32_t cOk = CredUIConfirmCredentialsW(L"micant.local", 1);

        bool ok = (rW == 0u && ContainsWide(uW, L"daniel") && ContainsWide(dW, L"micant.local") &&
                   rA == 0u && ContainsAscii(uA, 16u, "admin") && ContainsAscii(dA, 16u, "CORP") &&
                   pProbe == 0 && probeSz > 24u && pOk == 1 && packSz == probeSz && uOk == 1 &&
                   ContainsWide(u2, L"daniel") && ContainsWide(d2, L"MICANT") && ContainsWide(p2, L"M89Secret!") &&
                   cOk == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign credui.dll (69th) Parse & Pack/UnPack (packSz=");
        AppDec(packSz); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign winscard.dll (70th — Landmark 70!) PC/SC & ISO 7816-4 APDU
    // ------------------------------------------------------------------------
    {
        uintptr_t hCtx = 0;
        int32_t rEst = SCardEstablishContext(0u, nullptr, nullptr, &hCtx);
        int32_t rVal = hCtx ? SCardIsValidContext(hCtx) : -1;

        wchar_t* autoRdrs = nullptr;
        uint32_t autoLen = 0xFFFFFFFFu; // SCARD_AUTOALLOCATE
        int32_t rList = hCtx ? SCardListReadersW(hCtx, nullptr, reinterpret_cast<wchar_t*>(&autoRdrs), &autoLen) : -1;

        TestSCardStateW rs{};
        rs.reader = autoRdrs;
        int32_t rStat = (hCtx && autoRdrs) ? SCardGetStatusChangeW(hCtx, 0u, &rs, 1u) : -1;

        uintptr_t hCard = 0; uint32_t activeProto = 0u;
        int32_t rConn = (hCtx && autoRdrs) ? SCardConnectW(hCtx, autoRdrs, 2u, 3u, &hCard, &activeProto) : -1;

        static constexpr uint8_t kSelApdu[5] = { 0x00u, 0xA4u, 0x04u, 0x00u, 0x00u };
        uint8_t resp[32]{}; uint32_t respLen = sizeof(resp);
        TestSCardPci sendPci{ activeProto, 8u };
        int32_t rTx = hCard ? SCardTransmit(hCard, &sendPci, kSelApdu, sizeof(kSelApdu), nullptr, resp, &respLen) : -1;

        int32_t rDis = hCard ? SCardDisconnect(hCard, 0u) : -1;
        if (autoRdrs) (void)SCardFreeMemory(hCtx, autoRdrs);
        int32_t rRel = hCtx ? SCardReleaseContext(hCtx) : -1;
        int32_t rValAfter = hCtx ? SCardIsValidContext(hCtx) : 0;

        bool ok = (rEst == 0 && hCtx != 0 && rVal == 0 && rList == 0 && autoRdrs != nullptr &&
                   rStat == 0 && rs.cbAtr == 13u && rs.atr[0] == 0x3Bu &&
                   rConn == 0 && hCard != 0 && activeProto == 2u &&
                   rTx == 0 && respLen == 9u && resp[0] == 0x61u && resp[7] == 0x90u && resp[8] == 0x00u &&
                   rDis == 0 && rRel == 0 && rValAfter != 0);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign winscard.dll (70th!) PC/SC & ISO7816 APDU (atr=");
        AppDec(rs.cbAtr); AppStr("B sw=0x"); AppHex32((static_cast<uint32_t>(resp[7]) << 8) | resp[8]); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 5: Unmodified Retail C++23 4-DLL Utility (ZERO MicaNT Headers!)
    // ------------------------------------------------------------------------
    {
        wchar_t cmd[] = L"unmod_m89_cxx23.exe";
        uint32_t exitCode = 0u, capLen = 0u;
        char capBuf[512]{};
        bool ran = RunChildCapture(L"C:\\Windows\\System32\\unmod_m89_cxx23.exe", cmd, &exitCode, capBuf, sizeof(capBuf), &capLen);
        bool ok = (ran && exitCode == 0x89u && ContainsAscii(capBuf, capLen, "[unmod_m89_cxx23] OK:"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Unmodified Retail C++23 4-DLL Utility (Exit=0x");
        AppHex32(exitCode); AppStr(" out="); AppDec(capLen); AppStr("B)\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 6: 4-Core Physical AP Concurrency + Triple 0x9E/0xA0/0xA2 Reclaim
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM89Telemetry tBefore{};
        (void)QueryM89TelemetryMica(&tBefore);

        ApWorker89Ctx wctx[3]{ { 1u, 0u }, { 2u, 0u }, { 3u, 0u } };
        void* hTh[3]{};
        for (int i = 0; i < 3; ++i) {
            hTh[i] = CreateThread(nullptr, 0u, &ApM89Worker, &wctx[i], 0u, nullptr);
        }
        bool workersOk = true;
        for (int i = 0; i < 3; ++i) {
            if (!hTh[i]) { workersOk = false; continue; }
            (void)WaitForSingleObject(hTh[i], WAIT_INF);
            (void)CloseHandle(hTh[i]);
            if (__atomic_load_n(&wctx[i].ok, __ATOMIC_ACQUIRE) != 1u) workersOk = false;
        }

        wchar_t leakCmd[] = L"win32_m89_test.exe /m89-leak";
        uint32_t leakExit = 0u, leakOutLen = 0u;
        char leakOut[128]{};
        bool leakRan = RunChildCapture(L"C:\\Windows\\System32\\win32_m89_test.exe", leakCmd, &leakExit, leakOut, sizeof(leakOut), &leakOutLen);

        micant::abi::MicaM89Telemetry tAfter{};
        (void)QueryM89TelemetryMica(&tAfter);

        bool ok = (workersOk && leakRan && leakExit == 0x89u &&
                   tAfter.apOpsTotal > tBefore.apOpsTotal &&
                   tAfter.httpHandlesReclaimed >= tBefore.httpHandlesReclaimed + 3u &&
                   tAfter.scardCtxsReclaimed >= tBefore.scardCtxsReclaimed + 1u &&
                   tAfter.scardCardsReclaimed >= tBefore.scardCardsReclaimed + 1u &&
                   tAfter.httpSessionsActive == 0u && tAfter.httpUrlGroupsActive == 0u &&
                   tAfter.httpReqQueuesActive == 0u && tAfter.scardCtxsActive == 0u &&
                   tAfter.scardCardsActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: 4-Core AP Concurrency & Triple 0x9E/0xA0/0xA2 Reclaim (apOps=");
        AppDec(tAfter.apOpsTotal); AppStr(" recHttp="); AppDec(tAfter.httpHandlesReclaimed);
        AppStr(" recCtx="); AppDec(tAfter.scardCtxsReclaimed);
        AppStr(" recCard="); AppDec(tAfter.scardCardsReclaimed); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 344-Export Unique WDK Audit (micadiag.sys 340 IAT!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM89WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char devName[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; i < sizeof(devName); ++i) req.deviceName[i] = devName[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M89_WDK_AUDIT;
        req.outputLength  = sizeof(rep);
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        int32_t ioOk = DeviceIoControlMica(&req);

        bool ok = (ioOk == 1 && rep.magic == micant::abi::MICA_M89_MAGIC &&
                   rep.wdkExportCount == 344u &&
                   rep.byteSwap16_64Ok == 1u && rep.time1980EpochOk == 1u &&
                   rep.time1980RoundtripOk == 1u && rep.bitSetTestClearOk == 1u &&
                   rep.forwardRunClearOk == 1u &&
                   rep.run1Start == 5u && rep.run1Len == 5u &&
                   rep.run2Start == 16u && rep.run2Len == 9u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 344-WDK ByteSwap/1980Time/BitOps Audit (r1=");
        AppDec(rep.run1Start); AppStr("+"); AppDec(rep.run1Len);
        AppStr(" r2="); AppDec(rep.run2Start); AppStr("+"); AppDec(rep.run2Len); AppStr(")\r\n");
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M89 Ring-0 Telemetry (Landmark 70 DLLs, 85 API-Sets, 344 WDK)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaM89Telemetry tel{};
        int32_t qOk = QueryM89TelemetryMica(&tel);
        bool ok = (qOk == 1 && tel.magic == micant::abi::MICA_M89_MAGIC &&
                   tel.knownDllCount == 70u && tel.apiSetCount >= 85u && tel.wdkExportCount == 344u &&
                   tel.httpSessionsActive == 0u && tel.httpUrlGroupsActive == 0u &&
                   tel.httpReqQueuesActive == 0u && tel.scardCtxsActive == 0u && tel.scardCardsActive == 0u &&
                   tel.httpUrlsRegistered >= 2u && tel.urlmonMimeSniffs >= 3u &&
                   tel.creduiOpsTotal >= 6u && tel.scardApdusTransmitted >= 2u &&
                   tel.wdkSwapTimeBitCalls >= 60u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M89 Telemetry (DLLs=");
        AppDec(tel.knownDllCount); AppStr(" ApiSets="); AppDec(tel.apiSetCount);
        AppStr(" WDK="); AppDec(tel.wdkExportCount);
        AppStr(" apdus="); AppDec(tel.scardApdusTransmitted);
        AppStr(" mime="); AppDec(tel.urlmonMimeSniffs);
        AppStr(" wdkCalls="); AppDec(tel.wdkSwapTimeBitCalls); AppStr(")\r\n");
    }

    AppStr("=== [MILESTONE 89] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}

} // extern "C"
