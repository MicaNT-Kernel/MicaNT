// ============================================================================
// MicaNT: Live Bare-Metal Milestone 99 Verification Suite (tools/win32_m99_test.cpp)
//
// Proves 110 Sovereign Known System32 DLLs:
//   - 107th: gdiplus.dll  (GDI+ Flat API)
//   - 108th: cryptui.dll  (CryptUI Certificate Wizard/View)
//   - 109th: t2embed.dll  (TrueType Font Embedding)
//   - 110th: faultrep.dll (Windows Error Reporting / FaultRep)
// + 125 API-Set v6 Contracts + LANDMARK 424-Export Unique WDK (ANSI Pfx*)
// + Unmodified Retail C++23 4-DLL Utility + 4-Core AP Concurrency &
//   Automatic 3-Tag 0xDC/0xDE/0xE0 Handle Reclamation on Process Exit!
// Zero direct syscalls.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/gdip_cui_t2e_frep99.hpp"

struct TestStartupInfoW {
    uint32_t cb; void* r1; void* r2; void* r3;
    uint32_t dwX, dwY, dwXSize, dwYSize;
    uint32_t dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2; void* lpReserved2;
    void* hStdInput; void* hStdOutput; void* hStdError;
};
struct TestProcInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };
struct TestSecAttr  { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };

struct TestGdipIn  { uint32_t ver; uint32_t pad; void* cb; int32_t noBg; int32_t noExt; };
struct TestGdipOut { void* hook; void* unhook; };
struct TestCuiImp  { uint32_t cb; uint32_t choice; const void* subj; uint32_t flg; uint32_t pad; const void* pw; };

extern "C" {

// kernel32.dll
__declspec(dllimport) void*          GetStdHandle(uint32_t) noexcept;
__declspec(dllimport) int32_t        WriteFile(void*, const void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t        ReadFile(void*, void*, uint32_t, uint32_t*, void*) noexcept;
__declspec(dllimport) int32_t        CloseHandle(void*) noexcept;
__declspec(dllimport) void           ExitProcess(uint32_t) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t        CreatePipe(void**, void**, TestSecAttr*, uint32_t) noexcept;
__declspec(dllimport) int32_t        CreateProcessW(const wchar_t*, wchar_t*, void*, void*, int32_t, uint32_t, void*, const wchar_t*, TestStartupInfoW*, TestProcInfo*) noexcept;
__declspec(dllimport) uint32_t       WaitForSingleObject(void*, uint32_t) noexcept;
__declspec(dllimport) int32_t        GetExitCodeProcess(void*, uint32_t*) noexcept;
__declspec(dllimport) void*          CreateThread(void*, size_t, uint32_t (*)(void*), void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t        DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq*) noexcept;
__declspec(dllimport) int32_t        QueryM99TelemetryMica(micant::abi::MicaM99Telemetry*) noexcept;

// ntdll.dll (0 direct syscalls; Test 6 0xE0 FREP handle leak-reclaim verification)
__declspec(dllimport) uint64_t       NtGdipCuiT2eFrepOpMica(micant::abi::MicaGdipCuiT2eFrepOpReq*, uint32_t) noexcept;

// gdiplus.dll (107th)
__declspec(dllimport) int32_t GdiplusStartup(uint64_t*, const TestGdipIn*, TestGdipOut*) noexcept;
__declspec(dllimport) void    GdiplusShutdown(uint64_t) noexcept;
__declspec(dllimport) int32_t GdipCreateBitmapFromScan0(int32_t, int32_t, int32_t, int32_t, uint8_t*, void**) noexcept;
__declspec(dllimport) int32_t GdipDisposeImage(void*) noexcept;
__declspec(dllimport) int32_t GdipGetImageWidth(void*, uint32_t*) noexcept;
__declspec(dllimport) int32_t GdipGetImageHeight(void*, uint32_t*) noexcept;
__declspec(dllimport) int32_t GdipBitmapSetPixel(void*, int32_t, int32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t GdipBitmapGetPixel(void*, int32_t, int32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t GdipCreateSolidFill(uint32_t, void**) noexcept;
__declspec(dllimport) int32_t GdipGetSolidFillColor(void*, uint32_t*) noexcept;
__declspec(dllimport) int32_t GdipDeleteBrush(void*) noexcept;

// cryptui.dll (108th)
__declspec(dllimport) int32_t CryptUIWizImport(uint32_t, void*, const uint16_t*, const TestCuiImp*, void*) noexcept;
__declspec(dllimport) int32_t CryptUIDlgViewContext(uint32_t, const void*, void*, const uint16_t*, uint32_t, void*) noexcept;

// t2embed.dll (109th)
__declspec(dllimport) int32_t TTLoadEmbeddedFont(void**, uint32_t, uint32_t*, uint32_t, uint32_t*, uint32_t(*)(void*,void*,uint32_t), void*, uint16_t*, char*, void*) noexcept;
__declspec(dllimport) int32_t TTDeleteEmbeddedFont(void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t TTIsEmbeddingEnabledForFacename(const char*, int32_t*) noexcept;

// faultrep.dll (110th)
__declspec(dllimport) uint32_t ReportFault(void*, uint32_t) noexcept;
__declspec(dllimport) int32_t  AddERExcludedApplicationW(const uint16_t*) noexcept;
__declspec(dllimport) int32_t  AddERExcludedApplicationA(const char*) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_linePos = 0u;

void FlushLine() noexcept {
    if (g_linePos > 0u && g_hOut) {
        uint32_t wr = 0u;
        WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_linePos), &wr, nullptr);
    }
    g_linePos = 0u;
}
void OutStr(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        char c = *s++;
        if (g_linePos >= sizeof(g_lineBuf) - 1u) FlushLine();
        g_lineBuf[g_linePos++] = c;
        if (c == '\n') FlushLine();
    }
}
void OutU32(uint32_t v) noexcept {
    char buf[16]{}; int p = 0;
    if (v == 0u) buf[p++] = '0';
    else { char r[16]{}; int ri = 0; while (v) { r[ri++] = static_cast<char>('0' + v % 10u); v /= 10u; } while (ri) buf[p++] = r[--ri]; }
    buf[p] = '\0'; OutStr(buf);
}
void OutHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11]{ '0','x' };
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0'; OutStr(buf);
}
bool containsStr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0; while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}
bool wContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0; while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

struct ApWorkerArg { uint32_t tid; uint32_t ok; };

uint32_t ApWorkerProc(void* param) {
    auto* arg = static_cast<ApWorkerArg*>(param);
    bool ok = true;
    for (uint32_t iter = 0; iter < 4u && ok; ++iter) {
        uint64_t tok = 0ULL;
        TestGdipIn si{ 1u, 0u, nullptr, 0, 0 };
        if (GdiplusStartup(&tok, &si, nullptr) != 0 || tok == 0ULL) { ok = false; break; }
        GdiplusShutdown(tok);

        uint32_t d = 1u;
        if (CryptUIDlgViewContext(1u, &d, nullptr, nullptr, 0u, nullptr) != 1) ok = false;

        void* hf = nullptr; uint32_t priv = 0u, st = 0u; char fam[] = "ApFont";
        if (TTLoadEmbeddedFont(&hf, 0u, &priv, 0u, &st, nullptr, nullptr, nullptr, fam, nullptr) != 0 || !hf) ok = false;
        if (hf && TTDeleteEmbeddedFont(hf, 0u, &st) != 0) ok = false;

        if (AddERExcludedApplicationA("ap_worker.exe") != 1) ok = false;
    }
    if (arg) arg->ok = ok ? 1u : 0u;
    return ok ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(static_cast<uint32_t>(-11));

    const wchar_t* cmd = GetCommandLineW();
    if (cmd && wContains(cmd, L"/m99-leak")) {
        // Intentionally leak 1 handle of each M99 Ring-0 tag (0xDC GDI+, 0xDE T2Embed, 0xE0 FaultRep)
        uint64_t tok = 0ULL; TestGdipIn si{ 1u, 0u, nullptr, 0, 0 };
        (void)GdiplusStartup(&tok, &si, nullptr);

        void* hf = nullptr; uint32_t priv = 0u, st = 0u; char fam[] = "LeakFont";
        (void)TTLoadEmbeddedFont(&hf, 0u, &priv, 0u, &st, nullptr, nullptr, nullptr, fam, nullptr);

        micant::abi::MicaGdipCuiT2eFrepOpReq freq{};
        freq.op = micant::abi::MICA_M99_OP_FREP_OPEN;
        (void)NtGdipCuiT2eFrepOpMica(&freq, sizeof(freq));

        ExitProcess(0x99u);
    }

    OutStr("=== [MILESTONE 99] 110 Known DLLs (gdiplus/cryptui/t2embed/faultrep) + 125 API-Sets + LANDMARK 424-WDK ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign gdiplus.dll (107th)
    {
        uint64_t tok = 0ULL; TestGdipIn si{ 1u, 0u, nullptr, 0, 0 };
        void* bmp = nullptr; void* br = nullptr;
        uint32_t w = 0u, h = 0u, px = 0u, bc = 0u;
        bool ok = (GdiplusStartup(&tok, &si, nullptr) == 0 && tok != 0ULL &&
                   GdipCreateBitmapFromScan0(16, 16, 64, 0x26200A, nullptr, &bmp) == 0 && bmp &&
                   GdipGetImageWidth(bmp, &w) == 0 && w == 16u &&
                   GdipGetImageHeight(bmp, &h) == 0 && h == 16u &&
                   GdipBitmapSetPixel(bmp, 7, 9, 0xFF991100u) == 0 &&
                   GdipBitmapGetPixel(bmp, 7, 9, &px) == 0 && px == 0xFF991100u &&
                   GdipCreateSolidFill(0xFF00AAFFu, &br) == 0 && br &&
                   GdipGetSolidFillColor(br, &bc) == 0 && bc == 0xFF00AAFFu &&
                   GdipDeleteBrush(br) == 0 && GdipDisposeImage(bmp) == 0);
        if (tok) GdiplusShutdown(tok);
        if (ok) { ++passed; OutStr("  [PASS] Test 1: Sovereign gdiplus.dll (107th) GDI+ Bitmap 16x16 + SolidFill\n"); }
        else    { OutStr("  [FAIL] Test 1: gdiplus.dll\n"); }
    }

    // Test 2: Sovereign cryptui.dll (108th)
    {
        const uint16_t certPath[] = { 'm','i','c','a','.','c','e','r',0 };
        TestCuiImp imp{ sizeof(TestCuiImp), 1u, certPath, 0u, 0u, nullptr };
        uint32_t ctx = 99u;
        bool ok = (CryptUIWizImport(1u, nullptr, nullptr, &imp, nullptr) == 1 &&
                   CryptUIDlgViewContext(1u, &ctx, nullptr, nullptr, 0u, nullptr) == 1);
        if (ok) { ++passed; OutStr("  [PASS] Test 2: Sovereign cryptui.dll (108th) 32B CryptUIWizImport + ViewContext\n"); }
        else    { OutStr("  [FAIL] Test 2: cryptui.dll\n"); }
    }

    // Test 3: Sovereign t2embed.dll (109th)
    {
        int32_t en = 0; void* hf = nullptr; uint32_t priv = 0u, st = 0u; char fam[] = "MicaUI";
        bool ok = (TTIsEmbeddingEnabledForFacename("MicaUI", &en) == 0 && en == 1 &&
                   TTLoadEmbeddedFont(&hf, 0u, &priv, 0u, &st, nullptr, nullptr, nullptr, fam, nullptr) == 0 &&
                   hf != nullptr && priv == 3u &&
                   TTDeleteEmbeddedFont(hf, 0u, &st) == 0);
        if (ok) { ++passed; OutStr("  [PASS] Test 3: Sovereign t2embed.dll (109th) TrueType Font Embed (priv=3)\n"); }
        else    { OutStr("  [FAIL] Test 3: t2embed.dll\n"); }
    }

    // Test 4: Sovereign faultrep.dll (110th)
    {
        const uint16_t appW[] = { 'm','i','c','a','9','9','.','e','x','e',0 };
        uint32_t dummyEp[4]{};
        bool ok = (AddERExcludedApplicationW(appW) == 1 &&
                   AddERExcludedApplicationA("mica99_a.exe") == 1 &&
                   ReportFault(dummyEp, 0u) == 7u);
        if (ok) { ++passed; OutStr("  [PASS] Test 4: Sovereign faultrep.dll (110th) WER FaultRep (frrvOkHeadless=7)\n"); }
        else    { OutStr("  [FAIL] Test 4: faultrep.dll\n"); }
    }

    // Test 5: Unmodified retail C++23 4-DLL utility
    {
        TestSecAttr sa{ sizeof(sa), nullptr, 1 };
        void* hRd = nullptr; void* hWr = nullptr;
        bool ok = (CreatePipe(&hRd, &hWr, &sa, 4096u) != 0);
        uint32_t ec = 0u; char outBuf[256]{}; uint32_t gotBytes = 0u;
        if (ok) {
            TestStartupInfoW si{}; si.cb = sizeof(si);
            si.dwFlags = 0x100u; si.hStdOutput = hWr; si.hStdError = hWr;
            TestProcInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_m99_cxx23.exe";
            if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi) != 0) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 10000u);
                GetExitCodeProcess(pi.hProcess, &ec);
                CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
                uint32_t rd = 0u;
                if (ReadFile(hRd, outBuf, sizeof(outBuf) - 1u, &rd, nullptr) != 0) gotBytes = rd;
                outBuf[gotBytes] = '\0';
            } else ok = false;
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }
        ok = ok && (ec == 0x99u) && containsStr(outBuf, "UNMOD_M99_OK gdip=8x8 priv=3 fr=7");
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m99_cxx23.exe Exit=");
            OutHex32(ec); OutStr(" out="); OutU32(gotBytes); OutStr("B\n");
        } else { OutStr("  [FAIL] Test 5: unmod_m99_cxx23.exe ec="); OutHex32(ec); OutStr("\n"); }
    }

    // Test 6: 4-Core AP Concurrency + Child 3-Tag 0xDC/0xDE/0xE0 Auto-Reclaim
    {
        micant::abi::MicaM99Telemetry before{};
        QueryM99TelemetryMica(&before);
        ApWorkerArg args[4]{}; void* ths[4]{}; bool created = true;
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
        TestStartupInfoW si{}; si.cb = sizeof(si); TestProcInfo pi{};
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_m99_test.exe /m99-leak";
        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 10000u);
            uint32_t ec = 0u; GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            leakOk = (ec == 0x99u);
        }
        micant::abi::MicaM99Telemetry after{};
        QueryM99TelemetryMica(&after);
        bool ok = apOk && leakOk &&
                  after.gdipTokensActive == 0u && after.t2eFontsActive == 0u && after.frepHandlesActive == 0u &&
                  after.reclaimedGdip >= before.reclaimedGdip + 1u &&
                  after.reclaimedT2e >= before.reclaimedT2e + 1u &&
                  after.reclaimedFrep >= before.reclaimedFrep + 1u &&
                  after.apOpsTotal > before.apOpsTotal;
        if (ok) { ++passed; OutStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xDC/0xDE/0xE0 Auto-Reclaim\n"); }
        else    { OutStr("  [FAIL] Test 6: AP/Reclaim\n"); }
    }

    // Test 7: LANDMARK 424-WDK ANSI Pfx* & String Helpers Audit via micadiag.sys
    {
        micant::abi::MicaM99WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M99_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        bool ok = (okIoctl == 1 && rep.magic == micant::abi::MICA_M99_MAGIC &&
                   rep.wdkExportCount == 424u &&
                   rep.pfxInsertFindOk == 1u && rep.pfxEnumRemoveOk == 1u &&
                   rep.appendStringOk == 1u && rep.duplicateUnicodeOk == 1u &&
                   rep.entriesEnumerated == 3u && rep.dupLengthBytes == 20u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: LANDMARK 424-WDK ANSI Pfx* Audit (enum=");
            OutU32(rep.entriesEnumerated); OutStr(" dup="); OutU32(rep.dupLengthBytes);
            OutStr("B calls="); OutU32(rep.wdkCallsTotal); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: LANDMARK 424-WDK\n"); }
    }

    // Test 8: Zero-Leak M99 Telemetry
    {
        micant::abi::MicaM99Telemetry tel{};
        bool ok = (QueryM99TelemetryMica(&tel) != 0 &&
                   tel.magic == micant::abi::MICA_M99_MAGIC &&
                   tel.knownDllCount == 110u && tel.apiSetCount >= 125u && tel.wdkExportCount == 424u &&
                   tel.gdipTokensActive == 0u && tel.t2eFontsActive == 0u && tel.frepHandlesActive == 0u &&
                   tel.gdipOpsTotal >= 20u && tel.cuiOpsTotal >= 15u &&
                   tel.t2eOpsTotal >= 20u && tel.frepOpsTotal >= 15u &&
                   tel.reclaimedGdip >= 1u && tel.reclaimedT2e >= 1u && tel.reclaimedFrep >= 1u &&
                   tel.apOpsTotal >= 40u && tel.wdkPfxCalls >= 14u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M99 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" gdip="); OutU32(tel.gdipOpsTotal); OutStr(" cui="); OutU32(tel.cuiOpsTotal);
            OutStr(" t2e="); OutU32(tel.t2eOpsTotal); OutStr(" frep="); OutU32(tel.frepOpsTotal);
            OutStr(" wdk="); OutU32(tel.wdkPfxCalls); OutStr(" ap="); OutU32(tel.apOpsTotal);
            OutStr(" rec="); OutU32(tel.reclaimedGdip); OutStr("/"); OutU32(tel.reclaimedT2e);
            OutStr("/"); OutU32(tel.reclaimedFrep); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 8: M99 Telemetry\n"); }
    }

    OutStr("=== [MILESTONE 99] RESULT: "); OutU32(passed); OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
