// ============================================================================
// MicaNT: Milestone 96 Verification Suite — 98 Sovereign Known System32 DLLs
// (usp10.dll 95th, msvfw32.dll 96th, ntdsapi.dll 97th, lz32.dll 98th),
// 113 API-Set v6 Contracts, Unmodified Retail C++23 4-DLL Utility, 4-Core AP
// Concurrency & Triple 0xCA/0xCC/0xCE Reclaim, and LANDMARK 400-EXPORT WDK
// (Ethernet MAC + Extended IPv4/IPv6 ExW, 396 micadiag.sys IAT)!
// (tools/win32_m96_test.cpp)
//
// ZERO direct syscalls; 100% dynamic PE32+ IAT through System32 DLLs.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/usp_vfw_ntds_lz96.hpp"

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

struct TestScriptItem { int32_t iCharPos; uint32_t aBits; };
struct TestGOffset    { int32_t du; int32_t dv; };
struct TestAbc        { int32_t a; uint32_t b; int32_t c; };
struct TestIcInfo {
    uint32_t dwSize; uint32_t fccType; uint32_t fccHandler; uint32_t dwFlags;
    uint32_t dwVersion; uint32_t dwVersionICM;
    wchar_t  szName[16]; wchar_t szDesc[128]; wchar_t szDriver[128];
};
struct TestDsNameItemW { uint32_t status; uint32_t pad; wchar_t* pDomain; wchar_t* pName; };
struct TestDsNameResW  { uint32_t cItems; uint32_t pad; TestDsNameItemW* rItems; };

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
__declspec(dllimport) int32_t  QueryM96TelemetryMica(micant::abi::MicaM96Telemetry* outTel) noexcept;

// Sovereign usp10.dll (95th)
__declspec(dllimport) int32_t  ScriptItemize(const wchar_t*, int32_t, int32_t, const void*, const void*, TestScriptItem*, int32_t*) noexcept;
__declspec(dllimport) int32_t  ScriptShape(void*, void**, const wchar_t*, int32_t, int32_t, uint32_t*, uint16_t*, uint16_t*, uint16_t*, int32_t*) noexcept;
__declspec(dllimport) int32_t  ScriptPlace(void*, void**, const uint16_t*, int32_t, const uint16_t*, uint32_t*, int32_t*, TestGOffset*, TestAbc*) noexcept;
__declspec(dllimport) int32_t  ScriptFreeCache(void**) noexcept;

// Sovereign msvfw32.dll (96th)
__declspec(dllimport) uint32_t VideoForWindowsVersion() noexcept;
__declspec(dllimport) void*    DrawDibOpen() noexcept;
__declspec(dllimport) int32_t  DrawDibClose(void*) noexcept;
__declspec(dllimport) int32_t  DrawDibBegin(void*, void*, int32_t, int32_t, void*, int32_t, int32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  DrawDibEnd(void*) noexcept;
__declspec(dllimport) int32_t  ICInfo(uint32_t, uint32_t, TestIcInfo*) noexcept;
__declspec(dllimport) void*    ICOpen(uint32_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t  ICClose(void*) noexcept;

// Sovereign ntdsapi.dll (97th)
__declspec(dllimport) uint32_t DsBindW(const wchar_t*, const wchar_t*, void**) noexcept;
__declspec(dllimport) uint32_t DsUnBindW(void**) noexcept;
__declspec(dllimport) uint32_t DsCrackNamesW(void*, uint32_t, uint32_t, uint32_t, uint32_t, const wchar_t* const*, TestDsNameResW**) noexcept;
__declspec(dllimport) void     DsFreeNameResultW(TestDsNameResW*) noexcept;
__declspec(dllimport) uint32_t DsMakeSpnW(const wchar_t*, const wchar_t*, const wchar_t*, uint16_t, const wchar_t*, uint32_t*, wchar_t*) noexcept;

// Sovereign lz32.dll (98th)
__declspec(dllimport) int32_t  LZOpenFileW(wchar_t*, void*, uint16_t) noexcept;
__declspec(dllimport) void     LZClose(int32_t) noexcept;
__declspec(dllimport) int32_t  LZRead(int32_t, char*, int32_t) noexcept;
__declspec(dllimport) int32_t  LZSeek(int32_t, int32_t, int32_t) noexcept;
__declspec(dllimport) int32_t  GetExpandedNameW(wchar_t*, wchar_t*) noexcept;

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

struct ApWorkerArg {
    uint32_t tid;
    volatile uint32_t ok;
};

static uint32_t ApWorkerProc(void* p) noexcept {
    auto* a = static_cast<ApWorkerArg*>(p);
    bool allOk = true;
    for (uint32_t iter = 0u; iter < 2u; ++iter) {
        // USP10 shape on AP core
        TestScriptItem its[4]{}; int32_t ni = 0, ng = 0;
        uint16_t gl[8]{}, lc[8]{}, va[8]{};
        void* sc = nullptr;
        if (ScriptItemize(L"AP96", 4, 4, nullptr, nullptr, its, &ni) != 0 ||
            ScriptShape(nullptr, &sc, L"AP96", 4, 8, &its[0].aBits, gl, lc, va, &ng) != 0 || ng != 4) allOk = false;
        ScriptFreeCache(&sc);

        // MSVFW32 open + close on AP core
        void* hdd = DrawDibOpen();
        if (!hdd || !DrawDibClose(hdd)) allOk = false;

        // NTDSAPI bind + crack + unbind on AP core
        void* hDs = nullptr;
        if (DsBindW(L"dc", L"micant.local", &hDs) == 0u && hDs) {
            const wchar_t* nm[1] = { L"MICANT\\Worker" };
            TestDsNameResW* res = nullptr;
            if (DsCrackNamesW(hDs, 0u, 2u, 1u, 1u, nm, &res) != 0u || !res || res->cItems != 1u) allOk = false;
            if (res) DsFreeNameResultW(res);
            DsUnBindW(&hDs);
        } else allOk = false;

        // LZ32 open + read + close on AP core
        wchar_t fn[] = L"C:\\ap96.dl_";
        uint8_t ofs[136]{};
        int32_t hf = LZOpenFileW(fn, ofs, 0u);
        if (hf > 0) {
            char buf[16]{};
            if (LZRead(hf, buf, 6) != 6 || buf[0] != 'M') allOk = false;
            LZClose(hf);
        } else allOk = false;
    }
    a->ok = allOk ? 1u : 0u;
    return 0u;
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(static_cast<uint32_t>(-11));
    const wchar_t* cmd = GetCommandLineW();

    // Child leak-reclamation probe: intentionally leak 0xCA (VFW) + 0xCC (NTDS) + 0xCE (LZ32)!
    if (cmd && WContains(cmd, L"/m96-leak")) {
        (void)DrawDibOpen();
        void* hDs = nullptr; (void)DsBindW(L"dc", L"micant.local", &hDs);
        wchar_t fn[] = L"C:\\leak96.dl_";
        (void)LZOpenFileW(fn, nullptr, 0u);
        ExitProcess(0x96u);
    }

    OutStr("=== [MILESTONE 96] 98 Known DLLs (usp10/msvfw32/ntdsapi/lz32) + 113 API-Sets + LANDMARK 400-WDK Suite ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign usp10.dll (95th) Uniscribe Itemize/Shape/Place
    {
        TestScriptItem its[8]{}; int32_t ni = 0, ng = 0;
        uint16_t gl[16]{}, lc[16]{}, va[16]{};
        int32_t adv[16]{}; TestGOffset go[16]{}; TestAbc abc{};
        void* sc = nullptr;
        bool ok = (ScriptItemize(L"MicaNT96", 8, 8, nullptr, nullptr, its, &ni) == 0 && ni == 1 &&
                   ScriptShape(nullptr, &sc, L"MicaNT96", 8, 16, &its[0].aBits, gl, lc, va, &ng) == 0 &&
                   ScriptPlace(nullptr, &sc, gl, ng, va, &its[0].aBits, adv, go, &abc) == 0 &&
                   ng == 8 && gl[0] == L'M' && abc.b == 64u);
        (void)ScriptFreeCache(&sc);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 1: Sovereign usp10.dll (95th) Uniscribe glyphs=");
            OutU32(static_cast<uint32_t>(ng)); OutStr(" width="); OutU32(abc.b); OutStr("px\n");
        } else { OutStr("  [FAIL] Test 1: usp10.dll\n"); }
    }

    // Test 2: Sovereign msvfw32.dll (96th) Video for Windows DrawDib + ICM
    {
        uint32_t ver = VideoForWindowsVersion();
        void* hdd = DrawDibOpen();
        void* hic = ICOpen(0x63646976u, 0x4143494Du, 2u);
        TestIcInfo ici{};
        bool ok = (ver >= 0x00010A00u && hdd && hic &&
                   DrawDibBegin(hdd, nullptr, 640, 480, nullptr, 640, 480, 0u) &&
                   DrawDibEnd(hdd) && ICInfo(0x63646976u, 0x4143494Du, &ici) &&
                   ici.dwSize == 568u && WContains(ici.szName, L"MicaVFW"));
        if (hdd && !DrawDibClose(hdd)) ok = false;
        if (hic && ICClose(hic) != 0) ok = false;
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 2: Sovereign msvfw32.dll (96th) DrawDib+ICM ver=");
            OutHex32(ver); OutStr(" ICINFO=568B\n");
        } else { OutStr("  [FAIL] Test 2: msvfw32.dll\n"); }
    }

    // Test 3: Sovereign ntdsapi.dll (97th) Active Directory DsBind + DsCrackNames + DsMakeSpn
    {
        bool ok = false;
        void* hDs = nullptr;
        if (DsBindW(L"dc1.micant.local", L"micant.local", &hDs) == 0u && hDs) {
            const wchar_t* nms[1] = { L"MICANT\\Admin" };
            TestDsNameResW* res = nullptr;
            wchar_t spn[128]{}; uint32_t spnLen = 128u;
            if (DsCrackNamesW(hDs, 0u, 2u, 1u, 1u, nms, &res) == 0u && res && res->cItems == 1u &&
                DsMakeSpnW(L"HTTP", L"dc1.micant.local", nullptr, 8443u, nullptr, &spnLen, spn) == 0u) {
                ok = (res->rItems[0].status == 0u && WContains(res->rItems[0].pName, L"CN=Admin") &&
                      WContains(spn, L"HTTP/dc1.micant.local:8443"));
            }
            if (res) DsFreeNameResultW(res);
            (void)DsUnBindW(&hDs);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 3: Sovereign ntdsapi.dll (97th) DsBind+CrackNames+MakeSpn\n");
        } else { OutStr("  [FAIL] Test 3: ntdsapi.dll\n"); }
    }

    // Test 4: Sovereign lz32.dll (98th) LZOpenFile + LZRead + LZSeek + GetExpandedNameW
    {
        bool ok = false;
        wchar_t src[] = L"C:\\mica96.dl_";
        wchar_t exp[64]{};
        uint8_t ofs[136]{};
        int32_t hf = LZOpenFileW(src, ofs, 0u);
        if (hf > 0) {
            char b1[16]{}, b2[16]{};
            int32_t r1 = LZRead(hf, b1, 11);
            int32_t sk = LZSeek(hf, 16, 0);
            int32_t r2 = LZRead(hf, b2, 6);
            LZClose(hf);
            int32_t ge = GetExpandedNameW(src, exp);
            ok = (ge == 1 && WContains(exp, L"mica96.dll") && r1 == 11 && sk == 16 && r2 == 6 &&
                  StrContains(b1, "MicaNT-M96-") && StrContains(b2, "400WDK"));
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 4: Sovereign lz32.dll (98th) LZRead/LZSeek/GetExpandedNameW (400WDK)\n");
        } else { OutStr("  [FAIL] Test 4: lz32.dll\n"); }
    }

    // Test 5: Unmodified Retail C++23 4-DLL Utility (unmod_m96_cxx23.exe -> Exit=0x96!)
    {
        bool ok = false;
        uint32_t ec = 0u, gotBytes = 0u;
        void* hRd = nullptr; void* hWr = nullptr;
        TestSecAttr sa{ sizeof(TestSecAttr), nullptr, 1 };
        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            TestStartupInfoW si{};
            si.cb = sizeof(si); si.f[7] = 0x00000100u; si.hStdOut = hWr; si.hStdErr = hWr;
            TestProcInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_m96_cxx23.exe";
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
                ok = (ec == 0x96u && StrContains(outBuf, "usp=1 vfw=1 ntds=1 lz=1"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m96_cxx23.exe Exit=");
            OutHex32(ec); OutStr(" out="); OutU32(gotBytes); OutStr("B\n");
        } else { OutStr("  [FAIL] Test 5: unmod_m96_cxx23.exe ec="); OutHex32(ec); OutStr("\n"); }
    }

    // Test 6: 4-Core SMP AP Concurrency + Child 3-Tag (0xCA/0xCC/0xCE) Auto-Reclaim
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
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_m96_test.exe /m96-leak";
        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 10000u);
            uint32_t ec = 0u;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            leakOk = (ec == 0x96u);
        }
        if (apOk && leakOk) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xCA/0xCC/0xCE Auto-Reclaim\n");
        } else { OutStr("  [FAIL] Test 6: AP/Reclaim\n"); }
    }

    // Test 7: LANDMARK 400-Export WDK Audit (Ethernet MAC + IPv4/IPv6 ExW, 396 micadiag.sys IAT!)
    {
        micant::abi::MicaM96WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M96_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        bool ok = (okIoctl == 1 && rep.magic == micant::abi::MICA_M96_MAGIC &&
                   rep.wdkExportCount == 400u &&
                   rep.ethAnsiRoundTripOk == 1u && rep.ethWideRoundTripOk == 1u &&
                   rep.ipv4ExRoundTripOk == 1u && rep.ipv6ExRoundTripOk == 1u &&
                   rep.ipv4PortObserved == 8443u && rep.ipv6PortObserved == 443u &&
                   rep.ipv6ScopeObserved == 7u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: LANDMARK 400-WDK Ethernet+IPv4/6ExW Audit (p4=");
            OutU32(rep.ipv4PortObserved); OutStr(" p6="); OutU32(rep.ipv6PortObserved);
            OutStr(" sc="); OutU32(rep.ipv6ScopeObserved); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: LANDMARK 400-WDK\n"); }
    }

    // Test 8: Zero-Leak M96 Telemetry (98 Known DLLs + 113 API-Sets + LANDMARK 400 WDK!)
    {
        micant::abi::MicaM96Telemetry tel{};
        int32_t qOk = QueryM96TelemetryMica(&tel);
        bool ok = (qOk != 0 && tel.magic == micant::abi::MICA_M96_MAGIC &&
                   tel.knownDllCount >= 98u && tel.apiSetCount >= 113u && tel.wdkExportCount >= 400u &&
                   tel.vfwHandlesActive == 0u && tel.ntdsHandlesActive == 0u && tel.lz32HandlesActive == 0u &&
                   tel.uspShapesTotal >= 10u && tel.ntdsCracksTotal >= 10u && tel.lz32ReadsTotal >= 12u &&
                   tel.reclaimedVfw >= 1u && tel.reclaimedNtds >= 1u && tel.reclaimedLz32 >= 1u &&
                   tel.apOpsTotal >= 40u && tel.wdkNetAddrExCalls >= 8u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M96 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" usp="); OutU32(tel.uspShapesTotal); OutStr(" ntds="); OutU32(tel.ntdsCracksTotal);
            OutStr(" lzR="); OutU32(tel.lz32ReadsTotal); OutStr(" wdk="); OutU32(tel.wdkNetAddrExCalls);
            OutStr(" ap="); OutU32(tel.apOpsTotal); OutStr(" rec="); OutU32(tel.reclaimedVfw);
            OutStr("/"); OutU32(tel.reclaimedNtds); OutStr("/"); OutU32(tel.reclaimedLz32); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 8: M96 Telemetry active="); OutU32(tel.vfwHandlesActive);
            OutStr("/"); OutU32(tel.ntdsHandlesActive); OutStr("/"); OutU32(tel.lz32HandlesActive);
            OutStr(" rec="); OutU32(tel.reclaimedVfw); OutStr("/"); OutU32(tel.reclaimedNtds);
            OutStr("/"); OutU32(tel.reclaimedLz32); OutStr(" wdk="); OutU32(tel.wdkNetAddrExCalls); OutStr("\n");
        }
    }

    OutStr("=== [MILESTONE 96] RESULT: "); OutU32(passed); OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
