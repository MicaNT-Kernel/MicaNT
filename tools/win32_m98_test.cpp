// ============================================================================
// MicaNT: Live Bare-Metal Milestone 98 Verification Suite (tools/win32_m98_test.cpp)
//
// Proves 106 Sovereign Known System32 DLLs:
//   - 103rd: esent.dll         (Extensible Storage Engine / Jet Blue DB)
//   - 104th: tdh.dll           (ETW Trace Data Helper)
//   - 105th: dxva2.dll         (DXVA2 DeviceManager9 + Physical Monitor DDC/CI)
//   - 106th: windowscodecs.dll (Windows Imaging Component / WIC)
// + 121 API-Set v6 Contracts + LANDMARK 416-Export Unique WDK (UNICODE_PREFIX_TABLE)
// + Unmodified Retail C++23 4-DLL Utility + 4-Core AP Concurrency &
//   Automatic 3-Tag 0xD6/0xD8/0xDA Handle Reclamation on Process Exit!
// Zero direct syscalls.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ese_tdh_dxva_wic98.hpp"

struct TestStartupInfoW {
    uint32_t cb;
    void*    r1; void* r2; void* r3;
    uint32_t dwX, dwY, dwXSize, dwYSize;
    uint32_t dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2;
    void*    lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};
struct TestProcInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };
struct TestSecAttr  { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };

struct TestJetColDef {
    uint32_t cbStruct; uint32_t colid; uint32_t coltyp;
    uint16_t ctry; uint16_t lang; uint16_t cp; uint16_t coll;
    uint32_t cbMax; uint32_t grbit;
};
struct TestGuid { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
struct TestTpi  { TestGuid g; uint32_t src; uint32_t nameOff; };
struct TestPei  { uint32_t num; uint32_t res; TestTpi arr[1]; };
struct TestPhysMon { void* hMon; uint16_t desc[128]; };
struct TestDxvaMgrVtbl {
    int32_t  (*QI)(void*, const void*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*ResetDevice)(void*, void*, uint32_t);
    int32_t  (*OpenDeviceHandle)(void*, void**);
    int32_t  (*CloseDeviceHandle)(void*, void*);
    int32_t  (*TestDevice)(void*, void*);
    int32_t  (*LockDevice)(void*, void*, void**, int32_t);
    int32_t  (*UnlockDevice)(void*, void*, int32_t);
    int32_t  (*GetVideoService)(void*, void*, const void*, void**);
};
struct TestDxvaMgr { const TestDxvaMgrVtbl* lpVtbl; };
struct TestWicBmpVtbl {
    int32_t  (*QI)(void*, const void*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    int32_t  (*GetSize)(void*, uint32_t*, uint32_t*);
    int32_t  (*GetPixelFormat)(void*, TestGuid*);
    int32_t  (*GetResolution)(void*, double*, double*);
    int32_t  (*CopyPalette)(void*, void*);
    int32_t  (*CopyPixels)(void*, const void*, uint32_t, uint32_t, uint8_t*);
    int32_t  (*Lock)(void*, const void*, uint32_t, void**);
    int32_t  (*SetPalette)(void*, void*);
    int32_t  (*SetResolution)(void*, double, double);
};
struct TestWicBmp { const TestWicBmpVtbl* lpVtbl; };
struct TestWicFactVtbl {
    int32_t  (*QI)(void*, const void*, void**);
    uint32_t (*AddRef)(void*);
    uint32_t (*Release)(void*);
    void*    pad1[14];
    int32_t  (*CreateBitmap)(void*, uint32_t, uint32_t, const TestGuid*, uint32_t, void**);
    void*    pad2[2];
    int32_t  (*CreateBitmapFromMemory)(void*, uint32_t, uint32_t, const TestGuid*, uint32_t, uint32_t, uint8_t*, void**);
    void*    pad3[7];
};
struct TestWicFact { const TestWicFactVtbl* lpVtbl; };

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
__declspec(dllimport) int32_t        QueryM98TelemetryMica(micant::abi::MicaM98Telemetry*) noexcept;

// esent.dll (103rd)
__declspec(dllimport) int32_t JetCreateInstanceW(uint64_t*, const uint16_t*) noexcept;
__declspec(dllimport) int32_t JetInit(uint64_t*) noexcept;
__declspec(dllimport) int32_t JetBeginSessionW(uint64_t, uint64_t*, const uint16_t*, const uint16_t*) noexcept;
__declspec(dllimport) int32_t JetCreateDatabaseW(uint64_t, const uint16_t*, const uint16_t*, uint32_t*, uint32_t) noexcept;
__declspec(dllimport) int32_t JetCreateTableW(uint64_t, uint32_t, const uint16_t*, uint32_t, uint32_t, uint64_t*) noexcept;
__declspec(dllimport) int32_t JetAddColumnW(uint64_t, uint64_t, const uint16_t*, const TestJetColDef*, const void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t JetPrepareUpdate(uint64_t, uint64_t, uint32_t) noexcept;
__declspec(dllimport) int32_t JetSetColumn(uint64_t, uint64_t, uint32_t, const void*, uint32_t, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t JetUpdate(uint64_t, uint64_t, void*, uint32_t, uint32_t*) noexcept;
__declspec(dllimport) int32_t JetRetrieveColumn(uint64_t, uint64_t, uint32_t, void*, uint32_t, uint32_t*, uint32_t, void*) noexcept;
__declspec(dllimport) int32_t JetCloseTable(uint64_t, uint64_t) noexcept;
__declspec(dllimport) int32_t JetCloseDatabase(uint64_t, uint32_t, uint32_t) noexcept;
__declspec(dllimport) int32_t JetEndSession(uint64_t, uint32_t) noexcept;
__declspec(dllimport) int32_t JetTerm(uint64_t) noexcept;

// tdh.dll (104th)
__declspec(dllimport) uint32_t TdhEnumerateProviders(TestPei*, uint32_t*) noexcept;

// dxva2.dll (105th)
__declspec(dllimport) int32_t DXVA2CreateDirect3DDeviceManager9(uint32_t*, void**) noexcept;
__declspec(dllimport) int32_t GetNumberOfPhysicalMonitorsFromHMONITOR(void*, uint32_t*) noexcept;
__declspec(dllimport) int32_t GetPhysicalMonitorsFromHMONITOR(void*, uint32_t, TestPhysMon*) noexcept;
__declspec(dllimport) int32_t DestroyPhysicalMonitors(uint32_t, TestPhysMon*) noexcept;
__declspec(dllimport) int32_t GetMonitorCapabilities(void*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) int32_t GetMonitorBrightness(void*, uint32_t*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) int32_t SetMonitorBrightness(void*, uint32_t) noexcept;
__declspec(dllimport) int32_t GetMonitorContrast(void*, uint32_t*, uint32_t*, uint32_t*) noexcept;
__declspec(dllimport) int32_t SetMonitorContrast(void*, uint32_t) noexcept;
__declspec(dllimport) int32_t GetMonitorTechnologyType(void*, uint32_t*) noexcept;

// windowscodecs.dll (106th)
__declspec(dllimport) int32_t WICCreateImagingFactory_Proxy(uint32_t, void**) noexcept;
__declspec(dllimport) int32_t WICMapGuidToShortName(const TestGuid*, uint32_t, uint16_t*, uint32_t*) noexcept;
__declspec(dllimport) int32_t WICMapShortNameToGuid(const uint16_t*, TestGuid*) noexcept;
__declspec(dllimport) int32_t WICConvertBitmapSource(const TestGuid*, void*, void**) noexcept;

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

static constexpr TestGuid kPngGuid = { 0x1B7CFAF4u, 0x713Fu, 0x473Cu, { 0xBBu,0xCDu,0x61u,0x37u,0x42u,0x5Fu,0xAEu,0xAFu } };
static constexpr TestGuid kBg32Guid = { 0x6FDDC324u, 0x4E03u, 0x4BFEu, { 0xB1u,0x85u,0x3Du,0x77u,0x76u,0x8Du,0xC9u,0x0Fu } };

struct ApWorkerArg { uint32_t tid; uint32_t ok; };

uint32_t ApWorkerProc(void* param) {
    auto* arg = static_cast<ApWorkerArg*>(param);
    bool ok = true;
    for (uint32_t iter = 0; iter < 4u && ok; ++iter) {
        uint64_t inst = 0ULL;
        const uint16_t nm[] = { 'A','p','E','s','e',0 };
        if (JetCreateInstanceW(&inst, nm) != 0 || inst == 0ULL) { ok = false; break; }
        uint32_t v = 0x9800u + iter;
        if (JetSetColumn(inst, inst, 1u, &v, 4u, 0u, nullptr) != 0) ok = false;
        uint32_t got = 0u, act = 0u;
        if (JetRetrieveColumn(inst, inst, 1u, &got, 4u, &act, 0u, nullptr) != 0 || got != v) ok = false;
        if (JetTerm(inst) != 0) ok = false;

        uint32_t bsz = 0u;
        if (TdhEnumerateProviders(nullptr, &bsz) != 122u) ok = false;

        TestPhysMon pm{};
        if (GetPhysicalMonitorsFromHMONITOR(reinterpret_cast<void*>(1), 1u, &pm) != 1) ok = false;
        if (!SetMonitorBrightness(pm.hMon, 70u)) ok = false;
        if (!DestroyPhysicalMonitors(1u, &pm)) ok = false;

        void* pf = nullptr;
        if (WICCreateImagingFactory_Proxy(0x236u, &pf) != 0 || !pf) ok = false;
        else static_cast<TestWicFact*>(pf)->lpVtbl->Release(pf);
    }
    if (arg) arg->ok = ok ? 1u : 0u;
    return ok ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(static_cast<uint32_t>(-11));

    const wchar_t* cmd = GetCommandLineW();
    if (cmd && wContains(cmd, L"/m98-leak")) {
        // Intentionally leak 1 handle of each M98 Ring-0 tag (0xD6 ESENT, 0xD8 DXVA2, 0xDA WIC)
        uint64_t inst = 0ULL;
        const uint16_t nm[] = { 'L','e','a','k',0 };
        (void)JetCreateInstanceW(&inst, nm);

        TestPhysMon pm{};
        (void)GetPhysicalMonitorsFromHMONITOR(reinterpret_cast<void*>(1), 1u, &pm);

        void* pf = nullptr;
        (void)WICCreateImagingFactory_Proxy(0x236u, &pf);

        ExitProcess(0x98u);
    }

    OutStr("=== [MILESTONE 98] 106 Known DLLs (esent/tdh/dxva2/windowscodecs) + 121 API-Sets + LANDMARK 416-WDK ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign esent.dll (103rd)
    {
        uint64_t inst = 0ULL, ses = 0ULL, tbl = 0ULL;
        uint32_t db = 0u, col = 0u, act = 0u;
        const uint16_t nm[] = { 'M','i','c','a','E','s','e',0 };
        TestJetColDef cd{}; cd.cbStruct = sizeof(cd); cd.coltyp = 10u; cd.cbMax = 64u;
        const char msg[] = "MicaNT-ESE-Row";
        char rd[32]{};
        bool ok = (JetCreateInstanceW(&inst, nm) == 0 && JetInit(&inst) == 0 &&
                   JetBeginSessionW(inst, &ses, nullptr, nullptr) == 0 &&
                   JetCreateDatabaseW(ses, nm, nullptr, &db, 0u) == 0 &&
                   JetCreateTableW(ses, db, nm, 1u, 80u, &tbl) == 0 &&
                   JetAddColumnW(ses, tbl, nm, &cd, nullptr, 0u, &col) == 0 &&
                   JetPrepareUpdate(ses, tbl, 0u) == 0 &&
                   JetSetColumn(ses, tbl, col, msg, 15u, 0u, nullptr) == 0 &&
                   JetUpdate(ses, tbl, nullptr, 0u, nullptr) == 0 &&
                   JetRetrieveColumn(ses, tbl, col, rd, sizeof(rd), &act, 0u, nullptr) == 0 &&
                   act == 15u && containsStr(rd, "MicaNT-ESE-Row") &&
                   JetCloseTable(ses, tbl) == 0 && JetCloseDatabase(ses, db, 0u) == 0 &&
                   JetEndSession(ses, 0u) == 0 && JetTerm(inst) == 0);
        if (ok) { ++passed; OutStr("  [PASS] Test 1: Sovereign esent.dll (103rd) Jet Blue DB Put/Get Row\n"); }
        else    { OutStr("  [FAIL] Test 1: esent.dll\n"); }
    }

    // Test 2: Sovereign tdh.dll (104th)
    {
        uint32_t sz = 0u;
        bool ok = (TdhEnumerateProviders(nullptr, &sz) == 122u && sz >= 56u && sz <= 512u);
        uint8_t buf[512]{};
        auto* pei = reinterpret_cast<TestPei*>(buf);
        ok = ok && (TdhEnumerateProviders(pei, &sz) == 0u && pei->num == 2u);
        if (ok) {
            const auto* w0 = reinterpret_cast<const uint16_t*>(buf + pei->arr[0].nameOff);
            ok = (w0[0] == 'M' && w0[1] == 'i' && w0[2] == 'c' && w0[3] == 'a');
        }
        if (ok) { ++passed; OutStr("  [PASS] Test 2: Sovereign tdh.dll (104th) ETW Provider Enum (2 providers)\n"); }
        else    { OutStr("  [FAIL] Test 2: tdh.dll\n"); }
    }

    // Test 3: Sovereign dxva2.dll (105th)
    {
        uint32_t tok = 0u; void* pMgr = nullptr; void* hDev = nullptr;
        bool ok = (DXVA2CreateDirect3DDeviceManager9(&tok, &pMgr) == 0 && pMgr != nullptr);
        if (ok) {
            auto* m = static_cast<TestDxvaMgr*>(pMgr);
            ok = (m->lpVtbl->OpenDeviceHandle(m, &hDev) == 0 && hDev != nullptr &&
                  m->lpVtbl->TestDevice(m, hDev) == 0 &&
                  m->lpVtbl->CloseDeviceHandle(m, hDev) == 0);
            m->lpVtbl->Release(m);
        }
        uint32_t monCnt = 0u; TestPhysMon pm{};
        uint32_t caps = 0u, ct = 0u, bMin = 0u, bCur = 0u, bMax = 0u, cMin = 0u, cCur = 0u, cMax = 0u, tech = 0u;
        ok = ok && (GetNumberOfPhysicalMonitorsFromHMONITOR(reinterpret_cast<void*>(1), &monCnt) == 1 && monCnt == 1u &&
                    GetPhysicalMonitorsFromHMONITOR(reinterpret_cast<void*>(1), 1u, &pm) == 1 &&
                    GetMonitorCapabilities(pm.hMon, &caps, &ct) == 1 && (caps & 2u) != 0u &&
                    SetMonitorBrightness(pm.hMon, 92u) == 1 && GetMonitorBrightness(pm.hMon, &bMin, &bCur, &bMax) == 1 && bCur == 92u &&
                    SetMonitorContrast(pm.hMon, 64u) == 1 && GetMonitorContrast(pm.hMon, &cMin, &cCur, &cMax) == 1 && cCur == 64u &&
                    GetMonitorTechnologyType(pm.hMon, &tech) == 1 && tech == 3u &&
                    DestroyPhysicalMonitors(1u, &pm) == 1);
        if (ok) { ++passed; OutStr("  [PASS] Test 3: Sovereign dxva2.dll (105th) 10-Slot DevMgr9 + 264B Monitor DDC/CI\n"); }
        else    { OutStr("  [FAIL] Test 3: dxva2.dll\n"); }
    }

    // Test 4: Sovereign windowscodecs.dll (106th)
    {
        uint16_t sn[16]{}; uint32_t act = 0u;
        TestGuid gOut{};
        const uint16_t wPng[] = { 'p','n','g',0 };
        bool ok = (WICMapGuidToShortName(&kPngGuid, 16u, sn, &act) == 0 && sn[0] == 'p' && sn[1] == 'n' && sn[2] == 'g' &&
                   WICMapShortNameToGuid(wPng, &gOut) == 0 && gOut.d1 == kPngGuid.d1);
        void* pf = nullptr;
        ok = ok && (WICCreateImagingFactory_Proxy(0x236u, &pf) == 0 && pf != nullptr);
        if (ok) {
            auto* f = static_cast<TestWicFact*>(pf);
            uint8_t pxIn[16]{ 1,2,3,4, 5,6,7,8, 9,10,11,12, 13,14,15,16 };
            void* pb = nullptr; void* pbConv = nullptr;
            ok = (f->lpVtbl->CreateBitmapFromMemory(f, 2u, 2u, &kBg32Guid, 8u, 16u, pxIn, &pb) == 0 && pb != nullptr);
            if (ok) {
                auto* b = static_cast<TestWicBmp*>(pb);
                uint32_t w = 0u, h = 0u; uint8_t pxOut[16]{};
                ok = (b->lpVtbl->GetSize(b, &w, &h) == 0 && w == 2u && h == 2u &&
                      WICConvertBitmapSource(&kBg32Guid, b, &pbConv) == 0 && pbConv != nullptr);
                if (pbConv) {
                    auto* b2 = static_cast<TestWicBmp*>(pbConv);
                    ok = ok && (b2->lpVtbl->CopyPixels(b2, nullptr, 8u, 16u, pxOut) == 0 && pxOut[0] == 1u && pxOut[15] == 16u);
                    b2->lpVtbl->Release(b2);
                }
                b->lpVtbl->Release(b);
            }
            f->lpVtbl->Release(f);
        }
        if (ok) { ++passed; OutStr("  [PASS] Test 4: Sovereign windowscodecs.dll (106th) 28-Slot WIC Factory + 11-Slot Bitmap\n"); }
        else    { OutStr("  [FAIL] Test 4: windowscodecs.dll\n"); }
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
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_m98_cxx23.exe";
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
        ok = ok && (ec == 0x98u) && containsStr(outBuf, "UNMOD_M98_OK ese=OK tdh=2 br=88 wic=2x2");
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m98_cxx23.exe Exit=");
            OutHex32(ec); OutStr(" out="); OutU32(gotBytes); OutStr("B\n");
        } else { OutStr("  [FAIL] Test 5: unmod_m98_cxx23.exe ec="); OutHex32(ec); OutStr("\n"); }
    }

    // Test 6: 4-Core AP Concurrency + Child 3-Tag 0xD6/0xD8/0xDA Auto-Reclaim
    {
        micant::abi::MicaM98Telemetry before{};
        QueryM98TelemetryMica(&before);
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
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_m98_test.exe /m98-leak";
        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 10000u);
            uint32_t ec = 0u; GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            leakOk = (ec == 0x98u);
        }
        micant::abi::MicaM98Telemetry after{};
        QueryM98TelemetryMica(&after);
        bool ok = apOk && leakOk &&
                  after.eseInstsActive == 0u && after.dxvaHandlesActive == 0u && after.wicHandlesActive == 0u &&
                  after.reclaimedEse >= before.reclaimedEse + 1u &&
                  after.reclaimedDxva >= before.reclaimedDxva + 1u &&
                  after.reclaimedWic >= before.reclaimedWic + 1u &&
                  after.apOpsTotal > before.apOpsTotal;
        if (ok) { ++passed; OutStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xD6/0xD8/0xDA Auto-Reclaim\n"); }
        else    { OutStr("  [FAIL] Test 6: AP/Reclaim\n"); }
    }

    // Test 7: LANDMARK 416-WDK UNICODE_PREFIX_TABLE & Unicode Helpers Audit via micadiag.sys
    {
        micant::abi::MicaM98WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M98_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        bool ok = (okIoctl == 1 && rep.magic == micant::abi::MICA_M98_MAGIC &&
                   rep.wdkExportCount == 416u &&
                   rep.prefixInsertFindOk == 1u && rep.prefixEnumRemoveOk == 1u &&
                   rep.strToInt64Ok == 1u && rep.findCharCreateOk == 1u &&
                   rep.entriesEnumerated == 3u && rep.parsedInt64 == -98416000LL);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: LANDMARK 416-WDK UNICODE_PREFIX_TABLE Audit (enum=");
            OutU32(rep.entriesEnumerated); OutStr(" calls="); OutU32(rep.wdkCallsTotal); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: LANDMARK 416-WDK\n"); }
    }

    // Test 8: Zero-Leak M98 Telemetry
    {
        micant::abi::MicaM98Telemetry tel{};
        bool ok = (QueryM98TelemetryMica(&tel) != 0 &&
                   tel.magic == micant::abi::MICA_M98_MAGIC &&
                   tel.knownDllCount == 106u && tel.apiSetCount >= 121u && tel.wdkExportCount == 416u &&
                   tel.eseInstsActive == 0u && tel.dxvaHandlesActive == 0u && tel.wicHandlesActive == 0u &&
                   tel.eseOpsTotal >= 20u && tel.tdhQueriesTotal >= 10u &&
                   tel.dxvaOpsTotal >= 20u && tel.wicOpsTotal >= 10u &&
                   tel.reclaimedEse >= 1u && tel.reclaimedDxva >= 1u && tel.reclaimedWic >= 1u &&
                   tel.apOpsTotal >= 40u && tel.wdkPrefixCalls >= 14u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M98 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" ese="); OutU32(tel.eseOpsTotal); OutStr(" tdh="); OutU32(tel.tdhQueriesTotal);
            OutStr(" dxva="); OutU32(tel.dxvaOpsTotal); OutStr(" wic="); OutU32(tel.wicOpsTotal);
            OutStr(" wdk="); OutU32(tel.wdkPrefixCalls); OutStr(" ap="); OutU32(tel.apOpsTotal);
            OutStr(" rec="); OutU32(tel.reclaimedEse); OutStr("/"); OutU32(tel.reclaimedDxva);
            OutStr("/"); OutU32(tel.reclaimedWic); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 8: M98 Telemetry\n"); }
    }

    OutStr("=== [MILESTONE 98] RESULT: "); OutU32(passed); OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
