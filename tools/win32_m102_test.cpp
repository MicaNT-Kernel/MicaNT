// ============================================================================
// MicaNT: Milestone 102 Verification Suite (tools/win32_m102_test.cpp)
// Zero direct syscalls! Tests:
//   Test 1: Sovereign newdev.dll (119th) 0xEE Driver Update + DevInstallW
//   Test 2: Sovereign loadperf.dll (#120 LANDMARK!) 0xF0 PerfStrings + Mutex
//   Test 3: Sovereign odbccp32.dll (121st) DSN Validation + Installed Drivers
//   Test 4: Sovereign prntvpt.dll (122nd) 0xF2 XPS Print Ticket Provider
//   Test 5: Unmodified retail C++23 unmod_m102_cxx23.exe (Exit=0x00000102)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xEE/0xF0/0xF2 Auto-Reclaim
//   Test 7: LANDMARK 448-WDK OEM/IntPtr/RelSD/CurrentUser/VerifyVersionInfo Audit
//   Test 8: Zero-Leak M102 Telemetry (DLLs=122 ApiSets=137 WDK=448)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ndev_lperf_odbcc_pt102.hpp"
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/apiset.hpp"

extern "C" {
using HANDLE = void*;
using DWORD  = uint32_t;
using BOOL   = int32_t;
using LPTHREAD_START_ROUTINE = DWORD (*)(void*);

struct StartupInfoW {
    DWORD cb; uint16_t* r1; uint16_t* r2; uint16_t* r3;
    DWORD x; DWORD y; DWORD xs; DWORD ys; DWORD xc; DWORD yc; DWORD fa; DWORD fl;
    uint16_t sw; uint16_t cr2; uint8_t* lr2; HANDLE hIn; HANDLE hOut; HANDLE hErr;
};
struct ProcessInfo { HANDLE hProcess; HANDLE hThread; DWORD dwProcessId; DWORD dwThreadId; };
struct SecAttr { DWORD nLength; void* lpSec; BOOL bInheritHandle; };

// kernel32.dll
__declspec(dllimport) HANDLE   GetStdHandle(DWORD nStdHandle) noexcept;
__declspec(dllimport) BOOL     WriteFile(HANDLE hFile, const void* buf, DWORD nBytes, DWORD* nWritten, void* ov) noexcept;
__declspec(dllimport) BOOL     ReadFile(HANDLE hFile, void* buf, DWORD nBytes, DWORD* nRead, void* ov) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE h) noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) BOOL     CreatePipe(HANDLE* hRead, HANDLE* hWrite, SecAttr* sa, DWORD nSize) noexcept;
__declspec(dllimport) BOOL     CreateProcessW(const uint16_t* app, uint16_t* cmd, void* pa, void* ta, BOOL inh, DWORD fl, void* env, const uint16_t* cwd, StartupInfoW* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE h, DWORD ms) noexcept;
__declspec(dllimport) BOOL     GetExitCodeProcess(HANDLE h, DWORD* code) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t stk, LPTHREAD_START_ROUTINE fn, void* param, DWORD fl, DWORD* tid) noexcept;
__declspec(dllimport) const uint16_t* GetCommandLineW() noexcept;
__declspec(dllimport) BOOL     QueryM102TelemetryMica(micant::abi::MicaM102Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// newdev.dll (119th)
__declspec(dllimport) int32_t  UpdateDriverForPlugAndPlayDevicesW(void* hwnd, const uint16_t* hwid, const uint16_t* inf, uint32_t fl, int32_t* reboot) noexcept;
__declspec(dllimport) void*    DevInstallW(void* hwnd, const uint16_t* instId, uint32_t fl) noexcept;

// loadperf.dll (#120 LANDMARK!)
__declspec(dllimport) uint32_t LoadPerfCounterTextStringsW(uint16_t* cmd, int32_t quiet) noexcept;
__declspec(dllimport) uint32_t UnloadPerfCounterTextStringsW(uint16_t* cmd, int32_t quiet) noexcept;
__declspec(dllimport) void*    LpAcquireInstallationMutex(uint32_t flags) noexcept;
__declspec(dllimport) uint32_t LpReleaseInstallationMutex(void* hMtx) noexcept;

// odbccp32.dll (121st)
__declspec(dllimport) int32_t  SQLValidDSNW(const uint16_t* dsn) noexcept;
__declspec(dllimport) int32_t  SQLGetInstalledDriversW(uint16_t* buf, uint16_t cbMax, uint16_t* cbOut) noexcept;
__declspec(dllimport) int32_t  SQLConfigDataSourceW(void* hwnd, uint16_t req, const uint16_t* drv, const uint16_t* attr) noexcept;

// prntvpt.dll (122nd)
__declspec(dllimport) int32_t  PTQuerySchemaVersionSupport(const uint16_t* prn, uint32_t* maxVer) noexcept;
__declspec(dllimport) int32_t  PTOpenProviderEx(const uint16_t* prn, uint32_t maxV, uint32_t prefV, void** phProv, uint32_t* usedV) noexcept;
__declspec(dllimport) int32_t  PTCloseProvider(void* hProv) noexcept;
}

namespace {

HANDLE g_hOut = nullptr;
char   g_lineBuf[512]{};
DWORD  g_lineLen = 0u;

void flushLine() noexcept {
    if (!g_hOut || g_lineLen == 0u) return;
    DWORD wr = 0;
    WriteFile(g_hOut, g_lineBuf, g_lineLen, &wr, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!g_hOut || !s) return;
    for (size_t i = 0; s[i] != '\0'; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

void printU32(uint32_t v) noexcept {
    char buf[16]{};
    int i = 0;
    do { buf[i++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && i < 15);
    char rev[16]{};
    for (int j = 0; j < i; ++j) rev[j] = buf[i - 1 - j];
    printStr(rev);
}

void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11] = { '0','x',0 };
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0';
    printStr(buf);
}

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m102-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

struct ApWorkerCtx { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    uint16_t nm[] = { 'A','P','1','0','2',0 };
    for (int k = 0; k < 4; ++k) {
        void* hN = DevInstallW(nullptr, nm, 1u);
        void* hL = LpAcquireInstallationMutex(1u);
        void* hP = nullptr; uint32_t uv = 0u;
        if (!hN || !hL || PTOpenProviderEx(nm, 1u, 1u, &hP, &uv) != 0 || !hP) return 1u;
        if (!CloseHandle(hN)) return 2u;
        if (LpReleaseInstallationMutex(hL) != 0u) return 3u;
        if (PTCloseProvider(hP) != 0) return 4u;
    }
    __atomic_store_n(&ctx->ok, 1u, __ATOMIC_RELEASE);
    return 0u;
}

} // namespace

extern "C" void* memset(void* dst, int ch, size_t n) noexcept {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

extern "C" void mainCRTStartup() noexcept {
    g_hOut = GetStdHandle(static_cast<DWORD>(-11));

    // Leak-child mode: intentionally leak 1 handle of each M102 tag (0xEE, 0xF0, 0xF2) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        uint16_t nm[] = { 'L','e','a','k','1','0','2',0 };
        void* h1 = DevInstallW(nullptr, nm, 1u);
        void* h2 = LpAcquireInstallationMutex(1u);
        void* h3 = nullptr; uint32_t uv = 0u;
        (void)PTOpenProviderEx(nm, 1u, 1u, &h3, &uv);
        ExitProcess((h1 && h2 && h3) ? 0xA2u : 1u);
    }

    printStr("=== [MILESTONE 102] LANDMARK 122 Known DLLs (newdev/loadperf #120!/odbccp32/prntvpt) + 137 API-Sets + 448-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign newdev.dll (119th)
    {
        uint16_t hw[] = { 'P','C','I','\\','M','I','C','A',0 };
        uint16_t inf[] = { 'm','i','c','a','.','i','n','f',0 };
        int32_t reb = 1;
        int32_t okUp = UpdateDriverForPlugAndPlayDevicesW(nullptr, hw, inf, 4u, &reb);
        void* hDev = DevInstallW(nullptr, hw, 1u);
        BOOL cl = CloseHandle(hDev);
        if (okUp == 1 && reb == 0 && hDev &&
            ((reinterpret_cast<uint64_t>(hDev) & 0xFF000000ULL) == micant::abi::MICA_NEWDEV_HANDLE_TAG) && cl) {
            printStr("  [PASS] Test 1: Sovereign newdev.dll (119th) 0xEE DriverUpdate + DevInstallW\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: newdev.dll failed\n");
        }
    }

    // Test 2: Sovereign loadperf.dll (#120 LANDMARK!)
    {
        uint16_t cmd[] = { 'l','o','d','c','t','r',0 };
        uint32_t s1 = LoadPerfCounterTextStringsW(cmd, 1);
        uint32_t s2 = UnloadPerfCounterTextStringsW(cmd, 1);
        void* hM = LpAcquireInstallationMutex(1u);
        uint32_t s3 = LpReleaseInstallationMutex(hM);
        if (s1 == 0u && s2 == 0u && hM &&
            ((reinterpret_cast<uint64_t>(hM) & 0xFF000000ULL) == micant::abi::MICA_LOADPERF_HANDLE_TAG) && s3 == 0u) {
            printStr("  [PASS] Test 2: Sovereign loadperf.dll (#120 LANDMARK!) 0xF0 PerfStrings + Mutex\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: loadperf.dll failed\n");
        }
    }

    // Test 3: Sovereign odbccp32.dll (121st)
    {
        uint16_t good[] = { 'M','i','c','a','D','S','N',0 };
        uint16_t bad[]  = { 'B','a','d','[','1',']',0 };
        uint16_t buf[64]{}; uint16_t outC = 0u;
        int32_t v1 = SQLValidDSNW(good);
        int32_t v2 = SQLValidDSNW(bad);
        int32_t g1 = SQLGetInstalledDriversW(buf, 64u, &outC);
        int32_t c1 = SQLConfigDataSourceW(nullptr, 1u, good, good);
        if (v1 == 1 && v2 == 0 && g1 == 1 && outC > 0u && buf[0] == 'M' && c1 == 1) {
            printStr("  [PASS] Test 3: Sovereign odbccp32.dll (121st) ValidDSN + InstalledDrivers\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: odbccp32.dll failed\n");
        }
    }

    // Test 4: Sovereign prntvpt.dll (122nd)
    {
        uint16_t prn[] = { 'M','i','c','a','X','P','S',0 };
        uint32_t maxV = 0u, usedV = 0u;
        void* hPt = nullptr;
        int32_t q1 = PTQuerySchemaVersionSupport(prn, &maxV);
        int32_t o1 = PTOpenProviderEx(prn, 1u, 1u, &hPt, &usedV);
        int32_t c1 = PTCloseProvider(hPt);
        if (q1 == 0 && maxV == 1u && o1 == 0 && hPt && usedV == 1u &&
            ((reinterpret_cast<uint64_t>(hPt) & 0xFF000000ULL) == micant::abi::MICA_PRNTVPT_HANDLE_TAG) && c1 == 0) {
            printStr("  [PASS] Test 4: Sovereign prntvpt.dll (122nd) 0xF2 XPS PrintTicket Provider\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: prntvpt.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m102_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','2','_','c','x','x','2','3','.','e','x','e',0 };
        BOOL sp = pOk && CreateProcessW(kApp, nullptr, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
        CloseHandle(hWr);
        DWORD ec = 0u, got = 0u; char buf[128]{};
        if (sp) {
            WaitForSingleObject(pi.hProcess, 15000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            ReadFile(hRd, buf, sizeof(buf) - 1u, &got, nullptr);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        CloseHandle(hRd);
        if (sp && ec == 0x102u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '2') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m102_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m102_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xEE/0xF0/0xF2 Auto-Reclaim
    {
        ApWorkerCtx ctxs[4]{}; HANDLE ths[4]{};
        for (uint32_t i = 0; i < 4u; ++i) {
            ctxs[i].idx = i;
            ths[i] = CreateThread(nullptr, 0, &ApWorkerFn, &ctxs[i], 0u, nullptr);
        }
        uint32_t apOk = 0u;
        for (uint32_t i = 0; i < 4u; ++i) {
            if (ths[i]) {
                WaitForSingleObject(ths[i], 10000u);
                CloseHandle(ths[i]);
                if (__atomic_load_n(&ctxs[i].ok, __ATOMIC_ACQUIRE) == 1u) ++apOk;
            }
        }
        StartupInfoW si{}; si.cb = sizeof(si); ProcessInfo pi{};
        static uint16_t kSelf[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'w','i','n','3','2','_','m','1','0','2','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','2','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','2','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA2u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xEE/0xF0/0xF2 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 448-WDK OEM/IntPtr/RelSD/CurrentUser/VerifyVersionInfo Audit
    {
        micant::abi::MicaM102WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M102_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M102_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 448u && rep.oemRoundTripOk == 1u && rep.intPtrHexLen == 14u &&
            rep.relSdControl == 0x8000u && rep.curUserKeyLen == 46u &&
            rep.verMatchOk == 1u && rep.verMismatchRejected == 1u) {
            printStr("  [PASS] Test 7: LANDMARK 448-WDK Oem+IntPtr+RelSD+VerifyVersionInfo Audit (sd=");
            printHex32(rep.relSdControl); printStr(" cu="); printU32(rep.curUserKeyLen);
            printStr("B calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 448-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M102 Telemetry
    {
        micant::abi::MicaM102Telemetry tel{};
        BOOL qOk = QueryM102TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M102_MAGIC &&
            tel.knownDllCount == 122u && tel.apiSetCount >= 137u && tel.wdkExportCount == 448u &&
            tel.newDevHandlesActive == 0u && tel.loadPerfHandlesActive == 0u && tel.prntVptHandlesActive == 0u &&
            tel.reclaimedNewDev >= 1u && tel.reclaimedLoadPerf >= 1u && tel.reclaimedPrntVpt >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkVerOemCalls >= 11u && tel.totalDriversUpdated >= 2u) {
            printStr("  [PASS] Test 8: Zero-Leak M102 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" ndev="); printU32(tel.newDevOps);
            printStr(" lperf="); printU32(tel.loadPerfOps);
            printStr(" odbc="); printU32(tel.odbcCpOps);
            printStr(" pt="); printU32(tel.prntVptOps);
            printStr(" wdk="); printU32(tel.wdkVerOemCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedNewDev); printStr("/"); printU32(tel.reclaimedLoadPerf); printStr("/"); printU32(tel.reclaimedPrntVpt);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M102 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 102] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
