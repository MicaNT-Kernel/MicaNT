// ============================================================================
// MicaNT: Milestone 101 Verification Suite (tools/win32_m101_test.cpp)
// Zero direct syscalls! Tests:
//   Test 1: Sovereign tbs.dll (115th) 0xE8 TPM 2.0 Context + Submit + TCG Log
//   Test 2: Sovereign wscapi.dll (116th) 0xEA Security Health + Change Reg + URI
//   Test 3: Sovereign davclnt.dll (117th) 0xEC WebDAV Auth + Cache + LockOwner
//   Test 4: Sovereign cscapi.dll (118th) OfflineFiles Enable/Disable/QueryEx
//   Test 5: Unmodified retail C++23 unmod_m101_cxx23.exe (Exit=0x00000101)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xE8/0xEA/0xEC Auto-Reclaim
//   Test 7: LANDMARK 440-WDK RTL Registry / AnsiChar / Altitudes / CountedOEM Audit
//   Test 8: Zero-Leak M101 Telemetry (DLLs=118 ApiSets=133 WDK=440)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/tbs_wsc_dav_csc101.hpp"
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
__declspec(dllimport) void*    LocalFree(void* hMem) noexcept;
__declspec(dllimport) BOOL     QueryM101TelemetryMica(micant::abi::MicaM101Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// tbs.dll (115th)
__declspec(dllimport) uint32_t Tbsi_Context_Create(const void* pParams, void** phCtx) noexcept;
__declspec(dllimport) uint32_t Tbsip_Context_Close(void* hCtx) noexcept;
__declspec(dllimport) uint32_t Tbsi_GetDeviceInfo(uint32_t sz, void* info) noexcept;
__declspec(dllimport) uint32_t Tbsip_Submit_Command(void* hCtx, uint32_t loc, uint32_t prio, const uint8_t* cmd, uint32_t cbCmd, uint8_t* res, uint32_t* cbRes) noexcept;
__declspec(dllimport) uint32_t Tbsi_Get_TCG_Log(void* hCtx, uint8_t* outBuf, uint32_t* outLen) noexcept;
__declspec(dllimport) int32_t  Tbsi_Is_Tpm_Present() noexcept;

// wscapi.dll (116th)
__declspec(dllimport) int32_t  WscGetSecurityProviderHealth(uint32_t prov, uint32_t* pHealth) noexcept;
__declspec(dllimport) int32_t  WscRegisterForChanges(void* res, void** phReg, void* cb, void* ctx) noexcept;
__declspec(dllimport) int32_t  WscUnRegisterChanges(void* hReg) noexcept;
__declspec(dllimport) int32_t  WscGetAntiMalwareUri(uint16_t** ppszUri) noexcept;

// davclnt.dll (117th)
__declspec(dllimport) uint32_t DavRegisterAuthCallback(void* cb, uint32_t ver) noexcept;
__declspec(dllimport) void     DavUnregisterAuthCallback(uint32_t hCb) noexcept;
__declspec(dllimport) uint32_t DavInvalidateCache(uint16_t* url) noexcept;
__declspec(dllimport) uint32_t DavCancelConnectionsToServer(uint16_t* name, int32_t force) noexcept;
__declspec(dllimport) uint32_t DavGetTheLockOwnerOfTheFile(const uint16_t* fn, uint16_t* owner, uint32_t* cbOwner) noexcept;

// cscapi.dll (118th)
__declspec(dllimport) uint32_t OfflineFilesEnable(int32_t bEn, int32_t* pbReboot) noexcept;
__declspec(dllimport) uint32_t OfflineFilesQueryStatusEx(int32_t* pbAct, int32_t* pbEn, int32_t* pbAvail) noexcept;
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
    static constexpr char kNeedle[] = "m101-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

struct TestTbsParams { uint32_t ver; uint32_t flags; };
struct TestTpmInfo   { uint32_t sv; uint32_t ver; uint32_t ift; uint32_t rev; };
struct ApWorkerCtx   { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    TestTbsParams p{ 2u, 4u };
    for (int k = 0; k < 4; ++k) {
        void* hTbs = nullptr;
        void* hWsc = nullptr;
        if (Tbsi_Context_Create(&p, &hTbs) != 0u || !hTbs) return 1u;
        if (WscRegisterForChanges(nullptr, &hWsc, nullptr, nullptr) != 0 || !hWsc) return 2u;
        uint32_t hDav = DavRegisterAuthCallback(nullptr, 1u);
        if (hDav == 0u) return 3u;
        if (Tbsip_Context_Close(hTbs) != 0u) return 4u;
        if (WscUnRegisterChanges(hWsc) != 0) return 5u;
        DavUnregisterAuthCallback(hDav);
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

    // Leak-child mode: intentionally leak 1 handle of each M101 tag (0xE8, 0xEA, 0xEC) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        TestTbsParams p{ 2u, 4u };
        void* h1 = nullptr; void* h2 = nullptr;
        (void)Tbsi_Context_Create(&p, &h1);
        (void)WscRegisterForChanges(nullptr, &h2, nullptr, nullptr);
        uint32_t h3 = DavRegisterAuthCallback(nullptr, 1u);
        ExitProcess((h1 && h2 && h3 != 0u) ? 0xA1u : 1u);
    }

    printStr("=== [MILESTONE 101] 118 Known DLLs (tbs/wscapi/davclnt/cscapi) + 133 API-Sets + LANDMARK 440-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign tbs.dll (115th)
    {
        TestTpmInfo di{};
        uint32_t stInfo = Tbsi_GetDeviceInfo(sizeof(di), &di);
        int32_t pres = Tbsi_Is_Tpm_Present();
        TestTbsParams p{ 2u, 4u };
        void* hTbs = nullptr;
        uint32_t stCr = Tbsi_Context_Create(&p, &hTbs);
        uint8_t cmd[10] = { 0x80u, 0x01u, 0, 0, 0, 10u, 0, 0, 0x01u, 0x44u };
        uint8_t res[16]{}; uint32_t resLen = sizeof(res);
        uint32_t stSub = Tbsip_Submit_Command(hTbs, 0u, 200u, cmd, 10u, res, &resLen);
        uint8_t log[32]{}; uint32_t logLen = sizeof(log);
        uint32_t stLog = Tbsi_Get_TCG_Log(hTbs, log, &logLen);
        // Verify NtClose also closes 0xE8 TPM context handle cleanly!
        BOOL closed = CloseHandle(hTbs);
        if (stInfo == 0u && di.ver == 2u && pres == 1 && stCr == 0u && hTbs &&
            ((reinterpret_cast<uint64_t>(hTbs) & 0xFF000000ULL) == micant::abi::MICA_TBS_HANDLE_TAG) &&
            stSub == 0u && resLen == 10u && res[0] == 0x80u && stLog == 0u && logLen == 16u && closed) {
            printStr("  [PASS] Test 1: Sovereign tbs.dll (115th) 0xE8 TPM 2.0 Context + Submit + TCG Log\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: tbs.dll failed\n");
        }
    }

    // Test 2: Sovereign wscapi.dll (116th)
    {
        uint32_t health = 99u;
        int32_t h1 = WscGetSecurityProviderHealth(0x7Fu, &health);
        void* hReg = nullptr;
        int32_t h2 = WscRegisterForChanges(nullptr, &hReg, nullptr, nullptr);
        uint16_t* uri = nullptr;
        int32_t h3 = WscGetAntiMalwareUri(&uri);
        bool uriOk = (h3 == 0 && uri != nullptr && uri[0] == 'h');
        if (uri) LocalFree(uri);
        int32_t h4 = WscUnRegisterChanges(hReg);
        if (h1 == 0 && health == 0u && h2 == 0 && hReg &&
            ((reinterpret_cast<uint64_t>(hReg) & 0xFF000000ULL) == micant::abi::MICA_WSC_HANDLE_TAG) &&
            uriOk && h4 == 0) {
            printStr("  [PASS] Test 2: Sovereign wscapi.dll (116th) 0xEA Security Health=GOOD + ChangeReg + URI\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: wscapi.dll failed\n");
        }
    }

    // Test 3: Sovereign davclnt.dll (117th)
    {
        uint32_t hDav = DavRegisterAuthCallback(nullptr, 1u);
        uint16_t url[] = { 'h','t','t','p','s',':','/','/','d','a','v',0 };
        uint32_t s1 = DavInvalidateCache(url);
        uint32_t s2 = DavCancelConnectionsToServer(url, 0);
        uint16_t owner[32]{}; uint32_t cb = sizeof(owner);
        uint32_t s3 = DavGetTheLockOwnerOfTheFile(url, owner, &cb);
        DavUnregisterAuthCallback(hDav);
        if (((static_cast<uint64_t>(hDav) & 0xFF000000ULL) == micant::abi::MICA_DAV_HANDLE_TAG) &&
            s1 == 0u && s2 == 0u && s3 == 0u && owner[0] == 'M') {
            printStr("  [PASS] Test 3: Sovereign davclnt.dll (117th) 0xEC WebDAV Auth + Cache + LockOwner\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: davclnt.dll failed\n");
        }
    }

    // Test 4: Sovereign cscapi.dll (118th)
    {
        int32_t reb = 1, act = 1, en = 1, av = 0;
        uint32_t d1 = OfflineFilesEnable(0, &reb);
        uint32_t q1 = OfflineFilesQueryStatusEx(&act, &en, &av);
        bool offOk = (d1 == 0u && reb == 0 && q1 == 0u && act == 0 && en == 0 && av == 1);
        uint32_t d2 = OfflineFilesEnable(1, &reb);
        uint32_t q2 = OfflineFilesQueryStatusEx(&act, &en, &av);
        if (offOk && d2 == 0u && q2 == 0u && act == 1 && en == 1 && av == 1) {
            printStr("  [PASS] Test 4: Sovereign cscapi.dll (118th) OfflineFiles Toggle + QueryStatusEx\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: cscapi.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m101_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{};
        si.cb   = sizeof(si);
        si.fl   = 0x00000100u;
        si.hOut = hWr;
        si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','1','_','c','x','x','2','3','.','e','x','e',0 };
        BOOL sp = pOk && CreateProcessW(kApp, nullptr, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
        CloseHandle(hWr);
        DWORD ec = 0u, got = 0u;
        char buf[128]{};
        if (sp) {
            WaitForSingleObject(pi.hProcess, 15000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            ReadFile(hRd, buf, sizeof(buf) - 1u, &got, nullptr);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(hRd);
        if (sp && ec == 0x101u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '1') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m101_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m101_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xE8/0xEA/0xEC Auto-Reclaim
    {
        ApWorkerCtx ctxs[4]{};
        HANDLE ths[4]{};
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
        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        static uint16_t kSelf[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'w','i','n','3','2','_','m','1','0','1','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','1','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','1','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA1u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xE8/0xEA/0xEC Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 440-WDK RTL Registry / AnsiChar / Altitudes / CountedOEM Audit
    {
        micant::abi::MicaM101WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M101_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M101_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 440u && rep.regCreateCheckOk == 1u && rep.regWriteQueryDelOk == 1u &&
            rep.queriedDwordVal == 0x1010440u && rep.ansiCharUni == static_cast<uint32_t>('M') &&
            rep.altCmpLess == -1 && rep.altCmpEqual == 0 && rep.altCmpGreater == 1 && rep.countedOemLen == 7u) {
            printStr("  [PASS] Test 7: LANDMARK 440-WDK RtlRegistry+Altitudes+CountedOEM Audit (reg=");
            printHex32(rep.queriedDwordVal); printStr(" oem="); printU32(rep.countedOemLen);
            printStr("B calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 440-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M101 Telemetry
    {
        micant::abi::MicaM101Telemetry tel{};
        BOOL qOk = QueryM101TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M101_MAGIC &&
            tel.knownDllCount == 118u && tel.apiSetCount >= 133u && tel.wdkExportCount == 440u &&
            tel.tbsHandlesActive == 0u && tel.wscHandlesActive == 0u && tel.davHandlesActive == 0u &&
            tel.reclaimedTbs >= 1u && tel.reclaimedWsc >= 1u && tel.reclaimedDav >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkRegAltCalls >= 10u && tel.tpmCommandsSubmitted >= 2u && tel.cscEnabled == 1u) {
            printStr("  [PASS] Test 8: Zero-Leak M101 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" tbs="); printU32(tel.tbsOps);
            printStr(" wsc="); printU32(tel.wscOps);
            printStr(" dav="); printU32(tel.davOps);
            printStr(" csc="); printU32(tel.cscOps);
            printStr(" wdk="); printU32(tel.wdkRegAltCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedTbs); printStr("/"); printU32(tel.reclaimedWsc); printStr("/"); printU32(tel.reclaimedDav);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M101 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 101] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
