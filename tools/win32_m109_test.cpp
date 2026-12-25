// ============================================================================
// MicaNT: Milestone 109 Verification Suite (tools/win32_m109_test.cpp)
// DOUBLE LANDMARK: 150 Known DLLs & 504 WDK Exports (500+!) + 500 IAT + 541/541!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign wdsclientapi.dll (147th) 0xFF0D Session + FindFirstImage
//   Test 2: Sovereign evr.dll (148th) 0xFF0E Presenter/Mixer + MFCopyImage
//   Test 3: Sovereign p2p.dll (149th) 0xFF0F PeerGraphStartup + Create/Status
//   Test 4: Sovereign schannel.dll (#150 LANDMARK!) TLS KeySize + PRNG + X509
//   Test 5: Unmodified retail C++23 unmod_m109_cxx23.exe (Exit=0x00000109)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF0D/0xFF0E/0xFF0F Auto-Reclaim
//   Test 7: LANDMARK 504-WDK (500+!) MmGetSystemRoutineAddress+Watchdog+8.3 Audit
//   Test 8: Zero-Leak M109 Telemetry (DLLs=150 ApiSets=165 WDK=504)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/wds_evr_p2p_sch109.hpp"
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
__declspec(dllimport) BOOL     QueryM109TelemetryMica(micant::abi::MicaM109Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// wdsclientapi.dll (147th)
__declspec(dllimport) int32_t  WdsCliCreateSession(uint16_t* srv, void* cred, void** ph) noexcept;
__declspec(dllimport) int32_t  WdsCliClose(void* h) noexcept;
__declspec(dllimport) int32_t  WdsCliFindFirstImage(void* hSess, void** phFind) noexcept;
__declspec(dllimport) int32_t  WdsCliGetImageArchitecture(void* hIfh, uint32_t* arch) noexcept;

// evr.dll (148th)
__declspec(dllimport) int32_t  MFCreateVideoRenderer(const void* riid, void** ppv) noexcept;
__declspec(dllimport) int32_t  MFCopyImage(uint8_t* dst, int32_t ds, const uint8_t* src, int32_t ss, uint32_t w, uint32_t h) noexcept;

// p2p.dll (149th)
__declspec(dllimport) int32_t  PeerGroupStartup(uint16_t ver, void* pv) noexcept;
__declspec(dllimport) int32_t  PeerGroupShutdown() noexcept;
__declspec(dllimport) int32_t  PeerGroupCreate(void* p, void** ph) noexcept;
__declspec(dllimport) int32_t  PeerGroupClose(void* h) noexcept;

// schannel.dll (#150 LANDMARK!)
__declspec(dllimport) int32_t  SslEmptyCacheW(uint16_t* target, uint32_t flags) noexcept;
__declspec(dllimport) uint32_t SslGetMaximumKeySize(uint32_t res) noexcept;
__declspec(dllimport) void     SslGenerateRandomBits(uint8_t* buf, int32_t len) noexcept;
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
    static constexpr char kNeedle[] = "m109-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

struct ComIUnk {
    struct Vtbl {
        int32_t  (*QI)(void*, const void*, void**) noexcept;
        uint32_t (*AddRef)(void*) noexcept;
        uint32_t (*Release)(void*) noexcept;
    }* vtbl;
};

struct ApWorkerCtx { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    uint16_t srv[] = { 'w','d','s','a','p',0 };
    for (int k = 0; k < 4; ++k) {
        void* hWds = nullptr; void* pEvr = nullptr; void* hGrp = nullptr;
        if (WdsCliCreateSession(srv, nullptr, &hWds) != 0 || !hWds) return 1u;
        if (MFCreateVideoRenderer(nullptr, &pEvr) != 0 || !pEvr) return 2u;
        if (PeerGroupCreate(nullptr, &hGrp) != 0 || !hGrp) return 3u;
        if ((reinterpret_cast<uint64_t>(hWds) & 0xFFFF0000ULL) != micant::abi::MICA_WDS_HANDLE_TAG) return 4u;
        if ((reinterpret_cast<uint64_t>(hGrp) & 0xFFFF0000ULL) != micant::abi::MICA_P2P_HANDLE_TAG) return 5u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hWds)) return 6u;
        static_cast<ComIUnk*>(pEvr)->vtbl->Release(pEvr);
        if (PeerGroupClose(hGrp) != 0) return 7u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF0D, 0xFF0E, 0xFF0F) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        uint16_t srv[] = { 'l','e','a','k',0 };
        void* hWds = nullptr; void* pEvr = nullptr; void* hGrp = nullptr;
        (void)WdsCliCreateSession(srv, nullptr, &hWds);
        (void)MFCreateVideoRenderer(nullptr, &pEvr);
        (void)PeerGroupCreate(nullptr, &hGrp);
        ExitProcess((hWds && pEvr && hGrp) ? 0xA9u : 1u);
    }

    printStr("=== [MILESTONE 109 DOUBLE LANDMARK] 150 Known DLLs (wdsclientapi/evr/p2p/schannel#150!) + 165 API-Sets + LANDMARK 504-WDK (500+!) ===\n");
    int passed = 0;

    // Test 1: Sovereign wdsclientapi.dll (147th)
    {
        uint16_t srv[] = { 'w','d','s','0','1',0 };
        void* hSess = nullptr; void* hFind = nullptr;
        int32_t r1 = WdsCliCreateSession(srv, nullptr, &hSess);
        bool tagOk = hSess && ((reinterpret_cast<uint64_t>(hSess) & 0xFFFF0000ULL) == micant::abi::MICA_WDS_HANDLE_TAG);
        int32_t r2 = hSess ? WdsCliFindFirstImage(hSess, &hFind) : -1;
        uint32_t arch = 0u;
        int32_t r3 = hFind ? WdsCliGetImageArchitecture(hFind, &arch) : -1;
        int32_t c1 = hFind ? WdsCliClose(hFind) : -1;
        int32_t c2 = hSess ? WdsCliClose(hSess) : -1;
        if (r1 == 0 && tagOk && r2 == 0 && r3 == 0 && arch == 9u && c1 == 0 && c2 == 0) {
            printStr("  [PASS] Test 1: Sovereign wdsclientapi.dll (147th) 0xFF0D Session + FindFirstImage\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: wdsclientapi.dll failed\n");
        }
    }

    // Test 2: Sovereign evr.dll (148th)
    {
        void* pEvr = nullptr;
        int32_t r1 = MFCreateVideoRenderer(nullptr, &pEvr);
        uint8_t s[8] = { 0x11,0x22,0x33,0x44, 0x55,0x66,0x77,0x88 };
        uint8_t d[8]{};
        int32_t r2 = MFCopyImage(d, 4, s, 4, 4u, 2u);
        if (pEvr) static_cast<ComIUnk*>(pEvr)->vtbl->Release(pEvr);
        if (r1 == 0 && pEvr && r2 == 0 && d[0] == 0x11 && d[7] == 0x88) {
            printStr("  [PASS] Test 2: Sovereign evr.dll (148th) 0xFF0E VideoRenderer + MFCopyImage\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: evr.dll failed\n");
        }
    }

    // Test 3: Sovereign p2p.dll (149th)
    {
        uint16_t pv[2]{};
        int32_t r1 = PeerGroupStartup(1u, pv);
        void* hGrp = nullptr;
        int32_t r2 = PeerGroupCreate(nullptr, &hGrp);
        bool tagOk = hGrp && ((reinterpret_cast<uint64_t>(hGrp) & 0xFFFF0000ULL) == micant::abi::MICA_P2P_HANDLE_TAG);
        int32_t r3 = hGrp ? PeerGroupClose(hGrp) : -1;
        int32_t r4 = PeerGroupShutdown();
        if (r1 == 0 && pv[1] >= 1u && r2 == 0 && tagOk && r3 == 0 && r4 == 0) {
            printStr("  [PASS] Test 3: Sovereign p2p.dll (149th) 0xFF0F PeerGroupStartup + Create/Close\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: p2p.dll failed\n");
        }
    }

    // Test 4: Sovereign schannel.dll (#150 LANDMARK!)
    {
        int32_t s1 = SslEmptyCacheW(nullptr, 0u);
        uint32_t kb = SslGetMaximumKeySize(0u);
        uint8_t rnd[8]{};
        SslGenerateRandomBits(rnd, 8);
        bool nz = (rnd[0] | rnd[1] | rnd[2] | rnd[3] | rnd[4] | rnd[5] | rnd[6] | rnd[7]) != 0u;
        if (s1 == 1 && kb == 4096u && nz) {
            printStr("  [PASS] Test 4: Sovereign schannel.dll (#150 LANDMARK!) TLS 4096b + PRNG + Cache\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: schannel.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m109_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','9','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x109u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '9') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m109_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m109_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF0D/0xFF0E/0xFF0F Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','0','9','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','9','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','9','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA9u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF0D/0xFF0E/0xFF0F Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 504-WDK (500+!) MmGetSystemRoutineAddress + Watchdog + 8.3 Audit
    {
        micant::abi::MicaM109WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M109_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M109_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 504u && rep.dynRoutineOk == 1u && rep.sysSizeCpuOk == 1u &&
            rep.watchdogDevOk == 1u && rep.dosAnsiOk == 1u && rep.maxProcessors >= 4u) {
            printStr("  [PASS] Test 7: LANDMARK 504-WDK (500+!) DynRoutine+SysSize+Watchdog+8.3 Audit (cpus=");
            printU32(rep.maxProcessors); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 504-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M109 Telemetry (DOUBLE LANDMARK: 150 DLLs & 504 WDK!)
    {
        micant::abi::MicaM109Telemetry tel{};
        BOOL qOk = QueryM109TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M109_MAGIC &&
            tel.knownDllCount == 150u && tel.apiSetCount >= 165u && tel.wdkExportCount == 504u &&
            tel.wdsHandlesActive == 0u && tel.evrHandlesActive == 0u && tel.p2pHandlesActive == 0u &&
            tel.reclaimedWds >= 1u && tel.reclaimedEvr >= 1u && tel.reclaimedP2p >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk504LandmarkCalls >= 8u &&
            tel.wdsObjectsOpened >= 20u && tel.evrObjectsOpened >= 20u && tel.p2pObjectsOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M109 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" wds="); printU32(tel.wdsOps);
            printStr(" evr="); printU32(tel.evrOps);
            printStr(" p2p="); printU32(tel.p2pOps);
            printStr(" sch="); printU32(tel.schannelOps);
            printStr(" wdk="); printU32(tel.wdk504LandmarkCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedWds); printStr("/"); printU32(tel.reclaimedEvr); printStr("/"); printU32(tel.reclaimedP2p);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M109 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 109 DOUBLE LANDMARK] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
