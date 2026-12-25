// ============================================================================
// MicaNT: Milestone 115 Verification Suite (tools/win32_m115_test.cpp)
// 174 Known DLLs + 189 API-Sets + LANDMARK 552 WDK (548 IAT) + 589/589!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign mi.dll (171st) 0xFF1F MI_Application + MI_Session Lifecycle
//   Test 2: Sovereign uiautomationcore.dll (172nd) 0xFF20 RootNode + Event + LookupId
//   Test 3: Sovereign dinput.dll (173rd) 0xFF21 COM IDirectInputA Lifecycle
//   Test 4: Sovereign quartz.dll (174th) AMGetErrorTextA/W + AmpFactorToDB/DBToAmpFactor
//   Test 5: Unmodified retail C++23 unmod_m115_cxx23.exe (Exit=0x00000115)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF1F/0xFF20/0xFF21 Auto-Reclaim
//   Test 7: LANDMARK 552-WDK DevStack+InvalPnP+MapCache+CancelSpinLock Audit
//   Test 8: Zero-Leak M115 Telemetry (DLLs=174 ApiSets=189 WDK=552)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mi_uia_di_qtz115.hpp"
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

struct MiSessionRaw;
struct MiAppRaw;
struct MiSessionFTRaw {
    uint32_t (*Close)(MiSessionRaw*, void*, void (*)(void*)) noexcept;
    uint32_t (*GetApplication)(MiSessionRaw*, MiAppRaw*) noexcept;
    void* reserved[14];
};
struct MiAppFTRaw {
    uint32_t (*Close)(MiAppRaw*) noexcept;
    uint32_t (*NewSession)(MiAppRaw*, const wchar_t*, const wchar_t*, void*, void*, void**, MiSessionRaw*) noexcept;
    void* reserved[9];
};
struct MiAppRaw     { uint64_t reserved1; intptr_t reserved2; const MiAppFTRaw* ft; };
struct MiSessionRaw { uint64_t reserved1; intptr_t reserved2; const MiSessionFTRaw* ft; };

struct ComObjRaw { void** lpVtbl; uint32_t refCount; uint32_t version; uint64_t kHandle; };
struct GuidRaw   { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };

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
__declspec(dllimport) BOOL     QueryM115TelemetryMica(micant::abi::MicaM115Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// mi.dll (171st)
__declspec(dllimport) uint32_t MI_Application_InitializeV1(uint32_t flags, const wchar_t* appId, void** extErr, MiAppRaw* app) noexcept;

// uiautomationcore.dll (172nd)
__declspec(dllimport) int32_t  UiaClientsAreListening() noexcept;
__declspec(dllimport) int32_t  UiaGetRootNode(void** huianode) noexcept;
__declspec(dllimport) int32_t  UiaNodeRelease(void* huianode) noexcept;
__declspec(dllimport) int32_t  UiaAddEvent(void* node, int32_t evId, void* cb, int32_t scope, int32_t* props, int32_t nProps, void* cr, void** ev) noexcept;
__declspec(dllimport) int32_t  UiaRemoveEvent(void* ev) noexcept;
__declspec(dllimport) int32_t  UiaLookupId(int32_t type, const GuidRaw* guid) noexcept;

// dinput.dll (173rd)
__declspec(dllimport) int32_t  DirectInputCreateA(void* hinst, uint32_t ver, void** ppDI, void* outer) noexcept;

// quartz.dll (174th)
__declspec(dllimport) uint32_t AMGetErrorTextA(int32_t hr, char* buf, uint32_t maxLen) noexcept;
__declspec(dllimport) uint32_t AMGetErrorTextW(int32_t hr, wchar_t* buf, uint32_t maxLen) noexcept;
__declspec(dllimport) int32_t  AmpFactorToDB(uint32_t lFactor) noexcept;
__declspec(dllimport) uint32_t DBToAmpFactor(int32_t lDB) noexcept;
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

using ReleaseFn = uint32_t (*)(void*) noexcept;
using EnumDevFn = int32_t  (*)(void*, uint32_t, void*, void*, uint32_t) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m115-leak";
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
    for (int k = 0; k < 4; ++k) {
        MiAppRaw app{};
        void* uiaNode = nullptr;
        void* pDI = nullptr;
        if (MI_Application_InitializeV1(0u, nullptr, nullptr, &app) != 0u || !app.ft) return 1u;
        if (UiaGetRootNode(&uiaNode) != 0 || !uiaNode) return 2u;
        if (DirectInputCreateA(nullptr, 0x0700u, &pDI, nullptr) != 0 || !pDI) return 3u;

        auto* rawDi = static_cast<ComObjRaw*>(pDI);
        if ((app.reserved1 & 0xFFFF0000ULL) != micant::abi::MICA_MIAPP_HANDLE_TAG) return 4u;
        if ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(uiaNode)) & 0xFFFF0000ULL) != micant::abi::MICA_UIA_HANDLE_TAG) return 5u;
        if ((rawDi->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_DINPUT7_HANDLE_TAG) return 6u;

        // Close uiaNode via Win32 CloseHandle (tests AP NtClose 0xFF20!), app & pDI via native APIs!
        if (!CloseHandle(uiaNode)) return 7u;
        if (app.ft->Close(&app) != 0u) return 8u;
        auto rel = reinterpret_cast<ReleaseFn>(rawDi->lpVtbl[2]);
        if (rel(pDI) != 0u) return 9u;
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF1F, 0xFF20, 0xFF21) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        MiAppRaw app{};
        void* uiaNode = nullptr;
        void* pDI = nullptr;
        (void)MI_Application_InitializeV1(0u, nullptr, nullptr, &app);
        (void)UiaGetRootNode(&uiaNode);
        (void)DirectInputCreateA(nullptr, 0x0700u, &pDI, nullptr);
        ExitProcess((app.reserved1 && uiaNode && pDI) ? 0xAFu : 1u);
    }

    printStr("=== [MILESTONE 115] mi/uiautomationcore/dinput/quartz (174 DLLs) + 189 API-Sets + LANDMARK 552-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign mi.dll (171st)
    {
        MiAppRaw app{};
        MiSessionRaw sess{};
        uint32_t r1 = MI_Application_InitializeV1(0u, nullptr, nullptr, &app);
        bool tag1 = (r1 == 0u && app.ft && ((app.reserved1 & 0xFFFF0000ULL) == micant::abi::MICA_MIAPP_HANDLE_TAG));
        uint32_t r2 = tag1 ? app.ft->NewSession(&app, nullptr, nullptr, nullptr, nullptr, nullptr, &sess) : 99u;
        bool tag2 = (r2 == 0u && sess.ft && ((sess.reserved1 & 0xFFFF0000ULL) == micant::abi::MICA_MIAPP_HANDLE_TAG));
        uint32_t r3 = tag2 ? sess.ft->Close(&sess, nullptr, nullptr) : 99u;
        uint32_t r4 = tag1 ? app.ft->Close(&app) : 99u;
        if (tag1 && tag2 && r3 == 0u && r4 == 0u) {
            printStr("  [PASS] Test 1: Sovereign mi.dll (171st) 0xFF1F MI_Application + MI_Session Lifecycle\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: mi.dll failed\n");
        }
    }

    // Test 2: Sovereign uiautomationcore.dll (172nd)
    {
        int32_t listen = UiaClientsAreListening();
        void* root = nullptr;
        void* ev = nullptr;
        int32_t hr1 = UiaGetRootNode(&root);
        bool tagOk = (hr1 == 0 && root &&
                      ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(root)) & 0xFFFF0000ULL) == micant::abi::MICA_UIA_HANDLE_TAG));
        int32_t hr2 = tagOk ? UiaAddEvent(root, 20005, nullptr, 4, nullptr, 0, nullptr, &ev) : -1;
        GuidRaw g{ 0x11223344u, 0x5566u, 0x7788u, {1,2,3,4,5,6,7,8} };
        int32_t id = UiaLookupId(0, &g);
        int32_t hr3 = ev ? UiaRemoveEvent(ev) : -1;
        int32_t rel = root ? UiaNodeRelease(root) : 0;
        if (listen == 1 && tagOk && hr2 == 0 && id >= 30001 && hr3 == 0 && rel == 1) {
            printStr("  [PASS] Test 2: Sovereign uiautomationcore.dll (172nd) 0xFF20 RootNode + Event + LookupId\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: uiautomationcore.dll failed\n");
        }
    }

    // Test 3: Sovereign dinput.dll (173rd)
    {
        void* pDI = nullptr;
        int32_t hr = DirectInputCreateA(nullptr, 0x0700u, &pDI, nullptr);
        auto* rawDi = static_cast<ComObjRaw*>(pDI);
        bool tagOk = rawDi && ((rawDi->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_DINPUT7_HANDLE_TAG);
        int32_t hrEn = rawDi ? reinterpret_cast<EnumDevFn>(rawDi->lpVtbl[4])(pDI, 2u, nullptr, nullptr, 0u) : -1;
        uint32_t rc = rawDi ? reinterpret_cast<ReleaseFn>(rawDi->lpVtbl[2])(pDI) : 99u;
        if (hr == 0 && tagOk && hrEn == 0 && rc == 0u) {
            printStr("  [PASS] Test 3: Sovereign dinput.dll (173rd) 0xFF21 COM IDirectInputA Lifecycle\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: dinput.dll failed\n");
        }
    }

    // Test 4: Sovereign quartz.dll (174th)
    {
        char txtA[128]{};
        wchar_t txtW[128]{};
        uint32_t nA = AMGetErrorTextA(0, txtA, 128u);
        uint32_t nW = AMGetErrorTextW(static_cast<int32_t>(0x80004005u), txtW, 128u);
        int32_t dbFull = AmpFactorToDB(65535u);
        int32_t dbHalf = AmpFactorToDB(32768u);
        uint32_t ampFull = DBToAmpFactor(0);
        uint32_t ampMute = DBToAmpFactor(-10000);
        if (nA >= 10u && nW >= 10u && dbFull == 0 && dbHalf <= 0 && ampFull == 65535u && ampMute == 0u) {
            printStr("  [PASS] Test 4: Sovereign quartz.dll (174th) AMGetErrorTextA/W + AmpFactorToDB/DBToAmpFactor\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: quartz.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m115_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','5','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x115u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '5') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m115_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m115_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF1F/0xFF20/0xFF21 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','5','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','5','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','5','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xAFu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF1F/0xFF20/0xFF21 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 552-WDK DevStack+InvalPnP+MapCache+CancelSpinLock Audit
    {
        micant::abi::MicaM115WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M115_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M115_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 552u && rep.devStackOk == 1u && rep.invalPnpOk == 1u &&
            rep.mapCacheOk == 1u && rep.cancelLockOk == 1u && rep.devMatchCount == 3u) {
            printStr("  [PASS] Test 7: LANDMARK 552-WDK DevStack+InvalPnP+MapCache+CancelSpinLock Audit (match=");
            printU32(rep.devMatchCount); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 552-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M115 Telemetry (174 Known DLLs & LANDMARK 552 WDK!)
    {
        micant::abi::MicaM115Telemetry tel{};
        BOOL qOk = QueryM115TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M115_MAGIC &&
            tel.knownDllCount == 174u && tel.apiSetCount >= 189u && tel.wdkExportCount == 552u &&
            tel.miHandlesActive == 0u && tel.uiaHandlesActive == 0u && tel.diHandlesActive == 0u &&
            tel.reclaimedMi >= 1u && tel.reclaimedUia >= 1u && tel.reclaimedDi >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk552Calls >= 8u &&
            tel.miOpened >= 20u && tel.uiaOpened >= 19u && tel.diOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M115 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" mi="); printU32(tel.miOps);
            printStr(" uia="); printU32(tel.uiaOps);
            printStr(" di="); printU32(tel.diOps);
            printStr(" qtz="); printU32(tel.qtzOps);
            printStr(" wdk="); printU32(tel.wdk552Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedMi); printStr("/"); printU32(tel.reclaimedUia); printStr("/"); printU32(tel.reclaimedDi);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M115 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 115] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
