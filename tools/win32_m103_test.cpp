// ============================================================================
// MicaNT: Milestone 103 Verification Suite (tools/win32_m103_test.cpp)
// Zero direct syscalls! Tests:
//   Test 1: Sovereign msdmo.dll (123rd) 88B DMO_MEDIA_TYPE + GuidToStr + GetName
//   Test 2: Sovereign ddraw.dll (124th) 0xF4 23-Slot IDirectDraw + Clipper
//   Test 3: Sovereign dcomp.dll (125th) 0xF6 27-Slot IDCompositionDevice + Surface
//   Test 4: Sovereign dciman32.dll (126th) 0xF8 88B DCISURFACEINFO + WinWatch
//   Test 5: Unmodified retail C++23 unmod_m103_cxx23.exe (Exit=0x00000103)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xF4/0xF6/0xF8 Auto-Reclaim
//   Test 7: LANDMARK 456-WDK RunOnce + SDControl + ValidRelSD + UTF8Ex Audit
//   Test 8: Zero-Leak M103 Telemetry (DLLs=126 ApiSets=141 WDK=456)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dmo_dd_dc_dci103.hpp"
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
__declspec(dllimport) BOOL     QueryM103TelemetryMica(micant::abi::MicaM103Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// msdmo.dll (123rd)
__declspec(dllimport) int32_t  MoCreateMediaType(void** ppmt, uint32_t cbFormat) noexcept;
__declspec(dllimport) int32_t  MoDuplicateMediaType(void** ppmtDest, const void* pmtSrc) noexcept;
__declspec(dllimport) int32_t  MoDeleteMediaType(void* pmt) noexcept;
__declspec(dllimport) int32_t  DMOGetName(const void* clsid, uint16_t szName[80]) noexcept;

// ddraw.dll (124th)
__declspec(dllimport) int32_t  DirectDrawCreate(void* guid, void** dd, void* unk) noexcept;
__declspec(dllimport) int32_t  DirectDrawCreateClipper(uint32_t fl, void** clip, void* unk) noexcept;

// dcomp.dll (125th)
__declspec(dllimport) int32_t  DCompositionCreateDevice(void* dxgi, const void* iid, void** dev) noexcept;
__declspec(dllimport) int32_t  DCompositionCreateSurfaceHandle(uint32_t access, void* sa, void** outH) noexcept;

// dciman32.dll (126th)
__declspec(dllimport) void*    DCIOpenProvider() noexcept;
__declspec(dllimport) void     DCICloseProvider(void* hdc) noexcept;
__declspec(dllimport) int32_t  DCICreatePrimary(void* hdc, void** surf) noexcept;
__declspec(dllimport) void     DCIDestroy(void* surf) noexcept;
__declspec(dllimport) void*    WinWatchOpen(void* hwnd) noexcept;
__declspec(dllimport) void     WinWatchClose(void* ww) noexcept;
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
    static constexpr char kNeedle[] = "m103-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

struct ComObj { void** vtbl; };
inline uint32_t comRelease(void* obj) noexcept {
    auto* c = static_cast<ComObj*>(obj);
    return reinterpret_cast<uint32_t(*)(void*) noexcept>(c->vtbl[2])(obj);
}

struct ApWorkerCtx { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    for (int k = 0; k < 4; ++k) {
        void* dd = nullptr; void* hSurf = nullptr; void* ww = nullptr;
        if (DirectDrawCreate(nullptr, &dd, nullptr) != 0 || !dd) return 1u;
        if (DCompositionCreateSurfaceHandle(3u, nullptr, &hSurf) != 0 || !hSurf) return 2u;
        ww = WinWatchOpen(nullptr);
        if (!ww) return 3u;
        comRelease(dd);
        if (!CloseHandle(hSurf)) return 4u;
        WinWatchClose(ww);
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

    // Leak-child mode: intentionally leak 1 handle of each M103 tag (0xF4, 0xF6, 0xF8) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* dd = nullptr; void* hSurf = nullptr; void* hdc = nullptr;
        (void)DirectDrawCreate(nullptr, &dd, nullptr);
        (void)DCompositionCreateSurfaceHandle(3u, nullptr, &hSurf);
        hdc = DCIOpenProvider();
        ExitProcess((dd && hSurf && hdc) ? 0xA3u : 1u);
    }

    printStr("=== [MILESTONE 103] 126 Known DLLs (msdmo/ddraw/dcomp/dciman32) + 141 API-Sets + LANDMARK 456-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign msdmo.dll (123rd)
    {
        void* mt = nullptr; void* dup = nullptr;
        uint16_t nm[80]{}; uint32_t g[4]{ 1,2,3,4 };
        int32_t s1 = MoCreateMediaType(&mt, 24u);
        int32_t s2 = (s1 == 0 && mt) ? MoDuplicateMediaType(&dup, mt) : -1;
        int32_t s3 = DMOGetName(g, nm);
        int32_t s4 = dup ? MoDeleteMediaType(dup) : -1;
        int32_t s5 = mt ? MoDeleteMediaType(mt) : -1;
        if (s1 == 0 && s2 == 0 && s3 == 0 && nm[0] == 'M' && s4 == 0 && s5 == 0) {
            printStr("  [PASS] Test 1: Sovereign msdmo.dll (123rd) 88B DMO_MEDIA_TYPE + DMOGetName\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: msdmo.dll failed\n");
        }
    }

    // Test 2: Sovereign ddraw.dll (124th)
    {
        void* dd = nullptr; void* clip = nullptr;
        int32_t s1 = DirectDrawCreate(nullptr, &dd, nullptr);
        uint32_t hz = 0u;
        int32_t s2 = (s1 == 0 && dd) ? reinterpret_cast<int32_t(*)(void*, uint32_t*) noexcept>(static_cast<ComObj*>(dd)->vtbl[15])(dd, &hz) : -1;
        int32_t s3 = DirectDrawCreateClipper(0u, &clip, nullptr);
        if (clip) comRelease(clip);
        if (dd) comRelease(dd);
        if (s1 == 0 && s2 == 0 && hz == 60u && s3 == 0 && clip) {
            printStr("  [PASS] Test 2: Sovereign ddraw.dll (124th) 0xF4 23-Slot IDirectDraw hz=60 + Clipper\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: ddraw.dll failed\n");
        }
    }

    // Test 3: Sovereign dcomp.dll (125th)
    {
        void* dc = nullptr; void* hSurf = nullptr;
        int32_t s1 = DCompositionCreateDevice(nullptr, nullptr, &dc);
        int32_t s2 = (s1 == 0 && dc) ? reinterpret_cast<int32_t(*)(void*) noexcept>(static_cast<ComObj*>(dc)->vtbl[3])(dc) : -1;
        int32_t valid = 0;
        int32_t s3 = (s1 == 0 && dc) ? reinterpret_cast<int32_t(*)(void*, int32_t*) noexcept>(static_cast<ComObj*>(dc)->vtbl[26])(dc, &valid) : -1;
        int32_t s4 = DCompositionCreateSurfaceHandle(3u, nullptr, &hSurf);
        BOOL cl = hSurf ? CloseHandle(hSurf) : 0;
        if (dc) comRelease(dc);
        if (s1 == 0 && s2 == 0 && s3 == 0 && valid == 1 && s4 == 0 && hSurf &&
            ((reinterpret_cast<uint64_t>(hSurf) & 0xFF000000ULL) == micant::abi::MICA_DCOMP_HANDLE_TAG) && cl) {
            printStr("  [PASS] Test 3: Sovereign dcomp.dll (125th) 0xF6 27-Slot IDCompositionDevice + Surface\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: dcomp.dll failed\n");
        }
    }

    // Test 4: Sovereign dciman32.dll (126th)
    {
        void* hdc = DCIOpenProvider();
        void* surf = nullptr;
        int32_t s1 = hdc ? DCICreatePrimary(hdc, &surf) : -1;
        uint32_t w = surf ? reinterpret_cast<const uint32_t*>(surf)[6] : 0u;
        uint32_t h = surf ? reinterpret_cast<const uint32_t*>(surf)[7] : 0u;
        if (surf) DCIDestroy(surf);
        if (hdc) DCICloseProvider(hdc);
        void* ww = WinWatchOpen(nullptr);
        bool tagOk = hdc && ww &&
                     ((reinterpret_cast<uint64_t>(hdc) & 0xFF000000ULL) == micant::abi::MICA_DCI_HANDLE_TAG) &&
                     ((reinterpret_cast<uint64_t>(ww)  & 0xFF000000ULL) == micant::abi::MICA_DCI_HANDLE_TAG);
        if (ww) WinWatchClose(ww);
        if (tagOk && s1 == 0 && w == 1920u && h == 1080u) {
            printStr("  [PASS] Test 4: Sovereign dciman32.dll (126th) 0xF8 88B DCISURFACEINFO 1920x1080 + WinWatch\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: dciman32.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m103_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','3','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x103u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '3') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m103_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m103_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xF4/0xF6/0xF8 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','0','3','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','3','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','3','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA3u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xF4/0xF6/0xF8 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 456-WDK RunOnce + SDControl + ValidRelSD + UTF8Ex Audit
    {
        micant::abi::MicaM103WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M103_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M103_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 456u && rep.runOnceSyncOk == 1u && rep.runOnceExecCount == 1u &&
            rep.runOnceContextVal == 0x10304560u && rep.sdControlBefore == 0x8000u &&
            rep.sdControlAfter == 0x8404u && rep.validRelSdOk == 1u && rep.utf8InitLen == 15u) {
            printStr("  [PASS] Test 7: LANDMARK 456-WDK RunOnce+SDControl+ValidRelSD+UTF8Ex Audit (ro=");
            printU32(rep.runOnceExecCount); printStr(" sd="); printHex32(rep.sdControlAfter);
            printStr(" u8="); printU32(rep.utf8InitLen); printStr("B)\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 456-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M103 Telemetry
    {
        micant::abi::MicaM103Telemetry tel{};
        BOOL qOk = QueryM103TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M103_MAGIC &&
            tel.knownDllCount == 126u && tel.apiSetCount >= 141u && tel.wdkExportCount == 456u &&
            tel.ddrawHandlesActive == 0u && tel.dcompHandlesActive == 0u && tel.dciHandlesActive == 0u &&
            tel.reclaimedDDraw >= 1u && tel.reclaimedDComp >= 1u && tel.reclaimedDci >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkRunOnceSdCalls >= 12u && tel.totalDCompCommits >= 2u) {
            printStr("  [PASS] Test 8: Zero-Leak M103 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dmo="); printU32(tel.dmoOps);
            printStr(" dd="); printU32(tel.ddrawOps);
            printStr(" dc="); printU32(tel.dcompOps);
            printStr(" dci="); printU32(tel.dciOps);
            printStr(" wdk="); printU32(tel.wdkRunOnceSdCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDDraw); printStr("/"); printU32(tel.reclaimedDComp); printStr("/"); printU32(tel.reclaimedDci);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M103 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 103] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
