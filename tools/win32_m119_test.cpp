// ============================================================================
// MicaNT: Milestone 119 LANDMARK Suite (tools/win32_m119_test.cpp)
// LANDMARK #190 Known DLLs + 205 API-Sets + LANDMARK 584 WDK + 621/621!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign d3dcompiler_40.dll (187th) D3DCompile + Disassemble + Strip
//   Test 2: Sovereign dsuiext.dll (188th) DsBrowseForContainerW + 0xFF2B DsGetIcon
//   Test 3: Sovereign riched20.dll (189th) CreateTextServices COM + 0xFF2C Release
//   Test 4: Sovereign odbcbcp.dll (#190 LANDMARK!) 0xFF2D bcp_initW + sendrow + done
//   Test 5: Unmodified retail C++23 unmod_m119_cxx23.exe (Exit=0x00000119)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF2B/0xFF2C/0xFF2D Auto-Reclaim
//   Test 7: LANDMARK 584-WDK RemLockWait+Controller+IntTime+Delay+WaitMult Audit
//   Test 8: Zero-Leak M119 Telemetry (DLLs=190 ApiSets=205 WDK=584)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc40_dsui_rich_bcp119.hpp"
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
struct BlobObjRaw { void** lpVtbl; };
struct TextSvcRaw { void** lpVtbl; uint32_t refCount; uint32_t msgCount; uint64_t kHandle; };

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
__declspec(dllimport) BOOL     QueryM119TelemetryMica(micant::abi::MicaM119Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// d3dcompiler_40.dll (187th)
__declspec(dllimport) int32_t  D3DCompile(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;
__declspec(dllimport) int32_t  D3DDisassemble(const void* s, size_t l, uint32_t fl, const char* cmt, void** ppOut) noexcept;
__declspec(dllimport) int32_t  D3DStripShader(const void* s, size_t l, uint32_t fl, void** ppOut) noexcept;

// dsuiext.dll (188th)
__declspec(dllimport) int32_t  DsBrowseForContainerW(void* pInfo) noexcept;
__declspec(dllimport) void*    DsGetIcon(uint32_t flags, const uint16_t* cls, int32_t cx, int32_t cy) noexcept;
__declspec(dllimport) int32_t  DsGetFriendlyClassName(const uint16_t* cls, uint16_t* buf, uint32_t cch) noexcept;

// riched20.dll (189th)
__declspec(dllimport) int32_t  CreateTextServices(void* outer, void* host, void** ppUnk) noexcept;

// odbcbcp.dll (#190 LANDMARK!)
__declspec(dllimport) int16_t  bcp_initW(void* hdbc, const uint16_t* tbl, const uint16_t* dataF, const uint16_t* errF, int32_t dir) noexcept;
__declspec(dllimport) int16_t  bcp_sendrow(void* hdbc) noexcept;
__declspec(dllimport) int32_t  bcp_batch(void* hdbc) noexcept;
__declspec(dllimport) int32_t  bcp_done(void* hdbc) noexcept;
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
using GetPtrFn  = void*    (*)(void*) noexcept;
using GetSizeFn = size_t   (*)(void*) noexcept;
using TxMsgFn   = int32_t  (*)(void*, uint32_t, uintptr_t, intptr_t, intptr_t*) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m119-leak";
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
        void* hIcon = DsGetIcon(0u, nullptr, 32, 32);
        if (!hIcon || (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hIcon)) & 0xFFFF0000ULL) != micant::abi::MICA_DSUI_HANDLE_TAG) return 1u;

        void* pTs = nullptr;
        if (CreateTextServices(nullptr, nullptr, &pTs) != 0 || !pTs) return 2u;
        auto* ts = static_cast<TextSvcRaw*>(pTs);
        if ((ts->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_RICHED_HANDLE_TAG) return 3u;

        void* hdbc = reinterpret_cast<void*>(static_cast<uintptr_t>(0x119000ULL + (ctx->idx * 16u) + static_cast<uint32_t>(k)));
        if (bcp_initW(hdbc, nullptr, nullptr, nullptr, 2) != 1) return 4u;

        // Close DSUI icon via Win32 CloseHandle (tests AP NtClose 0xFF2B!), BCP via bcp_done, RichEdit via COM Release!
        if (!CloseHandle(hIcon)) return 5u;
        if (bcp_done(hdbc) < 1) return 6u;
        reinterpret_cast<ReleaseFn>(ts->lpVtbl[2])(pTs);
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF2B, 0xFF2C, 0xFF2D) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* hIcon = DsGetIcon(0u, nullptr, 16, 16);
        void* pTs   = nullptr;
        (void)CreateTextServices(nullptr, nullptr, &pTs);
        int16_t rBcp = bcp_initW(reinterpret_cast<void*>(static_cast<uintptr_t>(0xDEAD119ULL)), nullptr, nullptr, nullptr, 2);
        ExitProcess((hIcon && pTs && rBcp == 1) ? 0xB3u : 1u);
    }

    printStr("=== [MILESTONE 119 LANDMARK #190 DLLs] d3dcompiler_40/dsuiext/riched20/odbcbcp + 205 API-Sets + 584-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dcompiler_40.dll (187th)
    {
        void* code = nullptr; void* err = nullptr; void* dis = nullptr; void* strp = nullptr;
        int32_t hr1 = D3DCompile("float4 main():SV_Target{return 1;}", 34u, "s.hlsl", nullptr, nullptr, "main", "ps_4_0", 0u, 0u, &code, &err);
        bool ok1 = false;
        if (hr1 == 0 && code) {
            auto* b = static_cast<BlobObjRaw*>(code);
            auto* ptr = static_cast<const uint8_t*>(reinterpret_cast<GetPtrFn>(b->lpVtbl[3])(code));
            size_t sz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4])(code);
            ok1 = (ptr && sz >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
            if (ok1 && D3DDisassemble(ptr, sz, 0u, nullptr, &dis) == 0 && dis &&
                D3DStripShader(ptr, sz, 0u, &strp) == 0 && strp) {
                auto* db = static_cast<BlobObjRaw*>(dis);
                auto* sb = static_cast<BlobObjRaw*>(strp);
                ok1 = (reinterpret_cast<GetSizeFn>(db->lpVtbl[4])(dis) >= 16u &&
                       reinterpret_cast<GetSizeFn>(sb->lpVtbl[4])(strp) == sz);
                reinterpret_cast<ReleaseFn>(db->lpVtbl[2])(dis);
                reinterpret_cast<ReleaseFn>(sb->lpVtbl[2])(strp);
            }
            reinterpret_cast<ReleaseFn>(b->lpVtbl[2])(code);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dcompiler_40.dll (187th) D3DCompile + Disassemble + Strip\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dcompiler_40.dll failed\n");
        }
    }

    // Test 2: Sovereign dsuiext.dll (188th)
    {
        uint32_t dbi[16]{};
        dbi[0] = sizeof(dbi);
        int32_t br = DsBrowseForContainerW(dbi);
        uint16_t nameBuf[32]{};
        int32_t fn = DsGetFriendlyClassName(nullptr, nameBuf, 32u);
        void* hIcon = DsGetIcon(0u, nullptr, 32, 32);
        bool tagOk = hIcon && ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hIcon)) & 0xFFFF0000ULL) == micant::abi::MICA_DSUI_HANDLE_TAG);
        BOOL cl = hIcon ? CloseHandle(hIcon) : 0;
        if (br == 1 && fn == 0 && nameBuf[0] == 'U' && tagOk && cl) {
            printStr("  [PASS] Test 2: Sovereign dsuiext.dll (188th) DsBrowseForContainerW + 0xFF2B DsGetIcon\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: dsuiext.dll failed\n");
        }
    }

    // Test 3: Sovereign riched20.dll (189th)
    {
        void* pTs = nullptr;
        int32_t hr1 = CreateTextServices(nullptr, nullptr, &pTs);
        bool ok3 = false;
        if (hr1 == 0 && pTs) {
            auto* ts = static_cast<TextSvcRaw*>(pTs);
            bool tagOk = ((ts->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_RICHED_HANDLE_TAG);
            intptr_t lres = 0;
            int32_t hr2 = reinterpret_cast<TxMsgFn>(ts->lpVtbl[3])(pTs, 0x000Eu, 0u, 0, &lres);
            uint32_t rem = reinterpret_cast<ReleaseFn>(ts->lpVtbl[2])(pTs);
            ok3 = (tagOk && hr2 == 0 && lres == 1 && rem == 0u);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign riched20.dll (189th) CreateTextServices COM + 0xFF2C Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: riched20.dll failed\n");
        }
    }

    // Test 4: Sovereign odbcbcp.dll (#190 LANDMARK!)
    {
        void* hdbc = reinterpret_cast<void*>(static_cast<uintptr_t>(0x1900001ULL));
        int16_t r1 = bcp_initW(hdbc, nullptr, nullptr, nullptr, 2);
        int16_t r2 = bcp_sendrow(hdbc);
        int32_t r3 = bcp_batch(hdbc);
        int32_t r4 = bcp_done(hdbc);
        if (r1 == 1 && r2 == 1 && r3 == 1 && r4 == 1) {
            printStr("  [PASS] Test 4: Sovereign odbcbcp.dll (#190 LANDMARK!) 0xFF2D bcp_initW + sendrow + done\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: odbcbcp.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m119_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','9','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x119u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '9') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m119_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m119_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF2B/0xFF2C/0xFF2D Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','9','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','9','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','9','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB3u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF2B/0xFF2C/0xFF2D Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 584-WDK RemLockWait+Controller+IntTime+Delay+WaitMult Audit
    {
        micant::abi::MicaM119WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M119_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M119_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 584u && rep.remLockWaitOk == 1u && rep.controllerOk == 1u &&
            rep.timeAndDelayOk == 1u && rep.waitMultipleOk == 1u && rep.interruptTimeLo > 0u) {
            printStr("  [PASS] Test 7: LANDMARK 584-WDK RemLockWait+Controller+IntTime+Delay+WaitMult Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 584-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M119 Telemetry (LANDMARK #190 Known DLLs & 205 API-Sets & 584 WDK!)
    {
        micant::abi::MicaM119Telemetry tel{};
        BOOL qOk = QueryM119TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M119_MAGIC &&
            tel.knownDllCount == 190u && tel.apiSetCount >= 205u && tel.wdkExportCount == 584u &&
            tel.dsuiActive == 0u && tel.richedActive == 0u && tel.bcpActive == 0u &&
            tel.reclaimedDsui >= 1u && tel.reclaimedRiched >= 1u && tel.reclaimedBcp >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk584Calls >= 8u &&
            tel.dsuiOpened >= 18u && tel.richedOpened >= 19u && tel.bcpOpened >= 19u) {
            printStr("  [PASS] Test 8: Zero-Leak M119 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" d3dc="); printU32(tel.d3dc40Ops);
            printStr(" dsui="); printU32(tel.dsuiOps);
            printStr(" rich="); printU32(tel.richedOps);
            printStr(" bcp="); printU32(tel.bcpOps);
            printStr(" wdk="); printU32(tel.wdk584Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDsui); printStr("/"); printU32(tel.reclaimedRiched); printStr("/"); printU32(tel.reclaimedBcp);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M119 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 119 LANDMARK #190 DLLs] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
