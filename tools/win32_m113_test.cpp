// ============================================================================
// MicaNT: Milestone 113 Verification Suite (tools/win32_m113_test.cpp)
// 166 Known DLLs + 181 API-Sets + LANDMARK 536 WDK (532 IAT) + 573/573!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign rtm.dll (163rd) 0xFF19/0xFF1B Entity + DestEnum
//   Test 2: Sovereign mspatcha.dll (164th) TestApplyPatch + PatchSignature
//   Test 3: Sovereign mapi32.dll (165th) 0xFF1A MAPILogon/Logoff
//   Test 4: Sovereign xinput9_1_0.dll (166th) XInputGetState + Capabilities
//   Test 5: Unmodified retail C++23 unmod_m113_cxx23.exe (Exit=0x00000113)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF19/0xFF1A/0xFF1B Auto-Reclaim
//   Test 7: LANDMARK 536-WDK MdlPfn+MarkPending+TopLevelIrp+Reuse/Cancel+ReqPid/Tid
//   Test 8: Zero-Leak M113 Telemetry (DLLs=166 ApiSets=181 WDK=536)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/rtm_pat_mapi_xi9_113.hpp"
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
__declspec(dllimport) BOOL     QueryM113TelemetryMica(micant::abi::MicaM113Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// rtm.dll (163rd)
__declspec(dllimport) uint32_t RtmRegisterEntity(void* ei, void* em, void* cb, int32_t res, void* prof, void** ph) noexcept;
__declspec(dllimport) uint32_t RtmDeregisterEntity(void* h) noexcept;
__declspec(dllimport) uint32_t RtmCreateDestEnum(void* hRtm, uint32_t tv, uint32_t fl, void* na, uint32_t pid, void** phE) noexcept;
__declspec(dllimport) uint32_t RtmDeleteEnumHandle(void* hRtm, void* hE) noexcept;

// mspatcha.dll (164th)
__declspec(dllimport) int32_t  TestApplyPatchToFileW(const uint16_t* pat, const uint16_t* oldF, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  GetFilePatchSignatureW(const uint16_t* f, uint32_t fl, void* od, uint32_t ic, void* ia, uint32_t rc, void* ra, uint32_t bsz, uint16_t* buf) noexcept;

// mapi32.dll (165th)
__declspec(dllimport) uint32_t MAPILogon(uintptr_t ui, char* prof, char* pwd, uint32_t fl, uint32_t res, uintptr_t* ph) noexcept;
__declspec(dllimport) uint32_t MAPILogoff(uintptr_t h, uintptr_t ui, uint32_t fl, uint32_t res) noexcept;

// xinput9_1_0.dll (166th)
__declspec(dllimport) uint32_t XInputGetState(uint32_t idx, void* pState) noexcept;
__declspec(dllimport) uint32_t XInputGetCapabilities(uint32_t idx, uint32_t fl, void* pCaps) noexcept;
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
    static constexpr char kNeedle[] = "m113-leak";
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
    uint32_t ei[4]{}; uint32_t prof[4]{};
    for (int k = 0; k < 4; ++k) {
        void* hRtm = nullptr; void* hEnum = nullptr; uintptr_t hMapi = 0u;
        if (RtmRegisterEntity(ei, nullptr, nullptr, 0, prof, &hRtm) != 0u || !hRtm) return 1u;
        if (RtmCreateDestEnum(hRtm, 1u, 0u, nullptr, 0u, &hEnum) != 0u || !hEnum) return 2u;
        if (MAPILogon(0u, nullptr, nullptr, 0u, 0u, &hMapi) != 0u || hMapi == 0u) return 3u;
        if ((reinterpret_cast<uint64_t>(hRtm)  & 0xFFFF0000ULL) != micant::abi::MICA_RTM_HANDLE_TAG) return 4u;
        if ((reinterpret_cast<uint64_t>(hEnum) & 0xFFFF0000ULL) != micant::abi::MICA_RTMENUM_HANDLE_TAG) return 5u;
        if ((static_cast<uint64_t>(hMapi)      & 0xFFFF0000ULL) != micant::abi::MICA_MAPI_HANDLE_TAG) return 6u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hEnum)) return 7u;
        if (RtmDeregisterEntity(hRtm) != 0u) return 8u;
        if (MAPILogoff(hMapi, 0u, 0u, 0u) != 0u) return 9u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF19, 0xFF1A, 0xFF1B) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        uint32_t ei[4]{}; uint32_t prof[4]{};
        void* hRtm = nullptr; void* hEnum = nullptr; uintptr_t hMapi = 0u;
        (void)RtmRegisterEntity(ei, nullptr, nullptr, 0, prof, &hRtm);
        if (hRtm) (void)RtmCreateDestEnum(hRtm, 1u, 0u, nullptr, 0u, &hEnum);
        (void)MAPILogon(0u, nullptr, nullptr, 0u, 0u, &hMapi);
        ExitProcess((hRtm && hEnum && hMapi) ? 0xADu : 1u);
    }

    printStr("=== [MILESTONE 113] 166 Known DLLs (rtm/mspatcha/mapi32/xinput9_1_0) + 181 API-Sets + LANDMARK 536-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign rtm.dll (163rd)
    {
        uint32_t ei[4]{}; uint32_t prof[4]{};
        void* hRtm = nullptr; void* hEnum = nullptr;
        uint32_t r1 = RtmRegisterEntity(ei, nullptr, nullptr, 0, prof, &hRtm);
        uint32_t r2 = hRtm ? RtmCreateDestEnum(hRtm, 1u, 0u, nullptr, 0u, &hEnum) : 1u;
        bool tagsOk = hRtm && hEnum &&
                      ((reinterpret_cast<uint64_t>(hRtm)  & 0xFFFF0000ULL) == micant::abi::MICA_RTM_HANDLE_TAG) &&
                      ((reinterpret_cast<uint64_t>(hEnum) & 0xFFFF0000ULL) == micant::abi::MICA_RTMENUM_HANDLE_TAG);
        uint32_t r3 = (hRtm && hEnum) ? RtmDeleteEnumHandle(hRtm, hEnum) : 1u;
        uint32_t r4 = hRtm ? RtmDeregisterEntity(hRtm) : 1u;
        if (r1 == 0u && prof[0] == 64u && r2 == 0u && tagsOk && r3 == 0u && r4 == 0u) {
            printStr("  [PASS] Test 1: Sovereign rtm.dll (163rd) 0xFF19/0xFF1B Entity + DestEnum\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: rtm.dll failed\n");
        }
    }

    // Test 2: Sovereign mspatcha.dll (164th)
    {
        uint16_t pfn[] = { 'p','.','p','a','t',0 };
        uint16_t ofn[] = { 'o','.','b','i','n',0 };
        uint16_t sig[16]{};
        int32_t r1 = TestApplyPatchToFileW(pfn, ofn, 0u);
        int32_t r2 = GetFilePatchSignatureW(ofn, 0u, nullptr, 0u, nullptr, 0u, nullptr, sizeof(sig), sig);
        if (r1 == 1 && r2 == 1 && sig[0] == '4' && sig[1] == 'D') {
            printStr("  [PASS] Test 2: Sovereign mspatcha.dll (164th) TestApplyPatch + PatchSignature\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: mspatcha.dll failed\n");
        }
    }

    // Test 3: Sovereign mapi32.dll (165th)
    {
        uintptr_t hMapi = 0u;
        uint32_t r1 = MAPILogon(0u, nullptr, nullptr, 0u, 0u, &hMapi);
        bool tagOk = (hMapi != 0u) && ((static_cast<uint64_t>(hMapi) & 0xFFFF0000ULL) == micant::abi::MICA_MAPI_HANDLE_TAG);
        uint32_t r2 = hMapi ? MAPILogoff(hMapi, 0u, 0u, 0u) : 1u;
        if (r1 == 0u && tagOk && r2 == 0u) {
            printStr("  [PASS] Test 3: Sovereign mapi32.dll (165th) 0xFF1A MAPILogon/Logoff\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: mapi32.dll failed\n");
        }
    }

    // Test 4: Sovereign xinput9_1_0.dll (166th)
    {
        uint32_t st1[4]{}, st2[4]{};
        uint8_t caps[20]{};
        uint32_t r1 = XInputGetState(0u, st1);
        uint32_t r2 = XInputGetState(0u, st2);
        uint32_t r3 = XInputGetCapabilities(0u, 1u, caps);
        if (r1 == 0u && r2 == 0u && st2[0] > st1[0] && r3 == 0u && caps[0] == 1u) {
            printStr("  [PASS] Test 4: Sovereign xinput9_1_0.dll (166th) XInputGetState + Capabilities\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: xinput9_1_0.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m113_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','3','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x113u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '3') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m113_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m113_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF19/0xFF1A/0xFF1B Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','3','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','3','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','3','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xADu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF19/0xFF1A/0xFF1B Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 536-WDK MdlPfn+MarkPending+TopLevelIrp+Reuse/Cancel+ReqPid/Tid Audit
    {
        micant::abi::MicaM113WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M113_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M113_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 536u && rep.mdlPfnPendOk == 1u && rep.topLevelIrpOk == 1u &&
            rep.reuseCancelOk == 1u && rep.reqPidTidOk == 1u) {
            printStr("  [PASS] Test 7: LANDMARK 536-WDK MdlPfn+Pending+TopLevel+Reuse/Cancel+Pid/Tid Audit (pid=");
            printU32(rep.requestorPid); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 536-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M113 Telemetry (166 Known DLLs & LANDMARK 536 WDK!)
    {
        micant::abi::MicaM113Telemetry tel{};
        BOOL qOk = QueryM113TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M113_MAGIC &&
            tel.knownDllCount == 166u && tel.apiSetCount >= 181u && tel.wdkExportCount == 536u &&
            tel.rtmHandlesActive == 0u && tel.mapiHandlesActive == 0u && tel.rtmeHandlesActive == 0u &&
            tel.reclaimedRtm >= 1u && tel.reclaimedMapi >= 1u && tel.reclaimedRtme >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk536Calls >= 8u &&
            tel.rtmOpened >= 18u && tel.mapiOpened >= 18u && tel.rtmeOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M113 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" rtm="); printU32(tel.rtmOps);
            printStr(" pat="); printU32(tel.patchOps);
            printStr(" mapi="); printU32(tel.mapiOps);
            printStr(" xi9="); printU32(tel.xi9Ops);
            printStr(" wdk="); printU32(tel.wdk536Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedRtm); printStr("/"); printU32(tel.reclaimedMapi); printStr("/"); printU32(tel.reclaimedRtme);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M113 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 113] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
