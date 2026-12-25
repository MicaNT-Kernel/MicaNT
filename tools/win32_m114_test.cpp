// ============================================================================
// MicaNT: Milestone 114 LANDMARK 170 Known DLLs Verification Suite (tools/win32_m114_test.cpp)
// LANDMARK 170 Known DLLs + 185 API-Sets + LANDMARK 544 WDK (540 IAT) + 581/581!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign xaudio2_8.dll (167th) 0xFF1C COM IXAudio2 Lifecycle
//   Test 2: Sovereign d3dcompiler_43.dll (168th) D3DCompile DXBC + Blob
//   Test 3: Sovereign xinput1_3.dll (169th) XInputGetState + Enable
//   Test 4: Sovereign sspicli.dll (#170 LANDMARK!) 0xFF1D/0xFF1E Cred + Ctx
//   Test 5: Unmodified retail C++23 unmod_m114_cxx23.exe (Exit=0x00000114)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF1C/0xFF1D/0xFF1E Auto-Reclaim
//   Test 7: LANDMARK 544-WDK ExAllocPool+MmMapMdl+ShutdownNotify+PoReqIrp+InterlockedAdd
//   Test 8: Zero-Leak M114 Telemetry (DLLs=170 ApiSets=185 WDK=544)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/xaudio_d3dc43_xi3_sspi114.hpp"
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

struct SecHandleRaw { uintptr_t dwLower; uintptr_t dwUpper; };
struct ComObjRaw { void** lpVtbl; uint32_t refCount; uint32_t flags; uint64_t kHandle; };
struct BlobObjRaw { void** lpVtbl; };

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
__declspec(dllimport) BOOL     QueryM114TelemetryMica(micant::abi::MicaM114Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// xaudio2_8.dll (167th)
__declspec(dllimport) int32_t  XAudio2Create(void** ppXa, uint32_t flags, uint32_t proc) noexcept;

// d3dcompiler_43.dll (168th)
__declspec(dllimport) int32_t  D3DCompile(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;

// xinput1_3.dll (169th)
__declspec(dllimport) uint32_t XInputGetState(uint32_t idx, void* pState) noexcept;
__declspec(dllimport) void     XInputEnable(int32_t enable) noexcept;

// sspicli.dll (#170 LANDMARK!)
__declspec(dllimport) int32_t  EnumerateSecurityPackagesW(uint32_t* pcPkg, void** ppInfo) noexcept;
__declspec(dllimport) int32_t  FreeContextBuffer(void* p) noexcept;
__declspec(dllimport) int32_t  AcquireCredentialsHandleW(uint16_t* pr, uint16_t* pkg, uint32_t use, void* luid, void* auth, void* fn, void* arg, SecHandleRaw* phCred, int64_t* pts) noexcept;
__declspec(dllimport) int32_t  FreeCredentialsHandle(SecHandleRaw* phCred) noexcept;
__declspec(dllimport) int32_t  InitializeSecurityContextW(SecHandleRaw* phCred, SecHandleRaw* phCtx, uint16_t* tgt, uint32_t req, uint32_t r1, uint32_t rep, void* inB, uint32_t r2, SecHandleRaw* phNew, void* outB, uint32_t* pAttr, int64_t* pts) noexcept;
__declspec(dllimport) int32_t  DeleteSecurityContext(SecHandleRaw* phCtx) noexcept;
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
using GetPtrFn  = void* (*)(void*) noexcept;
using GetSizeFn = size_t (*)(void*) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m114-leak";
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
        void* xa = nullptr;
        SecHandleRaw cred{}, sctx{};
        uint32_t attr = 0u; int64_t ts = 0;
        if (XAudio2Create(&xa, 0u, 1u) != 0 || !xa) return 1u;
        if (AcquireCredentialsHandleW(nullptr, nullptr, 2u, nullptr, nullptr, nullptr, nullptr, &cred, &ts) != 0) return 2u;
        if (InitializeSecurityContextW(&cred, nullptr, nullptr, 1u, 0u, 0u, nullptr, 0u, &sctx, nullptr, &attr, &ts) != 0) return 3u;
        auto* rawXa = static_cast<ComObjRaw*>(xa);
        if ((rawXa->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_XA28_HANDLE_TAG) return 4u;
        if ((static_cast<uint64_t>(cred.dwLower) & 0xFFFF0000ULL) != micant::abi::MICA_SSPICRED_HANDLE_TAG) return 5u;
        if ((static_cast<uint64_t>(sctx.dwLower) & 0xFFFF0000ULL) != micant::abi::MICA_SSPICTX_HANDLE_TAG) return 6u;
        // Close sctx via Win32 CloseHandle (tests AP NtClose 0xFF1E!), cred & xa via native APIs!
        if (!CloseHandle(reinterpret_cast<HANDLE>(sctx.dwLower))) return 7u;
        if (FreeCredentialsHandle(&cred) != 0) return 8u;
        auto rel = reinterpret_cast<ReleaseFn>(rawXa->lpVtbl[2]);
        if (rel(xa) != 0u) return 9u;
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF1C, 0xFF1D, 0xFF1E) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* xa = nullptr;
        SecHandleRaw cred{}, sctx{};
        uint32_t attr = 0u; int64_t ts = 0;
        (void)XAudio2Create(&xa, 0u, 1u);
        (void)AcquireCredentialsHandleW(nullptr, nullptr, 2u, nullptr, nullptr, nullptr, nullptr, &cred, &ts);
        if (cred.dwLower) (void)InitializeSecurityContextW(&cred, nullptr, nullptr, 1u, 0u, 0u, nullptr, 0u, &sctx, nullptr, &attr, &ts);
        ExitProcess((xa && cred.dwLower && sctx.dwLower) ? 0xAEu : 1u);
    }

    printStr("=== [MILESTONE 114 LANDMARK 170 DLLs] xaudio2_8/d3dcompiler_43/xinput1_3/sspicli#170! + 185 API-Sets + LANDMARK 544-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign xaudio2_8.dll (167th)
    {
        void* xa = nullptr;
        int32_t hr = XAudio2Create(&xa, 0u, 1u);
        auto* rawXa = static_cast<ComObjRaw*>(xa);
        bool tagOk = rawXa && ((rawXa->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_XA28_HANDLE_TAG);
        uint32_t rc = rawXa ? reinterpret_cast<ReleaseFn>(rawXa->lpVtbl[2])(xa) : 99u;
        if (hr == 0 && tagOk && rc == 0u) {
            printStr("  [PASS] Test 1: Sovereign xaudio2_8.dll (167th) 0xFF1C COM IXAudio2 Lifecycle\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: xaudio2_8.dll failed\n");
        }
    }

    // Test 2: Sovereign d3dcompiler_43.dll (168th)
    {
        void* code = nullptr; void* err = nullptr;
        int32_t hr = D3DCompile("float4 main():SV_Target{return 1;}", 34u, "s.hlsl", nullptr, nullptr, "main", "ps_4_0", 0u, 0u, &code, &err);
        bool dxbcOk = false;
        if (hr == 0 && code) {
            auto* b = static_cast<BlobObjRaw*>(code);
            auto* ptr = static_cast<const uint8_t*>(reinterpret_cast<GetPtrFn>(b->lpVtbl[3])(code));
            size_t sz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4])(code);
            dxbcOk = (ptr && sz >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
            reinterpret_cast<ReleaseFn>(b->lpVtbl[2])(code);
        }
        if (dxbcOk) {
            printStr("  [PASS] Test 2: Sovereign d3dcompiler_43.dll (168th) D3DCompile DXBC + Blob\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: d3dcompiler_43.dll failed\n");
        }
    }

    // Test 3: Sovereign xinput1_3.dll (169th)
    {
        uint32_t st1[4]{}, st2[4]{};
        XInputEnable(1);
        uint32_t r1 = XInputGetState(0u, st1);
        uint32_t r2 = XInputGetState(0u, st2);
        if (r1 == 0u && r2 == 0u && st2[0] > st1[0]) {
            printStr("  [PASS] Test 3: Sovereign xinput1_3.dll (169th) XInputGetState + Enable\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: xinput1_3.dll failed\n");
        }
    }

    // Test 4: Sovereign sspicli.dll (#170 LANDMARK!)
    {
        uint32_t nPkg = 0u; void* pPkg = nullptr;
        int32_t r0 = EnumerateSecurityPackagesW(&nPkg, &pPkg);
        if (pPkg) FreeContextBuffer(pPkg);
        SecHandleRaw cred{}, sctx{};
        uint32_t attr = 0u; int64_t ts = 0;
        int32_t r1 = AcquireCredentialsHandleW(nullptr, nullptr, 2u, nullptr, nullptr, nullptr, nullptr, &cred, &ts);
        int32_t r2 = InitializeSecurityContextW(&cred, nullptr, nullptr, 1u, 0u, 0u, nullptr, 0u, &sctx, nullptr, &attr, &ts);
        bool tagsOk = ((static_cast<uint64_t>(cred.dwLower) & 0xFFFF0000ULL) == micant::abi::MICA_SSPICRED_HANDLE_TAG) &&
                      ((static_cast<uint64_t>(sctx.dwLower) & 0xFFFF0000ULL) == micant::abi::MICA_SSPICTX_HANDLE_TAG);
        int32_t r3 = DeleteSecurityContext(&sctx);
        int32_t r4 = FreeCredentialsHandle(&cred);
        if (r0 == 0 && nPkg >= 2u && r1 == 0 && r2 == 0 && tagsOk && r3 == 0 && r4 == 0) {
            printStr("  [PASS] Test 4: Sovereign sspicli.dll (#170 LANDMARK!) 0xFF1D/0xFF1E Cred + Ctx\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: sspicli.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m114_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','4','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x114u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '4') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m114_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m114_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF1C/0xFF1D/0xFF1E Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','4','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','4','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','4','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xAEu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF1C/0xFF1D/0xFF1E Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 544-WDK ExAllocPool+MmMapMdl+ShutdownNotify+PoReqIrp+InterlockedAdd Audit
    {
        micant::abi::MicaM114WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M114_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M114_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 544u && rep.legacyPoolMdlOk == 1u && rep.shutdownNotifyOk == 1u &&
            rep.powerIrpOk == 1u && rep.interlockedAddOk == 1u && rep.addResultVal == 170u) {
            printStr("  [PASS] Test 7: LANDMARK 544-WDK Pool+MapMdl+Shutdown+PoIrp+AddUlong Audit (val=");
            printU32(rep.addResultVal); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 544-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M114 Telemetry (LANDMARK 170 Known DLLs & LANDMARK 544 WDK!)
    {
        micant::abi::MicaM114Telemetry tel{};
        BOOL qOk = QueryM114TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M114_MAGIC &&
            tel.knownDllCount == 170u && tel.apiSetCount >= 185u && tel.wdkExportCount == 544u &&
            tel.xa28HandlesActive == 0u && tel.credHandlesActive == 0u && tel.ctxHandlesActive == 0u &&
            tel.reclaimedXa28 >= 1u && tel.reclaimedCred >= 1u && tel.reclaimedCtx >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk544Calls >= 8u &&
            tel.xa28Opened >= 18u && tel.credOpened >= 18u && tel.ctxOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M114 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" xa="); printU32(tel.xa28Ops);
            printStr(" d3dc="); printU32(tel.d3dc43Ops);
            printStr(" xi3="); printU32(tel.xi3Ops);
            printStr(" sspi="); printU32(tel.sspiOps);
            printStr(" wdk="); printU32(tel.wdk544Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedXa28); printStr("/"); printU32(tel.reclaimedCred); printStr("/"); printU32(tel.reclaimedCtx);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M114 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 114 LANDMARK 170 DLLs] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
