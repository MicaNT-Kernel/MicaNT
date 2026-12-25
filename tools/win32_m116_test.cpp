// ============================================================================
// MicaNT: Milestone 116 Verification Suite (tools/win32_m116_test.cpp)
// 178 Known DLLs + 193 API-Sets + LANDMARK 560 WDK (556 IAT) + 597/597!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign d3dxof.dll (175th) 0xFF22 COM IDirectXFile Lifecycle
//   Test 2: Sovereign cryptsp.dll (176th) 0xFF23/0xFF24 CSP + Hash Lifecycle
//   Test 3: Sovereign d3dcompiler_46.dll (177th) D3DCreateBlob + D3DCompile DXBC
//   Test 4: Sovereign xinput1_2.dll (178th) XInputGetState + Caps + Enable
//   Test 5: Unmodified retail C++23 unmod_m116_cxx23.exe (Exit=0x00000116)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF22/0xFF23/0xFF24 Auto-Reclaim
//   Test 7: LANDMARK 560-WDK MdlPartialReuse+AttachComp+WorkItemEx+DispState Audit
//   Test 8: Zero-Leak M116 Telemetry (DLLs=178 ApiSets=193 WDK=560)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/dxof_csp_d3dc46_xi2_116.hpp"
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

struct ComObjRaw  { void** lpVtbl; uint32_t refCount; uint32_t aux; uint64_t kHandle; };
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
__declspec(dllimport) BOOL     QueryM116TelemetryMica(micant::abi::MicaM116Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// d3dxof.dll (175th)
__declspec(dllimport) int32_t  DirectXFileCreate(void** ppDxf) noexcept;

// cryptsp.dll (176th)
__declspec(dllimport) int32_t  CryptAcquireContextW(uintptr_t* phProv, const wchar_t* c, const wchar_t* p, uint32_t t, uint32_t f) noexcept;
__declspec(dllimport) int32_t  CryptReleaseContext(uintptr_t hProv, uint32_t f) noexcept;
__declspec(dllimport) int32_t  CryptGenRandom(uintptr_t hProv, uint32_t len, uint8_t* buf) noexcept;
__declspec(dllimport) int32_t  CryptCreateHash(uintptr_t hProv, uint32_t alg, uintptr_t hKey, uint32_t f, uintptr_t* phHash) noexcept;
__declspec(dllimport) int32_t  CryptDestroyHash(uintptr_t hHash) noexcept;
__declspec(dllimport) int32_t  CryptHashData(uintptr_t hHash, const uint8_t* data, uint32_t len, uint32_t f) noexcept;
__declspec(dllimport) int32_t  CryptGetHashParam(uintptr_t hHash, uint32_t param, uint8_t* data, uint32_t* len, uint32_t f) noexcept;

// d3dcompiler_46.dll (177th)
__declspec(dllimport) int32_t  D3DCreateBlob(size_t sz, void** ppBlob) noexcept;
__declspec(dllimport) int32_t  D3DCompile(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;

// xinput1_2.dll (178th)
__declspec(dllimport) uint32_t XInputGetState(uint32_t idx, void* pState) noexcept;
__declspec(dllimport) uint32_t XInputGetCapabilities(uint32_t idx, uint32_t flags, void* pCaps) noexcept;
__declspec(dllimport) void     XInputEnable(int32_t enable) noexcept;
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
using RegTplFn  = int32_t  (*)(void*, void*, uint32_t) noexcept;
using GetPtrFn  = void*    (*)(void*) noexcept;
using GetSizeFn = size_t   (*)(void*) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m116-leak";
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
        void* dxf = nullptr;
        uintptr_t hProv = 0u, hHash = 0u;
        if (DirectXFileCreate(&dxf) != 0 || !dxf) return 1u;
        if (!CryptAcquireContextW(&hProv, nullptr, nullptr, 24u, 0xF0000000u) || !hProv) return 2u;
        if (!CryptCreateHash(hProv, 0x800Cu, 0u, 0u, &hHash) || !hHash) return 3u;

        auto* rawDxf = static_cast<ComObjRaw*>(dxf);
        if ((rawDxf->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_D3DXOF_HANDLE_TAG) return 4u;
        if ((static_cast<uint64_t>(hProv) & 0xFFFF0000ULL) != micant::abi::MICA_CRYPTSP_HANDLE_TAG) return 5u;
        if ((static_cast<uint64_t>(hHash) & 0xFFFF0000ULL) != micant::abi::MICA_CRYPTHASH_HANDLE_TAG) return 6u;

        // Close hHash via Win32 CloseHandle (tests AP NtClose 0xFF24!), hProv & dxf via native APIs!
        if (!CloseHandle(reinterpret_cast<HANDLE>(hHash))) return 7u;
        if (!CryptReleaseContext(hProv, 0u)) return 8u;
        if (reinterpret_cast<ReleaseFn>(rawDxf->lpVtbl[2])(dxf) != 0u) return 9u;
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF22, 0xFF23, 0xFF24) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* dxf = nullptr;
        uintptr_t hProv = 0u, hHash = 0u;
        (void)DirectXFileCreate(&dxf);
        (void)CryptAcquireContextW(&hProv, nullptr, nullptr, 24u, 0xF0000000u);
        if (hProv) (void)CryptCreateHash(hProv, 0x800Cu, 0u, 0u, &hHash);
        ExitProcess((dxf && hProv && hHash) ? 0xB0u : 1u);
    }

    printStr("=== [MILESTONE 116] d3dxof/cryptsp/d3dcompiler_46/xinput1_2 (178 DLLs) + 193 API-Sets + LANDMARK 560-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dxof.dll (175th)
    {
        void* dxf = nullptr;
        int32_t hr = DirectXFileCreate(&dxf);
        auto* rawDxf = static_cast<ComObjRaw*>(dxf);
        bool tagOk = rawDxf && ((rawDxf->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DXOF_HANDLE_TAG);
        char tpl[16] = "xof 0303txt 003";
        int32_t hrTpl = rawDxf ? reinterpret_cast<RegTplFn>(rawDxf->lpVtbl[5])(dxf, tpl, 15u) : -1;
        uint32_t rc = rawDxf ? reinterpret_cast<ReleaseFn>(rawDxf->lpVtbl[2])(dxf) : 99u;
        if (hr == 0 && tagOk && hrTpl == 0 && rc == 0u) {
            printStr("  [PASS] Test 1: Sovereign d3dxof.dll (175th) 0xFF22 COM IDirectXFile Lifecycle\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dxof.dll failed\n");
        }
    }

    // Test 2: Sovereign cryptsp.dll (176th)
    {
        uintptr_t hProv = 0u, hHash = 0u;
        int32_t r1 = CryptAcquireContextW(&hProv, nullptr, nullptr, 24u, 0xF0000000u);
        uint8_t rnd[16]{};
        int32_t r2 = CryptGenRandom(hProv, 16u, rnd);
        int32_t r3 = CryptCreateHash(hProv, 0x800Cu, 0u, 0u, &hHash);
        const uint8_t dat[4] = { 'M','1','1','6' };
        int32_t r4 = CryptHashData(hHash, dat, 4u, 0u);
        uint32_t sz = 4u, hVal = 0u;
        int32_t r5 = CryptGetHashParam(hHash, 4u, reinterpret_cast<uint8_t*>(&hVal), &sz, 0u);
        bool tagsOk = ((static_cast<uint64_t>(hProv) & 0xFFFF0000ULL) == micant::abi::MICA_CRYPTSP_HANDLE_TAG) &&
                      ((static_cast<uint64_t>(hHash) & 0xFFFF0000ULL) == micant::abi::MICA_CRYPTHASH_HANDLE_TAG);
        int32_t r6 = CryptDestroyHash(hHash);
        int32_t r7 = CryptReleaseContext(hProv, 0u);
        if (r1 && r2 && r3 && r4 && r5 && hVal == 32u && tagsOk && r6 && r7) {
            printStr("  [PASS] Test 2: Sovereign cryptsp.dll (176th) 0xFF23/0xFF24 CSP + Hash Lifecycle\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: cryptsp.dll failed\n");
        }
    }

    // Test 3: Sovereign d3dcompiler_46.dll (177th)
    {
        void* blob = nullptr;
        void* code = nullptr; void* err = nullptr;
        int32_t hr1 = D3DCreateBlob(64u, &blob);
        bool bOk = false;
        if (hr1 == 0 && blob) {
            auto* b = static_cast<BlobObjRaw*>(blob);
            bOk = (reinterpret_cast<GetSizeFn>(b->lpVtbl[4])(blob) == 64u);
            reinterpret_cast<ReleaseFn>(b->lpVtbl[2])(blob);
        }
        int32_t hr2 = D3DCompile("float4 main():SV_Target{return 1;}", 34u, "s.hlsl", nullptr, nullptr, "main", "ps_5_0", 0u, 0u, &code, &err);
        bool dxbcOk = false;
        if (hr2 == 0 && code) {
            auto* b = static_cast<BlobObjRaw*>(code);
            auto* ptr = static_cast<const uint8_t*>(reinterpret_cast<GetPtrFn>(b->lpVtbl[3])(code));
            size_t sz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4])(code);
            dxbcOk = (ptr && sz >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
            reinterpret_cast<ReleaseFn>(b->lpVtbl[2])(code);
        }
        if (bOk && dxbcOk) {
            printStr("  [PASS] Test 3: Sovereign d3dcompiler_46.dll (177th) D3DCreateBlob + D3DCompile DXBC\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: d3dcompiler_46.dll failed\n");
        }
    }

    // Test 4: Sovereign xinput1_2.dll (178th)
    {
        uint32_t st1[4]{}, st2[4]{};
        uint8_t caps[20]{};
        XInputEnable(1);
        uint32_t r1 = XInputGetState(0u, st1);
        uint32_t r2 = XInputGetState(0u, st2);
        uint32_t r3 = XInputGetCapabilities(0u, 0u, caps);
        if (r1 == 0u && r2 == 0u && r3 == 0u && st2[0] > st1[0] && caps[0] == 1u) {
            printStr("  [PASS] Test 4: Sovereign xinput1_2.dll (178th) XInputGetState + Caps + Enable\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: xinput1_2.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m116_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','6','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x116u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '6') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m116_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m116_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF22/0xFF23/0xFF24 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','6','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','6','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','6','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB0u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF22/0xFF23/0xFF24 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 560-WDK MdlPartialReuse+AttachComp+WorkItemEx+DispState Audit
    {
        micant::abi::MicaM116WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M116_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M116_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 560u && rep.mdlPartialReuseOk == 1u && rep.attachCompOk == 1u &&
            rep.workItemExOk == 1u && rep.dispStateOk == 1u && rep.workItemVal == 0x116u) {
            printStr("  [PASS] Test 7: LANDMARK 560-WDK MdlPartialReuse+AttachComp+WorkItemEx+DispState Audit (val=");
            printHex32(rep.workItemVal); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 560-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M116 Telemetry (178 Known DLLs & LANDMARK 560 WDK!)
    {
        micant::abi::MicaM116Telemetry tel{};
        BOOL qOk = QueryM116TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M116_MAGIC &&
            tel.knownDllCount == 178u && tel.apiSetCount >= 193u && tel.wdkExportCount == 560u &&
            tel.dxofHandlesActive == 0u && tel.cspHandlesActive == 0u && tel.hashHandlesActive == 0u &&
            tel.reclaimedDxof >= 1u && tel.reclaimedCsp >= 1u && tel.reclaimedHash >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk560Calls >= 8u &&
            tel.dxofOpened >= 18u && tel.cspOpened >= 18u && tel.hashOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M116 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dxof="); printU32(tel.dxofOps);
            printStr(" csp="); printU32(tel.cspOps);
            printStr(" d3dc="); printU32(tel.d3dc46Ops);
            printStr(" xi2="); printU32(tel.xi2Ops);
            printStr(" wdk="); printU32(tel.wdk560Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDxof); printStr("/"); printU32(tel.reclaimedCsp); printStr("/"); printU32(tel.reclaimedHash);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M116 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 116] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
