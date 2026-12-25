// ============================================================================
// MicaNT: Milestone 112 Verification Suite (tools/win32_m112_test.cpp)
// LANDMARK 162 Known DLLs (160+!) + 177 API-Sets + LANDMARK 528 WDK (524 IAT)!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign ksuser.dll (159th) 0xFF16 KsCreateClock + KsCreatePin
//   Test 2: Sovereign dbgeng.dll (#160 LANDMARK!) 0xFF17 DebugCreate COM
//   Test 3: Sovereign avifil32.dll (161st) AVIFileInit/OpenW/AddRef/Release/Exit
//   Test 4: Sovereign rpcns4.dll (162nd) 0xFF18 RpcNsBindingImportBeginW/Next/Done
//   Test 5: Unmodified retail C++23 unmod_m112_cxx23.exe (Exit=0x00000112)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF16/0xFF17/0xFF18 Auto-Reclaim
//   Test 7: LANDMARK 528-WDK IoSizeOfIrp/InitializeIrp/StackLoc/BuildFsd/BuildIoctl Audit
//   Test 8: Zero-Leak M112 Telemetry (DLLs=162 ApiSets=177 WDK=528)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ks_dbg_avi_rns112.hpp"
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
__declspec(dllimport) BOOL     QueryM112TelemetryMica(micant::abi::MicaM112Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// ksuser.dll (159th)
__declspec(dllimport) uint32_t KsCreateClock(void* conn, void* cr, void** ph) noexcept;
__declspec(dllimport) uint32_t KsCreatePin(void* flt, void* cn, uint32_t acc, void** ph) noexcept;

// dbgeng.dll (#160 LANDMARK!)
__declspec(dllimport) int32_t  DebugCreate(const void* riid, void** ppClient) noexcept;

// avifil32.dll (161st)
__declspec(dllimport) void     AVIFileInit() noexcept;
__declspec(dllimport) void     AVIFileExit() noexcept;
__declspec(dllimport) int32_t  AVIFileOpenW(void** ppfile, const uint16_t* szFile, uint32_t uMode, void* h) noexcept;
__declspec(dllimport) uint32_t AVIFileRelease(void* pfile) noexcept;

// rpcns4.dll (162nd)
__declspec(dllimport) uint32_t RpcNsBindingImportBeginW(uint32_t syn, const uint16_t* nm, void* ifSpec, void* uuid, void** ph) noexcept;
__declspec(dllimport) uint32_t RpcNsBindingImportNext(void* ctx, void** bnd) noexcept;
__declspec(dllimport) uint32_t RpcNsBindingImportDone(void** ph) noexcept;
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
    static constexpr char kNeedle[] = "m112-leak";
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
    for (int k = 0; k < 4; ++k) {
        void* hKs = nullptr; void* pDbg = nullptr; void* hRns = nullptr;
        if (KsCreateClock(nullptr, nullptr, &hKs) != 0u || !hKs) return 1u;
        if (DebugCreate(nullptr, &pDbg) != 0 || !pDbg) return 2u;
        if (RpcNsBindingImportBeginW(3u, nullptr, nullptr, nullptr, &hRns) != 0u || !hRns) return 3u;
        if ((reinterpret_cast<uint64_t>(hKs)  & 0xFFFF0000ULL) != micant::abi::MICA_KSUSER_HANDLE_TAG) return 4u;
        if ((reinterpret_cast<uint64_t>(hRns) & 0xFFFF0000ULL) != micant::abi::MICA_RPCNS_HANDLE_TAG) return 5u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hKs)) return 6u;
        static_cast<ComIUnk*>(pDbg)->vtbl->Release(pDbg);
        if (RpcNsBindingImportDone(&hRns) != 0u) return 7u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF16, 0xFF17, 0xFF18) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* hKs = nullptr; void* pDbg = nullptr; void* hRns = nullptr;
        (void)KsCreateClock(nullptr, nullptr, &hKs);
        (void)DebugCreate(nullptr, &pDbg);
        (void)RpcNsBindingImportBeginW(3u, nullptr, nullptr, nullptr, &hRns);
        ExitProcess((hKs && pDbg && hRns) ? 0xACu : 1u);
    }

    printStr("=== [MILESTONE 112 LANDMARK 162 DLLs] 162 Known DLLs (ksuser/dbgeng#160!/avifil32/rpcns4) + 177 API-Sets + 528-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign ksuser.dll (159th)
    {
        void* hClk = nullptr; void* hPin = nullptr;
        uint32_t r1 = KsCreateClock(nullptr, nullptr, &hClk);
        uint32_t r2 = KsCreatePin(nullptr, nullptr, 0x80000000u, &hPin);
        bool tagOk = hClk && hPin &&
                     ((reinterpret_cast<uint64_t>(hClk) & 0xFFFF0000ULL) == micant::abi::MICA_KSUSER_HANDLE_TAG) &&
                     ((reinterpret_cast<uint64_t>(hPin) & 0xFFFF0000ULL) == micant::abi::MICA_KSUSER_HANDLE_TAG);
        BOOL c1 = hPin ? CloseHandle(hPin) : 0;
        BOOL c2 = hClk ? CloseHandle(hClk) : 0;
        if (r1 == 0u && r2 == 0u && tagOk && c1 && c2) {
            printStr("  [PASS] Test 1: Sovereign ksuser.dll (159th) 0xFF16 KsCreateClock + KsCreatePin + CloseHandle\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: ksuser.dll failed\n");
        }
    }

    // Test 2: Sovereign dbgeng.dll (#160 LANDMARK!)
    {
        void* pDbg = nullptr;
        int32_t r1 = DebugCreate(nullptr, &pDbg);
        if (pDbg) static_cast<ComIUnk*>(pDbg)->vtbl->Release(pDbg);
        if (r1 == 0 && pDbg != nullptr) {
            printStr("  [PASS] Test 2: Sovereign dbgeng.dll (#160 LANDMARK!) 0xFF17 DebugCreate COM\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: dbgeng.dll failed\n");
        }
    }

    // Test 3: Sovereign avifil32.dll (161st)
    {
        AVIFileInit();
        uint16_t fn[] = { 'a','.','a','v','i',0 };
        void* pAvi = nullptr;
        int32_t r1 = AVIFileOpenW(&pAvi, fn, 0u, nullptr);
        uint32_t rem = pAvi ? AVIFileRelease(pAvi) : 99u;
        AVIFileExit();
        if (r1 == 0 && pAvi != nullptr && rem == 0u) {
            printStr("  [PASS] Test 3: Sovereign avifil32.dll (161st) AVIFileInit/OpenW/Release/Exit\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: avifil32.dll failed\n");
        }
    }

    // Test 4: Sovereign rpcns4.dll (162nd)
    {
        void* hNs = nullptr; void* bnd = nullptr;
        uint32_t r1 = RpcNsBindingImportBeginW(3u, nullptr, nullptr, nullptr, &hNs);
        bool tagOk = hNs && ((reinterpret_cast<uint64_t>(hNs) & 0xFFFF0000ULL) == micant::abi::MICA_RPCNS_HANDLE_TAG);
        uint32_t r2 = hNs ? RpcNsBindingImportNext(hNs, &bnd) : 1u;
        uint32_t r3 = hNs ? RpcNsBindingImportDone(&hNs) : 1u;
        if (r1 == 0u && tagOk && r2 == 1806u && r3 == 0u && hNs == nullptr) {
            printStr("  [PASS] Test 4: Sovereign rpcns4.dll (162nd) 0xFF18 RpcNsBindingImportBeginW/Next/Done\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: rpcns4.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m112_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','2','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x112u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '2') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m112_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m112_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF16/0xFF17/0xFF18 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','2','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','2','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','2','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xACu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF16/0xFF17/0xFF18 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 528-WDK IoSizeOfIrp + InitializeIrp + StackLoc + BuildFsd + BuildIoctl Audit
    {
        micant::abi::MicaM112WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M112_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M112_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 528u && rep.irpSizeInitOk == 1u && rep.stackLocOk == 1u &&
            rep.fsdBuildOk == 1u && rep.ioctlBuildOk == 1u && rep.irpPacketSize >= 64u) {
            printStr("  [PASS] Test 7: LANDMARK 528-WDK IoSizeOfIrp+InitIrp+StackLoc+BuildFsd/Ioctl Audit (sz=");
            printU32(rep.irpPacketSize); printStr("B calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 528-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M112 Telemetry (LANDMARK 162 Known DLLs 160+! & 528 WDK!)
    {
        micant::abi::MicaM112Telemetry tel{};
        BOOL qOk = QueryM112TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M112_MAGIC &&
            tel.knownDllCount == 162u && tel.apiSetCount >= 177u && tel.wdkExportCount == 528u &&
            tel.ksHandlesActive == 0u && tel.dbgHandlesActive == 0u && tel.rnsHandlesActive == 0u &&
            tel.reclaimedKs >= 1u && tel.reclaimedDbg >= 1u && tel.reclaimedRns >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk528Calls >= 8u &&
            tel.ksOpened >= 20u && tel.dbgOpened >= 18u && tel.rnsOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M112 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" ks="); printU32(tel.ksOps);
            printStr(" dbg="); printU32(tel.dbgengOps);
            printStr(" avi="); printU32(tel.aviOps);
            printStr(" rns="); printU32(tel.rpcnsOps);
            printStr(" wdk="); printU32(tel.wdk528Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedKs); printStr("/"); printU32(tel.reclaimedDbg); printStr("/"); printU32(tel.reclaimedRns);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M112 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 112 LANDMARK 162 DLLs] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
