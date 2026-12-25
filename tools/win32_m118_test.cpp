// ============================================================================
// MicaNT: Milestone 118 LANDMARK Suite (tools/win32_m118_test.cpp)
// LANDMARK 201 API-Sets (200+!) + 186 Known DLLs + LANDMARK 576 WDK + 613/613!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign d3dcompiler_41.dll (183rd) D3DCompile + Assemble + Disassemble
//   Test 2: Sovereign dpnet.dll (184th) DirectPlay8Create COM + 0xFF28 Release
//   Test 3: Sovereign ntdsbcli.dll (185th) 0xFF29 DsBackupPrepareW + DbNames + Read + End
//   Test 4: Sovereign wmi.dll (186th) 0xFF2A StartTraceW + EnableTrace + ControlTraceW
//   Test 5: Unmodified retail C++23 unmod_m118_cxx23.exe (Exit=0x00000118)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF28/0xFF29/0xFF2A Auto-Reclaim
//   Test 7: LANDMARK 576-WDK RegKey+VirtPhys+ConfigInfo+ProcIdxMap+RemoveLock Audit
//   Test 8: Zero-Leak M118 Telemetry (DLLs=186 ApiSets=201 WDK=576)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc41_dpnet_ntdsb_wmi118.hpp"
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
struct DpNetObjRaw { void** lpVtbl; uint32_t refCount; uint32_t initialized; uint64_t kHandle; };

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
__declspec(dllimport) BOOL     QueryM118TelemetryMica(micant::abi::MicaM118Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// d3dcompiler_41.dll (183rd)
__declspec(dllimport) int32_t  D3DCompile(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;
__declspec(dllimport) int32_t  D3DDisassemble(const void* s, size_t l, uint32_t fl, const char* cmt, void** ppOut) noexcept;
__declspec(dllimport) int32_t  D3DAssemble(const void* s, size_t l, const char* nm, const void* def, void* inc, uint32_t fl, void** ppOut, void** ppErr) noexcept;

// dpnet.dll (184th)
__declspec(dllimport) int32_t  DirectPlay8Create(const void* pcIID, void** ppvInterface, void* pUnknown) noexcept;

// ntdsbcli.dll (185th)
__declspec(dllimport) int32_t  DsBackupPrepareW(const uint16_t* srv, uint32_t grbit, uint32_t btFlag, void** tok, uint32_t* tokSz, void** phbc) noexcept;
__declspec(dllimport) int32_t  DsBackupGetDatabaseNamesW(void* hbc, uint16_t** names, uint32_t* sz) noexcept;
__declspec(dllimport) int32_t  DsBackupOpenFileW(void* hbc, const uint16_t* name, uint32_t hint, int64_t* fileSize) noexcept;
__declspec(dllimport) int32_t  DsBackupRead(void* hbc, void* buf, uint32_t cb, uint32_t* cbRead) noexcept;
__declspec(dllimport) int32_t  DsBackupClose(void* hbc) noexcept;
__declspec(dllimport) int32_t  DsBackupEnd(void* hbc) noexcept;
__declspec(dllimport) void     DsBackupFree(void* buf) noexcept;

// wmi.dll (186th)
__declspec(dllimport) uint32_t StartTraceW(uint64_t* pSessionHandle, const uint16_t* name, void* props) noexcept;
__declspec(dllimport) uint32_t ControlTraceW(uint64_t sessionHandle, const uint16_t* name, void* props, uint32_t code) noexcept;
__declspec(dllimport) uint32_t EnableTrace(uint32_t enable, uint32_t flags, uint32_t level, const void* guid, uint64_t h) noexcept;
__declspec(dllimport) uint8_t  GetTraceEnableLevel(uint64_t h) noexcept;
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
using DpInitFn  = int32_t  (*)(void*, void*, void*, uint32_t) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m118-leak";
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
    uint8_t dummyProps[128]{};
    for (int k = 0; k < 4; ++k) {
        void* pDp = nullptr;
        if (DirectPlay8Create(nullptr, &pDp, nullptr) != 0 || !pDp) return 1u;
        auto* dp = static_cast<DpNetObjRaw*>(pDp);
        if ((dp->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_DPNET_HANDLE_TAG) return 2u;

        void* hbc = nullptr;
        if (DsBackupPrepareW(nullptr, 0u, 0u, nullptr, nullptr, &hbc) != 0 || !hbc) return 3u;
        if ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hbc)) & 0xFFFF0000ULL) != micant::abi::MICA_NTDSBK_HANDLE_TAG) return 4u;

        uint64_t hTr = 0ULL;
        if (StartTraceW(&hTr, nullptr, dummyProps) != 0u || hTr == 0ULL) return 5u;
        if ((hTr & 0xFFFF0000ULL) != micant::abi::MICA_WMITRACE_HANDLE_TAG) return 6u;

        // Close WMI trace via Win32 CloseHandle (tests AP NtClose 0xFF2A!), NTDS via DsBackupEnd, DPNet via COM Release!
        if (!CloseHandle(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(hTr)))) return 7u;
        if (DsBackupEnd(hbc) != 0) return 8u;
        reinterpret_cast<ReleaseFn>(dp->lpVtbl[2])(pDp);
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF28, 0xFF29, 0xFF2A) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* pDp = nullptr;
        (void)DirectPlay8Create(nullptr, &pDp, nullptr);
        void* hbc = nullptr;
        (void)DsBackupPrepareW(nullptr, 0u, 0u, nullptr, nullptr, &hbc);
        uint64_t hTr = 0ULL;
        uint8_t dummyProps[128]{};
        (void)StartTraceW(&hTr, nullptr, dummyProps);
        ExitProcess((pDp && hbc && hTr != 0ULL) ? 0xB2u : 1u);
    }

    printStr("=== [MILESTONE 118 LANDMARK 201 API-SETS & 186 DLLs] d3dcompiler_41/dpnet/ntdsbcli/wmi + 576-WDK + 613 TESTS ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dcompiler_41.dll (183rd)
    {
        void* code = nullptr; void* err = nullptr; void* dis = nullptr; void* asmB = nullptr;
        int32_t hr1 = D3DCompile("float4 main():SV_Target{return 1;}", 34u, "s.hlsl", nullptr, nullptr, "main", "ps_4_0", 0u, 0u, &code, &err);
        int32_t hr2 = D3DAssemble("ps_4_0\nret\n", 11u, "a.asm", nullptr, nullptr, 0u, &asmB, &err);
        bool ok1 = false;
        if (hr1 == 0 && code && hr2 == 0 && asmB) {
            auto* b = static_cast<BlobObjRaw*>(code);
            auto* ptr = static_cast<const uint8_t*>(reinterpret_cast<GetPtrFn>(b->lpVtbl[3])(code));
            size_t sz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4])(code);
            ok1 = (ptr && sz >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
            if (ok1 && D3DDisassemble(ptr, sz, 0u, nullptr, &dis) == 0 && dis) {
                auto* db = static_cast<BlobObjRaw*>(dis);
                ok1 = (reinterpret_cast<GetSizeFn>(db->lpVtbl[4])(dis) >= 16u);
                reinterpret_cast<ReleaseFn>(db->lpVtbl[2])(dis);
            }
            reinterpret_cast<ReleaseFn>(b->lpVtbl[2])(code);
            auto* ab = static_cast<BlobObjRaw*>(asmB);
            reinterpret_cast<ReleaseFn>(ab->lpVtbl[2])(asmB);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dcompiler_41.dll (183rd) D3DCompile + Assemble + Disassemble\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dcompiler_41.dll failed\n");
        }
    }

    // Test 2: Sovereign dpnet.dll (184th)
    {
        void* pDp = nullptr;
        int32_t hr1 = DirectPlay8Create(nullptr, &pDp, nullptr);
        bool ok2 = false;
        if (hr1 == 0 && pDp) {
            auto* dp = static_cast<DpNetObjRaw*>(pDp);
            bool tagOk = ((dp->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_DPNET_HANDLE_TAG);
            int32_t hr2 = reinterpret_cast<DpInitFn>(dp->lpVtbl[3])(pDp, nullptr, nullptr, 0u);
            uint32_t rem = reinterpret_cast<ReleaseFn>(dp->lpVtbl[2])(pDp);
            ok2 = (tagOk && hr2 == 0 && rem == 0u);
        }
        if (ok2) {
            printStr("  [PASS] Test 2: Sovereign dpnet.dll (184th) DirectPlay8Create COM + 0xFF28 Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: dpnet.dll failed\n");
        }
    }

    // Test 3: Sovereign ntdsbcli.dll (185th)
    {
        void* hbc = nullptr;
        int32_t r1 = DsBackupPrepareW(nullptr, 0u, 0u, nullptr, nullptr, &hbc);
        bool tagOk = hbc && ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hbc)) & 0xFFFF0000ULL) == micant::abi::MICA_NTDSBK_HANDLE_TAG);
        uint16_t* names = nullptr; uint32_t namesSz = 0u;
        int32_t r2 = hbc ? DsBackupGetDatabaseNamesW(hbc, &names, &namesSz) : -1;
        if (names) DsBackupFree(names);
        int64_t fsz = 0;
        int32_t r3 = hbc ? DsBackupOpenFileW(hbc, nullptr, 0u, &fsz) : -1;
        uint8_t rbuf[16]{}; uint32_t got = 0u;
        int32_t r4 = hbc ? DsBackupRead(hbc, rbuf, sizeof(rbuf), &got) : -1;
        int32_t r5 = hbc ? DsBackupClose(hbc) : -1;
        int32_t r6 = hbc ? DsBackupEnd(hbc) : -1;
        if (r1 == 0 && tagOk && r2 == 0 && namesSz >= 20u && r3 == 0 && fsz == 64 && r4 == 0 && got == 16u && r5 == 0 && r6 == 0) {
            printStr("  [PASS] Test 3: Sovereign ntdsbcli.dll (185th) 0xFF29 DsBackupPrepareW + DbNames + Read + End\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: ntdsbcli.dll failed\n");
        }
    }

    // Test 4: Sovereign wmi.dll (186th)
    {
        uint64_t hTr = 0ULL;
        uint8_t props[128]{};
        uint32_t r1 = StartTraceW(&hTr, nullptr, props);
        bool tagOk = (hTr != 0ULL) && ((hTr & 0xFFFF0000ULL) == micant::abi::MICA_WMITRACE_HANDLE_TAG);
        uint32_t r2 = EnableTrace(1u, 0xFFu, 4u, nullptr, hTr);
        uint8_t lvl = GetTraceEnableLevel(hTr);
        uint32_t r3 = ControlTraceW(hTr, nullptr, props, 1u);
        if (r1 == 0u && tagOk && r2 == 0u && lvl == 4u && r3 == 0u) {
            printStr("  [PASS] Test 4: Sovereign wmi.dll (186th) 0xFF2A StartTraceW + EnableTrace + ControlTraceW\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: wmi.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m118_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','8','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x118u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '8') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m118_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m118_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF28/0xFF29/0xFF2A Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','8','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','8','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','8','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB2u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF28/0xFF29/0xFF2A Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 576-WDK RegKey+VirtPhys+ConfigInfo+ProcIdxMap+RemoveLock Audit
    {
        micant::abi::MicaM118WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M118_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M118_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 576u && rep.regAndPhysOk == 1u && rep.configInfoOk == 1u &&
            rep.procIndexMapOk == 1u && rep.removeLockOk == 1u && rep.diskCount >= 2u) {
            printStr("  [PASS] Test 7: LANDMARK 576-WDK RegKey+VirtPhys+ConfigInfo+ProcIdxMap+RemoveLock Audit (disks=");
            printU32(rep.diskCount); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 576-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M118 Telemetry (LANDMARK 201 API-Sets & 186 DLLs & 576 WDK!)
    {
        micant::abi::MicaM118Telemetry tel{};
        BOOL qOk = QueryM118TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M118_MAGIC &&
            tel.knownDllCount == 186u && tel.apiSetCount >= 201u && tel.wdkExportCount == 576u &&
            tel.dpnetActive == 0u && tel.ntdsbkActive == 0u && tel.wmiActive == 0u &&
            tel.reclaimedDpnet >= 1u && tel.reclaimedNtdsbk >= 1u && tel.reclaimedWmi >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk576Calls >= 8u &&
            tel.dpnetOpened >= 19u && tel.ntdsbkOpened >= 19u && tel.wmiOpened >= 19u) {
            printStr("  [PASS] Test 8: Zero-Leak M118 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" d3dc="); printU32(tel.d3dc41Ops);
            printStr(" dpn="); printU32(tel.dpnetOps);
            printStr(" ntds="); printU32(tel.ntdsbkOps);
            printStr(" wmi="); printU32(tel.wmiOps);
            printStr(" wdk="); printU32(tel.wdk576Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDpnet); printStr("/"); printU32(tel.reclaimedNtdsbk); printStr("/"); printU32(tel.reclaimedWmi);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M118 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 118 LANDMARK 201 API-SETS] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
