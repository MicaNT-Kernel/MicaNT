// ============================================================================
// MicaNT: Milestone 120 Suite (tools/win32_m120_test.cpp)
// 194 Known DLLs + 209 API-Sets + LANDMARK 592 WDK (KQUEUE+QueuedSpinLock) + 629/629!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign d3dcompiler_39.dll (191st) CompileFromMemory + Disassemble + Sig
//   Test 2: Sovereign icmp.dll (192nd) 0xFF2E IcmpCreateFile + IcmpSendEcho + Close
//   Test 3: Sovereign vssapi.dll (193rd) IsVolumeSnapshotted + 0xFF2F VssBackup COM
//   Test 4: Sovereign iprop.dll (194th) PropVariantCopy/Clear + 0xFF30 PropSetStg COM
//   Test 5: Unmodified retail C++23 unmod_m120_cxx23.exe (Exit=0x00000120)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF2E/0xFF2F/0xFF30 Auto-Reclaim
//   Test 7: LANDMARK 592-WDK Complete KQUEUE + InStackQueuedSpinLock Audit
//   Test 8: Zero-Leak M120 Telemetry (DLLs=194 ApiSets=209 WDK=592)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc39_icmp_vss_iprop120.hpp"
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
struct ComObjRaw { void** lpVtbl; uint32_t refCount; uint32_t aux; uint64_t kHandle; };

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
__declspec(dllimport) BOOL     QueryM120TelemetryMica(micant::abi::MicaM120Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// d3dcompiler_39.dll (191st)
__declspec(dllimport) int32_t  D3DCompileFromMemory(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;
__declspec(dllimport) int32_t  D3DDisassembleCode(const void* s, size_t l, uint32_t fl, const char* cmt, void** ppDis) noexcept;
__declspec(dllimport) int32_t  D3DGetInputAndOutputSignatureBlob(const void* s, size_t l, void** ppSig) noexcept;

// icmp.dll (192nd)
__declspec(dllimport) void*    IcmpCreateFile() noexcept;
__declspec(dllimport) int32_t  IcmpCloseHandle(void* h) noexcept;
__declspec(dllimport) uint32_t IcmpSendEcho(void* h, uint32_t addr, void* req, uint16_t reqSz, void* opt, void* rep, uint32_t repSz, uint32_t to) noexcept;

// vssapi.dll (193rd)
__declspec(dllimport) int32_t  IsVolumeSnapshottedInternal(const uint16_t* vol, int32_t* present, int32_t* cap) noexcept;
__declspec(dllimport) int32_t  CreateVssBackupComponentsInternal(void** ppBackup) noexcept;

// iprop.dll (194th)
__declspec(dllimport) int32_t  PropVariantCopy(void* dst, const void* src) noexcept;
__declspec(dllimport) int32_t  PropVariantClear(void* pv) noexcept;
__declspec(dllimport) int32_t  StgCreatePropSetStg(void* stg, uint32_t res, void** ppOut) noexcept;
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
using VssInitFn = int32_t  (*)(void*, const uint16_t*) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m120-leak";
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
        void* hIcmp = IcmpCreateFile();
        if (!hIcmp || (static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hIcmp)) & 0xFFFF0000ULL) != micant::abi::MICA_ICMP_HANDLE_TAG) return 1u;

        void* pVss = nullptr;
        if (CreateVssBackupComponentsInternal(&pVss) != 0 || !pVss) return 2u;
        auto* vss = static_cast<ComObjRaw*>(pVss);
        if ((vss->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_VSS_HANDLE_TAG) return 3u;

        void* pProp = nullptr;
        if (StgCreatePropSetStg(nullptr, 0u, &pProp) != 0 || !pProp) return 4u;
        auto* prop = static_cast<ComObjRaw*>(pProp);
        if ((prop->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_IPROP_HANDLE_TAG) return 5u;

        // Close ICMP via Win32 CloseHandle (tests AP NtClose 0xFF2E!), VSS & IPROP via COM Release!
        if (!CloseHandle(hIcmp)) return 6u;
        reinterpret_cast<ReleaseFn>(vss->lpVtbl[2])(pVss);
        reinterpret_cast<ReleaseFn>(prop->lpVtbl[2])(pProp);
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF2E, 0xFF2F, 0xFF30) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* hIcmp = IcmpCreateFile();
        void* pVss  = nullptr;
        (void)CreateVssBackupComponentsInternal(&pVss);
        void* pProp = nullptr;
        (void)StgCreatePropSetStg(nullptr, 0u, &pProp);
        ExitProcess((hIcmp && pVss && pProp) ? 0xB4u : 1u);
    }

    printStr("=== [MILESTONE 120] d3dcompiler_39/icmp/vssapi/iprop (194 DLLs) + 209 API-Sets + 592-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dcompiler_39.dll (191st)
    {
        void* code = nullptr; void* err = nullptr; void* dis = nullptr; void* sig = nullptr;
        int32_t hr1 = D3DCompileFromMemory("float4 main():SV_Target{return 1;}", 34u, "s.hlsl", nullptr, nullptr, "main", "ps_4_0", 0u, 0u, &code, &err);
        bool ok1 = false;
        if (hr1 == 0 && code) {
            auto* b = static_cast<BlobObjRaw*>(code);
            auto* ptr = static_cast<const uint8_t*>(reinterpret_cast<GetPtrFn>(b->lpVtbl[3])(code));
            size_t sz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4])(code);
            ok1 = (ptr && sz >= 64u && ptr[0] == 'D' && ptr[1] == 'X' && ptr[2] == 'B' && ptr[3] == 'C');
            if (ok1 && D3DDisassembleCode(ptr, sz, 0u, nullptr, &dis) == 0 && dis &&
                D3DGetInputAndOutputSignatureBlob(ptr, sz, &sig) == 0 && sig) {
                auto* db = static_cast<BlobObjRaw*>(dis);
                auto* sb = static_cast<BlobObjRaw*>(sig);
                ok1 = (reinterpret_cast<GetSizeFn>(db->lpVtbl[4])(dis) >= 16u &&
                       reinterpret_cast<GetSizeFn>(sb->lpVtbl[4])(sig) >= 16u);
                reinterpret_cast<ReleaseFn>(db->lpVtbl[2])(dis);
                reinterpret_cast<ReleaseFn>(sb->lpVtbl[2])(sig);
            }
            reinterpret_cast<ReleaseFn>(b->lpVtbl[2])(code);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dcompiler_39.dll (191st) CompileFromMemory + Disassemble + Sig\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dcompiler_39.dll failed\n");
        }
    }

    // Test 2: Sovereign icmp.dll (192nd)
    {
        void* hIcmp = IcmpCreateFile();
        bool tagOk = hIcmp && ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hIcmp)) & 0xFFFF0000ULL) == micant::abi::MICA_ICMP_HANDLE_TAG);
        char payload[8] = "PING120";
        uint8_t repBuf[128]{};
        uint32_t nRep = hIcmp ? IcmpSendEcho(hIcmp, 0x0100007Fu, payload, 8u, nullptr, repBuf, sizeof(repBuf), 500u) : 0u;
        int32_t cl = hIcmp ? IcmpCloseHandle(hIcmp) : 0;
        if (tagOk && nRep == 1u && cl == 1) {
            printStr("  [PASS] Test 2: Sovereign icmp.dll (192nd) 0xFF2E IcmpCreateFile + IcmpSendEcho + Close\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: icmp.dll failed\n");
        }
    }

    // Test 3: Sovereign vssapi.dll (193rd)
    {
        static constexpr uint16_t kVol[] = { 'C',':','\\',0 };
        int32_t pres = 0, cap = 0;
        int32_t hr1 = IsVolumeSnapshottedInternal(kVol, &pres, &cap);
        void* pVss = nullptr;
        int32_t hr2 = CreateVssBackupComponentsInternal(&pVss);
        bool ok3 = false;
        if (hr1 == 0 && pres == 1 && cap == 1 && hr2 == 0 && pVss) {
            auto* vss = static_cast<ComObjRaw*>(pVss);
            bool tagOk = ((vss->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_VSS_HANDLE_TAG);
            int32_t hr3 = reinterpret_cast<VssInitFn>(vss->lpVtbl[3])(pVss, nullptr);
            uint32_t rem = reinterpret_cast<ReleaseFn>(vss->lpVtbl[2])(pVss);
            ok3 = (tagOk && hr3 == 0 && rem == 0u);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign vssapi.dll (193rd) IsVolumeSnapshotted + 0xFF2F VssBackup COM\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: vssapi.dll failed\n");
        }
    }

    // Test 4: Sovereign iprop.dll (194th)
    {
        uint8_t pv1[24]{}, pv2[24]{};
        pv1[0] = 19u; pv1[8] = 0x20u;
        int32_t r1 = PropVariantCopy(pv2, pv1);
        int32_t r2 = PropVariantClear(pv2);
        void* pProp = nullptr;
        int32_t r3 = StgCreatePropSetStg(nullptr, 0u, &pProp);
        bool ok4 = false;
        if (r1 == 0 && r2 == 0 && pv2[0] == 0u && r3 == 0 && pProp) {
            auto* prop = static_cast<ComObjRaw*>(pProp);
            bool tagOk = ((prop->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_IPROP_HANDLE_TAG);
            uint32_t rem = reinterpret_cast<ReleaseFn>(prop->lpVtbl[2])(pProp);
            ok4 = (tagOk && rem == 0u);
        }
        if (ok4) {
            printStr("  [PASS] Test 4: Sovereign iprop.dll (194th) PropVariantCopy/Clear + 0xFF30 PropSetStg COM\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: iprop.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m120_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','0','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x120u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '0') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m120_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m120_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF2E/0xFF2F/0xFF30 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','0','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','0','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','0','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB4u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF2E/0xFF2F/0xFF30 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 592-WDK Complete KQUEUE + InStackQueuedSpinLock Audit
    {
        micant::abi::MicaM120WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M120_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M120_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 592u && rep.kqueueFifoHeadOk == 1u && rep.kqueueRundownOk == 1u &&
            rep.queuedSpinLockOk == 1u && rep.removedFirstVal == 0x202u && rep.removedSecondVal == 0x101u) {
            printStr("  [PASS] Test 7: LANDMARK 592-WDK Complete KQUEUE + InStackQueuedSpinLock Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 592-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M120 Telemetry (194 DLLs & 209 API-Sets & LANDMARK 592 WDK!)
    {
        micant::abi::MicaM120Telemetry tel{};
        BOOL qOk = QueryM120TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M120_MAGIC &&
            tel.knownDllCount == 194u && tel.apiSetCount >= 209u && tel.wdkExportCount == 592u &&
            tel.icmpActive == 0u && tel.vssActive == 0u && tel.ipropActive == 0u &&
            tel.reclaimedIcmp >= 1u && tel.reclaimedVss >= 1u && tel.reclaimedIprop >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk592Calls >= 8u &&
            tel.icmpOpened >= 19u && tel.vssOpened >= 18u && tel.ipropOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M120 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" d3dc="); printU32(tel.d3dc39Ops);
            printStr(" icmp="); printU32(tel.icmpOps);
            printStr(" vss="); printU32(tel.vssOps);
            printStr(" ipr="); printU32(tel.ipropOps);
            printStr(" wdk="); printU32(tel.wdk592Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedIcmp); printStr("/"); printU32(tel.reclaimedVss); printStr("/"); printU32(tel.reclaimedIprop);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M120 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 120] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
