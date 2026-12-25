// ============================================================================
// MicaNT: Milestone 122 DOUBLE-CENTURY LANDMARK (#200+ -> 202 Known DLLs!!)
//   d3dcompiler_37 (199th), d3dx9_42 (#200!), computecore (201st), computenetwork (202nd)
//   217 API-Set v6 Contracts | 608 Unique WDK Exports (604 IAT!)
//   Disjoint Extended 16-Bit Tags: 0xFF34 / 0xFF35 / 0xFF36 | Zero Direct Syscalls
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/d3dc37_dx942_hcs_hcn122.hpp"

extern "C" {

using HANDLE = void*;
using BOOL   = int32_t;
using DWORD  = uint32_t;

struct SecAttr { DWORD nLen; void* lpSD; BOOL bInh; };
struct StartupInfoW {
    DWORD cb; uint16_t* lpRes; uint16_t* lpDesk; uint16_t* lpTitle;
    DWORD x, y, xs, ys, xc, yc, fa, fl; uint16_t sw, cb2; uint8_t* lp2;
    HANDLE hIn, hOut, hErr;
};
struct ProcessInfo { HANDLE hProcess; HANDLE hThread; DWORD pid; DWORD tid; };

__declspec(dllimport) HANDLE   GetStdHandle(DWORD nStdHandle) noexcept;
__declspec(dllimport) BOOL     WriteFile(HANDLE hFile, const void* lpBuf, DWORD nBytes, DWORD* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) BOOL     ReadFile(HANDLE hFile, void* lpBuf, DWORD nBytes, DWORD* lpRead, void* lpOv) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE hObj) noexcept;
__declspec(dllimport) BOOL     CreatePipe(HANDLE* hRd, HANDLE* hWr, SecAttr* lpSA, DWORD nSize) noexcept;
__declspec(dllimport) BOOL     CreateProcessW(const uint16_t* app, uint16_t* cmd, void* pa, void* ta, BOOL inh, DWORD flags, void* env, const uint16_t* cwd, StartupInfoW* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE hHandle, DWORD dwMs) noexcept;
__declspec(dllimport) BOOL     GetExitCodeProcess(HANDLE hProcess, DWORD* lpExitCode) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t ss, DWORD (*fn)(void*), void* param, DWORD flags, DWORD* tid) noexcept;
__declspec(dllimport) const uint16_t* GetCommandLineW() noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) BOOL     QueryM122TelemetryMica(micant::abi::MicaM122Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD code) noexcept;

// Sovereign d3dcompiler_37.dll (199th)
__declspec(dllimport) int32_t D3DCompileFromMemory(const void*, size_t, const char*, const void*, void*, const char*, const char*, uint32_t, uint32_t, void**, void**) noexcept;
__declspec(dllimport) int32_t D3DDisassembleCode(const void*, size_t, uint32_t, const char*, void**) noexcept;
__declspec(dllimport) int32_t D3DGetInputAndOutputSignatureBlob(const void*, size_t, void**) noexcept;

// Sovereign d3dx9_42.dll (#200 DOUBLE-CENTURY LANDMARK!)
__declspec(dllimport) int32_t  D3DXCheckVersion(uint32_t d3dSdkVer, uint32_t d3dxSdkVer) noexcept;
__declspec(dllimport) int32_t  D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept;

// Sovereign computecore.dll (201st)
__declspec(dllimport) void*   HcsCreateOperation(const void* ctx, void* cb) noexcept;
__declspec(dllimport) void    HcsCloseOperation(void* op) noexcept;
__declspec(dllimport) int32_t HcsCreateComputeSystem(const uint16_t* id, const uint16_t* cfg, void* op, const void* sd, void** sys) noexcept;
__declspec(dllimport) void    HcsCloseComputeSystem(void* sys) noexcept;
__declspec(dllimport) int32_t HcsStartComputeSystem(void* sys, void* op, const uint16_t* opts) noexcept;
__declspec(dllimport) int32_t HcsTerminateComputeSystem(void* sys, void* op, const uint16_t* opts) noexcept;

// Sovereign computenetwork.dll (202nd)
__declspec(dllimport) int32_t HcnCreateNetwork(const void* id, const uint16_t* settings, void** net, uint16_t** errRec) noexcept;
__declspec(dllimport) int32_t HcnCloseNetwork(void* net) noexcept;
__declspec(dllimport) int32_t HcnCreateEndpoint(void* net, const void* id, const uint16_t* settings, void** ep, uint16_t** errRec) noexcept;
__declspec(dllimport) int32_t HcnCloseEndpoint(void* ep) noexcept;

} // extern "C"

namespace {

struct BlobObjRaw { void** lpVtbl; uint32_t refCount; uint32_t sizeBytes; };
struct ComObjRaw  { void** lpVtbl; uint64_t kHandle; uint32_t refCount; uint32_t numBytes; };
using ReleaseFn   = uint32_t (*)(void*) noexcept;
using GetPtrFn    = void*    (*)(void*) noexcept;
using GetSizeFn   = size_t   (*)(void*) noexcept;
using GetSize32Fn = uint32_t (*)(void*) noexcept;

struct MicaGuid16 { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };

HANDLE g_out = nullptr;

void printStr(const char* s) noexcept {
    if (!g_out || !s) return;
    DWORD len = 0; while (s[len]) ++len;
    DWORD wr = 0; WriteFile(g_out, s, len, &wr, nullptr);
}

void printU32(uint32_t v) noexcept {
    char buf[16]; int i = 0;
    if (v == 0u) { printStr("0"); return; }
    while (v > 0u) { buf[i++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    char rev[16]; for (int j = 0; j < i; ++j) rev[j] = buf[i - 1 - j]; rev[i] = '\0';
    printStr(rev);
}

void printHex32(uint32_t v) noexcept {
    const char hex[] = "0123456789ABCDEF";
    char buf[11]; buf[0] = '0'; buf[1] = 'x';
    for (int i = 0; i < 8; ++i) buf[2 + i] = hex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0'; printStr(buf);
}

bool cmdContainsAscii(const uint16_t* w, const char* needle) noexcept {
    if (!w || !needle) return false;
    for (size_t i = 0; w[i]; ++i) {
        size_t j = 0;
        while (needle[j] && w[i + j] == static_cast<uint16_t>(static_cast<unsigned char>(needle[j]))) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

struct ApWorkerCtx { uint32_t idx; volatile uint32_t ok; };

DWORD ApWorkerFn(void* raw) noexcept {
    auto* c = static_cast<ApWorkerCtx*>(raw);
    if (!c) return 1u;
    bool allOk = true;
    static const uint16_t kId[]  = { 'V','M','1','2','2',0 };
    static const uint16_t kCfg[] = { '{','}',0 };
    MicaGuid16 g{ 0x12200010u + c->idx, 0x1220u, 0x4000u, { 0x80, 0, 0, 0, 0, 0, 1, 0x22 } };
    for (uint32_t k = 0; k < 4u; ++k) {
        void* pBuf = nullptr;
        void* hSys = nullptr;
        void* hNet = nullptr;
        uint16_t* errRec = nullptr;
        if (D3DXCreateBuffer(64u, &pBuf) != 0 || !pBuf) { allOk = false; break; }
        if (HcsCreateComputeSystem(kId, kCfg, nullptr, nullptr, &hSys) != 0 || !hSys) {
            reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2])(pBuf);
            allOk = false; break;
        }
        if (HcnCreateNetwork(&g, kCfg, &hNet, &errRec) != 0 || !hNet) {
            HcsCloseComputeSystem(hSys);
            reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2])(pBuf);
            allOk = false; break;
        }
        if (HcnCloseNetwork(hNet) != 0) allOk = false;
        HcsCloseComputeSystem(hSys);
        if (reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2])(pBuf) != 0u) allOk = false;
    }
    __atomic_store_n(&c->ok, allOk ? 1u : 0u, __ATOMIC_RELEASE);
    return allOk ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() noexcept {
    g_out = GetStdHandle(static_cast<DWORD>(-11));
    const uint16_t* cmdLine = GetCommandLineW();

    if (cmdContainsAscii(cmdLine, "/m122-leak")) {
        // Deliberately open 1x 0xFF34 + 1x 0xFF35 + 1x 0xFF36 and exit without closing!
        static const uint16_t kId[]  = { 'L','e','a','k','1','2','2',0 };
        static const uint16_t kCfg[] = { '{','}',0 };
        MicaGuid16 g{ 0x1220DEADu, 0x1220u, 0x4000u, { 0x80, 0, 0, 0, 0, 0, 1, 0x22 } };
        void* pBuf = nullptr; void* hSys = nullptr; void* hNet = nullptr; uint16_t* errRec = nullptr;
        (void)D3DXCreateBuffer(32u, &pBuf);
        (void)HcsCreateComputeSystem(kId, kCfg, nullptr, nullptr, &hSys);
        (void)HcnCreateNetwork(&g, kCfg, &hNet, &errRec);
        ExitProcess((pBuf && hSys && hNet) ? 0xB6u : 1u);
    }

    printStr("=== [MILESTONE 122 DOUBLE-CENTURY #202 DLLs] d3dcompiler_37/d3dx9_42(#200!)/computecore/computenetwork + 217 API-Sets + 608 WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dcompiler_37.dll (199th)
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
            printStr("  [PASS] Test 1: Sovereign d3dcompiler_37.dll (199th) CompileFromMemory + Disassemble + Sig\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dcompiler_37.dll failed\n");
        }
    }

    // Test 2: Sovereign d3dx9_42.dll (#200 DOUBLE-CENTURY LANDMARK!)
    {
        int32_t verOk = D3DXCheckVersion(32u, 42u);
        void* pBuf = nullptr;
        int32_t hr = D3DXCreateBuffer(64u, &pBuf);
        bool ok2 = false;
        if (verOk == 1 && hr == 0 && pBuf) {
            auto* buf = static_cast<ComObjRaw*>(pBuf);
            bool tagOk = ((buf->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX942_HANDLE_TAG);
            uint32_t sz = reinterpret_cast<GetSize32Fn>(buf->lpVtbl[4])(pBuf);
            uint32_t rem = reinterpret_cast<ReleaseFn>(buf->lpVtbl[2])(pBuf);
            ok2 = (tagOk && sz == 64u && rem == 0u);
        }
        if (ok2) {
            printStr("  [PASS] Test 2: Sovereign d3dx9_42.dll (#200 DOUBLE-CENTURY!) D3DXCheckVersion + 0xFF34 ID3DXBuffer\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: d3dx9_42.dll failed\n");
        }
    }

    // Test 3: Sovereign computecore.dll (201st)
    {
        static const uint16_t kId[]  = { 'M','i','c','a','V','M',0 };
        static const uint16_t kCfg[] = { '{','}',0 };
        void* hOp = HcsCreateOperation(nullptr, nullptr);
        void* hSys = nullptr;
        int32_t hr1 = HcsCreateComputeSystem(kId, kCfg, hOp, nullptr, &hSys);
        bool ok3 = false;
        if (hOp && hr1 == 0 && hSys) {
            bool tagOp  = ((reinterpret_cast<uint64_t>(hOp)  & 0xFFFF0000ULL) == micant::abi::MICA_HCS_HANDLE_TAG);
            bool tagSys = ((reinterpret_cast<uint64_t>(hSys) & 0xFFFF0000ULL) == micant::abi::MICA_HCS_HANDLE_TAG);
            int32_t hrS = HcsStartComputeSystem(hSys, hOp, nullptr);
            int32_t hrT = HcsTerminateComputeSystem(hSys, hOp, nullptr);
            HcsCloseComputeSystem(hSys);
            HcsCloseOperation(hOp);
            ok3 = (tagOp && tagSys && hrS == 0 && hrT == 0);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign computecore.dll (201st) HCS Op+System Start/Terminate + 0xFF35 Close\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: computecore.dll failed\n");
        }
    }

    // Test 4: Sovereign computenetwork.dll (202nd)
    {
        static const uint16_t kCfg[] = { '{','}',0 };
        MicaGuid16 gNet{ 0x12201111u, 0x1220u, 0x4000u, { 0x80, 0, 0, 0, 0, 0, 1, 0x22 } };
        MicaGuid16 gEp { 0x12202222u, 0x1220u, 0x4000u, { 0x80, 0, 0, 0, 0, 0, 1, 0x22 } };
        void* hNet = nullptr; void* hEp = nullptr; uint16_t* errRec = nullptr;
        int32_t hr1 = HcnCreateNetwork(&gNet, kCfg, &hNet, &errRec);
        bool ok4 = false;
        if (hr1 == 0 && hNet) {
            bool tagNet = ((reinterpret_cast<uint64_t>(hNet) & 0xFFFF0000ULL) == micant::abi::MICA_HCN_HANDLE_TAG);
            int32_t hr2 = HcnCreateEndpoint(hNet, &gEp, kCfg, &hEp, &errRec);
            bool tagEp  = (hr2 == 0 && hEp && ((reinterpret_cast<uint64_t>(hEp) & 0xFFFF0000ULL) == micant::abi::MICA_HCN_HANDLE_TAG));
            int32_t hrC1 = hEp ? HcnCloseEndpoint(hEp) : -1;
            int32_t hrC2 = HcnCloseNetwork(hNet);
            ok4 = (tagNet && tagEp && hrC1 == 0 && hrC2 == 0);
        }
        if (ok4) {
            printStr("  [PASS] Test 4: Sovereign computenetwork.dll (202nd) HCN Network+Endpoint + 0xFF36 Close\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: computenetwork.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m122_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','2','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x122u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '2') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m122_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m122_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF34/0xFF35/0xFF36 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','2','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','2','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','2','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB6u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF34/0xFF35/0xFF36 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: 608-WDK DMA-Adapter+BootDisk+DriverExt Audit (604 micadiag.sys IAT!)
    {
        micant::abi::MicaM122WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M122_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M122_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 608u && rep.dmaAdapterOk == 1u && rep.dmaTransferFlushOk == 1u &&
            rep.bootDiskOk == 1u && rep.driverExtOk == 1u && rep.bootDiskSig != 0u) {
            printStr("  [PASS] Test 7: 608-WDK DMA-Adapter+BootDisk+DriverExt Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: 608-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M122 Telemetry (DOUBLE-CENTURY #202 DLLs & 217 API-Sets & 608 WDK!)
    {
        micant::abi::MicaM122Telemetry tel{};
        BOOL qOk = QueryM122TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M122_MAGIC &&
            tel.knownDllCount == 202u && tel.apiSetCount >= 217u && tel.wdkExportCount == 608u &&
            tel.dx942Active == 0u && tel.hcsActive == 0u && tel.hcnActive == 0u &&
            tel.reclaimedDx942 >= 1u && tel.reclaimedHcs >= 1u && tel.reclaimedHcn >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk608Calls >= 8u &&
            tel.dx942Opened >= 19u && tel.hcsOpened >= 20u && tel.hcnOpened >= 20u) {
            printStr("  [PASS] Test 8: Zero-Leak M122 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" d3dc="); printU32(tel.d3dc37Ops);
            printStr(" dx942="); printU32(tel.dx942Ops);
            printStr(" hcs="); printU32(tel.hcsOps);
            printStr(" hcn="); printU32(tel.hcnOps);
            printStr(" wdk="); printU32(tel.wdk608Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDx942); printStr("/"); printU32(tel.reclaimedHcs); printStr("/"); printU32(tel.reclaimedHcn);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M122 telemetry mismatch\n");
        }
    }

    if (passed == 8) {
        printStr("=== [MILESTONE 122 DOUBLE-CENTURY #202 DLLs] RESULT: 8/8 PASSED ===\n");
    } else {
        printStr("=== [MILESTONE 122 DOUBLE-CENTURY #202 DLLs] RESULT: ");
        printU32(static_cast<uint32_t>(passed));
        printStr("/8 PASSED ===\n");
    }
    ExitProcess(passed == 8 ? 0u : 1u);
}
