// ============================================================================
// MicaNT: Milestone 117 DOUBLE LANDMARK Suite (tools/win32_m117_test.cpp)
// LANDMARK #180+ Known DLLs (182) + 197 API-Sets + LANDMARK 568 WDK + LANDMARK 605/605!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign d3dcompiler_42.dll (179th) D3DCompile DXBC + Disassemble
//   Test 2: Sovereign xinput1_1.dll (#180 LANDMARK!) XInputGetState + Caps + Enable
//   Test 3: Sovereign sfc_os.dll (181st) SfcIsFileProtected + SfcGetNextProtectedFile
//   Test 4: Sovereign mscat32.dll (182nd) 0xFF25/0xFF26/0xFF27 CatAdmin+CatInfo+CDF
//   Test 5: Unmodified retail C++23 unmod_m117_cxx23.exe (Exit=0x00000117)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF25/0xFF26/0xFF27 Auto-Reclaim
//   Test 7: LANDMARK 568-WDK NonPagedVa+ThreadProc+WdmVer+Numa+PnPNotify Audit
//   Test 8: Zero-Leak M117 Telemetry (DLLs=182 ApiSets=197 WDK=568)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc42_xi1_sfc_cat117.hpp"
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
struct ProtFileDataRaw { uint16_t fileName[260]; uint32_t fileNumber; };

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
__declspec(dllimport) BOOL     QueryM117TelemetryMica(micant::abi::MicaM117Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// d3dcompiler_42.dll (179th)
__declspec(dllimport) int32_t  D3DCompile(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;
__declspec(dllimport) int32_t  D3DDisassemble(const void* s, size_t l, uint32_t fl, const char* cmt, void** ppOut) noexcept;

// xinput1_1.dll (#180 LANDMARK!)
__declspec(dllimport) uint32_t XInputGetState(uint32_t idx, void* pState) noexcept;
__declspec(dllimport) uint32_t XInputGetCapabilities(uint32_t idx, uint32_t flags, void* pCaps) noexcept;
__declspec(dllimport) void     XInputEnable(int32_t enable) noexcept;

// sfc_os.dll (181st)
__declspec(dllimport) int32_t  SfcIsFileProtected(void* rpc, const uint16_t* path) noexcept;
__declspec(dllimport) int32_t  SfcGetNextProtectedFile(void* rpc, ProtFileDataRaw* pData) noexcept;

// mscat32.dll (182nd)
__declspec(dllimport) int32_t  CryptCATAdminAcquireContext(void** phAdm, const void* sub, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  CryptCATAdminReleaseContext(void* hAdm, uint32_t fl) noexcept;
__declspec(dllimport) void*    CryptCATAdminAddCatalog(void* hAdm, uint16_t* file, uint16_t* base, uint32_t fl) noexcept;
__declspec(dllimport) int32_t  CryptCATAdminReleaseCatalogContext(void* hAdm, void* hInf, uint32_t fl) noexcept;
__declspec(dllimport) void*    CryptCATCDFOpen(uint16_t* path, void* cb) noexcept;
__declspec(dllimport) int32_t  CryptCATCDFClose(void* pCdf) noexcept;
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

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m117-leak";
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
        void* hAdm = nullptr;
        if (!CryptCATAdminAcquireContext(&hAdm, nullptr, 0u) || !hAdm) return 1u;
        void* hInf = CryptCATAdminAddCatalog(hAdm, nullptr, nullptr, 0u);
        if (!hInf) return 2u;
        void* hCdf = CryptCATCDFOpen(nullptr, nullptr);
        if (!hCdf) return 3u;

        if ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hAdm)) & 0xFFFF0000ULL) != micant::abi::MICA_CATADM_HANDLE_TAG) return 4u;
        if ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hInf)) & 0xFFFF0000ULL) != micant::abi::MICA_CATINF_HANDLE_TAG) return 5u;
        if ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hCdf)) & 0xFFFF0000ULL) != micant::abi::MICA_CATCDF_HANDLE_TAG) return 6u;

        // Close hCdf via Win32 CloseHandle (tests AP NtClose 0xFF27!), hInf & hAdm via native APIs!
        if (!CloseHandle(hCdf)) return 7u;
        if (!CryptCATAdminReleaseCatalogContext(hAdm, hInf, 0u)) return 8u;
        if (!CryptCATAdminReleaseContext(hAdm, 0u)) return 9u;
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF25, 0xFF26, 0xFF27) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* hAdm = nullptr;
        (void)CryptCATAdminAcquireContext(&hAdm, nullptr, 0u);
        void* hInf = hAdm ? CryptCATAdminAddCatalog(hAdm, nullptr, nullptr, 0u) : nullptr;
        void* hCdf = CryptCATCDFOpen(nullptr, nullptr);
        ExitProcess((hAdm && hInf && hCdf) ? 0xB1u : 1u);
    }

    printStr("=== [MILESTONE 117 DOUBLE LANDMARK 182 DLLs & 605 TESTS] d3dcompiler_42/xinput1_1#180/sfc_os/mscat32 + 197 API-Sets + 568-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dcompiler_42.dll (179th)
    {
        void* code = nullptr; void* err = nullptr; void* dis = nullptr;
        int32_t hr1 = D3DCompile("float4 main():SV_Target{return 1;}", 34u, "s.hlsl", nullptr, nullptr, "main", "ps_4_0", 0u, 0u, &code, &err);
        bool ok1 = false;
        if (hr1 == 0 && code) {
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
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dcompiler_42.dll (179th) D3DCompile DXBC + Disassemble\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dcompiler_42.dll failed\n");
        }
    }

    // Test 2: Sovereign xinput1_1.dll (#180 LANDMARK!)
    {
        uint32_t st1[4]{}, st2[4]{};
        uint8_t caps[20]{};
        XInputEnable(1);
        uint32_t r1 = XInputGetState(0u, st1);
        uint32_t r2 = XInputGetState(0u, st2);
        uint32_t r3 = XInputGetCapabilities(0u, 0u, caps);
        if (r1 == 0u && r2 == 0u && r3 == 0u && st2[0] > st1[0] && caps[0] == 1u) {
            printStr("  [PASS] Test 2: Sovereign xinput1_1.dll (#180 LANDMARK!) XInputGetState + Caps + Enable\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: xinput1_1.dll failed\n");
        }
    }

    // Test 3: Sovereign sfc_os.dll (181st)
    {
        static constexpr uint16_t kSys[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\','n','t','d','l','l','.','d','l','l',0 };
        static constexpr uint16_t kTmp[] = { 'C',':','\\','T','e','m','p','\\','a','.','t','x','t',0 };
        int32_t p1 = SfcIsFileProtected(nullptr, kSys);
        int32_t p2 = SfcIsFileProtected(nullptr, kTmp);
        ProtFileDataRaw pfd{};
        int32_t p3 = SfcGetNextProtectedFile(nullptr, &pfd);
        if (p1 == 1 && p2 == 0 && p3 == 1 && pfd.fileNumber == 1u) {
            printStr("  [PASS] Test 3: Sovereign sfc_os.dll (181st) SfcIsFileProtected + SfcGetNextProtectedFile\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: sfc_os.dll failed\n");
        }
    }

    // Test 4: Sovereign mscat32.dll (182nd)
    {
        void* hAdm = nullptr;
        int32_t r1 = CryptCATAdminAcquireContext(&hAdm, nullptr, 0u);
        void* hInf = hAdm ? CryptCATAdminAddCatalog(hAdm, nullptr, nullptr, 0u) : nullptr;
        void* hCdf = CryptCATCDFOpen(nullptr, nullptr);
        bool tagsOk = hAdm && hInf && hCdf &&
            ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hAdm)) & 0xFFFF0000ULL) == micant::abi::MICA_CATADM_HANDLE_TAG) &&
            ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hInf)) & 0xFFFF0000ULL) == micant::abi::MICA_CATINF_HANDLE_TAG) &&
            ((static_cast<uint64_t>(reinterpret_cast<uintptr_t>(hCdf)) & 0xFFFF0000ULL) == micant::abi::MICA_CATCDF_HANDLE_TAG);
        int32_t r2 = hCdf ? CryptCATCDFClose(hCdf) : 0;
        int32_t r3 = (hAdm && hInf) ? CryptCATAdminReleaseCatalogContext(hAdm, hInf, 0u) : 0;
        int32_t r4 = hAdm ? CryptCATAdminReleaseContext(hAdm, 0u) : 0;
        if (r1 && tagsOk && r2 && r3 && r4) {
            printStr("  [PASS] Test 4: Sovereign mscat32.dll (182nd) 0xFF25/0xFF26/0xFF27 CatAdmin+CatInfo+CDF\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: mscat32.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m117_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','7','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x117u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '7') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m117_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m117_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF25/0xFF26/0xFF27 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','7','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','7','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','7','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB1u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF25/0xFF26/0xFF27 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 568-WDK NonPagedVa+ThreadProc+WdmVer+Numa+PnPNotify Audit
    {
        micant::abi::MicaM117WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M117_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M117_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 568u && rep.vaAndThreadProcOk == 1u && rep.wdmAndNumaOk == 1u &&
            rep.pnpNotifyOk == 1u && rep.highestNode >= 1u) {
            printStr("  [PASS] Test 7: LANDMARK 568-WDK NonPagedVa+ThreadProc+WdmVer+Numa+PnPNotify Audit (hiNode=");
            printU32(rep.highestNode); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 568-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M117 Telemetry (DOUBLE LANDMARK 182 Known DLLs & 568 WDK!)
    {
        micant::abi::MicaM117Telemetry tel{};
        BOOL qOk = QueryM117TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M117_MAGIC &&
            tel.knownDllCount == 182u && tel.apiSetCount >= 197u && tel.wdkExportCount == 568u &&
            tel.catAdmActive == 0u && tel.catInfActive == 0u && tel.catCdfActive == 0u &&
            tel.reclaimedAdm >= 1u && tel.reclaimedInf >= 1u && tel.reclaimedCdf >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk568Calls >= 8u &&
            tel.catAdmOpened >= 19u && tel.catInfOpened >= 19u && tel.catCdfOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M117 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" d3dc="); printU32(tel.d3dc42Ops);
            printStr(" xi1="); printU32(tel.xi1Ops);
            printStr(" sfc="); printU32(tel.sfcOps);
            printStr(" cat="); printU32(tel.catOps);
            printStr(" wdk="); printU32(tel.wdk568Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedAdm); printStr("/"); printU32(tel.reclaimedInf); printStr("/"); printU32(tel.reclaimedCdf);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M117 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 117 DOUBLE LANDMARK 182 DLLs & 605 TESTS] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
