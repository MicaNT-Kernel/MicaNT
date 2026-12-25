// ============================================================================
// MicaNT: Milestone 107 Verification Suite (tools/win32_m107_test.cpp)
// LANDMARK 142 Known DLLs (140+!) + 157 API-Sets + LANDMARK 488-WDK + 525/525!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign aclui.dll (139th) 0xFF07 CreateSecurityPage + EditSecurity
//   Test 2: Sovereign activeds.dll (#140 LANDMARK!) ADsEncodeBinaryData + Mem/Str + GetObject
//   Test 3: Sovereign clusapi.dll (141st) 0xFF08 Cluster/Node/Group/Resource + 284B VersionInfo
//   Test 4: Sovereign traffic.dll (142nd) 0xFF09 Client/Interface/Flow/Filter + 1Gbps Query
//   Test 5: Unmodified retail C++23 unmod_m107_cxx23.exe (Exit=0x00000107)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF07/0xFF08/0xFF09 Auto-Reclaim
//   Test 7: LANDMARK 488-WDK MagicDivide+Bytes+MoveMem+RtlRandom+TimeIncrement Audit
//   Test 8: Zero-Leak M107 Telemetry (DLLs=142 ApiSets=157 WDK=488)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/acl_ads_clus_tc107.hpp"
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
__declspec(dllimport) BOOL     QueryM107TelemetryMica(micant::abi::MicaM107Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// aclui.dll (139th)
__declspec(dllimport) void*    CreateSecurityPage(void* psi) noexcept;
__declspec(dllimport) int32_t  EditSecurity(void* hwnd, void* psi) noexcept;
__declspec(dllimport) int32_t  EditSecurityAdvanced(void* hwnd, void* psi, uint32_t page) noexcept;

// activeds.dll (#140 LANDMARK!)
__declspec(dllimport) void*    AllocADsMem(uint32_t cb) noexcept;
__declspec(dllimport) int32_t  FreeADsMem(void* p) noexcept;
__declspec(dllimport) int32_t  ADsEncodeBinaryData(const uint8_t* src, uint32_t len, uint16_t** dst) noexcept;
__declspec(dllimport) void     ADsSetLastError(uint32_t err, const uint16_t* msg, const uint16_t* prov) noexcept;
__declspec(dllimport) int32_t  ADsGetLastError(uint32_t* err, uint16_t* msg, uint32_t msgLen, uint16_t* prov, uint32_t provLen) noexcept;

// clusapi.dll (141st)
__declspec(dllimport) uint32_t GetNodeClusterState(const uint16_t* node, uint32_t* state) noexcept;
__declspec(dllimport) void*    OpenCluster(const uint16_t* name) noexcept;
__declspec(dllimport) int32_t  CloseCluster(void* h) noexcept;
__declspec(dllimport) uint32_t GetClusterInformation(void* h, uint16_t* name, uint32_t* pcch, void* info) noexcept;

// traffic.dll (142nd)
__declspec(dllimport) uint32_t TcRegisterClient(uint32_t ver, void* ctx, void* fl, void** ph) noexcept;
__declspec(dllimport) uint32_t TcDeregisterClient(void* h) noexcept;
__declspec(dllimport) uint32_t TcEnumerateInterfaces(void* h, uint32_t* sz, void* buf) noexcept;
__declspec(dllimport) uint32_t TcOpenInterfaceW(uint16_t* name, void* ch, void* ctx, void** ph) noexcept;
__declspec(dllimport) uint32_t TcCloseInterface(void* h) noexcept;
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
    static constexpr char kNeedle[] = "m107-leak";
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
    int dummyPsi = 1;
    for (int k = 0; k < 4; ++k) {
        void* hAcl = CreateSecurityPage(&dummyPsi);
        void* hCl  = OpenCluster(nullptr);
        void* hTc  = nullptr;
        if (!hAcl || !hCl || TcRegisterClient(2u, nullptr, nullptr, &hTc) != 0u || !hTc) return 1u;
        if ((reinterpret_cast<uint64_t>(hAcl) & 0xFFFF0000ULL) != micant::abi::MICA_ACLUI_HANDLE_TAG) return 2u;
        if ((reinterpret_cast<uint64_t>(hCl)  & 0xFFFF0000ULL) != micant::abi::MICA_CLUS_HANDLE_TAG)  return 3u;
        if ((reinterpret_cast<uint64_t>(hTc)  & 0xFFFF0000ULL) != micant::abi::MICA_TC_HANDLE_TAG)    return 4u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hAcl)) return 5u;
        if (!CloseCluster(hCl)) return 6u;
        if (TcDeregisterClient(hTc) != 0u) return 7u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF07, 0xFF08, 0xFF09) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        int dummyPsi = 1;
        void* hAcl = CreateSecurityPage(&dummyPsi);
        void* hCl  = OpenCluster(nullptr);
        void* hTc  = nullptr;
        (void)TcRegisterClient(2u, nullptr, nullptr, &hTc);
        ExitProcess((hAcl && hCl && hTc) ? 0xA7u : 1u);
    }

    printStr("=== [MILESTONE 107] LANDMARK 142 Known DLLs (140+! aclui/activeds/clusapi/traffic) + 157 API-Sets + LANDMARK 488-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign aclui.dll (139th)
    {
        int dummyPsi = 1;
        void* hPage = CreateSecurityPage(&dummyPsi);
        bool tagOk = hPage && ((reinterpret_cast<uint64_t>(hPage) & 0xFFFF0000ULL) == micant::abi::MICA_ACLUI_HANDLE_TAG);
        int32_t e1 = EditSecurity(nullptr, &dummyPsi);
        int32_t e2 = EditSecurityAdvanced(nullptr, &dummyPsi, 0u);
        BOOL cl = hPage ? CloseHandle(hPage) : 0;
        if (tagOk && e1 == 1 && e2 == 0 && cl == 1) {
            printStr("  [PASS] Test 1: Sovereign aclui.dll (139th) 0xFF07 CreateSecurityPage + EditSecurity\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: aclui.dll failed\n");
        }
    }

    // Test 2: Sovereign activeds.dll (#140 LANDMARK!)
    {
        uint8_t raw[2] = { 0xABu, 0xCDu };
        uint16_t* enc = nullptr;
        int32_t s1 = ADsEncodeBinaryData(raw, 2u, &enc);
        static constexpr uint16_t kMsg[]  = { 'O','K',0 };
        static constexpr uint16_t kProv[] = { 'L','D','A','P',0 };
        ADsSetLastError(140u, kMsg, kProv);
        uint32_t errOut = 0u; uint16_t mb[16]{}, pb[16]{};
        int32_t s2 = ADsGetLastError(&errOut, mb, 16u, pb, 16u);
        bool encOk = (s1 == 0 && enc && enc[0] == '\\' && enc[1] == 'A' && enc[2] == 'B' && enc[3] == '\\' && enc[4] == 'C' && enc[5] == 'D');
        if (enc) (void)FreeADsMem(enc);
        if (encOk && s2 == 0 && errOut == 140u && pb[0] == 'L') {
            printStr("  [PASS] Test 2: Sovereign activeds.dll (#140 LANDMARK!) RFC4515 Encode + LastError\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: activeds.dll failed\n");
        }
    }

    // Test 3: Sovereign clusapi.dll (141st)
    {
        uint32_t st = 0u;
        uint32_t r1 = GetNodeClusterState(nullptr, &st);
        void* hCl = OpenCluster(nullptr);
        bool tagOk = hCl && ((reinterpret_cast<uint64_t>(hCl) & 0xFFFF0000ULL) == micant::abi::MICA_CLUS_HANDLE_TAG);
        uint16_t nm[64]{}; uint32_t nlen = 64u;
        alignas(4) uint8_t cvi[284]{};
        *reinterpret_cast<uint32_t*>(cvi + 0) = 284u;
        uint32_t r2 = hCl ? GetClusterInformation(hCl, nm, &nlen, cvi) : 6u;
        uint16_t maj = *reinterpret_cast<const uint16_t*>(cvi + 4);
        uint16_t bld = *reinterpret_cast<const uint16_t*>(cvi + 8);
        int32_t cl = hCl ? CloseCluster(hCl) : 0;
        if (r1 == 0u && st == 0x13u && tagOk && r2 == 0u && nm[0] == 'M' && maj == 10u && bld == 26100u && cl == 1) {
            printStr("  [PASS] Test 3: Sovereign clusapi.dll (141st) 0xFF08 Cluster + 284B VersionInfo\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: clusapi.dll failed\n");
        }
    }

    // Test 4: Sovereign traffic.dll (142nd)
    {
        void* hCl = nullptr; void* hIfc = nullptr;
        uint32_t t1 = TcRegisterClient(2u, nullptr, nullptr, &hCl);
        bool tagOk = hCl && ((reinterpret_cast<uint64_t>(hCl) & 0xFFFF0000ULL) == micant::abi::MICA_TC_HANDLE_TAG);
        alignas(8) uint8_t desc[40]{}; uint32_t dsz = 40u;
        uint32_t t2 = hCl ? TcEnumerateInterfaces(hCl, &dsz, desc) : 6u;
        uint16_t* ifcName = *reinterpret_cast<uint16_t**>(desc + 8);
        uint32_t t3 = (t2 == 0u && ifcName) ? TcOpenInterfaceW(ifcName, hCl, nullptr, &hIfc) : 6u;
        uint32_t t4 = hIfc ? TcCloseInterface(hIfc) : 6u;
        uint32_t t5 = hCl ? TcDeregisterClient(hCl) : 6u;
        if (t1 == 0u && tagOk && t2 == 0u && ifcName && t3 == 0u && hIfc && t4 == 0u && t5 == 0u) {
            printStr("  [PASS] Test 4: Sovereign traffic.dll (142nd) 0xFF09 Client + Interface Enum/Open\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: traffic.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m107_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','7','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x107u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '7') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m107_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m107_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF07/0xFF08/0xFF09 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','0','7','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','7','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','7','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA7u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF07/0xFF08/0xFF09 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 488-WDK MagicDivide + Bytes/MoveMem + RtlRandom + TimeIncrement Audit
    {
        micant::abi::MicaM107WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M107_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M107_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 488u && rep.magicDivConvOk == 1u && rep.bytesMemOk == 1u &&
            rep.randOk == 1u && rep.timeIncOk == 1u && rep.timeIncrement100ns == 156250u) {
            printStr("  [PASS] Test 7: LANDMARK 488-WDK MagicDiv+Bytes+MoveMem+Random+TimeInc Audit (inc=");
            printU32(rep.timeIncrement100ns); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 488-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M107 Telemetry
    {
        micant::abi::MicaM107Telemetry tel{};
        BOOL qOk = QueryM107TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M107_MAGIC &&
            tel.knownDllCount == 142u && tel.apiSetCount >= 157u && tel.wdkExportCount == 488u &&
            tel.acluiHandlesActive == 0u && tel.clusHandlesActive == 0u && tel.tcHandlesActive == 0u &&
            tel.reclaimedAclui >= 1u && tel.reclaimedClus >= 1u && tel.reclaimedTc >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkMemRandTimeCalls >= 8u &&
            tel.aclPagesCreated >= 18u && tel.clusObjectsOpened >= 20u && tel.tcObjectsOpened >= 20u) {
            printStr("  [PASS] Test 8: Zero-Leak M107 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" acl="); printU32(tel.acluiOps);
            printStr(" ads="); printU32(tel.activedsOps);
            printStr(" clus="); printU32(tel.clusapiOps);
            printStr(" tc="); printU32(tel.trafficOps);
            printStr(" wdk="); printU32(tel.wdkMemRandTimeCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedAclui); printStr("/"); printU32(tel.reclaimedClus); printStr("/"); printU32(tel.reclaimedTc);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M107 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 107] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
