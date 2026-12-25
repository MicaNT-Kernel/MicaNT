// ============================================================================
// MicaNT: Milestone 111 Verification Suite (tools/win32_m111_test.cpp)
// 158 Known DLLs + 173 API-Sets + LANDMARK 520 WDK (516 IAT) + 557/557!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign p2pgraph.dll (155th) 0xFF13 PeerGraphStartup + Create/Status
//   Test 2: Sovereign mprapi.dll (156th) 0xFF14/0xFF15 Admin + Config + ServerGetInfo
//   Test 3: Sovereign dpapi.dll (157th) Reversible CryptProtectMemory/UnprotectMemory
//   Test 4: Sovereign dhcpcsvc6.dll (158th) Dhcpv6CApiInitialize(v2) + Cleanup
//   Test 5: Unmodified retail C++23 unmod_m111_cxx23.exe (Exit=0x00000111)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF13/0xFF14/0xFF15 Auto-Reclaim
//   Test 7: LANDMARK 520-WDK Gen8.3+CountedOem+OemSizes+RuntimeThread+MdlGetters Audit
//   Test 8: Zero-Leak M111 Telemetry (DLLs=158 ApiSets=173 WDK=520)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/p2pg_mpr_dp_dh6_111.hpp"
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
__declspec(dllimport) BOOL     QueryM111TelemetryMica(micant::abi::MicaM111Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// p2pgraph.dll (155th)
__declspec(dllimport) int32_t  PeerGraphStartup(uint16_t ver, void* pv) noexcept;
__declspec(dllimport) int32_t  PeerGraphShutdown() noexcept;
__declspec(dllimport) int32_t  PeerGraphCreate(void* p1, const uint16_t* p2, void* p3, void** ph) noexcept;
__declspec(dllimport) int32_t  PeerGraphGetStatus(void* h, uint32_t* st) noexcept;
__declspec(dllimport) int32_t  PeerGraphClose(void* h) noexcept;

// mprapi.dll (156th)
__declspec(dllimport) uint32_t MprAdminServerConnect(uint16_t* srv, void** ph) noexcept;
__declspec(dllimport) void     MprAdminServerDisconnect(void* h) noexcept;
__declspec(dllimport) int32_t  MprAdminIsServiceRunning(uint16_t* srv) noexcept;
__declspec(dllimport) uint32_t MprConfigServerConnect(uint16_t* srv, void** ph) noexcept;
__declspec(dllimport) void     MprConfigServerDisconnect(void* h) noexcept;

// dpapi.dll (157th)
__declspec(dllimport) int32_t  CryptProtectMemory(void* pData, uint32_t cbData, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  CryptUnprotectMemory(void* pData, uint32_t cbData, uint32_t flags) noexcept;

// dhcpcsvc6.dll (158th)
__declspec(dllimport) uint32_t Dhcpv6CApiInitialize(uint32_t* pVer) noexcept;
__declspec(dllimport) void     Dhcpv6CApiCleanup() noexcept;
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
    static constexpr char kNeedle[] = "m111-leak";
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
        void* hPg = nullptr; void* hAdm = nullptr; void* hCfg = nullptr;
        if (PeerGraphCreate(nullptr, nullptr, nullptr, &hPg) != 0 || !hPg) return 1u;
        if (MprAdminServerConnect(nullptr, &hAdm) != 0u || !hAdm) return 2u;
        if (MprConfigServerConnect(nullptr, &hCfg) != 0u || !hCfg) return 3u;
        if ((reinterpret_cast<uint64_t>(hPg)  & 0xFFFF0000ULL) != micant::abi::MICA_P2PGRAPH_HANDLE_TAG) return 4u;
        if ((reinterpret_cast<uint64_t>(hAdm) & 0xFFFF0000ULL) != micant::abi::MICA_MPRADM_HANDLE_TAG) return 5u;
        if ((reinterpret_cast<uint64_t>(hCfg) & 0xFFFF0000ULL) != micant::abi::MICA_MPRCFG_HANDLE_TAG) return 6u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hPg)) return 7u;
        MprAdminServerDisconnect(hAdm);
        MprConfigServerDisconnect(hCfg);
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF13, 0xFF14, 0xFF15) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* hPg = nullptr; void* hAdm = nullptr; void* hCfg = nullptr;
        (void)PeerGraphCreate(nullptr, nullptr, nullptr, &hPg);
        (void)MprAdminServerConnect(nullptr, &hAdm);
        (void)MprConfigServerConnect(nullptr, &hCfg);
        ExitProcess((hPg && hAdm && hCfg) ? 0xABu : 1u);
    }

    printStr("=== [MILESTONE 111] 158 Known DLLs (p2pgraph/mprapi/dpapi/dhcpcsvc6) + 173 API-Sets + LANDMARK 520-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign p2pgraph.dll (155th)
    {
        uint16_t pv[2]{};
        int32_t r1 = PeerGraphStartup(1u, pv);
        void* hG = nullptr;
        int32_t r2 = PeerGraphCreate(nullptr, nullptr, nullptr, &hG);
        bool tagOk = hG && ((reinterpret_cast<uint64_t>(hG) & 0xFFFF0000ULL) == micant::abi::MICA_P2PGRAPH_HANDLE_TAG);
        uint32_t st = 0u;
        int32_t r3 = hG ? PeerGraphGetStatus(hG, &st) : -1;
        int32_t r4 = hG ? PeerGraphClose(hG) : -1;
        int32_t r5 = PeerGraphShutdown();
        if (r1 == 0 && pv[1] >= 1u && r2 == 0 && tagOk && r3 == 0 && (st & 3u) == 3u && r4 == 0 && r5 == 0) {
            printStr("  [PASS] Test 1: Sovereign p2pgraph.dll (155th) 0xFF13 PeerGraphStartup + Create/Status\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: p2pgraph.dll failed\n");
        }
    }

    // Test 2: Sovereign mprapi.dll (156th)
    {
        void* hAdm = nullptr; void* hCfg = nullptr;
        uint32_t r1 = MprAdminServerConnect(nullptr, &hAdm);
        int32_t run = MprAdminIsServiceRunning(nullptr);
        uint32_t r2 = MprConfigServerConnect(nullptr, &hCfg);
        bool tagsOk = hAdm && hCfg &&
                      ((reinterpret_cast<uint64_t>(hAdm) & 0xFFFF0000ULL) == micant::abi::MICA_MPRADM_HANDLE_TAG) &&
                      ((reinterpret_cast<uint64_t>(hCfg) & 0xFFFF0000ULL) == micant::abi::MICA_MPRCFG_HANDLE_TAG);
        if (hAdm) MprAdminServerDisconnect(hAdm);
        if (hCfg) MprConfigServerDisconnect(hCfg);
        if (r1 == 0u && run == 1 && r2 == 0u && tagsOk) {
            printStr("  [PASS] Test 2: Sovereign mprapi.dll (156th) 0xFF14/0xFF15 Admin + Config + Running\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: mprapi.dll failed\n");
        }
    }

    // Test 3: Sovereign dpapi.dll (157th)
    {
        uint8_t blk[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
        int32_t p1 = CryptProtectMemory(blk, 16u, 0u);
        bool changed = (blk[0] != 1u || blk[15] != 16u);
        int32_t p2 = CryptUnprotectMemory(blk, 16u, 0u);
        bool back = (blk[0] == 1u && blk[7] == 8u && blk[15] == 16u);
        if (p1 == 1 && changed && p2 == 1 && back) {
            printStr("  [PASS] Test 3: Sovereign dpapi.dll (157th) Reversible 16B CryptProtect/UnprotectMemory\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: dpapi.dll failed\n");
        }
    }

    // Test 4: Sovereign dhcpcsvc6.dll (158th)
    {
        uint32_t ver = 0u;
        uint32_t r1 = Dhcpv6CApiInitialize(&ver);
        Dhcpv6CApiCleanup();
        if (r1 == 0u && ver == 2u) {
            printStr("  [PASS] Test 4: Sovereign dhcpcsvc6.dll (158th) Dhcpv6CApiInitialize(v2) + Cleanup\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: dhcpcsvc6.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m111_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','1','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x111u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '1') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m111_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m111_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF13/0xFF14/0xFF15 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','1','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','1','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','1','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xABu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF13/0xFF14/0xFF15 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 520-WDK Gen8.3 + CountedOem + OemSizes + RuntimeThread + MdlGetters Audit
    {
        micant::abi::MicaM111WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M111_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M111_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 520u && rep.gen83OemOk == 1u && rep.oemSizesOk == 1u &&
            rep.runtimeThrOk == 1u && rep.mdlGettersOk == 1u && rep.mdlByteCount == 8192u) {
            printStr("  [PASS] Test 7: LANDMARK 520-WDK Gen8.3+CountedOem+OemSizes+Runtime+MdlGetters Audit (bc=");
            printU32(rep.mdlByteCount); printStr("B calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 520-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M111 Telemetry (158 Known DLLs & LANDMARK 520 WDK!)
    {
        micant::abi::MicaM111Telemetry tel{};
        BOOL qOk = QueryM111TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M111_MAGIC &&
            tel.knownDllCount == 158u && tel.apiSetCount >= 173u && tel.wdkExportCount == 520u &&
            tel.p2pgHandlesActive == 0u && tel.mpraHandlesActive == 0u && tel.mprcHandlesActive == 0u &&
            tel.reclaimedP2pg >= 1u && tel.reclaimedMpra >= 1u && tel.reclaimedMprc >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk520Calls >= 8u &&
            tel.p2pgOpened >= 18u && tel.mpraOpened >= 18u && tel.mprcOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M111 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" p2pg="); printU32(tel.p2pgOps);
            printStr(" mpr="); printU32(tel.mprapiOps);
            printStr(" dp="); printU32(tel.dpapiOps);
            printStr(" dh6="); printU32(tel.dhcp6Ops);
            printStr(" wdk="); printU32(tel.wdk520Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedP2pg); printStr("/"); printU32(tel.reclaimedMpra); printStr("/"); printU32(tel.reclaimedMprc);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M111 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 111] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
