// ============================================================================
// MicaNT: Milestone 110 Verification Suite (tools/win32_m110_test.cpp)
// LANDMARK 512 WDK (2^9!) & 154 Known DLLs + 169 API-Sets + 508 IAT + 549/549!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign mf.dll (151st) 0xFF10 MediaSession + Topology + MFGetSystemTime
//   Test 2: Sovereign ntlanman.dll (152nd) 0xFF11 NPGetCaps + NPGetUser + NPOpenEnum
//   Test 3: Sovereign sti.dll (153rd) StiCreateInstanceW + IStillImageW COM
//   Test 4: Sovereign samlib.dll (154th) 0xFF12 SamConnect + OpenDomain/User + Compat
//   Test 5: Unmodified retail C++23 unmod_m110_cxx23.exe (Exit=0x00000110)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF10/0xFF11/0xFF12 Auto-Reclaim
//   Test 7: LANDMARK 512-WDK (2^9!) Suffix+InitStrEx+Sizes+Suite+PrevMode+Time+Mdl Audit
//   Test 8: Zero-Leak M110 Telemetry (DLLs=154 ApiSets=169 WDK=512)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/mf_lan_sti_sam110.hpp"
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
__declspec(dllimport) BOOL     QueryM110TelemetryMica(micant::abi::MicaM110Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// mf.dll (151st)
__declspec(dllimport) int32_t  MFCreateMediaSession(void* cfg, void** ppMS) noexcept;
__declspec(dllimport) int32_t  MFCreateTopology(void** ppTopo) noexcept;
__declspec(dllimport) int64_t  MFGetSystemTime() noexcept;

// ntlanman.dll (152nd)
__declspec(dllimport) uint32_t NPGetCaps(uint32_t nIndex) noexcept;
__declspec(dllimport) uint32_t NPGetUser(uint16_t* lpName, uint16_t* lpUser, uint32_t* lpnLen) noexcept;
__declspec(dllimport) uint32_t NPOpenEnum(uint32_t scope, uint32_t type, uint32_t usage, void* nr, void** ph) noexcept;
__declspec(dllimport) uint32_t NPCloseEnum(void* hEnum) noexcept;

// sti.dll (153rd)
__declspec(dllimport) int32_t  StiCreateInstanceW(void* hinst, uint32_t dwVer, void** ppSti, void* outer) noexcept;

// samlib.dll (154th)
__declspec(dllimport) int32_t  SamConnect(void* srv, void** phSrv, uint32_t access, void* oa) noexcept;
__declspec(dllimport) int32_t  SamOpenDomain(void* hSrv, uint32_t access, void* sid, void** phDom) noexcept;
__declspec(dllimport) int32_t  SamGetCompatibilityMode(void* hObj, uint32_t* mode) noexcept;
__declspec(dllimport) int32_t  SamCloseHandle(void* hSam) noexcept;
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
    static constexpr char kNeedle[] = "m110-leak";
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
        void* pMf = nullptr; void* hLan = nullptr; void* hSam = nullptr;
        if (MFCreateMediaSession(nullptr, &pMf) != 0 || !pMf) return 1u;
        if (NPOpenEnum(1u, 0u, 0u, nullptr, &hLan) != 0u || !hLan) return 2u;
        if (SamConnect(nullptr, &hSam, 0x000F003Fu, nullptr) != 0 || !hSam) return 3u;
        if ((reinterpret_cast<uint64_t>(hLan) & 0xFFFF0000ULL) != micant::abi::MICA_LANMAN_HANDLE_TAG) return 4u;
        if ((reinterpret_cast<uint64_t>(hSam) & 0xFFFF0000ULL) != micant::abi::MICA_SAMLIB_HANDLE_TAG) return 5u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        static_cast<ComIUnk*>(pMf)->vtbl->Release(pMf);
        if (!CloseHandle(hLan)) return 6u;
        if (SamCloseHandle(hSam) != 0) return 7u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF10, 0xFF11, 0xFF12) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* pMf = nullptr; void* hLan = nullptr; void* hSam = nullptr;
        (void)MFCreateMediaSession(nullptr, &pMf);
        (void)NPOpenEnum(1u, 0u, 0u, nullptr, &hLan);
        (void)SamConnect(nullptr, &hSam, 0x000F003Fu, nullptr);
        ExitProcess((pMf && hLan && hSam) ? 0xAAu : 1u);
    }

    printStr("=== [MILESTONE 110 LANDMARK 512 WDK] 154 Known DLLs (mf/ntlanman/sti/samlib) + 169 API-Sets + LANDMARK 512-WDK (2^9!) ===\n");
    int passed = 0;

    // Test 1: Sovereign mf.dll (151st)
    {
        void* pSess = nullptr; void* pTopo = nullptr;
        int32_t r1 = MFCreateMediaSession(nullptr, &pSess);
        int32_t r2 = MFCreateTopology(&pTopo);
        int64_t t1 = MFGetSystemTime();
        int64_t t2 = MFGetSystemTime();
        if (pTopo) static_cast<ComIUnk*>(pTopo)->vtbl->Release(pTopo);
        if (pSess) static_cast<ComIUnk*>(pSess)->vtbl->Release(pSess);
        if (r1 == 0 && pSess && r2 == 0 && pTopo && t2 > t1) {
            printStr("  [PASS] Test 1: Sovereign mf.dll (151st) 0xFF10 MediaSession + Topology + MFGetSystemTime\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: mf.dll failed\n");
        }
    }

    // Test 2: Sovereign ntlanman.dll (152nd)
    {
        uint32_t spec = NPGetCaps(1u);
        uint16_t ubuf[32]{}; uint32_t ulen = 32u;
        uint32_t r1 = NPGetUser(nullptr, ubuf, &ulen);
        void* hEnum = nullptr;
        uint32_t r2 = NPOpenEnum(1u, 0u, 0u, nullptr, &hEnum);
        bool tagOk = hEnum && ((reinterpret_cast<uint64_t>(hEnum) & 0xFFFF0000ULL) == micant::abi::MICA_LANMAN_HANDLE_TAG);
        uint32_t r3 = hEnum ? NPCloseEnum(hEnum) : 1u;
        if (spec == 0x00050001u && r1 == 0u && ubuf[0] == 'M' && r2 == 0u && tagOk && r3 == 0u) {
            printStr("  [PASS] Test 2: Sovereign ntlanman.dll (152nd) 0xFF11 NPGetCaps + NPGetUser + NPOpenEnum\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: ntlanman.dll failed\n");
        }
    }

    // Test 3: Sovereign sti.dll (153rd)
    {
        void* pSti = nullptr;
        int32_t r1 = StiCreateInstanceW(nullptr, 2u, &pSti, nullptr);
        if (pSti) static_cast<ComIUnk*>(pSti)->vtbl->Release(pSti);
        if (r1 == 0 && pSti != nullptr) {
            printStr("  [PASS] Test 3: Sovereign sti.dll (153rd) StiCreateInstanceW + IStillImageW COM\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: sti.dll failed\n");
        }
    }

    // Test 4: Sovereign samlib.dll (154th)
    {
        void* hSrv = nullptr; void* hDom = nullptr;
        int32_t r1 = SamConnect(nullptr, &hSrv, 0x000F003Fu, nullptr);
        bool tagOk = hSrv && ((reinterpret_cast<uint64_t>(hSrv) & 0xFFFF0000ULL) == micant::abi::MICA_SAMLIB_HANDLE_TAG);
        int32_t r2 = hSrv ? SamOpenDomain(hSrv, 0x000F07FFu, nullptr, &hDom) : -1;
        uint32_t compat = 0u;
        int32_t r3 = hDom ? SamGetCompatibilityMode(hDom, &compat) : -1;
        int32_t c1 = hDom ? SamCloseHandle(hDom) : -1;
        int32_t c2 = hSrv ? SamCloseHandle(hSrv) : -1;
        if (r1 == 0 && tagOk && r2 == 0 && r3 == 0 && compat == 2u && c1 == 0 && c2 == 0) {
            printStr("  [PASS] Test 4: Sovereign samlib.dll (154th) 0xFF12 SamConnect + OpenDomain + CompatMode\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: samlib.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m110_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','1','0','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x110u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '1' && buf[3] == '0') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m110_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m110_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF10/0xFF11/0xFF12 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','1','0','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','1','0','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','1','0','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xAAu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF10/0xFF11/0xFF12 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 512-WDK (2^9!) Suffix + InitStringEx + Sizes + Suite + PrevMode + Time + Mdl Audit
    {
        micant::abi::MicaM110WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M110_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M110_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 512u && rep.suffixInitOk == 1u && rep.strSizesOk == 1u &&
            rep.suiteModeOk == 1u && rep.timeMdlOk == 1u && rep.mdlSizeBytes == 72u) {
            printStr("  [PASS] Test 7: LANDMARK 512-WDK (2^9!) Suffix+InitStrEx+Sizes+Suite+Mode+Time+Mdl Audit (mdl=");
            printU32(rep.mdlSizeBytes); printStr("B calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 512-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M110 Telemetry (LANDMARK 512 WDK = 2^9! & 154 Known DLLs!)
    {
        micant::abi::MicaM110Telemetry tel{};
        BOOL qOk = QueryM110TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M110_MAGIC &&
            tel.knownDllCount == 154u && tel.apiSetCount >= 169u && tel.wdkExportCount == 512u &&
            tel.mfHandlesActive == 0u && tel.lanHandlesActive == 0u && tel.samHandlesActive == 0u &&
            tel.reclaimedMf >= 1u && tel.reclaimedLan >= 1u && tel.reclaimedSam >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdk512LandmarkCalls >= 8u &&
            tel.mfObjectsOpened >= 20u && tel.lanEnumsOpened >= 18u && tel.samHandlesOpened >= 20u) {
            printStr("  [PASS] Test 8: Zero-Leak M110 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" mf="); printU32(tel.mfOps);
            printStr(" lan="); printU32(tel.ntlanmanOps);
            printStr(" sti="); printU32(tel.stiOps);
            printStr(" sam="); printU32(tel.samlibOps);
            printStr(" wdk="); printU32(tel.wdk512LandmarkCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedMf); printStr("/"); printU32(tel.reclaimedLan); printStr("/"); printU32(tel.reclaimedSam);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M110 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 110 LANDMARK 512 WDK] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
