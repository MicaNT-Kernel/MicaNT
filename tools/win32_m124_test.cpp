// ============================================================================
// MicaNT: Milestone 124 LANDMARK Live Bare-Metal Verification Suite
//   #210 Sovereign Known System32 DLLs:
//     d3dx9_40.dll (207th), winhvemulation.dll (208th),
//     msdrm.dll (209th), dismapi.dll (#210 LANDMARK!)
//   225 API-Set v6 Contracts | 624 Unique WDK Exports (620 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF3A (WHVE) / 0xFF3B (MSDRM) / 0xFF3C (DISM)
// Zero direct syscalls (dynamic IAT via kernel32 + 4 M124 DLLs).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dx940_whve_drm_dism124.hpp"

extern "C" {

using HANDLE = void*;
using DWORD  = uint32_t;
using BOOL   = int32_t;

struct SecAttr     { DWORD nLength; void* lpSec; BOOL bInherit; };
struct StartupInfoW {
    DWORD cb; uint16_t *r0, *r1, *r2; DWORD x, y, xs, ys, xc, yc, fa, fl;
    uint16_t sw, cb2; uint8_t* r3; HANDLE hIn, hOut, hErr;
};
struct ProcessInfo { HANDLE hProcess; HANDLE hThread; DWORD dwPid; DWORD dwTid; };

__declspec(dllimport) HANDLE   GetStdHandle(DWORD nStdHandle) noexcept;
__declspec(dllimport) BOOL     WriteFile(HANDLE hFile, const void* lpBuf, DWORD nBytes, DWORD* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) BOOL     ReadFile(HANDLE hFile, void* lpBuf, DWORD nBytes, DWORD* lpRead, void* lpOv) noexcept;
__declspec(dllimport) BOOL     CreatePipe(HANDLE* hRead, HANDLE* hWrite, SecAttr* sa, DWORD size) noexcept;
__declspec(dllimport) BOOL     CreateProcessW(const uint16_t* app, uint16_t* cmd, void* pa, void* ta, BOOL inh, DWORD fl, void* env, const uint16_t* dir, StartupInfoW* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*) noexcept, void* param, DWORD fl, DWORD* tid) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE h, DWORD ms) noexcept;
__declspec(dllimport) BOOL     GetExitCodeProcess(HANDLE h, DWORD* code) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE h) noexcept;
__declspec(dllimport) const uint16_t* GetCommandLineW() noexcept;
__declspec(dllimport) [[noreturn]] void ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) BOOL     QueryM124TelemetryMica(micant::abi::MicaM124Telemetry* outTel) noexcept;

// d3dx9_40.dll (207th)
__declspec(dllimport) int32_t  D3DXCheckVersion(uint32_t d3dSdkVer, uint32_t d3dxSdkVer) noexcept;
__declspec(dllimport) int32_t  D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept;

// winhvemulation.dll (208th)
__declspec(dllimport) int32_t  WHvEmulatorCreateEmulator(const void* callbacks, void** emulator) noexcept;
__declspec(dllimport) int32_t  WHvEmulatorDestroyEmulator(void* emulator) noexcept;
__declspec(dllimport) int32_t  WHvEmulatorTryIoEmulation(void* emulator, void* ctx, const void* vpCtx, const void* ioCtx, uint32_t* retSt) noexcept;
__declspec(dllimport) int32_t  WHvEmulatorTryMmioEmulation(void* emulator, void* ctx, const void* vpCtx, const void* mmioCtx, uint32_t* retSt) noexcept;

// msdrm.dll (209th)
__declspec(dllimport) int32_t  DRMCreateClientSession(void* cb, uint32_t ver, const uint16_t* prov, const uint16_t* gid, uint32_t* phClient) noexcept;
__declspec(dllimport) int32_t  DRMCloseSession(uint32_t hSession) noexcept;
__declspec(dllimport) int32_t  DRMGetClientVersion(void* pInfo) noexcept;
__declspec(dllimport) int32_t  DRMInitEnvironment(uint32_t sp, uint32_t spec, const uint16_t* spW, const uint16_t* manW, const uint16_t* machW, uint32_t* phEnv, uint32_t* phLib) noexcept;
__declspec(dllimport) int32_t  DRMCloseEnvironmentHandle(uint32_t hEnv) noexcept;
__declspec(dllimport) int32_t  DRMIsActivated(uint32_t hClient, uint32_t flags, const void* info) noexcept;

// dismapi.dll (#210 LANDMARK!)
__declspec(dllimport) int32_t  DismInitialize(uint32_t logLevel, const uint16_t* logPath, const uint16_t* scratch) noexcept;
__declspec(dllimport) int32_t  DismOpenSession(const uint16_t* imgPath, const uint16_t* winDir, const uint16_t* sysDrive, uint32_t* session) noexcept;
__declspec(dllimport) int32_t  DismCloseSession(uint32_t session) noexcept;
__declspec(dllimport) int32_t  DismShutdown() noexcept;
__declspec(dllimport) int32_t  DismGetPackages(uint32_t session, void** package, uint32_t* count) noexcept;
__declspec(dllimport) int32_t  DismDelete(void* dismStruct) noexcept;

namespace {

HANDLE g_out = nullptr;

void printStr(const char* s) noexcept {
    if (!g_out || !s) return;
    DWORD len = 0; while (s[len]) ++len;
    DWORD w = 0; WriteFile(g_out, s, len, &w, nullptr);
}

void printU32(uint32_t v) noexcept {
    char buf[16]{}; int n = 0;
    if (v == 0) buf[n++] = '0';
    else { char tmp[16]{}; int t = 0; while (v) { tmp[t++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (t) buf[n++] = tmp[--t]; }
    buf[n] = '\0'; printStr(buf);
}

void printHex32(uint32_t v) noexcept {
    static const char kHex[] = "0123456789ABCDEF";
    char buf[11]{ '0','x',0 };
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    buf[10] = '\0'; printStr(buf);
}

bool cmdContains(const uint16_t* cmd, const char* needle) noexcept {
    if (!cmd || !needle) return false;
    for (size_t i = 0; cmd[i]; ++i) {
        size_t j = 0;
        while (needle[j] && cmd[i + j] == static_cast<uint16_t>(needle[j])) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

struct ComBufRaw { void** lpVtbl; uint32_t ref; uint32_t sz; };
using ReleaseFn = uint32_t (*)(void*) noexcept;
using GetSizeFn = uint32_t (*)(void*) noexcept;

struct ApWorkerCtx { uint32_t idx; volatile uint32_t ok; };

static uint32_t ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    if (!ctx) return 1u;
    uint32_t dummyCbs[8]{ 32u, 1u };
    static const uint16_t kOnline[] = { 'D','I','S','M','_','5','3','B','F','E','A','E','A','_','O','N','L','I','N','E',0 };
    bool allOk = true;
    for (uint32_t it = 0; it < 4u; ++it) {
        void* hEmu = nullptr;
        uint32_t hDrm = 0u, hDism = 0u;
        if (WHvEmulatorCreateEmulator(dummyCbs, &hEmu) != 0 || !hEmu) { allOk = false; break; }
        if (DRMCreateClientSession(nullptr, 0u, nullptr, nullptr, &hDrm) != 0 || !hDrm) { allOk = false; break; }
        if (DismOpenSession(kOnline, nullptr, nullptr, &hDism) != 0 || !hDism) { allOk = false; break; }
        if (WHvEmulatorDestroyEmulator(hEmu) != 0) { allOk = false; break; }
        if (DRMCloseSession(hDrm) != 0) { allOk = false; break; }
        if (DismCloseSession(hDism) != 0) { allOk = false; break; }
    }
    __atomic_store_n(&ctx->ok, allOk ? 1u : 0u, __ATOMIC_RELEASE);
    return allOk ? 0u : 1u;
}

} // namespace

void* memset(void* dst, int v, size_t n) noexcept {
    volatile uint8_t* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(v);
    return dst;
}

void mainCRTStartup() noexcept {
    g_out = GetStdHandle(0xFFFFFFF5u);

    // Child leak mode: deliberately leak 1 WHVE (0xFF3A), 1 MSDRM (0xFF3B), 1 DISM (0xFF3C) handle & exit
    if (cmdContains(GetCommandLineW(), "/m124-leak")) {
        uint32_t dummyCbs[8]{ 32u, 1u };
        static const uint16_t kOnline[] = { 'D','I','S','M','_','O','N','L','I','N','E',0 };
        void* hEmu = nullptr; uint32_t hDrm = 0u, hDism = 0u;
        int32_t hr1 = WHvEmulatorCreateEmulator(dummyCbs, &hEmu);
        int32_t hr2 = DRMCreateClientSession(nullptr, 0u, nullptr, nullptr, &hDrm);
        int32_t hr3 = DismOpenSession(kOnline, nullptr, nullptr, &hDism);
        ExitProcess((hr1 == 0 && hEmu && hr2 == 0 && hDrm && hr3 == 0 && hDism) ? 0xB8u : 1u);
    }

    int passed = 0;
    printStr("=== [MILESTONE 124 LANDMARK #210 DLLs] d3dx9_40/winhvemulation/msdrm/dismapi + 225 API-Sets + 624 WDK ===\n");

    // Test 1: Sovereign d3dx9_40.dll (207th)
    {
        int32_t v = D3DXCheckVersion(32u, 40u);
        void* pBuf = nullptr;
        int32_t hr = D3DXCreateBuffer(64u, &pBuf);
        bool ok1 = false;
        if (v == 1 && hr == 0 && pBuf) {
            auto* b = static_cast<ComBufRaw*>(pBuf);
            auto getSz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4]);
            auto rel   = reinterpret_cast<ReleaseFn>(b->lpVtbl[2]);
            uint32_t sz = getSz(pBuf);
            uint32_t r  = rel(pBuf);
            ok1 = (sz == 64u && r == 0u);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dx9_40.dll (207th) D3DXCheckVersion + ID3DXBuffer\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dx9_40.dll failed\n");
        }
    }

    // Test 2: Sovereign winhvemulation.dll (208th)
    {
        uint32_t dummyCbs[8]{ 32u, 1u };
        uint32_t dummyCtx[4]{ 1u, 2u, 3u, 4u };
        void* hEmu = nullptr;
        uint32_t stIo = 0u, stMmio = 0u;
        int32_t hr1 = WHvEmulatorCreateEmulator(dummyCbs, &hEmu);
        bool tagOk = (hEmu && ((reinterpret_cast<uint64_t>(hEmu) & 0xFFFF0000ULL) == micant::abi::MICA_WHVE_HANDLE_TAG));
        int32_t hr2 = hEmu ? WHvEmulatorTryIoEmulation(hEmu, nullptr, dummyCtx, dummyCtx, &stIo) : -1;
        int32_t hr3 = hEmu ? WHvEmulatorTryMmioEmulation(hEmu, nullptr, dummyCtx, dummyCtx, &stMmio) : -1;
        int32_t hr4 = hEmu ? WHvEmulatorDestroyEmulator(hEmu) : -1;
        if (hr1 == 0 && tagOk && hr2 == 0 && stIo == 1u && hr3 == 0 && stMmio == 1u && hr4 == 0) {
            printStr("  [PASS] Test 2: Sovereign winhvemulation.dll (208th) 0xFF3A Create + IO/MMIO + Destroy\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: winhvemulation.dll failed\n");
        }
    }

    // Test 3: Sovereign msdrm.dll (209th)
    {
        uint32_t hCli = 0u, hEnv = 0u, hLib = 0u;
        uint32_t verInfo[400]{};
        int32_t hr1 = DRMCreateClientSession(nullptr, 0u, nullptr, nullptr, &hCli);
        bool tagOk1 = ((static_cast<uint64_t>(hCli) & 0xFFFF0000ULL) == micant::abi::MICA_MSDRM_HANDLE_TAG);
        int32_t hr2 = DRMGetClientVersion(verInfo);
        int32_t hr3 = DRMIsActivated(hCli, 1u, nullptr);
        int32_t hr4 = DRMCloseSession(hCli);
        int32_t hr5 = DRMInitEnvironment(0u, 0u, nullptr, nullptr, nullptr, &hEnv, &hLib);
        bool tagOk2 = ((static_cast<uint64_t>(hEnv) & 0xFFFF0000ULL) == micant::abi::MICA_MSDRM_HANDLE_TAG);
        int32_t hr6 = DRMCloseEnvironmentHandle(hEnv);
        if (hr1 == 0 && tagOk1 && hr2 == 0 && verInfo[1] == 6u && hr3 == 0 && hr4 == 0 &&
            hr5 == 0 && tagOk2 && hLib != 0u && hr6 == 0) {
            printStr("  [PASS] Test 3: Sovereign msdrm.dll (209th) 0xFF3B ClientSession + Env + Version\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: msdrm.dll failed\n");
        }
    }

    // Test 4: Sovereign dismapi.dll (#210 LANDMARK!)
    {
        static const uint16_t kOnline[] = { 'D','I','S','M','_','5','3','B','F','E','A','E','A','_','O','N','L','I','N','E',0 };
        int32_t hr1 = DismInitialize(2u, nullptr, nullptr);
        uint32_t hDism = 0u;
        int32_t hr2 = DismOpenSession(kOnline, nullptr, nullptr, &hDism);
        bool tagOk = ((static_cast<uint64_t>(hDism) & 0xFFFF0000ULL) == micant::abi::MICA_DISM_HANDLE_TAG);
        void* pkgs = nullptr; uint32_t pkgCnt = 0u;
        int32_t hr3 = DismGetPackages(hDism, &pkgs, &pkgCnt);
        int32_t hr4 = pkgs ? DismDelete(pkgs) : -1;
        int32_t hr5 = DismCloseSession(hDism);
        int32_t hr6 = DismShutdown();
        if (hr1 == 0 && hr2 == 0 && tagOk && hr3 == 0 && pkgCnt == 1u && hr4 == 0 && hr5 == 0 && hr6 == 0) {
            printStr("  [PASS] Test 4: Sovereign dismapi.dll (#210 LANDMARK!) 0xFF3C Session + Packages + Shutdown\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: dismapi.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m124_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','4','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x124u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '4') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m124_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m124_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF3A/0xFF3B/0xFF3C Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','4','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','4','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','4','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB8u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF3A/0xFF3B/0xFF3C Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: 624-WDK PagedLookaside+IfaceRegKey+TargetDevChange+VerifyDevice Audit (620 micadiag.sys IAT!)
    {
        micant::abi::MicaM124WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M124_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M124_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 624u && rep.pagedLookasideOpsOk == 1u && rep.ifaceRegKeyOk == 1u &&
            rep.targetDevChangeOk == 1u && rep.hardErrorVerifyOk == 1u && rep.lookasideAllocs == 2u) {
            printStr("  [PASS] Test 7: 624-WDK PagedLookaside+IfaceRegKey+TargetDevChange+VerifyDevice Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: 624-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M124 LANDMARK Telemetry (#210 DLLs & 225 API-Sets & 624 WDK!)
    {
        micant::abi::MicaM124Telemetry tel{};
        BOOL qOk = QueryM124TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M124_MAGIC &&
            tel.knownDllCount == 210u && tel.apiSetCount >= 225u && tel.wdkExportCount == 624u &&
            tel.whveActive == 0u && tel.drmActive == 0u && tel.dismActive == 0u &&
            tel.reclaimedWhve >= 1u && tel.reclaimedDrm >= 1u && tel.reclaimedDism >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk624Calls >= 8u &&
            tel.whveOpened >= 18u && tel.drmOpened >= 18u && tel.dismOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M124 LANDMARK Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dx940="); printU32(tel.dx940Ops);
            printStr(" whve="); printU32(tel.whveOps);
            printStr(" drm="); printU32(tel.drmOps);
            printStr(" dism="); printU32(tel.dismOps);
            printStr(" wdk="); printU32(tel.wdk624Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedWhve); printStr("/"); printU32(tel.reclaimedDrm); printStr("/"); printU32(tel.reclaimedDism);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M124 telemetry mismatch\n");
        }
    }

    // Atomic single-WriteFile final result line (immune to kernel syscall debug trace interleaving)
    if (passed == 8) {
        printStr("=== [MILESTONE 124 LANDMARK #210 DLLs] RESULT: 8/8 PASSED ===\n");
    } else {
        printStr("=== [MILESTONE 124 LANDMARK #210 DLLs] RESULT: ");
        printU32(static_cast<uint32_t>(passed));
        printStr("/8 PASSED ===\n");
    }
    ExitProcess(passed == 8 ? 0u : 1u);
}

} // extern "C"
