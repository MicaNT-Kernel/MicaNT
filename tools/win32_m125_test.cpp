// ============================================================================
// MicaNT: Milestone 125 Live Bare-Metal Verification Suite
//   214 Sovereign Known System32 DLLs:
//     d3dx9_39.dll (211th), wslapi.dll (212th),
//     xapofx1_5.dll (213th), x3daudio1_7.dll (214th)
//   229 API-Set v6 Contracts | 632 Unique WDK Exports (628 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF3D (DX939) / 0xFF3E (WSL) / 0xFF3F (XAPOFX)
// Zero direct syscalls (dynamic IAT via kernel32 + 4 M125 DLLs).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dx939_wsl_xapo_x3d125.hpp"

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
__declspec(dllimport) BOOL     QueryM125TelemetryMica(micant::abi::MicaM125Telemetry* outTel) noexcept;

// d3dx9_39.dll (211th)
__declspec(dllimport) int32_t  D3DXCheckVersion(uint32_t d3dSdkVer, uint32_t d3dxSdkVer) noexcept;
__declspec(dllimport) int32_t  D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept;

// wslapi.dll (212th)
__declspec(dllimport) int32_t  WslIsDistributionRegistered(const uint16_t* dist) noexcept;
__declspec(dllimport) int32_t  WslRegisterDistribution(const uint16_t* dist, const uint16_t* tar) noexcept;
__declspec(dllimport) int32_t  WslUnregisterDistribution(const uint16_t* dist) noexcept;
__declspec(dllimport) int32_t  WslConfigureDistribution(const uint16_t* dist, uint32_t uid, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  WslGetDistributionConfiguration(const uint16_t* dist, uint32_t* ver, uint32_t* uid, uint32_t* flags, char*** env, uint32_t* envCnt) noexcept;
__declspec(dllimport) int32_t  WslLaunchInteractive(const uint16_t* dist, const uint16_t* cmd, int32_t useCwd, uint32_t* ec) noexcept;
__declspec(dllimport) int32_t  WslLaunch(const uint16_t* dist, const uint16_t* cmd, int32_t useCwd, void* hIn, void* hOut, void* hErr, void** proc) noexcept;

// xapofx1_5.dll (213th)
__declspec(dllimport) int32_t  CreateFX(const void* clsid, void** pEffect) noexcept;

// x3daudio1_7.dll (214th)
struct X3dDspSettingsRaw {
    float*   pMatrixCoefficients;
    float*   pDelayTimes;
    uint32_t SrcChannelCount;
    uint32_t DstChannelCount;
    float    LPFDirectCoefficient;
    float    LPFReverbCoefficient;
    float    ReverbLevel;
    float    DopplerFactor;
    float    EmitterToListenerAngle;
    float    EmitterToListenerDistance;
    float    EmitterVelocityComponent;
    float    ListenerVelocityComponent;
};
__declspec(dllimport) int32_t  X3DAudioInitialize(uint32_t speakerMask, float speedOfSound, uint8_t* instance) noexcept;
__declspec(dllimport) void     X3DAudioCalculate(const uint8_t* instance, const void* listener, const void* emitter, uint32_t flags, X3dDspSettingsRaw* dsp) noexcept;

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

struct ComObjRaw { void** lpVtbl; uint64_t kHandle; uint32_t ref; uint32_t sz; };
using ReleaseFn = uint32_t (*)(void*) noexcept;
using GetSizeFn = uint32_t (*)(void*) noexcept;

struct ApWorkerCtx { uint32_t idx; volatile uint32_t ok; };

static uint32_t ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    if (!ctx) return 1u;
    static const uint16_t kDist[] = { 'M','i','c','a','L','i','n','u','x',0 };
    static const uint32_t kClsid[4] = { 0xA90BC001u, 0x11D9E897u, 0x000010A4u, 0x12500001u };
    bool allOk = true;
    for (uint32_t it = 0; it < 4u; ++it) {
        void* pBuf = nullptr; void* hWsl = nullptr; void* pFx = nullptr;
        if (D3DXCreateBuffer(32u, &pBuf) != 0 || !pBuf) { allOk = false; break; }
        if (WslLaunch(kDist, nullptr, 0, nullptr, nullptr, nullptr, &hWsl) != 0 || !hWsl) { allOk = false; break; }
        if (CreateFX(kClsid, &pFx) != 0 || !pFx) { allOk = false; break; }
        auto relBuf = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2]);
        auto relFx  = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pFx)->lpVtbl[2]);
        if (relBuf(pBuf) != 0u) { allOk = false; break; }
        if (!CloseHandle(hWsl)) { allOk = false; break; }
        if (relFx(pFx) != 0u) { allOk = false; break; }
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

    // Child leak mode: deliberately leak 1 DX939 (0xFF3D), 1 WSL (0xFF3E), 1 XAPOFX (0xFF3F) handle & exit
    if (cmdContains(GetCommandLineW(), "/m125-leak")) {
        static const uint16_t kDist[] = { 'M','i','c','a','L','i','n','u','x',0 };
        static const uint32_t kClsid[4] = { 0xA90BC001u, 0x11D9E897u, 0x000010A4u, 0x12500002u };
        void* pBuf = nullptr; void* hWsl = nullptr; void* pFx = nullptr;
        int32_t hr1 = D3DXCreateBuffer(32u, &pBuf);
        int32_t hr2 = WslLaunch(kDist, nullptr, 0, nullptr, nullptr, nullptr, &hWsl);
        int32_t hr3 = CreateFX(kClsid, &pFx);
        ExitProcess((hr1 == 0 && pBuf && hr2 == 0 && hWsl && hr3 == 0 && pFx) ? 0xB9u : 1u);
    }

    int passed = 0;
    printStr("=== [MILESTONE 125] d3dx9_39/wslapi/xapofx1_5/x3daudio1_7 (214 DLLs) + 229 API-Sets + 632 WDK ===\n");

    // Test 1: Sovereign d3dx9_39.dll (211th)
    {
        int32_t v = D3DXCheckVersion(32u, 39u);
        void* pBuf = nullptr;
        int32_t hr = D3DXCreateBuffer(64u, &pBuf);
        bool ok1 = false;
        if (v == 1 && hr == 0 && pBuf) {
            auto* b = static_cast<ComObjRaw*>(pBuf);
            bool tagOk = ((b->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX939_HANDLE_TAG);
            auto getSz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4]);
            auto rel   = reinterpret_cast<ReleaseFn>(b->lpVtbl[2]);
            uint32_t sz = getSz(pBuf);
            uint32_t r  = rel(pBuf);
            ok1 = (tagOk && sz == 64u && r == 0u);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dx9_39.dll (211th) D3DXCheckVersion + 0xFF3D ID3DXBuffer\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dx9_39.dll failed\n");
        }
    }

    // Test 2: Sovereign wslapi.dll (212th)
    {
        static const uint16_t kDist[] = { 'M','i','c','a','L','i','n','u','x',0 };
        static const uint16_t kTar[]  = { 'r','o','o','t','f','s','.','t','a','r',0 };
        int32_t hrR = WslRegisterDistribution(kDist, kTar);
        int32_t reg = WslIsDistributionRegistered(kDist);
        int32_t hrC = WslConfigureDistribution(kDist, 1001u, 7u);
        uint32_t ver = 0u, uid = 0u, fl = 0u, envCnt = 0u, ec = 99u;
        char** env = nullptr;
        int32_t hrG = WslGetDistributionConfiguration(kDist, &ver, &uid, &fl, &env, &envCnt);
        int32_t hrI = WslLaunchInteractive(kDist, nullptr, 0, &ec);
        void* hProc = nullptr;
        int32_t hrL = WslLaunch(kDist, nullptr, 0, nullptr, nullptr, nullptr, &hProc);
        bool tagOk = (hProc && ((reinterpret_cast<uint64_t>(hProc) & 0xFFFF0000ULL) == micant::abi::MICA_WSL_HANDLE_TAG));
        BOOL clOk  = hProc ? CloseHandle(hProc) : 0;
        int32_t hrU = WslUnregisterDistribution(kDist);
        if (hrR == 0 && reg == 1 && hrC == 0 && hrG == 0 && ver == 2u && uid == 1001u && fl == 7u &&
            hrI == 0 && ec == 0u && hrL == 0 && tagOk && clOk && hrU == 0) {
            printStr("  [PASS] Test 2: Sovereign wslapi.dll (212th) Register + Config + 0xFF3E Launch/Close\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: wslapi.dll failed\n");
        }
    }

    // Test 3: Sovereign xapofx1_5.dll (213th)
    {
        static const uint32_t kClsid[4] = { 0xA90BC001u, 0x11D9E897u, 0x000010A4u, 0x12500003u };
        void* pFx = nullptr;
        int32_t hr = CreateFX(kClsid, &pFx);
        bool ok3 = false;
        if (hr == 0 && pFx) {
            auto* f = static_cast<ComObjRaw*>(pFx);
            bool tagOk = ((f->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_XAPOFX_HANDLE_TAG);
            auto rel = reinterpret_cast<ReleaseFn>(f->lpVtbl[2]);
            uint32_t r = rel(pFx);
            ok3 = (tagOk && r == 0u);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign xapofx1_5.dll (213th) CreateFX + 0xFF3F IUnknown Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: xapofx1_5.dll failed\n");
        }
    }

    // Test 4: Sovereign x3daudio1_7.dll (214th)
    {
        uint8_t inst[20]{};
        int32_t hr = X3DAudioInitialize(0x00000003u, 343.5f, inst);
        float mat[4]{};
        uint32_t dummyList[8]{}, dummyEmit[8]{};
        X3dDspSettingsRaw dsp{};
        dsp.pMatrixCoefficients = mat;
        dsp.SrcChannelCount     = 1u;
        dsp.DstChannelCount     = 2u;
        X3DAudioCalculate(inst, dummyList, dummyEmit, 1u, &dsp);
        if (hr == 0 && inst[0] == 0x3Du && inst[1] == 0x17u &&
            dsp.DopplerFactor > 0.5f && dsp.LPFDirectCoefficient > 0.5f && mat[0] > 0.5f) {
            printStr("  [PASS] Test 4: Sovereign x3daudio1_7.dll (214th) X3DAudioInitialize + Calculate\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: x3daudio1_7.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m125_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','5','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x125u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '5') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m125_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m125_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF3D/0xFF3E/0xFF3F Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','5','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','5','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','5','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB9u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF3D/0xFF3E/0xFF3F Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: 632-WDK UserInduced+ReservedMap+MdlUtil Audit (628 micadiag.sys IAT!)
    {
        micant::abi::MicaM125WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M125_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M125_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 632u && rep.userInducedOk == 1u && rep.reservedMappingOk == 1u &&
            rep.mdlUtilOk == 1u && rep.mdlProtectOk == 1u && rep.reservedVaNonZero == 1u) {
            printStr("  [PASS] Test 7: 632-WDK UserInduced+ReservedMap+MdlUtil Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: 632-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M125 Telemetry (214 DLLs & 229 API-Sets & 632 WDK!)
    {
        micant::abi::MicaM125Telemetry tel{};
        BOOL qOk = QueryM125TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M125_MAGIC &&
            tel.knownDllCount == 214u && tel.apiSetCount >= 229u && tel.wdkExportCount == 632u &&
            tel.dx939Active == 0u && tel.wslActive == 0u && tel.xapoActive == 0u &&
            tel.reclaimedDx939 >= 1u && tel.reclaimedWsl >= 1u && tel.reclaimedXapo >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk632Calls >= 8u && tel.x3dOps >= 3u &&
            tel.dx939Opened >= 18u && tel.wslOpened >= 18u && tel.xapoOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M125 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dx939="); printU32(tel.dx939Ops);
            printStr(" wsl="); printU32(tel.wslOps);
            printStr(" xapo="); printU32(tel.xapoOps);
            printStr(" x3d="); printU32(tel.x3dOps);
            printStr(" wdk="); printU32(tel.wdk632Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDx939); printStr("/"); printU32(tel.reclaimedWsl); printStr("/"); printU32(tel.reclaimedXapo);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M125 telemetry mismatch\n");
        }
    }

    // Atomic single-WriteFile final result line (immune to kernel syscall debug trace interleaving)
    if (passed == 8) {
        printStr("=== [MILESTONE 125] RESULT: 8/8 PASSED ===\n");
    } else {
        printStr("=== [MILESTONE 125] RESULT: ");
        printU32(static_cast<uint32_t>(passed));
        printStr("/8 PASSED ===\n");
    }
    ExitProcess(passed == 8 ? 0u : 1u);
}

} // extern "C"
