// ============================================================================
// MicaNT: Milestone 126 Live Bare-Metal Verification Suite
//   218 Sovereign Known System32 DLLs:
//     d3dx9_38.dll (215th), mfplay.dll (216th),
//     bcryptprimitives.dll (217th), xinputuap.dll (218th)
//   233 API-Set v6 Contracts | 640 Unique WDK Exports (636 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF40 (DX938) / 0xFF41 (MFPLAY) / 0xFF42 (BCPRIM)
// Zero direct syscalls (dynamic IAT via kernel32 + 4 M126 DLLs).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dx938_mfp_bcprim_xiuap126.hpp"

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
__declspec(dllimport) BOOL     QueryM126TelemetryMica(micant::abi::MicaM126Telemetry* outTel) noexcept;

// d3dx9_38.dll (215th)
__declspec(dllimport) int32_t  D3DXCheckVersion(uint32_t d3dSdkVer, uint32_t d3dxSdkVer) noexcept;
__declspec(dllimport) int32_t  D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept;

// mfplay.dll (216th)
__declspec(dllimport) int32_t  MFPCreateMediaPlayer(const uint16_t* url, int32_t start, uint32_t opts, void* cb, void* hwnd, void** ppPlayer) noexcept;

// bcryptprimitives.dll (217th)
__declspec(dllimport) int32_t  ProcessPrng(uint8_t* pbData, size_t cbData) noexcept;
__declspec(dllimport) int32_t  GetHashInterface(const uint16_t* prov, const uint16_t* impl, void** ppFn, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  GetCipherInterface(const uint16_t* prov, const uint16_t* impl, void** ppFn, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  ClosePrimitiveHandleMica(void* hPrim) noexcept;

// xinputuap.dll (218th)
struct XInputGamepadRaw   { uint16_t wButtons; uint8_t lTrig, rTrig; int16_t lx, ly, rx, ry; };
struct XInputStateRaw     { uint32_t dwPacketNumber; XInputGamepadRaw Gamepad; };
struct XInputVibrationRaw { uint16_t lMotor, rMotor; };
struct XInputCapsRaw      { uint8_t Type, SubType; uint16_t Flags; XInputGamepadRaw Gp; XInputVibrationRaw Vib; };
struct XInputBatteryRaw   { uint8_t BatteryType, BatteryLevel; };
__declspec(dllimport) uint32_t XInputGetState(uint32_t idx, XInputStateRaw* st) noexcept;
__declspec(dllimport) uint32_t XInputSetState(uint32_t idx, const XInputVibrationRaw* vib) noexcept;
__declspec(dllimport) uint32_t XInputGetCapabilities(uint32_t idx, uint32_t flags, XInputCapsRaw* caps) noexcept;
__declspec(dllimport) uint32_t XInputGetBatteryInformation(uint32_t idx, uint8_t devType, XInputBatteryRaw* batt) noexcept;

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

struct ComObjRaw { void** lpVtbl; uint64_t kHandle; uint32_t ref; uint32_t val; };
using ReleaseFn  = uint32_t (*)(void*) noexcept;
using GetSizeFn  = uint32_t (*)(void*) noexcept;
using MfpActFn   = int32_t (*)(void*) noexcept;
using MfpStateFn = int32_t (*)(void*, uint32_t*) noexcept;

struct ApWorkerCtx { uint32_t idx; volatile uint32_t ok; };

static uint32_t ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    if (!ctx) return 1u;
    bool allOk = true;
    for (uint32_t it = 0; it < 4u; ++it) {
        void* pBuf = nullptr; void* pMfp = nullptr; void* hPrim = nullptr;
        if (D3DXCreateBuffer(32u, &pBuf) != 0 || !pBuf) { allOk = false; break; }
        if (MFPCreateMediaPlayer(nullptr, 0, 0u, nullptr, nullptr, &pMfp) != 0 || !pMfp) { allOk = false; break; }
        if (GetHashInterface(nullptr, nullptr, &hPrim, 0u) != 0 || !hPrim) { allOk = false; break; }
        auto relBuf = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pBuf)->lpVtbl[2]);
        auto relMfp = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pMfp)->lpVtbl[2]);
        if (relBuf(pBuf) != 0u) { allOk = false; break; }
        if (relMfp(pMfp) != 0u) { allOk = false; break; }
        if (ClosePrimitiveHandleMica(hPrim) != 0) { allOk = false; break; }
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

    // Child leak mode: deliberately leak 1 DX938 (0xFF40), 1 MFPLAY (0xFF41), 1 BCPRIM (0xFF42) handle & exit
    if (cmdContains(GetCommandLineW(), "/m126-leak")) {
        void* pBuf = nullptr; void* pMfp = nullptr; void* hPrim = nullptr;
        int32_t hr1 = D3DXCreateBuffer(32u, &pBuf);
        int32_t hr2 = MFPCreateMediaPlayer(nullptr, 0, 0u, nullptr, nullptr, &pMfp);
        int32_t hr3 = GetHashInterface(nullptr, nullptr, &hPrim, 0u);
        ExitProcess((hr1 == 0 && pBuf && hr2 == 0 && pMfp && hr3 == 0 && hPrim) ? 0xBAu : 1u);
    }

    int passed = 0;
    printStr("=== [MILESTONE 126] d3dx9_38/mfplay/bcryptprimitives/xinputuap (218 DLLs) + 233 API-Sets + 640 WDK ===\n");

    // Test 1: Sovereign d3dx9_38.dll (215th)
    {
        int32_t v = D3DXCheckVersion(32u, 38u);
        void* pBuf = nullptr;
        int32_t hr = D3DXCreateBuffer(64u, &pBuf);
        bool ok1 = false;
        if (v == 1 && hr == 0 && pBuf) {
            auto* b = static_cast<ComObjRaw*>(pBuf);
            bool tagOk = ((b->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX938_HANDLE_TAG);
            auto getSz = reinterpret_cast<GetSizeFn>(b->lpVtbl[4]);
            auto rel   = reinterpret_cast<ReleaseFn>(b->lpVtbl[2]);
            uint32_t sz = getSz(pBuf);
            uint32_t r  = rel(pBuf);
            ok1 = (tagOk && sz == 64u && r == 0u);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dx9_38.dll (215th) D3DXCheckVersion + 0xFF40 ID3DXBuffer\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dx9_38.dll failed\n");
        }
    }

    // Test 2: Sovereign mfplay.dll (216th)
    {
        void* pMfp = nullptr;
        int32_t hr = MFPCreateMediaPlayer(nullptr, 0, 0u, nullptr, nullptr, &pMfp);
        bool ok2 = false;
        if (hr == 0 && pMfp) {
            auto* m = static_cast<ComObjRaw*>(pMfp);
            bool tagOk = ((m->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_MFPLAY_HANDLE_TAG);
            auto fnPlay = reinterpret_cast<MfpActFn>(m->lpVtbl[3]);
            auto fnGetS = reinterpret_cast<MfpStateFn>(m->lpVtbl[13]);
            auto fnShut = reinterpret_cast<MfpActFn>(m->lpVtbl[38]);
            auto fnRel  = reinterpret_cast<ReleaseFn>(m->lpVtbl[2]);
            uint32_t stVal = 0u;
            bool runOk = (fnPlay(pMfp) == 0 && fnGetS(pMfp, &stVal) == 0 && stVal == 2u && fnShut(pMfp) == 0);
            uint32_t rem = fnRel(pMfp);
            ok2 = (tagOk && runOk && rem == 0u);
        }
        if (ok2) {
            printStr("  [PASS] Test 2: Sovereign mfplay.dll (216th) 39-slot IMFPMediaPlayer + 0xFF41 Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: mfplay.dll failed\n");
        }
    }

    // Test 3: Sovereign bcryptprimitives.dll (217th)
    {
        uint8_t rnd[16]{};
        int32_t prOk = ProcessPrng(rnd, sizeof(rnd));
        uint32_t mix = 0u; for (uint32_t i = 0; i < 16u; ++i) mix |= rnd[i];
        void* hHash = nullptr; void* hCiph = nullptr;
        int32_t hrH = GetHashInterface(nullptr, nullptr, &hHash, 0u);
        int32_t hrC = GetCipherInterface(nullptr, nullptr, &hCiph, 0u);
        bool tagOk = (hHash && ((reinterpret_cast<uint64_t>(hHash) & 0xFFFF0000ULL) == micant::abi::MICA_BCPRIM_HANDLE_TAG) &&
                      hCiph && ((reinterpret_cast<uint64_t>(hCiph) & 0xFFFF0000ULL) == micant::abi::MICA_BCPRIM_HANDLE_TAG));
        int32_t c1 = hHash ? ClosePrimitiveHandleMica(hHash) : -1;
        int32_t c2 = hCiph ? ClosePrimitiveHandleMica(hCiph) : -1;
        if (prOk == 1 && mix != 0u && hrH == 0 && hrC == 0 && tagOk && c1 == 0 && c2 == 0) {
            printStr("  [PASS] Test 3: Sovereign bcryptprimitives.dll (217th) ProcessPrng + 0xFF42 Hash/Cipher\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: bcryptprimitives.dll failed\n");
        }
    }

    // Test 4: Sovereign xinputuap.dll (218th)
    {
        XInputStateRaw st{};
        XInputVibrationRaw vib{ 12000u, 8000u };
        XInputCapsRaw caps{};
        XInputBatteryRaw batt{};
        uint32_t r1 = XInputGetState(0u, &st);
        uint32_t r2 = XInputSetState(0u, &vib);
        uint32_t r3 = XInputGetCapabilities(0u, 0u, &caps);
        uint32_t r4 = XInputGetBatteryInformation(0u, 0u, &batt);
        if (r1 == 0u && st.dwPacketNumber > 0u && r2 == 0u && r3 == 0u && caps.Type == 1u &&
            r4 == 0u && batt.BatteryLevel == 3u) {
            printStr("  [PASS] Test 4: Sovereign xinputuap.dll (218th) State + Vibration + Caps + Battery\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: xinputuap.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m126_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','6','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x126u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '6') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m126_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m126_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF40/0xFF41/0xFF42 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','6','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','6','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','6','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xBAu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF40/0xFF41/0xFF42 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: 640-WDK HardError+PsSession+Wow64+ThreadProc Audit (636 micadiag.sys IAT!)
    {
        micant::abi::MicaM126WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M126_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M126_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 640u && rep.hardErrorOk == 1u && rep.psSessionOk == 1u &&
            rep.psWow64PebOk == 1u && rep.psThreadProcOk == 1u && rep.sessionIdOut == 1u) {
            printStr("  [PASS] Test 7: 640-WDK HardError+PsSession+Wow64+ThreadProc Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: 640-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M126 Telemetry (218 DLLs & 233 API-Sets & 640 WDK!)
    {
        micant::abi::MicaM126Telemetry tel{};
        BOOL qOk = QueryM126TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M126_MAGIC &&
            tel.knownDllCount == 218u && tel.apiSetCount >= 233u && tel.wdkExportCount == 640u &&
            tel.dx938Active == 0u && tel.mfpActive == 0u && tel.bcprimActive == 0u &&
            tel.reclaimedDx938 >= 1u && tel.reclaimedMfp >= 1u && tel.reclaimedBcprim >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk640Calls >= 8u && tel.xiuapOps >= 5u &&
            tel.dx938Opened >= 18u && tel.mfpOpened >= 18u && tel.bcprimOpened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M126 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dx938="); printU32(tel.dx938Ops);
            printStr(" mfp="); printU32(tel.mfpOps);
            printStr(" bcprim="); printU32(tel.bcprimOps);
            printStr(" xiuap="); printU32(tel.xiuapOps);
            printStr(" wdk="); printU32(tel.wdk640Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDx938); printStr("/"); printU32(tel.reclaimedMfp); printStr("/"); printU32(tel.reclaimedBcprim);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M126 telemetry mismatch\n");
        }
    }

    // Atomic single-WriteFile final result line (immune to kernel syscall debug trace interleaving)
    if (passed == 8) {
        printStr("=== [MILESTONE 126] RESULT: 8/8 PASSED ===\n");
    } else {
        printStr("=== [MILESTONE 126] RESULT: ");
        printU32(static_cast<uint32_t>(passed));
        printStr("/8 PASSED ===\n");
    }
    ExitProcess(passed == 8 ? 0u : 1u);
}

} // extern "C"
