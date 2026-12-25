// ============================================================================
// MicaNT: Milestone 127 LANDMARK Live Bare-Metal Verification Suite
//   #220+ -> 222 Sovereign Known System32 DLLs:
//     d3dx11_43.dll (219th), directml.dll (#220 LANDMARK!),
//     d3dx10_43.dll (221st), cryptbase.dll (222nd)
//   237 API-Set v6 Contracts | 648 Unique WDK Exports (644 micadiag.sys IAT!)
//   Extended 16-Bit Handle Tags: 0xFF43 (DX1143) / 0xFF44 (DIRECTML) / 0xFF45 (DX1043)
// Zero direct syscalls (dynamic IAT via kernel32 + 4 M127 DLLs).
// -Wall -Wextra -Werror clean, freestanding C++23.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/dx1143_dml_dx1043_cbase127.hpp"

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
__declspec(dllimport) BOOL     QueryM127TelemetryMica(micant::abi::MicaM127Telemetry* outTel) noexcept;

// d3dx11_43.dll (219th)
__declspec(dllimport) int32_t  D3DX11CheckVersion(uint32_t d3dSdkVer, uint32_t d3dx11SdkVer) noexcept;
__declspec(dllimport) int32_t  D3DX11CreateThreadPump(uint32_t cIoThreads, uint32_t cProcThreads, void** ppThreadPump) noexcept;
__declspec(dllimport) int32_t  D3DX11CompileFromMemory(const char* pSrc, size_t len, const char* fn, const void* def, void* inc, const char* entry, const char* prof, uint32_t f1, uint32_t f2, void* pump, void** ppShader, void** ppErr, int32_t* pHr) noexcept;
__declspec(dllimport) int32_t  D3DX11FilterTexture(void* pCtx, void* pTex, uint32_t srcLvl, uint32_t filter) noexcept;
__declspec(dllimport) int32_t  D3DX11GetImageInfoFromMemory(const void* pSrc, size_t sz, void* pump, void* pInfo, int32_t* pHr) noexcept;

// directml.dll (#220 LANDMARK!)
__declspec(dllimport) int32_t  DMLCreateDevice(void* d3d12Device, uint32_t flags, const void* riid, void** ppv) noexcept;
__declspec(dllimport) int32_t  DMLCreateDevice1(void* d3d12Device, uint32_t flags, uint32_t minFeatureLevel, const void* riid, void** ppv) noexcept;

// d3dx10_43.dll (221st)
__declspec(dllimport) int32_t  D3DX10CheckVersion(uint32_t d3dSdkVer, uint32_t d3dx10SdkVer) noexcept;
__declspec(dllimport) int32_t  D3DX10CreateThreadPump(uint32_t cIoThreads, uint32_t cProcThreads, void** ppThreadPump) noexcept;
__declspec(dllimport) int32_t  D3DX10CompileFromMemory(const char* pSrc, size_t len, const char* fn, const void* def, void* inc, const char* entry, const char* prof, uint32_t f1, uint32_t f2, void* pump, void** ppShader, void** ppErr, int32_t* pHr) noexcept;
__declspec(dllimport) int32_t  D3DX10FilterTexture(void* pTex, uint32_t srcLvl, uint32_t filter) noexcept;
__declspec(dllimport) int32_t  D3DX10GetImageInfoFromMemory(const void* pSrc, size_t sz, void* pump, void* pInfo, int32_t* pHr) noexcept;

// cryptbase.dll (222nd)
struct UStringM127 { uint32_t length; uint32_t maximumLength; uint8_t* buffer; };
__declspec(dllimport) uint8_t  SystemFunction036(void* randomBuffer, uint32_t randomBufferLength) noexcept;
__declspec(dllimport) int32_t  SystemFunction040(void* memory, uint32_t memorySize, uint32_t optionFlags) noexcept;
__declspec(dllimport) int32_t  SystemFunction041(void* memory, uint32_t memorySize, uint32_t optionFlags) noexcept;
__declspec(dllimport) int32_t  SystemFunction032(UStringM127* data, const UStringM127* key) noexcept;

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
using ReleaseFn       = uint32_t (*)(void*) noexcept;
using DmlCheckFeatFn  = int32_t (*)(void*, uint32_t, uint32_t, const void*, uint32_t, void*) noexcept;
using DmlRemReasonFn  = int32_t (*)(void*) noexcept;

struct ApWorkerCtx { uint32_t idx; volatile uint32_t ok; };

static uint32_t ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    if (!ctx) return 1u;
    bool allOk = true;
    for (uint32_t it = 0; it < 4u; ++it) {
        void* p11 = nullptr; void* pDml = nullptr; void* p10 = nullptr;
        if (D3DX11CreateThreadPump(1u, 1u, &p11) != 0 || !p11) { allOk = false; break; }
        if (DMLCreateDevice(nullptr, 0u, nullptr, &pDml) != 0 || !pDml) { allOk = false; break; }
        if (D3DX10CreateThreadPump(1u, 1u, &p10) != 0 || !p10) { allOk = false; break; }
        auto rel11  = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(p11)->lpVtbl[2]);
        auto relDml = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(pDml)->lpVtbl[2]);
        auto rel10  = reinterpret_cast<ReleaseFn>(static_cast<ComObjRaw*>(p10)->lpVtbl[2]);
        if (rel11(p11) != 0u) { allOk = false; break; }
        if (relDml(pDml) != 0u) { allOk = false; break; }
        if (rel10(p10) != 0u) { allOk = false; break; }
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

    // Child leak mode: deliberately leak 1 DX1143 (0xFF43), 1 DIRECTML (0xFF44), 1 DX1043 (0xFF45) handle & exit
    if (cmdContains(GetCommandLineW(), "/m127-leak")) {
        void* p11 = nullptr; void* pDml = nullptr; void* p10 = nullptr;
        int32_t hr1 = D3DX11CreateThreadPump(1u, 1u, &p11);
        int32_t hr2 = DMLCreateDevice(nullptr, 0u, nullptr, &pDml);
        int32_t hr3 = D3DX10CreateThreadPump(1u, 1u, &p10);
        ExitProcess((hr1 == 0 && p11 && hr2 == 0 && pDml && hr3 == 0 && p10) ? 0xBBu : 1u);
    }

    int passed = 0;
    printStr("=== [MILESTONE 127 LANDMARK #222 DLLs] d3dx11_43/directml(#220!)/d3dx10_43/cryptbase + 237 API-Sets + 648 WDK ===\n");

    // Test 1: Sovereign d3dx11_43.dll (219th)
    {
        int32_t v = D3DX11CheckVersion(7u, 43u);
        void* pPump = nullptr; void* pShader = nullptr;
        int32_t hrP = D3DX11CreateThreadPump(2u, 2u, &pPump);
        const char* hlsl = "float4 main():SV_Target{return 1;}";
        int32_t hrC = 0;
        int32_t hrComp = D3DX11CompileFromMemory(hlsl, 34u, nullptr, nullptr, nullptr, "main", "ps_5_0", 0u, 0u, nullptr, &pShader, nullptr, &hrC);
        uint32_t dummyCtx = 1u, dummyTex = 2u, dummyInfo[8]{};
        int32_t hrF = D3DX11FilterTexture(&dummyCtx, &dummyTex, 0u, 1u);
        int32_t hrImg = D3DX11GetImageInfoFromMemory(hlsl, 34u, nullptr, dummyInfo, nullptr);
        bool ok1 = false;
        if (v == 1 && hrP == 0 && pPump && hrComp == 0 && pShader && hrF == 0 && hrImg == 0) {
            auto* b1 = static_cast<ComObjRaw*>(pPump);
            auto* b2 = static_cast<ComObjRaw*>(pShader);
            bool tagOk = ((b1->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX1143_HANDLE_TAG) &&
                         ((b2->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX1143_HANDLE_TAG);
            auto rel1 = reinterpret_cast<ReleaseFn>(b1->lpVtbl[2]);
            auto rel2 = reinterpret_cast<ReleaseFn>(b2->lpVtbl[2]);
            ok1 = (tagOk && rel1(pPump) == 0u && rel2(pShader) == 0u);
        }
        if (ok1) {
            printStr("  [PASS] Test 1: Sovereign d3dx11_43.dll (219th) CheckVersion + 0xFF43 ThreadPump + Compile + Filter\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dx11_43.dll failed\n");
        }
    }

    // Test 2: Sovereign directml.dll (#220 LANDMARK!)
    {
        void* pDml1 = nullptr; void* pDml0 = nullptr;
        int32_t hr1 = DMLCreateDevice1(nullptr, 0u, 0x5000u, nullptr, &pDml1);
        int32_t hr0 = DMLCreateDevice(nullptr, 0u, nullptr, &pDml0);
        bool ok2 = false;
        if (hr1 == 0 && pDml1 && hr0 == 0 && pDml0) {
            auto* d1 = static_cast<ComObjRaw*>(pDml1);
            auto* d0 = static_cast<ComObjRaw*>(pDml0);
            bool tagOk = ((d1->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_DIRECTML_HANDLE_TAG) &&
                         ((d0->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_DIRECTML_HANDLE_TAG);
            auto fnCheck = reinterpret_cast<DmlCheckFeatFn>(d1->lpVtbl[7]);
            auto fnRem   = reinterpret_cast<DmlRemReasonFn>(d1->lpVtbl[15]);
            auto fnRel1  = reinterpret_cast<ReleaseFn>(d1->lpVtbl[2]);
            auto fnRel0  = reinterpret_cast<ReleaseFn>(d0->lpVtbl[2]);
            uint32_t featOut = 0u;
            bool comOk = (fnCheck(pDml1, 0u, 0u, nullptr, sizeof(featOut), &featOut) == 0 &&
                          featOut == 1u && fnRem(pDml1) == 0);
            ok2 = (tagOk && comOk && fnRel1(pDml1) == 0u && fnRel0(pDml0) == 0u);
        }
        if (ok2) {
            printStr("  [PASS] Test 2: Sovereign directml.dll (#220 LANDMARK!) 17-slot IDMLDevice + 0xFF44 Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: directml.dll failed\n");
        }
    }

    // Test 3: Sovereign d3dx10_43.dll (221st)
    {
        int32_t v = D3DX10CheckVersion(29u, 43u);
        void* pPump = nullptr; void* pShader = nullptr;
        int32_t hrP = D3DX10CreateThreadPump(2u, 2u, &pPump);
        const char* hlsl = "float4 main():SV_Target{return 1;}";
        int32_t hrC = 0;
        int32_t hrComp = D3DX10CompileFromMemory(hlsl, 34u, nullptr, nullptr, nullptr, "main", "ps_4_0", 0u, 0u, nullptr, &pShader, nullptr, &hrC);
        uint32_t dummyTex = 2u, dummyInfo[8]{};
        int32_t hrF = D3DX10FilterTexture(&dummyTex, 0u, 1u);
        int32_t hrImg = D3DX10GetImageInfoFromMemory(hlsl, 34u, nullptr, dummyInfo, nullptr);
        bool ok3 = false;
        if (v == 1 && hrP == 0 && pPump && hrComp == 0 && pShader && hrF == 0 && hrImg == 0) {
            auto* b1 = static_cast<ComObjRaw*>(pPump);
            auto* b2 = static_cast<ComObjRaw*>(pShader);
            bool tagOk = ((b1->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX1043_HANDLE_TAG) &&
                         ((b2->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX1043_HANDLE_TAG);
            auto rel1 = reinterpret_cast<ReleaseFn>(b1->lpVtbl[2]);
            auto rel2 = reinterpret_cast<ReleaseFn>(b2->lpVtbl[2]);
            ok3 = (tagOk && rel1(pPump) == 0u && rel2(pShader) == 0u);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign d3dx10_43.dll (221st) CheckVersion + 0xFF45 ThreadPump + Compile + Filter\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: d3dx10_43.dll failed\n");
        }
    }

    // Test 4: Sovereign cryptbase.dll (222nd)
    {
        uint8_t rnd[16]{};
        uint8_t rOk = SystemFunction036(rnd, sizeof(rnd));
        uint32_t mix = 0u; for (uint32_t i = 0; i < 16u; ++i) mix |= rnd[i];

        uint8_t mem[16] = { 'M','1','2','7','_','C','R','Y','P','T','B','A','S','E','!','!' };
        int32_t eSt = SystemFunction040(mem, sizeof(mem), 0u);
        bool memEnc = (mem[0] != 'M' || mem[1] != '1');
        int32_t dSt = SystemFunction041(mem, sizeof(mem), 0u);
        bool memDec = (mem[0] == 'M' && mem[5] == 'C' && mem[15] == '!');

        uint8_t rc4Data[12] = { 'H','e','l','l','o','M','i','c','a','2','2','2' };
        uint8_t rc4Key[8]   = { 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0 };
        UStringM127 uData{ 12u, 12u, rc4Data };
        UStringM127 uKey{ 8u, 8u, rc4Key };
        int32_t rc1 = SystemFunction032(&uData, &uKey);
        bool rcChanged = (rc4Data[0] != 'H' || rc4Data[5] != 'M');
        int32_t rc2 = SystemFunction032(&uData, &uKey);
        bool rcRestored = (rc4Data[0] == 'H' && rc4Data[5] == 'M' && rc4Data[11] == '2');

        if (rOk == 1u && mix != 0u && eSt == 0 && dSt == 0 && memEnc && memDec &&
            rc1 == 0 && rc2 == 0 && rcChanged && rcRestored) {
            printStr("  [PASS] Test 4: Sovereign cryptbase.dll (222nd) RtlGenRandom + Encrypt/DecryptMemory + RC4\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: cryptbase.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m127_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','7','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x127u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '7') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m127_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m127_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF43/0xFF44/0xFF45 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','7','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','7','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','7','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xBBu) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF43/0xFF44/0xFF45 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: 648-WDK PsInherited+CurThread+CreateTime+SecAudit (644 micadiag.sys IAT!)
    {
        micant::abi::MicaM127WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M127_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M127_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 648u && rep.psInheritedAndCurOk == 1u && rep.psCreateTimeOk == 1u &&
            rep.psDebugAndSecBaseOk == 1u && rep.psExitStatusOk == 1u && rep.wdkCallCount >= 8u) {
            printStr("  [PASS] Test 7: 648-WDK PsInherited+CurThread+CreateTime+SecAudit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: 648-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M127 LANDMARK Telemetry (#222 DLLs & 237 API-Sets & 648 WDK!)
    {
        micant::abi::MicaM127Telemetry tel{};
        BOOL qOk = QueryM127TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M127_MAGIC &&
            tel.knownDllCount == 222u && tel.apiSetCount >= 237u && tel.wdkExportCount == 648u &&
            tel.dx1143Active == 0u && tel.dmlActive == 0u && tel.dx1043Active == 0u &&
            tel.reclaimedDx1143 >= 1u && tel.reclaimedDml >= 1u && tel.reclaimedDx1043 >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk648Calls >= 8u && tel.cbaseOps >= 4u &&
            tel.dx1143Opened >= 18u && tel.dmlOpened >= 18u && tel.dx1043Opened >= 18u) {
            printStr("  [PASS] Test 8: Zero-Leak M127 LANDMARK Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" dx11="); printU32(tel.dx1143Ops);
            printStr(" dml="); printU32(tel.dmlOps);
            printStr(" dx10="); printU32(tel.dx1043Ops);
            printStr(" cbase="); printU32(tel.cbaseOps);
            printStr(" wdk="); printU32(tel.wdk648Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedDx1143); printStr("/"); printU32(tel.reclaimedDml); printStr("/"); printU32(tel.reclaimedDx1043);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M127 telemetry mismatch\n");
        }
    }

    // Atomic single-WriteFile final result line (immune to kernel syscall debug trace interleaving)
    if (passed == 8) {
        printStr("=== [MILESTONE 127 LANDMARK #222 DLLs] RESULT: 8/8 PASSED ===\n");
    } else {
        printStr("=== [MILESTONE 127 LANDMARK #222 DLLs] RESULT: ");
        printU32(static_cast<uint32_t>(passed));
        printStr("/8 PASSED ===\n");
    }
    ExitProcess(passed == 8 ? 0u : 1u);
}

} // extern "C"
