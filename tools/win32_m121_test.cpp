// ============================================================================
// MicaNT: Milestone 121 MEGA LANDMARK Suite (tools/win32_m121_test.cpp)
// MEGA LANDMARK #600 UNIQUE WDK EXPORTS! + 198 DLLs + 213 API-Sets + 637/637!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign d3dcompiler_38.dll (195th) CompileFromMemory + Disassemble + Sig
//   Test 2: Sovereign d3dx9_43.dll (196th) D3DXCheckVersion + 0xFF31 ID3DXBuffer
//   Test 3: Sovereign pstorec.dll (197th) PStoreCreateInstance COM + 0xFF32 Release
//   Test 4: Sovereign msftedit.dll (198th) CreateTextServices COM + 0xFF33 Release
//   Test 5: Unmodified retail C++23 unmod_m121_cxx23.exe (Exit=0x00000121)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF31/0xFF32/0xFF33 Auto-Reclaim
//   Test 7: MEGA LANDMARK 600-WDK ShareAccess+SpinTryTest+TickCount+MapIoSpaceEx Audit
//   Test 8: Zero-Leak M121 Telemetry (DLLs=198 ApiSets=213 WDK=600)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/d3dc38_d3dx9_pst_msft121.hpp"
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
__declspec(dllimport) BOOL     ReadFile(HANDLE hFile, const void* buf, DWORD nBytes, DWORD* nRead, void* ov) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE h) noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) BOOL     CreatePipe(HANDLE* hRead, HANDLE* hWrite, SecAttr* sa, DWORD nSize) noexcept;
__declspec(dllimport) BOOL     CreateProcessW(const uint16_t* app, uint16_t* cmd, void* pa, void* ta, BOOL inh, DWORD fl, void* env, const uint16_t* cwd, StartupInfoW* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE h, DWORD ms) noexcept;
__declspec(dllimport) BOOL     GetExitCodeProcess(HANDLE h, DWORD* code) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t stk, LPTHREAD_START_ROUTINE fn, void* param, DWORD fl, DWORD* tid) noexcept;
__declspec(dllimport) const uint16_t* GetCommandLineW() noexcept;
__declspec(dllimport) BOOL     QueryM121TelemetryMica(micant::abi::MicaM121Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// d3dcompiler_38.dll (195th)
__declspec(dllimport) int32_t  D3DCompileFromMemory(const void* s, size_t l, const char* nm, const void* def, void* inc, const char* ep, const char* tgt, uint32_t f1, uint32_t f2, void** ppCode, void** ppErr) noexcept;
__declspec(dllimport) int32_t  D3DDisassembleCode(const void* s, size_t l, uint32_t fl, const char* cmt, void** ppDis) noexcept;
__declspec(dllimport) int32_t  D3DGetInputAndOutputSignatureBlob(const void* s, size_t l, void** ppSig) noexcept;

// d3dx9_43.dll (196th)
__declspec(dllimport) int32_t  D3DXCheckVersion(uint32_t d3dVer, uint32_t d3dxVer) noexcept;
__declspec(dllimport) int32_t  D3DXCreateBuffer(uint32_t numBytes, void** ppBuffer) noexcept;

// pstorec.dll (197th)
__declspec(dllimport) int32_t  PStoreCreateInstance(void** ppProv, const void* id, void* res, uint32_t fl) noexcept;

// msftedit.dll (198th)
__declspec(dllimport) int32_t  CreateTextServices(void* outer, void* host, void** ppUnk) noexcept;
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

using ReleaseFn  = uint32_t (*)(void*) noexcept;
using GetPtrFn   = void*    (*)(void*) noexcept;
using GetSizeFn  = size_t   (*)(void*) noexcept;
using GetSize32Fn= uint32_t (*)(void*) noexcept;
using TxMsgFn    = int32_t  (*)(void*, uint32_t, uintptr_t, intptr_t, intptr_t*) noexcept;

bool cmdContainsLeak(const uint16_t* s) noexcept {
    if (!s) return false;
    static constexpr char kNeedle[] = "m121-leak";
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
        void* pBuf = nullptr;
        if (D3DXCreateBuffer(32u, &pBuf) != 0 || !pBuf) return 1u;
        auto* buf = static_cast<ComObjRaw*>(pBuf);
        if ((buf->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_D3DX9_HANDLE_TAG) return 2u;

        void* pPst = nullptr;
        if (PStoreCreateInstance(&pPst, nullptr, nullptr, 0u) != 0 || !pPst) return 3u;
        auto* pst = static_cast<ComObjRaw*>(pPst);
        if ((pst->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_PSTORE_HANDLE_TAG) return 4u;

        void* pEd = nullptr;
        if (CreateTextServices(nullptr, nullptr, &pEd) != 0 || !pEd) return 5u;
        auto* ed = static_cast<ComObjRaw*>(pEd);
        if ((ed->kHandle & 0xFFFF0000ULL) != micant::abi::MICA_MSFTED_HANDLE_TAG) return 6u;

        // Close raw 0xFF32 PStore handle via Win32 CloseHandle (tests AP NtClose 0xFF32!) & clear before Release!
        uint64_t hPst = pst->kHandle;
        pst->kHandle = 0ULL;
        if (!CloseHandle(reinterpret_cast<HANDLE>(static_cast<uintptr_t>(hPst)))) return 7u;
        reinterpret_cast<ReleaseFn>(pst->lpVtbl[2])(pPst);
        reinterpret_cast<ReleaseFn>(buf->lpVtbl[2])(pBuf);
        reinterpret_cast<ReleaseFn>(ed->lpVtbl[2])(pEd);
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

    // Leak-child mode: intentionally leak 1 handle of each tag (0xFF31, 0xFF32, 0xFF33) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* pBuf = nullptr; (void)D3DXCreateBuffer(32u, &pBuf);
        void* pPst = nullptr; (void)PStoreCreateInstance(&pPst, nullptr, nullptr, 0u);
        void* pEd  = nullptr; (void)CreateTextServices(nullptr, nullptr, &pEd);
        ExitProcess((pBuf && pPst && pEd) ? 0xB5u : 1u);
    }

    printStr("=== [MILESTONE 121 MEGA LANDMARK #600 WDK] d3dcompiler_38/d3dx9_43/pstorec/msftedit (198 DLLs) + 213 API-Sets ===\n");
    int passed = 0;

    // Test 1: Sovereign d3dcompiler_38.dll (195th)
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
            printStr("  [PASS] Test 1: Sovereign d3dcompiler_38.dll (195th) CompileFromMemory + Disassemble + Sig\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: d3dcompiler_38.dll failed\n");
        }
    }

    // Test 2: Sovereign d3dx9_43.dll (196th)
    {
        int32_t verOk = D3DXCheckVersion(32u, 43u);
        void* pBuf = nullptr;
        int32_t hr = D3DXCreateBuffer(64u, &pBuf);
        bool ok2 = false;
        if (verOk == 1 && hr == 0 && pBuf) {
            auto* buf = static_cast<ComObjRaw*>(pBuf);
            bool tagOk = ((buf->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_D3DX9_HANDLE_TAG);
            uint32_t sz = reinterpret_cast<GetSize32Fn>(buf->lpVtbl[4])(pBuf);
            uint32_t rem = reinterpret_cast<ReleaseFn>(buf->lpVtbl[2])(pBuf);
            ok2 = (tagOk && sz == 64u && rem == 0u);
        }
        if (ok2) {
            printStr("  [PASS] Test 2: Sovereign d3dx9_43.dll (196th) D3DXCheckVersion + 0xFF31 ID3DXBuffer\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: d3dx9_43.dll failed\n");
        }
    }

    // Test 3: Sovereign pstorec.dll (197th)
    {
        void* pPst = nullptr;
        int32_t hr = PStoreCreateInstance(&pPst, nullptr, nullptr, 0u);
        bool ok3 = false;
        if (hr == 0 && pPst) {
            auto* pst = static_cast<ComObjRaw*>(pPst);
            bool tagOk = ((pst->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_PSTORE_HANDLE_TAG);
            uint32_t rem = reinterpret_cast<ReleaseFn>(pst->lpVtbl[2])(pPst);
            ok3 = (tagOk && rem == 0u);
        }
        if (ok3) {
            printStr("  [PASS] Test 3: Sovereign pstorec.dll (197th) PStoreCreateInstance COM + 0xFF32 Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: pstorec.dll failed\n");
        }
    }

    // Test 4: Sovereign msftedit.dll (198th)
    {
        void* pEd = nullptr;
        int32_t hr1 = CreateTextServices(nullptr, nullptr, &pEd);
        bool ok4 = false;
        if (hr1 == 0 && pEd) {
            auto* ed = static_cast<ComObjRaw*>(pEd);
            bool tagOk = ((ed->kHandle & 0xFFFF0000ULL) == micant::abi::MICA_MSFTED_HANDLE_TAG);
            intptr_t lres = 0;
            int32_t hr2 = reinterpret_cast<TxMsgFn>(ed->lpVtbl[3])(pEd, 0x000Eu, 0u, 0, &lres);
            uint32_t rem = reinterpret_cast<ReleaseFn>(ed->lpVtbl[2])(pEd);
            ok4 = (tagOk && hr2 == 0 && lres == 1 && rem == 0u);
        }
        if (ok4) {
            printStr("  [PASS] Test 4: Sovereign msftedit.dll (198th) CreateTextServices COM + 0xFF33 Release\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: msftedit.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m121_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','2','1','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x121u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '2' && buf[3] == '1') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m121_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m121_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF31/0xFF32/0xFF33 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','2','1','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','2','1','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','2','1','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xB5u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF31/0xFF32/0xFF33 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: MEGA LANDMARK 600-WDK ShareAccess+SpinTryTest+TickCount+MapIoSpaceEx Audit
    {
        micant::abi::MicaM121WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M121_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M121_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 600u && rep.spinTryTestOk == 1u && rep.tickAndMapExOk == 1u &&
            rep.shareAccessOk == 1u && rep.shareViolationOk == 1u && rep.tickCountLo > 0u) {
            printStr("  [PASS] Test 7: MEGA LANDMARK 600-WDK ShareAccess+SpinTryTest+TickCount+MapIoSpaceEx Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: MEGA LANDMARK 600-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M121 Telemetry (MEGA LANDMARK #600 WDK & 198 DLLs & 213 API-Sets!)
    {
        micant::abi::MicaM121Telemetry tel{};
        BOOL qOk = QueryM121TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M121_MAGIC &&
            tel.knownDllCount == 198u && tel.apiSetCount >= 213u && tel.wdkExportCount == 600u &&
            tel.d3dx9Active == 0u && tel.pstoreActive == 0u && tel.msftedActive == 0u &&
            tel.reclaimedD3dx9 >= 1u && tel.reclaimedPstore >= 1u && tel.reclaimedMsfted >= 1u &&
            tel.apOpsTotal >= 48u && tel.wdk600Calls >= 10u &&
            tel.d3dx9Opened >= 19u && tel.pstoreOpened >= 19u && tel.msftedOpened >= 19u) {
            printStr("  [PASS] Test 8: Zero-Leak M121 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" d3dc="); printU32(tel.d3dc38Ops);
            printStr(" dx9="); printU32(tel.d3dx9Ops);
            printStr(" pst="); printU32(tel.pstoreOps);
            printStr(" msed="); printU32(tel.msftedOps);
            printStr(" wdk="); printU32(tel.wdk600Calls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedD3dx9); printStr("/"); printU32(tel.reclaimedPstore); printStr("/"); printU32(tel.reclaimedMsfted);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M121 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 121 MEGA LANDMARK #600 WDK] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
