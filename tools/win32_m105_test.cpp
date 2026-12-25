// ============================================================================
// MicaNT: Milestone 105 Verification Suite (tools/win32_m105_test.cpp)
// Extended 16-Bit Handle-Tag Subspace (0xFF01/0xFF02/0xFF03) + 509/509 Tests!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign avicap32.dll (131st) 0xFF01 Capture Window + DriverDesc
//   Test 2: Sovereign shfolder.dll (132nd) SHGetFolderPathW/A CSIDL Resolution
//   Test 3: Sovereign url.dll (133rd) 0xFF02 TranslateURL + InetIsOffline + Assoc
//   Test 4: Sovereign rasdlg.dll (134th) 0xFF03 Pack(4) Phonebook/Entry/Dial Dlgs
//   Test 5: Unmodified retail C++23 unmod_m105_cxx23.exe (Exit=0x00000105)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF01/0xFF02/0xFF03 Auto-Reclaim
//   Test 7: LANDMARK 472-WDK DecompFrag + FreeSid + Query/SetAclInfo + 64-Bit Math Audit
//   Test 8: Zero-Leak M105 Telemetry (DLLs=134 ApiSets=149 WDK=472)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/avicap_shf_url_ras105.hpp"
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

// ntdll.dll (for 0xFF02 / 0xFF03 direct extended-tag concurrency & leak-reclaim validation)
__declspec(dllimport) uint64_t NtAviShfUrlRasOpMica(micant::abi::MicaAviShfUrlRasOpReq* req, uint32_t len) noexcept;

// kernel32.dll
__declspec(dllimport) HANDLE   GetStdHandle(DWORD nStdHandle) noexcept;
__declspec(dllimport) BOOL     WriteFile(HANDLE hFile, const void* buf, DWORD nBytes, DWORD* nWritten, void* ov) noexcept;
__declspec(dllimport) BOOL     ReadFile(HANDLE hFile, void* buf, DWORD nBytes, DWORD* nRead, void* ov) noexcept;
__declspec(dllimport) BOOL     CloseHandle(HANDLE h) noexcept;
__declspec(dllimport) void*    LocalFree(void* hMem) noexcept;
__declspec(dllimport) BOOL     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) BOOL     CreatePipe(HANDLE* hRead, HANDLE* hWrite, SecAttr* sa, DWORD nSize) noexcept;
__declspec(dllimport) BOOL     CreateProcessW(const uint16_t* app, uint16_t* cmd, void* pa, void* ta, BOOL inh, DWORD fl, void* env, const uint16_t* cwd, StartupInfoW* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) DWORD    WaitForSingleObject(HANDLE h, DWORD ms) noexcept;
__declspec(dllimport) BOOL     GetExitCodeProcess(HANDLE h, DWORD* code) noexcept;
__declspec(dllimport) HANDLE   CreateThread(void* sa, size_t stk, LPTHREAD_START_ROUTINE fn, void* param, DWORD fl, DWORD* tid) noexcept;
__declspec(dllimport) const uint16_t* GetCommandLineW() noexcept;
__declspec(dllimport) BOOL     QueryM105TelemetryMica(micant::abi::MicaM105Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// avicap32.dll (131st)
__declspec(dllimport) void*    capCreateCaptureWindowW(const uint16_t* nm, uint32_t st, int32_t x, int32_t y, int32_t w, int32_t h, void* p, int32_t id) noexcept;
__declspec(dllimport) int32_t  capGetDriverDescriptionW(uint32_t idx, uint16_t* nm, int32_t cbN, uint16_t* ver, int32_t cbV) noexcept;

// shfolder.dll (132nd)
__declspec(dllimport) int32_t  SHGetFolderPathW(void* hw, int32_t csidl, void* tok, uint32_t fl, uint16_t* path) noexcept;
__declspec(dllimport) int32_t  SHGetFolderPathA(void* hw, int32_t csidl, void* tok, uint32_t fl, char* path) noexcept;

// url.dll (133rd)
__declspec(dllimport) int32_t  TranslateURLW(const uint16_t* u, uint32_t fl, uint16_t** out) noexcept;
__declspec(dllimport) int32_t  InetIsOffline(uint32_t fl) noexcept;
__declspec(dllimport) int32_t  URLAssociationDialogW(void* hw, uint32_t fl, const uint16_t* f, const uint16_t* u, uint16_t* buf, uint32_t cap) noexcept;

// rasdlg.dll (134th)
__declspec(dllimport) int32_t  RasPhonebookDlgW(uint16_t* pb, uint16_t* e, void* info) noexcept;
__declspec(dllimport) int32_t  RasDialDlgW(uint16_t* pb, uint16_t* e, uint16_t* ph, void* info) noexcept;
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
    static constexpr char kNeedle[] = "m105-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

inline void* openExtHandle(uint32_t op) noexcept {
    micant::abi::MicaAviShfUrlRasOpReq req{};
    req.magic = micant::abi::MICA_M105_MAGIC;
    req.op    = op;
    req.arg0  = 1u;
    if (NtAviShfUrlRasOpMica(&req, sizeof(req)) != 0ULL) return nullptr;
    return reinterpret_cast<void*>(req.handle);
}

struct ApWorkerCtx { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    for (int k = 0; k < 4; ++k) {
        void* h1 = capCreateCaptureWindowW(nullptr, 0u, 0, 0, 320, 240, nullptr, k);
        void* h2 = openExtHandle(micant::abi::MICA_M105_OP_URL_OPEN);
        void* h3 = openExtHandle(micant::abi::MICA_M105_OP_RASDLG_OPEN);
        if (!h1 || !h2 || !h3) return 1u;
        if ((reinterpret_cast<uint64_t>(h1) & 0xFFFF0000ULL) != micant::abi::MICA_AVICAP_HANDLE_TAG) return 2u;
        if ((reinterpret_cast<uint64_t>(h2) & 0xFFFF0000ULL) != micant::abi::MICA_URL_HANDLE_TAG) return 3u;
        if ((reinterpret_cast<uint64_t>(h3) & 0xFFFF0000ULL) != micant::abi::MICA_RASDLG_HANDLE_TAG) return 4u;
        // Close ALL 3 extended 16-bit tags through standard Win32 CloseHandle -> AP NtClose 0xFFxx dispatcher!
        if (!CloseHandle(h1)) return 5u;
        if (!CloseHandle(h2)) return 6u;
        if (!CloseHandle(h3)) return 7u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF01, 0xFF02, 0xFF03) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        void* h1 = capCreateCaptureWindowW(nullptr, 0u, 0, 0, 640, 480, nullptr, 0);
        void* h2 = openExtHandle(micant::abi::MICA_M105_OP_URL_OPEN);
        void* h3 = openExtHandle(micant::abi::MICA_M105_OP_RASDLG_OPEN);
        ExitProcess((h1 && h2 && h3) ? 0xA5u : 1u);
    }

    printStr("=== [MILESTONE 105] 134 Known DLLs (avicap32/shfolder/url/rasdlg) + 0xFFxx Ext Tags + 149 API-Sets + LANDMARK 472-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign avicap32.dll (131st)
    {
        uint16_t nm[64]{}, ver[32]{};
        int32_t dOk = capGetDriverDescriptionW(0u, nm, 64, ver, 32);
        void* hCap = capCreateCaptureWindowW(nullptr, 0u, 0, 0, 640, 480, nullptr, 1);
        bool tagOk = hCap && ((reinterpret_cast<uint64_t>(hCap) & 0xFFFF0000ULL) == micant::abi::MICA_AVICAP_HANDLE_TAG);
        BOOL cl = hCap ? CloseHandle(hCap) : 0;
        if (dOk && nm[0] == 'M' && tagOk && cl) {
            printStr("  [PASS] Test 1: Sovereign avicap32.dll (131st) 0xFF01 Capture Window + DriverDesc\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: avicap32.dll failed\n");
        }
    }

    // Test 2: Sovereign shfolder.dll (132nd)
    {
        uint16_t wp[260]{}; char ap[260]{};
        int32_t s1 = SHGetFolderPathW(nullptr, 0x0025, nullptr, 0u, wp);
        int32_t s2 = SHGetFolderPathA(nullptr, 0x0024, nullptr, 0u, ap);
        if (s1 == 0 && wp[0] == 'C' && wp[11] == 'S' && s2 == 0 && ap[0] == 'C' && ap[3] == 'W') {
            printStr("  [PASS] Test 2: Sovereign shfolder.dll (132nd) SHGetFolderPathW/A CSIDL Resolution\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: shfolder.dll failed\n");
        }
    }

    // Test 3: Sovereign url.dll (133rd)
    {
        static constexpr uint16_t kU[] = { 'm','i','c','a','.','n','t',0 };
        uint16_t* outU = nullptr;
        uint16_t appBuf[64]{};
        int32_t s1 = TranslateURLW(kU, 3u, &outU);
        int32_t off = InetIsOffline(0u);
        int32_t s2 = URLAssociationDialogW(nullptr, 0u, kU, kU, appBuf, 64u);
        bool ok = (s1 == 0 && outU && outU[0] == 'h' && outU[4] == ':' && off == 0 && s2 == 0 && appBuf[0] == 'C');
        if (outU) LocalFree(outU);
        if (ok) {
            printStr("  [PASS] Test 3: Sovereign url.dll (133rd) 0xFF02 TranslateURL + InetIsOffline + Assoc\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: url.dll failed\n");
        }
    }

    // Test 4: Sovereign rasdlg.dll (134th)
    {
        alignas(4) uint8_t pb[60]{};
        *reinterpret_cast<uint32_t*>(pb) = 60u;
        alignas(4) uint8_t dl[48]{};
        *reinterpret_cast<uint32_t*>(dl) = 48u;
        int32_t s1 = RasPhonebookDlgW(nullptr, nullptr, pb);
        int32_t s2 = RasDialDlgW(nullptr, nullptr, nullptr, dl);
        if (s1 == 1 && s2 == 1) {
            printStr("  [PASS] Test 4: Sovereign rasdlg.dll (134th) 0xFF03 Pack(4) Phonebook/Dial Dlgs\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: rasdlg.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m105_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','5','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x105u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '5') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m105_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m105_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF01/0xFF02/0xFF03 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','0','5','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','5','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','5','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA5u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF01/0xFF02/0xFF03 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 472-WDK DecompFrag + FreeSid + Query/SetAclInfo + 64-Bit Math Audit
    {
        micant::abi::MicaM105WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M105_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M105_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 472u && rep.fragBytesOut == 16u && rep.fragMatchOk == 1u &&
            rep.aclAceCount == 2u && rep.aclBytesInUse == 48u && rep.aclRevAfterSet == 4u &&
            rep.mathChecksOk == 1u) {
            printStr("  [PASS] Test 7: LANDMARK 472-WDK DecompFrag+FreeSid+AclInfo+64BitMath Audit (frag=");
            printU32(rep.fragBytesOut); printStr("B acl="); printU32(rep.aclBytesInUse);
            printStr("B rev="); printU32(rep.aclRevAfterSet); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 472-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M105 Telemetry
    {
        micant::abi::MicaM105Telemetry tel{};
        BOOL qOk = QueryM105TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M105_MAGIC &&
            tel.knownDllCount == 134u && tel.apiSetCount >= 149u && tel.wdkExportCount == 472u &&
            tel.avicapHandlesActive == 0u && tel.urlHandlesActive == 0u && tel.rasdlgHandlesActive == 0u &&
            tel.reclaimedAvicap >= 1u && tel.reclaimedUrl >= 1u && tel.reclaimedRasdlg >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkFragAclMathCalls >= 9u) {
            printStr("  [PASS] Test 8: Zero-Leak M105 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" cap="); printU32(tel.avicapOps);
            printStr(" shf="); printU32(tel.shfolderOps);
            printStr(" url="); printU32(tel.urlOps);
            printStr(" ras="); printU32(tel.rasdlgOps);
            printStr(" wdk="); printU32(tel.wdkFragAclMathCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedAvicap); printStr("/"); printU32(tel.reclaimedUrl); printStr("/"); printU32(tel.reclaimedRasdlg);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M105 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 105] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
