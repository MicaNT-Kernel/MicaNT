// ============================================================================
// MicaNT: Milestone 108 Verification Suite (tools/win32_m108_test.cpp)
// 146 Known DLLs + 161 API-Sets + LANDMARK 496-WDK (SList+Align) + 533/533!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign webservices.dll (143rd) 0xFF0A Heap/Alloc/Error/Msg/Chan
//   Test 2: Sovereign compstui.dll (144th) CPSUI UserData + CommonPropertySheetUIW
//   Test 3: Sovereign wsock32.dll (145th) 0xFF0B WSAStartup + inet + socket/close
//   Test 4: Sovereign mfreadwrite.dll (146th) 0xFF0C 13-Slot Reader + 14-Slot Writer
//   Test 5: Unmodified retail C++23 unmod_m108_cxx23.exe (Exit=0x00000108)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF0A/0xFF0B/0xFF0C Auto-Reclaim
//   Test 7: LANDMARK 496-WDK SList Push/Pop/First/Depth/Flush + SharedDataAlign Audit
//   Test 8: Zero-Leak M108 Telemetry (DLLs=146 ApiSets=161 WDK=496)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"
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
__declspec(dllimport) BOOL     QueryM108TelemetryMica(micant::abi::MicaM108Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// webservices.dll (143rd)
__declspec(dllimport) int32_t  WsCreateHeap(size_t maxSz, size_t trim, const void* p, uint32_t c, void** h, void* e) noexcept;
__declspec(dllimport) void     WsFreeHeap(void* h) noexcept;
__declspec(dllimport) int32_t  WsAlloc(void* h, size_t sz, void** ptr, void* e) noexcept;

// compstui.dll (144th)
__declspec(dllimport) int32_t   CommonPropertySheetUIW(void* hw, void* fn, intptr_t lp, uint32_t* res) noexcept;
__declspec(dllimport) int32_t   SetCPSUIUserData(void* hd, uintptr_t data) noexcept;
__declspec(dllimport) uintptr_t GetCPSUIUserData(void* hd) noexcept;

// wsock32.dll (145th)
__declspec(dllimport) int32_t  WSAStartup(uint16_t ver, void* wd) noexcept;
__declspec(dllimport) int32_t  WSACleanup() noexcept;
__declspec(dllimport) uint32_t inet_addr(const char* cp) noexcept;
__declspec(dllimport) uint64_t socket(int32_t af, int32_t type, int32_t proto) noexcept;
__declspec(dllimport) int32_t  closesocket(uint64_t s) noexcept;

// mfreadwrite.dll (146th)
__declspec(dllimport) int32_t  MFCreateSourceReaderFromURL(const uint16_t* url, void* attrs, void** ppReader) noexcept;
__declspec(dllimport) int32_t  MFCreateSinkWriterFromURL(const uint16_t* url, void* bs, void* attrs, void** ppWriter) noexcept;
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
    static constexpr char kNeedle[] = "m108-leak";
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
    static constexpr uint16_t kUrl[] = { 'a','p','.','m','p','4',0 };
    for (int k = 0; k < 4; ++k) {
        void* hWs = nullptr;
        if (WsCreateHeap(1024u, 0u, nullptr, 0u, &hWs, nullptr) != 0 || !hWs) return 1u;
        uint64_t sk = socket(2, 1, 0);
        if (sk == ~0ULL) return 2u;
        void* sr = nullptr;
        if (MFCreateSourceReaderFromURL(kUrl, nullptr, &sr) != 0 || !sr) return 3u;
        if ((reinterpret_cast<uint64_t>(hWs) & 0xFFFF0000ULL) != micant::abi::MICA_WSAPI_HANDLE_TAG) return 4u;
        if ((sk & 0xFFFF0000ULL) != micant::abi::MICA_WSOCK_HANDLE_TAG) return 5u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hWs)) return 6u;
        if (closesocket(sk) != 0) return 7u;
        static_cast<ComIUnk*>(sr)->vtbl->Release(sr);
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF0A, 0xFF0B, 0xFF0C) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        static constexpr uint16_t kUrl[] = { 'l','k','.','m','p','4',0 };
        void* hWs = nullptr; void* sr = nullptr;
        (void)WsCreateHeap(1024u, 0u, nullptr, 0u, &hWs, nullptr);
        uint64_t sk = socket(2, 1, 0);
        (void)MFCreateSourceReaderFromURL(kUrl, nullptr, &sr);
        ExitProcess((hWs && sk != ~0ULL && sr) ? 0xA8u : 1u);
    }

    printStr("=== [MILESTONE 108] 146 Known DLLs (webservices/compstui/wsock32/mfreadwrite) + 161 API-Sets + LANDMARK 496-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign webservices.dll (143rd)
    {
        void* heap = nullptr; void* mem = nullptr;
        int32_t r1 = WsCreateHeap(4096u, 0u, nullptr, 0u, &heap, nullptr);
        bool tagOk = heap && ((reinterpret_cast<uint64_t>(heap) & 0xFFFF0000ULL) == micant::abi::MICA_WSAPI_HANDLE_TAG);
        int32_t r2 = heap ? WsAlloc(heap, 64u, &mem, nullptr) : -1;
        if (heap) WsFreeHeap(heap);
        if (r1 == 0 && tagOk && r2 == 0 && mem != nullptr) {
            printStr("  [PASS] Test 1: Sovereign webservices.dll (143rd) 0xFF0A Heap + Alloc + Free\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: webservices.dll failed\n");
        }
    }

    // Test 2: Sovereign compstui.dll (144th)
    {
        void* dlg = reinterpret_cast<void*>(static_cast<uintptr_t>(0x2080u));
        int32_t s1 = SetCPSUIUserData(dlg, 0x55AA108u);
        uintptr_t v = GetCPSUIUserData(dlg);
        uint32_t res = 0u;
        int32_t s2 = CommonPropertySheetUIW(nullptr, nullptr, 0, &res);
        if (s1 == 1 && v == 0x55AA108u && s2 == 1 && res == 1u) {
            printStr("  [PASS] Test 2: Sovereign compstui.dll (144th) CPSUI UserData + SheetUIW\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: compstui.dll failed\n");
        }
    }

    // Test 3: Sovereign wsock32.dll (145th)
    {
        alignas(8) uint8_t wd[408]{};
        int32_t r1 = WSAStartup(0x0101u, wd);
        uint32_t ip = inet_addr("127.0.0.1");
        uint64_t sk = socket(2, 1, 0);
        bool tagOk = (sk != ~0ULL) && ((sk & 0xFFFF0000ULL) == micant::abi::MICA_WSOCK_HANDLE_TAG);
        int32_t r2 = tagOk ? closesocket(sk) : -1;
        int32_t r3 = WSACleanup();
        if (r1 == 0 && ip == 0x0100007Fu && tagOk && r2 == 0 && r3 == 0) {
            printStr("  [PASS] Test 3: Sovereign wsock32.dll (145th) 0xFF0B WSAStartup + Socket\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: wsock32.dll failed\n");
        }
    }

    // Test 4: Sovereign mfreadwrite.dll (146th)
    {
        static constexpr uint16_t kIn[]  = { 't','e','s','t','.','m','p','4',0 };
        static constexpr uint16_t kOut[] = { 'o','u','t','.','m','p','4',0 };
        void* sr = nullptr; void* sw = nullptr;
        int32_t r1 = MFCreateSourceReaderFromURL(kIn, nullptr, &sr);
        int32_t r2 = MFCreateSinkWriterFromURL(kOut, nullptr, nullptr, &sw);
        if (sr) static_cast<ComIUnk*>(sr)->vtbl->Release(sr);
        if (sw) static_cast<ComIUnk*>(sw)->vtbl->Release(sw);
        if (r1 == 0 && sr && r2 == 0 && sw) {
            printStr("  [PASS] Test 4: Sovereign mfreadwrite.dll (146th) 0xFF0C SourceReader + SinkWriter\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: mfreadwrite.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m108_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','8','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x108u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '8') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m108_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m108_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF0A/0xFF0B/0xFF0C Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','0','8','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','8','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','8','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA8u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF0A/0xFF0B/0xFF0C Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 496-WDK SList + SharedDataAlignment Audit
    {
        micant::abi::MicaM108WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M108_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M108_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 496u && rep.pushPopOk == 1u && rep.depthFlushOk == 1u &&
            rep.alignOk == 1u && rep.sharedDataAlign == 64u) {
            printStr("  [PASS] Test 7: LANDMARK 496-WDK SList Push/Pop/Flush + SharedDataAlign Audit (align=");
            printU32(rep.sharedDataAlign); printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 496-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M108 Telemetry
    {
        micant::abi::MicaM108Telemetry tel{};
        BOOL qOk = QueryM108TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M108_MAGIC &&
            tel.knownDllCount == 146u && tel.apiSetCount >= 161u && tel.wdkExportCount == 496u &&
            tel.wsHandlesActive == 0u && tel.wskHandlesActive == 0u && tel.mfrwHandlesActive == 0u &&
            tel.reclaimedWs >= 1u && tel.reclaimedWsk >= 1u && tel.reclaimedMfrw >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkSListAlignCalls >= 8u &&
            tel.wsObjectsOpened >= 20u && tel.wskSocketsOpened >= 18u && tel.mfrwObjectsOpened >= 20u) {
            printStr("  [PASS] Test 8: Zero-Leak M108 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" ws="); printU32(tel.webservicesOps);
            printStr(" cps="); printU32(tel.compstuiOps);
            printStr(" wsk="); printU32(tel.wsock32Ops);
            printStr(" mf="); printU32(tel.mfreadwriteOps);
            printStr(" wdk="); printU32(tel.wdkSListAlignCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedWs); printStr("/"); printU32(tel.reclaimedWsk); printStr("/"); printU32(tel.reclaimedMfrw);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M108 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 108] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
