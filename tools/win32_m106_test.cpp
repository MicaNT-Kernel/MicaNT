// ============================================================================
// MicaNT: Milestone 106 Verification Suite (tools/win32_m106_test.cpp)
// LANDMARK 153 API-Sets (150+!) + LANDMARK 480-WDK + 517/517 Tests!
// Zero direct syscalls! Tests:
//   Test 1: Sovereign scarddlg.dll (135th) 128B OPENCARDNAME_EXW + ExtError
//   Test 2: Sovereign mqrt.dll (136th) 0xFF04 Queue + Cursor + Send/Recv
//   Test 3: Sovereign qwave.dll (137th) 0xFF05 QoS Handle + Flow + Fundamentals
//   Test 4: Sovereign ndfapi.dll (138th) 0xFF06 Connectivity/DNS Incident + Diag
//   Test 5: Unmodified retail C++23 unmod_m106_cxx23.exe (Exit=0x00000106)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF04/0xFF05/0xFF06 Auto-Reclaim
//   Test 7: LANDMARK 480-WDK LargeInt Mul/Add/Sub/Shift/Negate/Convert Audit
//   Test 8: Zero-Leak M106 Telemetry (DLLs=138 ApiSets=153 WDK=480)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/scard_mq_qos_ndf106.hpp"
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
__declspec(dllimport) BOOL     QueryM106TelemetryMica(micant::abi::MicaM106Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// scarddlg.dll (135th)
__declspec(dllimport) int32_t  SCardUIDlgSelectCardW(void* ocn) noexcept;
__declspec(dllimport) int32_t  SCardDlgExtendedError() noexcept;

// mqrt.dll (136th)
__declspec(dllimport) int32_t  MQOpenQueue(const uint16_t* fmt, uint32_t acc, uint32_t sh, void** phq) noexcept;
__declspec(dllimport) int32_t  MQCloseQueue(void* hq) noexcept;
__declspec(dllimport) int32_t  MQSendMessage(void* hq, void* p, void* tx) noexcept;
__declspec(dllimport) int32_t  MQReceiveMessage(void* hq, uint32_t to, uint32_t act, void* p, void* ov, void* cb, void* cur, void* tx) noexcept;

// qwave.dll (137th)
__declspec(dllimport) int32_t  QOSCreateHandle(const void* ver, void** outH) noexcept;
__declspec(dllimport) int32_t  QOSCloseHandle(void* h) noexcept;
__declspec(dllimport) int32_t  QOSAddSocketToFlow(void* h, uint64_t s, void* d, uint32_t tt, uint32_t fl, uint32_t* fid) noexcept;
__declspec(dllimport) int32_t  QOSQueryFlow(void* h, uint32_t fid, uint32_t op, uint32_t* sz, void* buf, uint32_t fl, void* ov) noexcept;

// ndfapi.dll (138th)
__declspec(dllimport) int32_t  NdfCreateConnectivityIncident(void** outH) noexcept;
__declspec(dllimport) int32_t  NdfExecuteDiagnosis(void* h, void* hw) noexcept;
__declspec(dllimport) int32_t  NdfCloseIncident(void* h) noexcept;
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
    static constexpr char kNeedle[] = "m106-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

struct QosVer { uint16_t maj; uint16_t min; };
struct ApWorkerCtx { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    static constexpr uint16_t kQ[] = { 'D','I','R','E','C','T','=','O','S',':','a','p',0 };
    QosVer v{ 1u, 0u };
    for (int k = 0; k < 4; ++k) {
        void* hq = nullptr; void* hqos = nullptr; void* hndf = nullptr;
        if (MQOpenQueue(kQ, 3u, 0u, &hq) != 0 || !hq) return 1u;
        if (!QOSCreateHandle(&v, &hqos) || !hqos) return 2u;
        if (NdfCreateConnectivityIncident(&hndf) != 0 || !hndf) return 3u;
        if ((reinterpret_cast<uint64_t>(hq)   & 0xFFFF0000ULL) != micant::abi::MICA_MQRT_HANDLE_TAG) return 4u;
        if ((reinterpret_cast<uint64_t>(hqos) & 0xFFFF0000ULL) != micant::abi::MICA_QOS_HANDLE_TAG)  return 5u;
        if ((reinterpret_cast<uint64_t>(hndf) & 0xFFFF0000ULL) != micant::abi::MICA_NDF_HANDLE_TAG)  return 6u;
        // Close via BOTH Win32 CloseHandle (AP NtClose 0xFFxx) and native APIs!
        if (!CloseHandle(hq)) return 7u;
        if (!QOSCloseHandle(hqos)) return 8u;
        if (NdfCloseIncident(hndf) != 0) return 9u;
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

    // Leak-child mode: intentionally leak 1 handle of each extended 16-bit tag (0xFF04, 0xFF05, 0xFF06) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        static constexpr uint16_t kQ[] = { 'L','e','a','k',0 };
        QosVer v{ 1u, 0u };
        void* hq = nullptr; void* hqos = nullptr; void* hndf = nullptr;
        (void)MQOpenQueue(kQ, 3u, 0u, &hq);
        (void)QOSCreateHandle(&v, &hqos);
        (void)NdfCreateConnectivityIncident(&hndf);
        ExitProcess((hq && hqos && hndf) ? 0xA6u : 1u);
    }

    printStr("=== [MILESTONE 106] 138 Known DLLs (scarddlg/mqrt/qwave/ndfapi) + LANDMARK 153 API-Sets + LANDMARK 480-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign scarddlg.dll (135th)
    {
        alignas(8) uint8_t ocn[128]{};
        uint16_t rdr[64]{}, card[64]{};
        *reinterpret_cast<uint32_t*>(ocn + 0)   = 128u;
        *reinterpret_cast<uint16_t**>(ocn + 88) = rdr;
        *reinterpret_cast<uint32_t*>(ocn + 96)  = 64u;
        *reinterpret_cast<uint16_t**>(ocn + 104)= card;
        *reinterpret_cast<uint32_t*>(ocn + 112) = 64u;
        int32_t s1 = SCardUIDlgSelectCardW(ocn);
        int32_t s2 = SCardDlgExtendedError();
        uint32_t proto = *reinterpret_cast<uint32_t*>(ocn + 116);
        if (s1 == 0 && s2 == 0 && proto == 2u && rdr[0] == 'M' && card[0] == 'M') {
            printStr("  [PASS] Test 1: Sovereign scarddlg.dll (135th) 128B OPENCARDNAME_EXW + ExtError\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: scarddlg.dll failed\n");
        }
    }

    // Test 2: Sovereign mqrt.dll (136th)
    {
        static constexpr uint16_t kQ[] = { 'D','I','R','E','C','T','=','O','S',':','q','1',0 };
        void* hq = nullptr;
        int32_t s1 = MQOpenQueue(kQ, 3u, 0u, &hq);
        bool tagOk = hq && ((reinterpret_cast<uint64_t>(hq) & 0xFFFF0000ULL) == micant::abi::MICA_MQRT_HANDLE_TAG);
        int32_t s2 = hq ? MQSendMessage(hq, nullptr, nullptr) : -1;
        int32_t s3 = hq ? MQReceiveMessage(hq, 0u, 0u, nullptr, nullptr, nullptr, nullptr, nullptr) : -1;
        int32_t s4 = hq ? MQCloseQueue(hq) : -1;
        if (s1 == 0 && tagOk && s2 == 0 && s3 == 0 && s4 == 0) {
            printStr("  [PASS] Test 2: Sovereign mqrt.dll (136th) 0xFF04 Queue + Send/Recv\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: mqrt.dll failed\n");
        }
    }

    // Test 3: Sovereign qwave.dll (137th)
    {
        QosVer v{ 1u, 0u };
        void* hqos = nullptr;
        uint32_t fid = 0u;
        alignas(8) uint8_t fund[40]{};
        uint32_t fsz = 40u;
        int32_t s1 = QOSCreateHandle(&v, &hqos);
        bool tagOk = hqos && ((reinterpret_cast<uint64_t>(hqos) & 0xFFFF0000ULL) == micant::abi::MICA_QOS_HANDLE_TAG);
        int32_t s2 = hqos ? QOSAddSocketToFlow(hqos, ~0ULL, nullptr, 3u, 0u, &fid) : 0;
        int32_t s3 = (hqos && s2) ? QOSQueryFlow(hqos, fid, 0u, &fsz, fund, 0u, nullptr) : 0;
        uint64_t bw = *reinterpret_cast<const uint64_t*>(fund + 8);
        int32_t s4 = hqos ? QOSCloseHandle(hqos) : 0;
        if (s1 && tagOk && s2 && fid >= 101u && s3 && bw == 1000000000ULL && s4) {
            printStr("  [PASS] Test 3: Sovereign qwave.dll (137th) 0xFF05 QoS Handle + Flow + 1Gbps Fundamentals\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: qwave.dll failed\n");
        }
    }

    // Test 4: Sovereign ndfapi.dll (138th)
    {
        void* hndf = nullptr;
        int32_t s1 = NdfCreateConnectivityIncident(&hndf);
        bool tagOk = hndf && ((reinterpret_cast<uint64_t>(hndf) & 0xFFFF0000ULL) == micant::abi::MICA_NDF_HANDLE_TAG);
        int32_t s2 = hndf ? NdfExecuteDiagnosis(hndf, nullptr) : -1;
        int32_t s3 = hndf ? NdfCloseIncident(hndf) : -1;
        if (s1 == 0 && tagOk && s2 == 0 && s3 == 0) {
            printStr("  [PASS] Test 4: Sovereign ndfapi.dll (138th) 0xFF06 Connectivity Incident + Diagnosis\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: ndfapi.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m106_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{}; si.cb = sizeof(si); si.fl = 0x00000100u; si.hOut = hWr; si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','6','_','c','x','x','2','3','.','e','x','e',0 };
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
        if (sp && ec == 0x106u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '6') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m106_cxx23.exe Exit=");
            printHex32(ec); printStr(" out="); printU32(got); printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m106_cxx23.exe ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF04/0xFF05/0xFF06 Auto-Reclaim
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
            'w','i','n','3','2','_','m','1','0','6','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','6','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','6','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA6u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xFF04/0xFF05/0xFF06 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 480-WDK LargeInt Arithmetic Suite Audit
    {
        micant::abi::MicaM106WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M106_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M106_MAGIC && rep.statusCode == 0u &&
            rep.wdkExportCount == 480u && rep.mulOk == 1u && rep.addSubOk == 1u &&
            rep.shiftOk == 1u && rep.negConvOk == 1u) {
            printStr("  [PASS] Test 7: LANDMARK 480-WDK LargeInt Mul+AddSub+Shift+NegConv Audit (calls=");
            printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 480-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M106 Telemetry
    {
        micant::abi::MicaM106Telemetry tel{};
        BOOL qOk = QueryM106TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M106_MAGIC &&
            tel.knownDllCount == 138u && tel.apiSetCount >= 153u && tel.wdkExportCount == 480u &&
            tel.mqrtHandlesActive == 0u && tel.qosHandlesActive == 0u && tel.ndfHandlesActive == 0u &&
            tel.reclaimedMqrt >= 1u && tel.reclaimedQos >= 1u && tel.reclaimedNdf >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkLargeIntCalls >= 8u &&
            tel.mqMessagesSent >= 2u && tel.qosFlowsAdded >= 2u && tel.ndfDiagnosesRun >= 2u) {
            printStr("  [PASS] Test 8: Zero-Leak M106 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" sc="); printU32(tel.scardDlgOps);
            printStr(" mq="); printU32(tel.mqrtOps);
            printStr(" qos="); printU32(tel.qwaveOps);
            printStr(" ndf="); printU32(tel.ndfOps);
            printStr(" wdk="); printU32(tel.wdkLargeIntCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedMqrt); printStr("/"); printU32(tel.reclaimedQos); printStr("/"); printU32(tel.reclaimedNdf);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M106 telemetry mismatch\n");
        }
    }

    printStr("=== [MILESTONE 106] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
