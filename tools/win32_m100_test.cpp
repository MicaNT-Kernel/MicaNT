// ============================================================================
// MicaNT: Milestone 100 CENTURY SEAL Verification Suite (tools/win32_m100_test.cpp)
// Zero direct syscalls! Tests:
//   Test 1: Sovereign oledlg.dll (111th) 176B OLEUIINSERTOBJECTW + VerbMenu + Busy
//   Test 2: Sovereign rtutils.dll (112th) 0xE2 RouterLog + TraceRegisterExW + ErrorStr
//   Test 3: Sovereign mgmtapi.dll (113th) 0xE4 SNMP Pack(4) OID/Request/TrapListen
//   Test 4: Sovereign srclient.dll (114th) 0xE6 528B RestorePoint + Snapshot Callback
//   Test 5: Unmodified retail C++23 unmod_m100_cxx23.exe (Exit=0x00000100)
//   Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xE2/0xE4/0xE6 Auto-Reclaim
//   Test 7: LANDMARK 432-WDK Extended NLS / Custom CP / OEM Audit (IOCTL 0x00220158)
//   Test 8: Zero-Leak M100 Telemetry (DLLs=114 ApiSets=129 WDK=432)
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/oledlg_rt_mgmt_sr100.hpp"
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
__declspec(dllimport) void*    LocalFree(void* hMem) noexcept;
__declspec(dllimport) void*    GlobalFree(void* hMem) noexcept;
__declspec(dllimport) BOOL     QueryM100TelemetryMica(micant::abi::MicaM100Telemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(DWORD uExitCode) noexcept;

// oledlg.dll (111th)
__declspec(dllimport) uint32_t OleUIInsertObjectW(void* lpIO) noexcept;
__declspec(dllimport) int32_t  OleUIAddVerbMenuW(void*, const uint16_t*, void*, uint32_t, uint32_t, uint32_t, int32_t, uint32_t, void**) noexcept;
__declspec(dllimport) int32_t  OleUICanConvertOrActivateAs(const void* rClsid, int32_t fIsLinked, uint16_t wFmt) noexcept;
__declspec(dllimport) uint32_t OleUIBusyW(void* lpBZ) noexcept;

// rtutils.dll (112th)
__declspec(dllimport) void*    RouterLogRegisterW(const uint16_t* src) noexcept;
__declspec(dllimport) void     RouterLogDeregisterW(void* h) noexcept;
__declspec(dllimport) void     RouterLogEventW(void* h, uint32_t et, uint32_t msgId, uint32_t cnt, uint16_t** arr, uint32_t err) noexcept;
__declspec(dllimport) uint32_t RouterGetErrorStringW(uint32_t err, uint16_t** outStr) noexcept;
__declspec(dllimport) uint32_t TraceRegisterExW(const uint16_t* caller, uint32_t flags) noexcept;
__declspec(dllimport) uint32_t TraceDeregisterW(uint32_t id) noexcept;

// mgmtapi.dll (113th)
__declspec(dllimport) void*    SnmpMgrOpen(char* agent, char* comm, int32_t timeout, int32_t retries) noexcept;
__declspec(dllimport) int32_t  SnmpMgrClose(void* sess) noexcept;
__declspec(dllimport) int32_t  SnmpMgrRequest(void* sess, uint8_t reqType, void* vbl, int32_t* errSt, int32_t* errIdx) noexcept;
__declspec(dllimport) int32_t  SnmpMgrStrToOid(char* s, void* oid) noexcept;
__declspec(dllimport) int32_t  SnmpMgrOidToStr(void* oid, char** outStr) noexcept;
__declspec(dllimport) int32_t  SnmpMgrTrapListen(void** phTrap) noexcept;

// srclient.dll (114th)
__declspec(dllimport) int32_t  SRSetRestorePointW(void* spec, void* st) noexcept;
__declspec(dllimport) uint32_t SRRemoveRestorePoint(uint32_t rpNum) noexcept;
__declspec(dllimport) uint32_t EnableSR(const uint16_t* drive) noexcept;
__declspec(dllimport) uint32_t DisableSR(const uint16_t* drive) noexcept;
__declspec(dllimport) uint32_t CreateSnapshot(const uint16_t* drive, uint32_t flags) noexcept;
__declspec(dllimport) void*    SRRegisterSnapshotCallback(const uint16_t* drive) noexcept;
__declspec(dllimport) uint32_t SRUnregisterSnapshotCallback(void* hCb) noexcept;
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
    static constexpr char kNeedle[] = "m100-leak";
    for (size_t i = 0; s[i] != 0u; ++i) {
        size_t j = 0;
        while (kNeedle[j] != '\0' && s[i + j] != 0u &&
               static_cast<char>(s[i + j]) == kNeedle[j]) ++j;
        if (kNeedle[j] == '\0') return true;
    }
    return false;
}

#pragma pack(push, 4)
struct TestAsnOid { uint32_t idLength; uint32_t* ids; };
struct TestAsnAny { uint8_t asnType; int32_t number; uint32_t pad[3]; };
struct TestVarBind { TestAsnOid name; TestAsnAny value; };
struct TestVarBindList { TestVarBind* list; uint32_t len; };
#pragma pack(pop)

#pragma pack(push, 1)
struct TestRpW { uint32_t ev; uint32_t rpt; int64_t seq; uint16_t desc[256]; };
struct TestSmgrSt { uint32_t st; int64_t seq; };
#pragma pack(pop)

struct ApWorkerCtx { volatile uint32_t ok; uint32_t idx; };

DWORD ApWorkerFn(void* param) noexcept {
    auto* ctx = static_cast<ApWorkerCtx*>(param);
    uint16_t nameW[] = { 'A','P','1','0','0',0 };
    char agent[] = "127.0.0.1";
    char comm[]  = "public";
    for (int k = 0; k < 4; ++k) {
        void* hRt = RouterLogRegisterW(nameW);
        void* hMg = SnmpMgrOpen(agent, comm, 500, 1);
        void* hSr = SRRegisterSnapshotCallback(nameW);
        if (!hRt || !hMg || !hSr) return 1u;
        RouterLogEventW(hRt, 4u, 100u, 0u, nullptr, 0u);
        RouterLogDeregisterW(hRt);
        if (!SnmpMgrClose(hMg)) return 2u;
        if (SRUnregisterSnapshotCallback(hSr) != 0u) return 3u;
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

    // Leak-child mode: intentionally leak 1 handle of each M100 tag (0xE2, 0xE4, 0xE6) and exit!
    if (cmdContainsLeak(GetCommandLineW())) {
        uint16_t nm[] = { 'L','e','a','k','1','0','0',0 };
        char ag[] = "127.0.0.1";
        char cm[] = "public";
        void* h1 = RouterLogRegisterW(nm);
        void* h2 = SnmpMgrOpen(ag, cm, 100, 1);
        void* h3 = SRRegisterSnapshotCallback(nm);
        ExitProcess((h1 && h2 && h3) ? 0xA0u : 1u);
    }

    printStr("=== [MILESTONE 100 CENTURY SEAL] 114 Known DLLs (oledlg/rtutils/mgmtapi/srclient) + 129 API-Sets + LANDMARK 432-WDK ===\n");
    int passed = 0;

    // Test 1: Sovereign oledlg.dll (111th)
    {
        uint8_t ioBuf[176]{};
        *reinterpret_cast<uint32_t*>(ioBuf) = 176u;
        uint32_t r1 = OleUIInsertObjectW(ioBuf);
        void* hM = nullptr;
        int32_t r2 = OleUIAddVerbMenuW(nullptr, nullptr, nullptr, 0u, 1u, 4u, 1, 5u, &hM);
        uint8_t guid[16]{ 1,2,3,4 };
        int32_t r3 = OleUICanConvertOrActivateAs(guid, 0, 0u);
        uint8_t bzBuf[64]{};
        *reinterpret_cast<uint32_t*>(bzBuf) = 64u;
        uint32_t r4 = OleUIBusyW(bzBuf);
        if (r1 == 1u && r2 == 1 && hM != nullptr && r3 == 1 && r4 == 1u) {
            printStr("  [PASS] Test 1: Sovereign oledlg.dll (111th) 176B InsertObject + VerbMenu + Busy\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 1: oledlg.dll failed\n");
        }
    }

    // Test 2: Sovereign rtutils.dll (112th)
    {
        uint16_t src[] = { 'M','i','c','a','R','t','1','0','0',0 };
        void* hLog = RouterLogRegisterW(src);
        RouterLogEventW(hLog, 4u, 100u, 0u, nullptr, 0u);
        uint16_t* errStr = nullptr;
        uint32_t eSt = RouterGetErrorStringW(100u, &errStr);
        bool strOk = (eSt == 0u && errStr != nullptr && errStr[0] == 'M');
        if (errStr) LocalFree(errStr);
        uint32_t trId = TraceRegisterExW(src, 2u);
        uint32_t trCl = TraceDeregisterW(trId);
        // Verify NtClose also closes 0xE2 handle cleanly!
        BOOL closed = CloseHandle(hLog);
        if (hLog && ((reinterpret_cast<uint64_t>(hLog) & 0xFF000000ULL) == micant::abi::MICA_RTUTILS_HANDLE_TAG) &&
            strOk && trId != 0xFFFFFFFFu && trCl == 0u && closed) {
            printStr("  [PASS] Test 2: Sovereign rtutils.dll (112th) 0xE2 RouterLog + Trace + ErrorStr\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 2: rtutils.dll failed\n");
        }
    }

    // Test 3: Sovereign mgmtapi.dll (113th)
    {
        char ag[] = "127.0.0.1";
        char cm[] = "public";
        void* sess = SnmpMgrOpen(ag, cm, 1000, 1);
        char oidS[] = "1.3.6.1.4.1.100";
        TestAsnOid oid{};
        int32_t ok1 = SnmpMgrStrToOid(oidS, &oid);
        char* back = nullptr;
        int32_t ok2 = SnmpMgrOidToStr(&oid, &back);
        TestVarBind vb{};
        vb.name = oid;
        TestVarBindList vbl{ &vb, 1u };
        int32_t es = -1, ei = -1;
        int32_t ok3 = SnmpMgrRequest(sess, 0xA0u, &vbl, &es, &ei);
        void* hTrap = nullptr;
        int32_t ok4 = SnmpMgrTrapListen(&hTrap);
        bool backOk = (ok2 == 1 && back != nullptr && back[0] == '1' && back[2] == '3');
        if (back) GlobalFree(back);
        if (oid.ids) GlobalFree(oid.ids);
        if (hTrap) CloseHandle(hTrap);
        int32_t ok5 = SnmpMgrClose(sess);
        if (sess && ((reinterpret_cast<uint64_t>(sess) & 0xFF000000ULL) == micant::abi::MICA_MGMTAPI_HANDLE_TAG) &&
            ok1 == 1 && oid.idLength == 7u && backOk && ok3 == 1 && es == 0 && vb.value.number == 100 && ok4 == 1 && ok5 == 1) {
            printStr("  [PASS] Test 3: Sovereign mgmtapi.dll (113th) 0xE4 SNMP Pack(4) OID/Request/Trap\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 3: mgmtapi.dll failed\n");
        }
    }

    // Test 4: Sovereign srclient.dll (114th)
    {
        uint16_t drv[] = { 'C',':','\\',0 };
        uint32_t dis = DisableSR(drv);
        uint32_t en  = EnableSR(drv);
        uint32_t sn  = CreateSnapshot(drv, 1u);
        TestRpW rp{};
        rp.ev = 100u; rp.rpt = 7u;
        rp.desc[0] = 'M'; rp.desc[1] = '1'; rp.desc[2] = '0'; rp.desc[3] = '0'; rp.desc[4] = 0u;
        TestSmgrSt st{};
        int32_t okRp = SRSetRestorePointW(&rp, &st);
        uint32_t rm  = SRRemoveRestorePoint(static_cast<uint32_t>(st.seq));
        void* hCb = SRRegisterSnapshotCallback(drv);
        uint32_t unCb = SRUnregisterSnapshotCallback(hCb);
        if (dis == 0u && en == 0u && sn == 0u && okRp == 1 && st.st == 0u && st.seq > 100 && rm == 0u &&
            hCb != nullptr && ((reinterpret_cast<uint64_t>(hCb) & 0xFF000000ULL) == micant::abi::MICA_SRCLIENT_HANDLE_TAG) && unCb == 0u) {
            printStr("  [PASS] Test 4: Sovereign srclient.dll (114th) 0xE6 528B RestorePoint seq=");
            printU32(static_cast<uint32_t>(st.seq));
            printStr("\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 4: srclient.dll failed\n");
        }
    }

    // Test 5: Unmodified retail C++23 unmod_m100_cxx23.exe
    {
        HANDLE hRd = nullptr, hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        BOOL pOk = CreatePipe(&hRd, &hWr, &sa, 4096u);
        StartupInfoW si{};
        si.cb   = sizeof(si);
        si.fl   = 0x00000100u; // STARTF_USESTDHANDLES
        si.hOut = hWr;
        si.hErr = hWr;
        ProcessInfo pi{};
        static uint16_t kApp[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'u','n','m','o','d','_','m','1','0','0','_','c','x','x','2','3','.','e','x','e',0 };
        BOOL sp = pOk && CreateProcessW(kApp, nullptr, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi);
        CloseHandle(hWr);
        DWORD ec = 0u, got = 0u;
        char buf[128]{};
        if (sp) {
            WaitForSingleObject(pi.hProcess, 15000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            ReadFile(hRd, buf, sizeof(buf) - 1u, &got, nullptr);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        CloseHandle(hRd);
        if (sp && ec == 0x100u && got >= 10u && buf[0] == 'M' && buf[1] == '1' && buf[2] == '0' && buf[3] == '0') {
            printStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m100_cxx23.exe Exit=");
            printHex32(ec);
            printStr(" out=");
            printU32(got);
            printStr("B\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 5: unmod_m100_cxx23.exe ec=");
            printHex32(ec);
            printStr(" got=");
            printU32(got);
            printStr("\n");
        }
    }

    // Test 6: 4-Core AP Concurrency + Child 3-Tag 0xE2/0xE4/0xE6 Auto-Reclaim
    {
        ApWorkerCtx ctxs[4]{};
        HANDLE ths[4]{};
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
        StartupInfoW si{};
        si.cb = sizeof(si);
        ProcessInfo pi{};
        static uint16_t kSelf[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\',
            'w','i','n','3','2','_','m','1','0','0','_','t','e','s','t','.','e','x','e',0 };
        uint16_t kCmd[] = { 'w','i','n','3','2','_','m','1','0','0','_','t','e','s','t','.','e','x','e',' ',
            '/','m','1','0','0','-','l','e','a','k',0 };
        BOOL sp = CreateProcessW(kSelf, kCmd, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi);
        DWORD ec = 0u;
        if (sp) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (apOk == 4u && sp && ec == 0xA0u) {
            printStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xE2/0xE4/0xE6 Auto-Reclaim\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 6: apOk="); printU32(apOk); printStr(" ec="); printHex32(ec); printStr("\n");
        }
    }

    // Test 7: LANDMARK 432-WDK Extended NLS / Custom CP / OEM Audit (IOCTL 0x00220158)
    {
        micant::abi::MicaM100WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M100_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        BOOL ioOk = DeviceIoControlMica(&req);
        if (ioOk && rep.magic == micant::abi::MICA_M100_MAGIC &&
            rep.statusCode == 0u && rep.wdkExportCount == 432u && rep.ansiSizeBytes == 10u &&
            rep.uniSizeBytes == 20u && rep.oemSizeBytes == 10u && rep.oemUniSizeBytes == 20u &&
            rep.customCpDecLen == 10u && rep.customCpEncLen == 5u && rep.validOemOk == 1u && rep.upcaseOemOk == 1u) {
            printStr("  [PASS] Test 7: LANDMARK 432-WDK Extended NLS/CustomCP/OEM Audit (sz=");
            printU32(rep.ansiSizeBytes); printStr("/"); printU32(rep.uniSizeBytes);
            printStr(" cp="); printU32(rep.customCpDecLen); printStr("/"); printU32(rep.customCpEncLen);
            printStr(" calls="); printU32(rep.wdkCallCount); printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 7: LANDMARK 432-WDK IOCTL failed\n");
        }
    }

    // Test 8: Zero-Leak M100 Telemetry
    {
        micant::abi::MicaM100Telemetry tel{};
        BOOL qOk = QueryM100TelemetryMica(&tel);
        if (qOk && tel.magic == micant::abi::MICA_M100_MAGIC &&
            tel.knownDllCount == 114u && tel.apiSetCount >= 129u && tel.wdkExportCount == 432u &&
            tel.rtHandlesActive == 0u && tel.mgmtHandlesActive == 0u && tel.srHandlesActive == 0u &&
            tel.reclaimedRt >= 1u && tel.reclaimedMgmt >= 1u && tel.reclaimedSr >= 1u &&
            tel.apOpsTotal >= 24u && tel.wdkCpNlsCalls >= 9u && tel.srEnabled == 1u) {
            printStr("  [PASS] Test 8: Zero-Leak M100 Telemetry (DLLs="); printU32(tel.knownDllCount);
            printStr(" ApiSets="); printU32(tel.apiSetCount);
            printStr(" WDK="); printU32(tel.wdkExportCount);
            printStr(" ole="); printU32(tel.oleDlgOps);
            printStr(" rt="); printU32(tel.rtUtilsOps);
            printStr(" mgmt="); printU32(tel.mgmtApiOps);
            printStr(" sr="); printU32(tel.srClientOps);
            printStr(" wdk="); printU32(tel.wdkCpNlsCalls);
            printStr(" ap="); printU32(tel.apOpsTotal);
            printStr(" rec="); printU32(tel.reclaimedRt); printStr("/"); printU32(tel.reclaimedMgmt); printStr("/"); printU32(tel.reclaimedSr);
            printStr(")\n");
            ++passed;
        } else {
            printStr("  [FAIL] Test 8: M100 telemetry mismatch act=");
            printU32(tel.rtHandlesActive); printStr("/"); printU32(tel.mgmtHandlesActive); printStr("/"); printU32(tel.srHandlesActive);
            printStr(" rec="); printU32(tel.reclaimedRt); printStr("/"); printU32(tel.reclaimedMgmt); printStr("/"); printU32(tel.reclaimedSr);
            printStr(" ap="); printU32(tel.apOpsTotal); printStr(" wdk="); printU32(tel.wdkCpNlsCalls);
            printStr("\n");
        }
    }

    printStr("=== [MILESTONE 100 CENTURY SEAL] RESULT: ");
    printU32(static_cast<uint32_t>(passed));
    printStr("/8 PASSED ===\n");
    ExitProcess(passed == 8 ? 0u : 1u);
}
