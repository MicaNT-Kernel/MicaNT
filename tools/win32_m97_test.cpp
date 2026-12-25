// ============================================================================
// MicaNT: Live Bare-Metal Milestone 97 Verification Suite (tools/win32_m97_test.cpp)
//
// Proves LANDMARK 102 Sovereign Known System32 DLLs (CROSSING 100+ KNOWN DLLs!):
//   - 99th:  rstrtmgr.dll (Restart Manager)
//   - 100th: slc.dll      (LANDMARK #100! Software Licensing Client)
//   - 101st: sfc.dll      (System File Checker)
//   - 102nd: sensapi.dll  (System Event Notification Service)
// + 117 API-Set v6 Contracts + LANDMARK 408-Export Unique WDK (NT NLS)
// + Unmodified Retail C++23 4-DLL Utility + 4-Core AP Concurrency &
//   Automatic 3-Tag 0xD0/0xD2/0xD4 Handle Reclamation on Process Exit!
// Zero direct syscalls.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/rm_slc_sfc_sens97.hpp"

struct TestStartupInfoW {
    uint32_t cb;
    void*    r1; void* r2; void* r3;
    uint32_t dwX, dwY, dwXSize, dwYSize;
    uint32_t dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    uint16_t wShowWindow, cbReserved2;
    void*    lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};
struct TestProcInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};
struct TestSecAttr {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

struct RM_FILETIME { uint32_t lo; uint32_t hi; };
struct RM_UNIQUE_PROCESS { uint32_t dwProcessId; RM_FILETIME ProcessStartTime; };
struct RM_PROCESS_INFO {
    RM_UNIQUE_PROCESS Process;
    uint16_t strAppName[256];
    uint16_t strServiceShortName[64];
    uint32_t ApplicationType;
    uint32_t AppStatus;
    uint32_t TSSessionId;
    int32_t  bRestartable;
};
using RM_WRITE_STATUS_CALLBACK = void (*)(uint32_t);

struct SLC_GUID { uint32_t d1; uint16_t d2; uint16_t d3; uint8_t d4[8]; };
struct PROTECTED_FILE_DATA { uint16_t FileName[260]; uint32_t FileNumber; };
struct SENS_QOCINFO { uint32_t dwSize; uint32_t dwFlags; uint32_t dwInSpeed; uint32_t dwOutSpeed; };

extern "C" {

// kernel32.dll
__declspec(dllimport) void*          GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t        WriteFile(void* hFile, const void* buf, uint32_t len, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t        ReadFile(void* hFile, void* buf, uint32_t len, uint32_t* rd, void* ov) noexcept;
__declspec(dllimport) int32_t        CloseHandle(void* h) noexcept;
__declspec(dllimport) void           ExitProcess(uint32_t exitCode) noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) void*          LocalFree(void* hMem) noexcept;
__declspec(dllimport) int32_t        CreatePipe(void** hRead, void** hWrite, TestSecAttr* sa, uint32_t sz) noexcept;
__declspec(dllimport) int32_t        CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inherit, uint32_t flags, void* env, const wchar_t* cwd, TestStartupInfoW* si, TestProcInfo* pi) noexcept;
__declspec(dllimport) uint32_t       WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t        GetExitCodeProcess(void* hProc, uint32_t* code) noexcept;
__declspec(dllimport) void*          CreateThread(void* sa, size_t ss, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) int32_t        DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t        QueryM97TelemetryMica(micant::abi::MicaM97Telemetry* outTel) noexcept;

// ntdll.dll (0 direct syscalls; used for Test 6 0xD4 SENS handle leak-reclaim verification)
__declspec(dllimport) uint64_t       NtRmSlcSfcSensOpMica(micant::abi::MicaRmSlcSfcSensOpReq* req, uint32_t reqLen) noexcept;

// rstrtmgr.dll (99th)
__declspec(dllimport) uint32_t RmStartSession(uint32_t* pSessionHandle, uint32_t dwSessionFlags, uint16_t* strSessionKey) noexcept;
__declspec(dllimport) uint32_t RmRegisterResources(uint32_t h, uint32_t nFiles, const uint16_t* const* files, uint32_t nApps, const RM_UNIQUE_PROCESS* apps, uint32_t nSvcs, const uint16_t* const* svcs) noexcept;
__declspec(dllimport) uint32_t RmGetList(uint32_t h, uint32_t* needed, uint32_t* cnt, RM_PROCESS_INFO* apps, uint32_t* rebootReasons) noexcept;
__declspec(dllimport) uint32_t RmShutdown(uint32_t h, uint32_t flags, RM_WRITE_STATUS_CALLBACK cb) noexcept;
__declspec(dllimport) uint32_t RmRestart(uint32_t h, uint32_t flags, RM_WRITE_STATUS_CALLBACK cb) noexcept;
__declspec(dllimport) uint32_t RmEndSession(uint32_t h) noexcept;

// slc.dll (100th LANDMARK!)
__declspec(dllimport) int32_t SLOpen(void** phSLC) noexcept;
__declspec(dllimport) int32_t SLClose(void* hSLC) noexcept;
__declspec(dllimport) int32_t SLGetWindowsInformation(const uint16_t* name, uint32_t* dt, uint32_t* cb, uint8_t** pb) noexcept;
__declspec(dllimport) int32_t SLGetWindowsInformationDWORD(const uint16_t* name, uint32_t* pdw) noexcept;
__declspec(dllimport) int32_t SLGetGenuineInformation(const SLC_GUID* appId, const uint16_t* name, uint32_t* dt, uint32_t* cb, uint8_t** pb) noexcept;
__declspec(dllimport) int32_t SLSetGenuineInformation(const SLC_GUID* appId, const uint16_t* name, uint32_t dt, uint32_t cb, const uint8_t* pb) noexcept;

// sfc.dll (101st)
__declspec(dllimport) int32_t SfcIsFileProtected(void* rpc, const uint16_t* path) noexcept;
__declspec(dllimport) int32_t SfcGetNextProtectedFile(void* rpc, PROTECTED_FILE_DATA* pfd) noexcept;
__declspec(dllimport) int32_t SfpVerifyFile(const char* file, char* err, uint32_t errSz) noexcept;

// sensapi.dll (102nd)
__declspec(dllimport) int32_t IsNetworkAlive(uint32_t* flags) noexcept;
__declspec(dllimport) int32_t IsDestinationReachableW(const uint16_t* dest, SENS_QOCINFO* qoc) noexcept;
__declspec(dllimport) int32_t IsDestinationReachableA(const char* dest, SENS_QOCINFO* qoc) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

} // extern "C"

namespace {

static void*  g_hOut = nullptr;
static char   g_lineBuf[512]{};
static size_t g_linePos = 0u;

void FlushLine() noexcept {
    if (g_linePos > 0u && g_hOut) {
        uint32_t wr = 0u;
        WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_linePos), &wr, nullptr);
    }
    g_linePos = 0u;
}

void OutStr(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        char c = *s++;
        if (g_linePos >= sizeof(g_lineBuf) - 1u) FlushLine();
        g_lineBuf[g_linePos++] = c;
        if (c == '\n') FlushLine();
    }
}

void OutU32(uint32_t v) noexcept {
    char buf[16]{};
    int p = 0;
    if (v == 0u) { buf[p++] = '0'; }
    else {
        char rev[16]{}; int r = 0;
        while (v > 0u) { rev[r++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
        while (r > 0) buf[p++] = rev[--r];
    }
    buf[p] = '\0';
    OutStr(buf);
}

void OutHex32(uint32_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[11]{ '0','x' };
    for (int i = 0; i < 8; ++i) buf[2 + i] = kHex[(v >> (28 - i * 4)) & 0xFu];
    buf[10] = '\0';
    OutStr(buf);
}

bool containsStr(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool wContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

uint32_t wlen(const uint16_t* w) noexcept {
    uint32_t n = 0u;
    while (w && w[n]) ++n;
    return n;
}

struct ApWorkerArg {
    uint32_t tid;
    uint32_t ok;
};

volatile uint32_t g_rmCbPct = 0u;
void rmCb(uint32_t pct) { g_rmCbPct = pct; }

uint32_t ApWorkerProc(void* param) {
    auto* arg = static_cast<ApWorkerArg*>(param);
    bool ok = true;
    for (uint32_t iter = 0; iter < 4u && ok; ++iter) {
        uint32_t rmH = 0u;
        uint16_t key[36]{};
        if (RmStartSession(&rmH, 0u, key) != 0u || rmH == 0u) { ok = false; break; }
        const uint16_t fpath[] = { 'C',':','\\','s','l','c','.','d','l','l',0 };
        const uint16_t* flist[1] = { fpath };
        if (RmRegisterResources(rmH, 1u, flist, 0u, nullptr, 0u, nullptr) != 0u) ok = false;
        if (RmEndSession(rmH) != 0u) ok = false;

        void* hSlc = nullptr;
        if (SLOpen(&hSlc) != 0 || !hSlc) ok = false;
        uint32_t dw = 0u;
        const uint16_t pname[] = { 'K','e','r','n','e','l','-','M','i','c','a','N','T','-','K','n','o','w','n','D','l','l','C','o','u','n','t',0 };
        if (SLGetWindowsInformationDWORD(pname, &dw) != 0 || dw != 102u) ok = false;
        if (hSlc && SLClose(hSlc) != 0) ok = false;

        const uint16_t sf[] = { 's','l','c','.','d','l','l',0 };
        if (SfcIsFileProtected(nullptr, sf) != 1) ok = false;

        uint32_t flg = 0u;
        if (IsNetworkAlive(&flg) != 1 || (flg & 1u) == 0u) ok = false;
    }
    if (arg) arg->ok = ok ? 1u : 0u;
    return ok ? 0u : 1u;
}

} // namespace

extern "C" void mainCRTStartup() {
    g_hOut = GetStdHandle(static_cast<uint32_t>(-11));

    const wchar_t* cmd = GetCommandLineW();
    if (cmd && wContains(cmd, L"/m97-leak")) {
        // Intentionally leak 1 handle of each M97 Ring-0 tag (0xD0 RM, 0xD2 SLC, 0xD4 SENS)
        uint32_t rmH = 0u;
        uint16_t key[36]{};
        (void)RmStartSession(&rmH, 0u, key);

        void* hSlc = nullptr;
        (void)SLOpen(&hSlc);

        micant::abi::MicaRmSlcSfcSensOpReq sreq{};
        sreq.op = micant::abi::MICA_M97_OP_SENS_OPEN;
        (void)NtRmSlcSfcSensOpMica(&sreq, sizeof(sreq));

        ExitProcess(0x97u);
    }

    OutStr("=== [MILESTONE 97] LANDMARK 102 Known DLLs (rstrtmgr/slc #100!/sfc/sensapi) + 117 API-Sets + LANDMARK 408-WDK ===\n");
    uint32_t passed = 0u;

    // Test 1: Sovereign rstrtmgr.dll (99th)
    {
        uint32_t rmH = 0u;
        uint16_t key[36]{};
        bool ok = (RmStartSession(&rmH, 0u, key) == 0u && rmH != 0u && wlen(key) == 32u);
        const uint16_t fpath[] = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\','s','l','c','.','d','l','l',0 };
        const uint16_t* flist[1] = { fpath };
        ok = ok && (RmRegisterResources(rmH, 1u, flist, 0u, nullptr, 0u, nullptr) == 0u);
        uint32_t need = 0u, cnt = 1u, reboot = 99u;
        RM_PROCESS_INFO pinfo{};
        ok = ok && (RmGetList(rmH, &need, &cnt, &pinfo, &reboot) == 0u && need == 1u && cnt == 1u && reboot == 0u && pinfo.bRestartable == 1);
        g_rmCbPct = 0u;
        ok = ok && (RmShutdown(rmH, 0u, &rmCb) == 0u && g_rmCbPct == 100u);
        g_rmCbPct = 0u;
        ok = ok && (RmRestart(rmH, 0u, &rmCb) == 0u && g_rmCbPct == 100u);
        ok = ok && (RmEndSession(rmH) == 0u);
        if (ok) { ++passed; OutStr("  [PASS] Test 1: Sovereign rstrtmgr.dll (99th) Restart Manager 668B RM_PROCESS_INFO\n"); }
        else    { OutStr("  [FAIL] Test 1: rstrtmgr.dll\n"); }
    }

    // Test 2: LANDMARK #100 Sovereign slc.dll (Software Licensing Client)
    {
        void* hSlc = nullptr;
        bool ok = (SLOpen(&hSlc) == 0 && hSlc != nullptr);
        const uint16_t kCnt[] = { 'K','e','r','n','e','l','-','M','i','c','a','N','T','-','K','n','o','w','n','D','l','l','C','o','u','n','t',0 };
        uint32_t dllCnt = 0u;
        ok = ok && (SLGetWindowsInformationDWORD(kCnt, &dllCnt) == 0 && dllCnt == 102u);

        const uint16_t kEd[] = { 'K','e','r','n','e','l','-','M','i','c','a','N','T','-','E','d','i','t','i','o','n',0 };
        uint32_t dt = 0u, cb = 0u; uint8_t* pb = nullptr;
        ok = ok && (SLGetWindowsInformation(kEd, &dt, &cb, &pb) == 0 && dt == 1u && cb >= 14u && pb != nullptr);
        if (pb) {
            const auto* w = reinterpret_cast<const uint16_t*>(pb);
            ok = ok && (w[0] == 'M' && w[1] == 'i' && w[2] == 'c' && w[3] == 'a');
            LocalFree(pb);
        }

        const uint16_t kCust[] = { 'M','i','c','a','-','1','0','0','t','h','-','D','L','L',0 };
        uint32_t putVal = 0x10097408u;
        ok = ok && (SLSetGenuineInformation(nullptr, kCust, 4u, 4u, reinterpret_cast<const uint8_t*>(&putVal)) == 0);
        uint32_t dt2 = 0u, cb2 = 0u; uint8_t* pb2 = nullptr;
        ok = ok && (SLGetGenuineInformation(nullptr, kCust, &dt2, &cb2, &pb2) == 0 && dt2 == 4u && cb2 == 4u && pb2 != nullptr);
        if (pb2) {
            uint32_t gotVal = *reinterpret_cast<const uint32_t*>(pb2);
            ok = ok && (gotVal == putVal);
            LocalFree(pb2);
        }
        ok = ok && (SLClose(hSlc) == 0);
        if (ok) { ++passed; OutStr("  [PASS] Test 2: LANDMARK #100 Sovereign slc.dll (KnownDlls=102, Genuine Policy R/W)\n"); }
        else    { OutStr("  [FAIL] Test 2: slc.dll\n"); }
    }

    // Test 3: Sovereign sfc.dll (101st)
    {
        const uint16_t pOk[]  = { 'C',':','\\','W','i','n','d','o','w','s','\\','S','y','s','t','e','m','3','2','\\','n','t','o','s','k','r','n','l','.','e','x','e',0 };
        const uint16_t pBad[] = { 'C',':','\\','u','s','e','r','_','t','e','m','p','.','t','x','t',0 };
        bool ok = (SfcIsFileProtected(nullptr, pOk) == 1 && SfcIsFileProtected(nullptr, pBad) == 0);
        PROTECTED_FILE_DATA pfd{};
        uint32_t cnt = 0u;
        while (SfcGetNextProtectedFile(nullptr, &pfd) == 1 && cnt < 16u) ++cnt;
        ok = ok && (cnt == 6u);
        char err[32]{};
        ok = ok && (SfpVerifyFile("C:\\Windows\\System32\\slc.dll", err, sizeof(err)) == 1);
        if (ok) { ++passed; OutStr("  [PASS] Test 3: Sovereign sfc.dll (101st) System File Checker (6 protected files)\n"); }
        else    { OutStr("  [FAIL] Test 3: sfc.dll\n"); }
    }

    // Test 4: Sovereign sensapi.dll (102nd)
    {
        uint32_t flg = 0u;
        bool ok = (IsNetworkAlive(&flg) == 1 && (flg & 1u) != 0u);
        const uint16_t dstW[] = { 'm','i','c','a','n','t','.','l','o','c','a','l',0 };
        const uint16_t badW[] = { 'u','n','r','e','a','c','h','a','b','l','e','.','i','n','v','a','l','i','d',0 };
        SENS_QOCINFO qoc{}; qoc.dwSize = sizeof(qoc);
        ok = ok && (IsDestinationReachableW(dstW, &qoc) == 1 && qoc.dwInSpeed == 1000000000u);
        ok = ok && (IsDestinationReachableW(badW, &qoc) == 0);
        SENS_QOCINFO qocA{}; qocA.dwSize = sizeof(qocA);
        ok = ok && (IsDestinationReachableA("127.0.0.1", &qocA) == 1 && qocA.dwOutSpeed == 1000000000u);
        if (ok) { ++passed; OutStr("  [PASS] Test 4: Sovereign sensapi.dll (102nd) SENS LAN+QOCINFO 1Gbps\n"); }
        else    { OutStr("  [FAIL] Test 4: sensapi.dll\n"); }
    }

    // Test 5: Unmodified retail C++23 4-DLL utility
    {
        TestSecAttr sa{ sizeof(sa), nullptr, 1 };
        void* hRd = nullptr; void* hWr = nullptr;
        bool ok = (CreatePipe(&hRd, &hWr, &sa, 4096u) != 0);
        uint32_t ec = 0u;
        char outBuf[256]{}; uint32_t gotBytes = 0u;
        if (ok) {
            TestStartupInfoW si{}; si.cb = sizeof(si);
            si.dwFlags = 0x100u; si.hStdOutput = hWr; si.hStdError = hWr;
            TestProcInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_m97_cxx23.exe";
            if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi) != 0) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 10000u);
                GetExitCodeProcess(pi.hProcess, &ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                uint32_t rd = 0u;
                if (ReadFile(hRd, outBuf, sizeof(outBuf) - 1u, &rd, nullptr) != 0) gotBytes = rd;
                outBuf[gotBytes] = '\0';
            } else {
                ok = false;
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }
        ok = ok && (ec == 0x97u) && containsStr(outBuf, "UNMOD_M97_OK dlls=102 sfc=6");
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 5: Unmodified retail C++23 unmod_m97_cxx23.exe Exit=");
            OutHex32(ec); OutStr(" out="); OutU32(gotBytes); OutStr("B\n");
        } else {
            OutStr("  [FAIL] Test 5: unmod_m97_cxx23.exe ec="); OutHex32(ec); OutStr(" out="); OutStr(outBuf); OutStr("\n");
        }
    }

    // Test 6: 4-Core SMP AP Concurrency + Child 3-Tag (0xD0/0xD2/0xD4) Auto-Reclaim
    {
        micant::abi::MicaM97Telemetry before{};
        QueryM97TelemetryMica(&before);

        ApWorkerArg args[4]{};
        void* ths[4]{};
        bool created = true;
        for (uint32_t i = 0u; i < 4u; ++i) {
            args[i].tid = i; args[i].ok = 0u;
            ths[i] = CreateThread(nullptr, 0u, &ApWorkerProc, &args[i], 0u, nullptr);
            if (!ths[i]) created = false;
        }
        bool apOk = created;
        for (uint32_t i = 0u; i < 4u; ++i) {
            if (ths[i]) { WaitForSingleObject(ths[i], 10000u); CloseHandle(ths[i]); }
            if (args[i].ok != 1u) apOk = false;
        }

        bool leakOk = false;
        TestStartupInfoW si{}; si.cb = sizeof(si);
        TestProcInfo pi{};
        wchar_t cmdLine[] = L"C:\\Windows\\System32\\win32_m97_test.exe /m97-leak";
        if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 10000u);
            uint32_t ec = 0u;
            GetExitCodeProcess(pi.hProcess, &ec);
            CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
            leakOk = (ec == 0x97u);
        }

        micant::abi::MicaM97Telemetry after{};
        QueryM97TelemetryMica(&after);
        bool ok = apOk && leakOk &&
                  after.rmSessionsActive == 0u && after.slcHandlesActive == 0u && after.sensHandlesActive == 0u &&
                  after.reclaimedRm >= before.reclaimedRm + 1u &&
                  after.reclaimedSlc >= before.reclaimedSlc + 1u &&
                  after.reclaimedSens >= before.reclaimedSens + 1u &&
                  after.apOpsTotal > before.apOpsTotal;
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 6: 4-Core AP Concurrency (4/4) + Child 3-Tag 0xD0/0xD2/0xD4 Auto-Reclaim\n");
        } else { OutStr("  [FAIL] Test 6: AP/Reclaim\n"); }
    }

    // Test 7: LANDMARK 408-Export WDK Audit (NT Kernel NLS Unicode/MultiByte/OEM, 404 micadiag.sys IAT!)
    {
        micant::abi::MicaM97WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq req{};
        const char* dev = "\\Device\\MicaDiag";
        for (size_t i = 0; dev[i]; ++i) req.deviceName[i] = dev[i];
        req.ioControlCode = micant::abi::MICA_IOCTL_DIAG_M97_WDK_AUDIT;
        req.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        req.outputLength  = sizeof(rep);
        int32_t okIoctl = DeviceIoControlMica(&req);
        bool ok = (okIoctl == 1 && rep.magic == micant::abi::MICA_M97_MAGIC &&
                   rep.wdkExportCount == 408u &&
                   rep.sizeQueriesOk == 1u && rep.mbRoundTripOk == 1u &&
                   rep.oemRoundTripOk == 1u && rep.upcaseRoundTripOk == 1u &&
                   rep.truncClampOk == 1u && rep.mbBytesObserved == 11u &&
                   rep.uniBytesObserved == 22u && rep.wdkCallsTotal == 9u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 7: LANDMARK 408-WDK NT NLS Audit (mb=");
            OutU32(rep.mbBytesObserved); OutStr("B uni="); OutU32(rep.uniBytesObserved);
            OutStr("B calls="); OutU32(rep.wdkCallsTotal); OutStr(")\n");
        } else { OutStr("  [FAIL] Test 7: LANDMARK 408-WDK\n"); }
    }

    // Test 8: Zero-Leak M97 Telemetry (LANDMARK 102 Known DLLs + 117 API-Sets + LANDMARK 408 WDK!)
    {
        micant::abi::MicaM97Telemetry tel{};
        int32_t qOk = QueryM97TelemetryMica(&tel);
        bool ok = (qOk != 0 && tel.magic == micant::abi::MICA_M97_MAGIC &&
                   tel.knownDllCount == 102u && tel.apiSetCount >= 117u && tel.wdkExportCount == 408u &&
                   tel.rmSessionsActive == 0u && tel.slcHandlesActive == 0u && tel.sensHandlesActive == 0u &&
                   tel.rmOpsTotal >= 10u && tel.slcQueriesTotal >= 10u &&
                   tel.sfcChecksTotal >= 10u && tel.sensProbesTotal >= 10u &&
                   tel.reclaimedRm >= 1u && tel.reclaimedSlc >= 1u && tel.reclaimedSens >= 1u &&
                   tel.apOpsTotal >= 40u && tel.wdkNlsCalls >= 9u);
        if (ok) {
            ++passed;
            OutStr("  [PASS] Test 8: Zero-Leak M97 Telemetry (DLLs="); OutU32(tel.knownDllCount);
            OutStr(" ApiSets="); OutU32(tel.apiSetCount); OutStr(" WDK="); OutU32(tel.wdkExportCount);
            OutStr(" rm="); OutU32(tel.rmOpsTotal); OutStr(" slc="); OutU32(tel.slcQueriesTotal);
            OutStr(" sfc="); OutU32(tel.sfcChecksTotal); OutStr(" sens="); OutU32(tel.sensProbesTotal);
            OutStr(" wdk="); OutU32(tel.wdkNlsCalls); OutStr(" ap="); OutU32(tel.apOpsTotal);
            OutStr(" rec="); OutU32(tel.reclaimedRm); OutStr("/"); OutU32(tel.reclaimedSlc);
            OutStr("/"); OutU32(tel.reclaimedSens); OutStr(")\n");
        } else {
            OutStr("  [FAIL] Test 8: M97 Telemetry active="); OutU32(tel.rmSessionsActive);
            OutStr("/"); OutU32(tel.slcHandlesActive); OutStr("/"); OutU32(tel.sensHandlesActive);
            OutStr(" rec="); OutU32(tel.reclaimedRm); OutStr("/"); OutU32(tel.reclaimedSlc);
            OutStr("/"); OutU32(tel.reclaimedSens); OutStr(" wdk="); OutU32(tel.wdkNlsCalls); OutStr("\n");
        }
    }

    OutStr("=== [MILESTONE 97] RESULT: "); OutU32(passed); OutStr("/8 PASSED ===\n");
    FlushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
