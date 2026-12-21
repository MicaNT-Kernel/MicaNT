/**
 * @file win32_rpc_evt72_test.cpp
 * @brief Milestone 72 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign rpcrt4.dll (25th Known DLL) Local RPC (ncalrpc over Ring-0 ALPC + AP Core + Cross-CR3),
 *        Ring-0 Classic Event Log (advapi32.dll), Sovereign wevtapi.dll (26th Known DLL) XML Eventing,
 *        Multi-Core AP Concurrency & Auto-Reclaim, Unmodified Retail C++23 App, & Landmark 208-Export WDK!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/rpc_evtlog.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win32EventLogRec {
    uint32_t Length;
    uint32_t Reserved;
    uint32_t RecordNumber;
    uint32_t TimeGenerated;
    uint32_t TimeWritten;
    uint32_t EventID;
    uint16_t EventType;
    uint16_t NumStrings;
    uint16_t EventCategory;
    uint16_t ReservedFlags;
    uint32_t ClosingRecordNumber;
    uint32_t StringOffset;
    uint32_t UserSidLength;
    uint32_t UserSidOffset;
    uint32_t DataLength;
    uint32_t DataOffset;
};

struct Win64EvtVariant {
    union {
        int32_t  booleanVal;
        uint64_t uint64Val;
    };
    uint32_t count;
    uint32_t type;
};

using RpcDispatchFn = uint32_t (*)(
    uint32_t procNum, uint32_t clientPid,
    const uint8_t* inData, uint32_t inLen,
    uint8_t* outData, uint32_t* outLen
) noexcept;

struct RpcServerInterfaceSpec {
    uint32_t                 length;
    micant::abi::MicaDdkGuid interfaceUuid;
    uint16_t                 majorVer;
    uint16_t                 minorVer;
    RpcDispatchFn            dispatchFn;
};

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags,
    void* env, const wchar_t* cwd, void* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) void     Sleep(uint32_t ms) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryRpcEvt72TelemetryMica(micant::abi::MicaRpcEvt72Telemetry* outTel) noexcept;

// --- Dynamic Imports: advapi32.dll (Classic Event Log) ---
__declspec(dllimport) void*    RegisterEventSourceW(const wchar_t* srv, const wchar_t* src) noexcept;
__declspec(dllimport) int32_t  DeregisterEventSource(void* h) noexcept;
__declspec(dllimport) void*    OpenEventLogW(const wchar_t* srv, const wchar_t* src) noexcept;
__declspec(dllimport) int32_t  CloseEventLog(void* h) noexcept;
__declspec(dllimport) int32_t  ReportEventW(void* h, uint16_t type, uint16_t cat, uint32_t id, void* sid, uint16_t nStr, uint32_t dSz, const wchar_t** strs, void* raw) noexcept;
__declspec(dllimport) int32_t  ReadEventLogW(void* h, uint32_t flags, uint32_t off, void* buf, uint32_t cap, uint32_t* read, uint32_t* need) noexcept;
__declspec(dllimport) int32_t  GetNumberOfEventLogRecords(void* h, uint32_t* num) noexcept;
__declspec(dllimport) int32_t  GetOldestEventLogRecord(void* h, uint32_t* oldest) noexcept;

// --- Dynamic Imports: rpcrt4.dll (25th Known DLL!) ---
__declspec(dllimport) int32_t  UuidCreate(micant::abi::MicaDdkGuid* u) noexcept;
__declspec(dllimport) int32_t  UuidCreateSequential(micant::abi::MicaDdkGuid* u) noexcept;
__declspec(dllimport) int32_t  UuidCreateNil(micant::abi::MicaDdkGuid* u) noexcept;
__declspec(dllimport) int32_t  UuidToStringW(const micant::abi::MicaDdkGuid* u, uint16_t** s) noexcept;
__declspec(dllimport) int32_t  UuidFromStringW(const uint16_t* s, micant::abi::MicaDdkGuid* u) noexcept;
__declspec(dllimport) int32_t  UuidToStringA(const micant::abi::MicaDdkGuid* u, uint8_t** s) noexcept;
__declspec(dllimport) int32_t  UuidFromStringA(const uint8_t* s, micant::abi::MicaDdkGuid* u) noexcept;
__declspec(dllimport) int32_t  UuidCompare(const micant::abi::MicaDdkGuid* a, const micant::abi::MicaDdkGuid* b, int32_t* st) noexcept;
__declspec(dllimport) int32_t  UuidEqual(const micant::abi::MicaDdkGuid* a, const micant::abi::MicaDdkGuid* b, int32_t* st) noexcept;
__declspec(dllimport) uint16_t UuidHash(const micant::abi::MicaDdkGuid* u, int32_t* st) noexcept;
__declspec(dllimport) int32_t  UuidIsNil(const micant::abi::MicaDdkGuid* u, int32_t* st) noexcept;
__declspec(dllimport) int32_t  RpcStringFreeW(uint16_t** s) noexcept;
__declspec(dllimport) int32_t  RpcStringFreeA(uint8_t** s) noexcept;
__declspec(dllimport) int32_t  RpcStringBindingComposeW(const uint16_t* o, const uint16_t* p, const uint16_t* n, const uint16_t* e, const uint16_t* opt, uint16_t** out) noexcept;
__declspec(dllimport) int32_t  RpcStringBindingParseW(const uint16_t* s, uint16_t** o, uint16_t** p, uint16_t** n, uint16_t** e, uint16_t** opt) noexcept;
__declspec(dllimport) int32_t  RpcBindingFromStringBindingW(const uint16_t* s, void** b) noexcept;
__declspec(dllimport) int32_t  RpcBindingToStringBindingW(void* b, uint16_t** s) noexcept;
__declspec(dllimport) int32_t  RpcBindingCopy(void* src, void** dst) noexcept;
__declspec(dllimport) int32_t  RpcBindingFree(void** b) noexcept;
__declspec(dllimport) int32_t  RpcServerUseProtseqEpW(const uint16_t* p, uint32_t maxCalls, const uint16_t* ep, void* sd) noexcept;
__declspec(dllimport) int32_t  RpcServerRegisterIf(void* ifSpec, micant::abi::MicaDdkGuid* mgr, void* epv) noexcept;
__declspec(dllimport) int32_t  RpcServerUnregisterIf(void* ifSpec, micant::abi::MicaDdkGuid* mgr, uint32_t wait) noexcept;
__declspec(dllimport) int32_t  RpcServerListen(uint32_t minTh, uint32_t maxCalls, uint32_t dontWait) noexcept;
__declspec(dllimport) int32_t  RpcMgmtIsServerListening(void* b) noexcept;
__declspec(dllimport) int32_t  RpcMgmtStopServerListening(void* b) noexcept;
__declspec(dllimport) int32_t  RpcMgmtWaitServerListen() noexcept;
__declspec(dllimport) int32_t  RpcCallEndpointMica(
    void* b, const micant::abi::MicaDdkGuid* ifUuid, uint32_t procNum,
    const uint8_t* inData, uint32_t inLen, uint8_t* outData, uint32_t* outLen,
    uint32_t* outSrvPid, uint32_t* outSrvCpu, uint32_t* outCliPid
) noexcept;

// --- Dynamic Imports: wevtapi.dll (26th Known DLL!) ---
__declspec(dllimport) void*    EvtOpenChannelEnum(void* sess, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  EvtNextChannelPath(void* hEnum, uint32_t sz, wchar_t* buf, uint32_t* used) noexcept;
__declspec(dllimport) void*    EvtOpenLog(void* sess, const wchar_t* path, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  EvtGetLogInfo(void* hLog, uint32_t propId, uint32_t sz, void* buf, uint32_t* used) noexcept;
__declspec(dllimport) void*    EvtQuery(void* sess, const wchar_t* path, const wchar_t* query, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  EvtNext(void* hQ, uint32_t sz, void** arr, uint32_t timeout, uint32_t flags, uint32_t* ret) noexcept;
__declspec(dllimport) int32_t  EvtRender(void* ctx, void* frag, uint32_t flags, uint32_t sz, void* buf, uint32_t* used, uint32_t* props) noexcept;
__declspec(dllimport) int32_t  EvtClose(void* obj) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

namespace {

static char   s_outBuf[512]{};
static size_t s_outLen = 0u;
static void AppCh(char c) noexcept { if (s_outLen + 1u < sizeof(s_outBuf)) s_outBuf[s_outLen++] = c; }
static void AppStr(const char* s) noexcept { while (*s) AppCh(*s++); }
static void Flush(void* hOut) noexcept {
    if (s_outLen > 0u) {
        uint32_t wr = 0u;
        WriteFile(hOut, s_outBuf, static_cast<uint32_t>(s_outLen), &wr, nullptr);
        s_outLen = 0u;
    }
}
static void AppDec(uint64_t v) noexcept {
    char tmp[24]{}; size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u) AppCh(tmp[--n]);
}
static void AppHex(uint64_t v, uint32_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (uint32_t i = 0u; i < digits; ++i) AppCh(kHex[(v >> ((digits - 1u - i) * 4u)) & 0xFu]);
}
static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == 0 && b[i] == 0;
}
static bool WContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == 0) return true;
    }
    return false;
}
static bool ContainsStr(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u; while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool m = true;
        for (size_t j = 0u; j < nLen; ++j) if (hay[i + j] != needle[j]) { m = false; break; }
        if (m) return true;
    }
    return false;
}

static constexpr micant::abi::MicaDdkGuid kM72RpcIfUuid = {
    0x72727272u, 0x1001u, 0x4720u, { 0x80u, 0x72u, 0x4Du, 0x49u, 0x43u, 0x41u, 0x4Eu, 0x54u }
};

static volatile uint32_t g_rpcSrvCalls = 0u;
static volatile uint32_t g_rpcLastChildPid = 0u;

// Authentic RPC Server Dispatch Handler executing on Physical AP Core!
static uint32_t M72RpcDispatch(
    uint32_t procNum,
    uint32_t clientPid,
    const uint8_t* inData,
    uint32_t inLen,
    uint8_t* outData,
    uint32_t* outLen
) noexcept {
    __atomic_add_fetch(&g_rpcSrvCalls, 1u, __ATOMIC_RELAXED);
    if (procNum == 1u && inLen >= 8u && *outLen >= 12u) {
        uint32_t a = 0u, b = 0u;
        memcpy(&a, inData, 4u);
        memcpy(&b, inData + 4u, 4u);
        uint32_t sum  = a + b;
        uint32_t prod = a * b;
        memcpy(outData, &sum, 4u);
        memcpy(outData + 4u, &prod, 4u);
        memcpy(outData + 8u, &clientPid, 4u);
        *outLen = 12u;
        return 0u;
    }
    if (procNum == 2u && inLen >= 4u && *outLen >= 8u) {
        uint32_t tag = 0u;
        memcpy(&tag, inData, 4u);
        __atomic_store_n(&g_rpcLastChildPid, clientPid, __ATOMIC_RELEASE);
        uint32_t replyTag = tag ^ 0x5A5A0072u;
        memcpy(outData, &replyTag, 4u);
        memcpy(outData + 4u, &clientPid, 4u);
        *outLen = 8u;
        return 0u;
    }
    *outLen = 0u;
    return 1745u; // RPC_S_PROCNUM_OUT_OF_RANGE
}

struct ApEvtWorkerCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
};

static uint32_t ApEvtWorkerProc(void* arg) noexcept {
    auto* c = static_cast<ApEvtWorkerCtx*>(arg);
    c->cpuId = GetCurrentProcessorNumber();
    void* hSrc = RegisterEventSourceW(nullptr, L"ApWorker72");
    if (hSrc) {
        const wchar_t* s[1] = { L"Reported from physical AP core!" };
        int32_t r = ReportEventW(hSrc, micant::abi::MICA_EVENTLOG_WARNING_TYPE, 7u, 7203u, nullptr, 1u, 0u, s, nullptr);
        DeregisterEventSource(hSrc);
        c->ok = (r != 0) ? 1u : 0u;
    }
    return 0u;
}

} // namespace

void mainCRTStartup() noexcept {
    const wchar_t* cmdW = GetCommandLineW();
    void* hOut = GetStdHandle(0xFFFFFFF5u);

    // Child mode 1: Cross-CR3 Local RPC client connecting to parent's AP-core ncalrpc server!
    if (WContains(cmdW, L"/rpc-client")) {
        void* hBind = nullptr;
        const auto* epStr = reinterpret_cast<const uint16_t*>(L"ncalrpc:[MicaRpc72Ep]");
        int32_t st1 = RpcBindingFromStringBindingW(epStr, &hBind);
        if (st1 != 0 || !hBind) ExitProcess(0xE1u);

        uint32_t reqVal = 0x12340000u;
        uint8_t outBuf[16]{};
        uint32_t outLen = sizeof(outBuf), srvPid = 0u, srvCpu = 0u, cliPidEcho = 0u;
        int32_t st2 = RpcCallEndpointMica(
            hBind, &kM72RpcIfUuid, 2u,
            reinterpret_cast<const uint8_t*>(&reqVal), sizeof(reqVal),
            outBuf, &outLen, &srvPid, &srvCpu, &cliPidEcho
        );
        RpcBindingFree(&hBind);

        uint32_t replyTag = 0u, echoedPid = 0u;
        if (outLen >= 8u) {
            memcpy(&replyTag, outBuf, 4u);
            memcpy(&echoedPid, outBuf + 4u, 4u);
        }
        uint32_t myPid = GetCurrentProcessId();
        bool ok = (st2 == 0 && outLen == 8u &&
                   replyTag == (reqVal ^ 0x5A5A0072u) &&
                   cliPidEcho == myPid && echoedPid == myPid &&
                   srvPid != myPid && srvCpu != 0u);
        ExitProcess(ok ? 0x7Au : 0xE2u);
    }

    // Child mode 2: Intentionally leak 2 Ring-0 EventLog handles to prove zero-leak auto-reclaim!
    if (WContains(cmdW, L"/evt-leak")) {
        void* h1 = OpenEventLogW(nullptr, L"Application");
        void* h2 = RegisterEventSourceW(nullptr, L"LeakProbe72");
        ExitProcess((h1 != nullptr && h2 != nullptr) ? 0x7Bu : 0xE3u);
    }

    uint32_t pass = 0u;
    constexpr uint32_t total = 8u;

    AppStr("=== [MILESTONE 72] RPCRT4 ALPC LOCAL RPC, EVENTLOG, WEVTAPI & 208-WDK SUITE ===\r\n");
    Flush(hOut);

    // ------------------------------------------------------------------------
    // TEST 1: Sovereign rpcrt4.dll UUID & String Binding Engine (25th Known DLL)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaDdkGuid u1{}, u2{}, uSeq{}, uNil{}, uW{}, uA{};
        int32_t st1 = UuidCreate(&u1);
        int32_t st2 = UuidCreate(&u2);
        int32_t st3 = UuidCreateSequential(&uSeq);
        int32_t st4 = UuidCreateNil(&uNil);

        uint16_t* wStr = nullptr;
        uint8_t*  aStr = nullptr;
        int32_t stTw = UuidToStringW(&u1, &wStr);
        int32_t stFw = (stTw == 0 && wStr) ? UuidFromStringW(wStr, &uW) : -1;
        int32_t stTa = UuidToStringA(&u2, &aStr);
        int32_t stFa = (stTa == 0 && aStr) ? UuidFromStringA(aStr, &uA) : -1;
        if (wStr) RpcStringFreeW(&wStr);
        if (aStr) RpcStringFreeA(&aStr);

        int32_t eqSt = 0, cmpSt = 0, nilSt = 0, hSt = 0;
        uint32_t v4Ver = (u1.data3 >> 12) & 0xFu;
        uint32_t v4Var = (u1.data4[0] >> 6) & 0x3u;
        bool uuidOk = (st1 == 0 && st2 == 0 && st3 == 0 && st4 == 0 &&
                       v4Ver == 4u && v4Var == 2u &&
                       stTw == 0 && stFw == 0 && stTa == 0 && stFa == 0 &&
                       UuidEqual(&u1, &uW, &eqSt) == 1 && UuidEqual(&u2, &uA, &eqSt) == 1 &&
                       UuidEqual(&u1, &u2, &eqSt) == 0 && UuidCompare(&u1, &uW, &cmpSt) == 0 &&
                       UuidIsNil(&uNil, &nilSt) == 1 && UuidIsNil(&u1, &nilSt) == 0 &&
                       UuidHash(&u1, &hSt) == UuidHash(&uW, &hSt));

        uint16_t* sb = nullptr;
        uint16_t* pProt = nullptr;
        uint16_t* pEp = nullptr;
        uint16_t* sbBack = nullptr;
        void* hBind = nullptr;
        void* hCopy = nullptr;
        const auto* kProt = reinterpret_cast<const uint16_t*>(L"ncalrpc");
        const auto* kEp   = reinterpret_cast<const uint16_t*>(L"MicaRpc72Bind");
        int32_t b1 = RpcStringBindingComposeW(nullptr, kProt, nullptr, kEp, nullptr, &sb);
        int32_t b2 = (b1 == 0 && sb) ? RpcStringBindingParseW(sb, nullptr, &pProt, nullptr, &pEp, nullptr) : -1;
        int32_t b3 = (b1 == 0 && sb) ? RpcBindingFromStringBindingW(sb, &hBind) : -1;
        int32_t b4 = (b3 == 0 && hBind) ? RpcBindingCopy(hBind, &hCopy) : -1;
        int32_t b5 = (b4 == 0 && hCopy) ? RpcBindingToStringBindingW(hCopy, &sbBack) : -1;
        bool bindOk = (b1 == 0 && b2 == 0 && b3 == 0 && b4 == 0 && b5 == 0 &&
                       pProt && WStrEq(reinterpret_cast<const wchar_t*>(pProt), L"ncalrpc") &&
                       pEp   && WStrEq(reinterpret_cast<const wchar_t*>(pEp), L"MicaRpc72Bind") &&
                       sbBack && WStrEq(reinterpret_cast<const wchar_t*>(sbBack), L"ncalrpc:[MicaRpc72Bind]"));
        if (hCopy) RpcBindingFree(&hCopy);
        if (hBind) RpcBindingFree(&hBind);
        if (sb) RpcStringFreeW(&sb);
        if (pProt) RpcStringFreeW(&pProt);
        if (pEp) RpcStringFreeW(&pEp);
        if (sbBack) RpcStringFreeW(&sbBack);

        bool ok = uuidOk && bindOk;
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign rpcrt4.dll UUID & Binding (v4="); AppDec(v4Ver);
        AppStr(" var="); AppDec(v4Var);
        AppStr(" uuid="); AppDec(uuidOk ? 1u : 0u);
        AppStr(" bind="); AppDec(bindOk ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 2: Authentic Local RPC (ncalrpc over Kernel ALPC — AP Server + Cross-CR3 Child!)
    // ------------------------------------------------------------------------
    {
        RpcServerInterfaceSpec ifSpec{};
        ifSpec.length        = sizeof(ifSpec);
        ifSpec.interfaceUuid = kM72RpcIfUuid;
        ifSpec.majorVer      = 1u;
        ifSpec.minorVer      = 0u;
        ifSpec.dispatchFn    = &M72RpcDispatch;

        const auto* kProt = reinterpret_cast<const uint16_t*>(L"ncalrpc");
        const auto* kEp   = reinterpret_cast<const uint16_t*>(L"MicaRpc72Ep");
        int32_t s1 = RpcServerUseProtseqEpW(kProt, 20u, kEp, nullptr);
        int32_t s2 = RpcServerRegisterIf(&ifSpec, nullptr, nullptr);
        int32_t s3 = RpcServerListen(1u, 20u, 1u /*DontWait*/);
        bool listening = (s1 == 0 && s2 == 0 && s3 == 0 && RpcMgmtIsServerListening(nullptr) == 0);

        // Give AP server thread a brief spin to come online
        Sleep(10u);

        // 2a. In-process BSP Client -> AP-Core RPC Server call over Kernel ALPC!
        bool localCallOk = false;
        uint32_t apCpu = 0u, myPid = GetCurrentProcessId();
        if (listening) {
            void* hBind = nullptr;
            const auto* bindStr = reinterpret_cast<const uint16_t*>(L"ncalrpc:[MicaRpc72Ep]");
            if (RpcBindingFromStringBindingW(bindStr, &hBind) == 0 && hBind) {
                uint32_t inVals[2] = { 17u, 25u };
                uint8_t outBuf[16]{};
                uint32_t outLen = sizeof(outBuf), srvPid = 0u, cliEcho = 0u;
                int32_t cst = RpcCallEndpointMica(
                    hBind, &kM72RpcIfUuid, 1u,
                    reinterpret_cast<const uint8_t*>(inVals), sizeof(inVals),
                    outBuf, &outLen, &srvPid, &apCpu, &cliEcho
                );
                RpcBindingFree(&hBind);
                uint32_t sum = 0u, prod = 0u, dispPid = 0u;
                if (outLen >= 12u) {
                    memcpy(&sum, outBuf, 4u);
                    memcpy(&prod, outBuf + 4u, 4u);
                    memcpy(&dispPid, outBuf + 8u, 4u);
                }
                localCallOk = (cst == 0 && outLen == 12u && sum == 42u && prod == 425u &&
                               srvPid == myPid && cliEcho == myPid && dispPid == myPid && apCpu != 0u);
            }
        }

        // 2b. Cross-CR3 Child Process Client -> Parent AP-Core RPC Server over Kernel ALPC!
        bool childCallOk = false;
        uint32_t childExit = 0u, childPid = 0u;
        if (listening) {
            StartupInfoW si{}; si.cb = sizeof(si);
            ProcessInfo pi{};
            wchar_t cmd[] = L"C:\\Windows\\System32\\win32_rpc_evt72_test.exe /rpc-client";
            if (CreateProcessW(L"C:\\Windows\\System32\\win32_rpc_evt72_test.exe", cmd,
                               nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
                childPid = pi.dwProcessId;
                WaitForSingleObject(pi.hProcess, 10000u);
                GetExitCodeProcess(pi.hProcess, &childExit);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                childCallOk = (childExit == 0x7Au && __atomic_load_n(&g_rpcLastChildPid, __ATOMIC_ACQUIRE) == childPid);
            }
        }

        int32_t stopSt = RpcMgmtStopServerListening(nullptr);
        int32_t waitSt = RpcMgmtWaitServerListen();
        int32_t unregSt = RpcServerUnregisterIf(&ifSpec, nullptr, 1u);
        bool cleanStop = (stopSt == 0 && waitSt == 0 && unregSt == 0 && RpcMgmtIsServerListening(nullptr) != 0);

        bool ok = listening && localCallOk && childCallOk && cleanStop;
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: ALPC Local RPC ncalrpc (apCPU="); AppDec(apCpu);
        AppStr(" local="); AppDec(localCallOk ? 1u : 0u);
        AppStr(" crossCR3="); AppDec(childCallOk ? 1u : 0u);
        AppStr(" childPid="); AppDec(childPid);
        AppStr(" calls="); AppDec(__atomic_load_n(&g_rpcSrvCalls, __ATOMIC_ACQUIRE));
        AppStr(" stop="); AppDec(cleanStop ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 3: Authentic Ring-0 Classic Event Log (advapi32.dll Binary EVENTLOGRECORD)
    // ------------------------------------------------------------------------
    {
        void* hSrc = RegisterEventSourceW(nullptr, L"MicaEvt72Test");
        const wchar_t* s1[1] = { L"M72 info event payload" };
        const wchar_t* s2[1] = { L"M72 warning event payload" };
        uint32_t rawMagic = 0xCAFE7201u;
        bool r1 = (hSrc != nullptr &&
                   ReportEventW(hSrc, micant::abi::MICA_EVENTLOG_INFORMATION_TYPE, 1u, 7201u, nullptr, 1u, sizeof(rawMagic), s1, &rawMagic) != 0 &&
                   ReportEventW(hSrc, micant::abi::MICA_EVENTLOG_WARNING_TYPE, 2u, 7202u, nullptr, 1u, 0u, s2, nullptr) != 0 &&
                   DeregisterEventSource(hSrc) != 0);

        void* hLog = OpenEventLogW(nullptr, L"Application");
        uint32_t totalRecs = 0u, oldestRec = 0u;
        bool metaOk = (hLog != nullptr && GetNumberOfEventLogRecords(hLog, &totalRecs) != 0 &&
                       GetOldestEventLogRecord(hLog, &oldestRec) != 0 && totalRecs >= 3u && oldestRec == 1u);

        // Probe ERROR_INSUFFICIENT_BUFFER (122) then read exact backward record without losing it!
        uint8_t tiny[16]{};
        uint32_t bRead = 0u, bNeed = 0u;
        bool probe122 = (hLog != nullptr &&
                         ReadEventLogW(hLog, micant::abi::MICA_EVENTLOG_SEQUENTIAL_READ | micant::abi::MICA_EVENTLOG_BACKWARDS_READ,
                                       0u, tiny, sizeof(tiny), &bRead, &bNeed) == 0 &&
                         GetLastError() == 122u && bNeed >= 56u);

        uint8_t buf[2048]{};
        bool readOk = (hLog != nullptr &&
                       ReadEventLogW(hLog, micant::abi::MICA_EVENTLOG_SEQUENTIAL_READ | micant::abi::MICA_EVENTLOG_BACKWARDS_READ,
                                     0u, buf, sizeof(buf), &bRead, &bNeed) != 0 &&
                       bRead >= sizeof(Win32EventLogRec) * 2u);
        bool recValid = false;
        if (readOk) {
            const auto* rec0 = reinterpret_cast<const Win32EventLogRec*>(buf);
            const auto* rec1 = (rec0->Length < bRead)
                ? reinterpret_cast<const Win32EventLogRec*>(buf + rec0->Length) : nullptr;
            uint32_t foot0 = *reinterpret_cast<const uint32_t*>(buf + rec0->Length - 4u);
            uint32_t readRaw = 0u;
            if (rec1 && rec1->DataLength == sizeof(rawMagic)) {
                memcpy(&readRaw, reinterpret_cast<const uint8_t*>(rec1) + rec1->DataOffset, sizeof(rawMagic));
            }
            recValid = (rec0->Reserved == micant::abi::MICA_EVENTLOG_RECORD_MAGIC &&
                        foot0 == rec0->Length && rec0->EventID == 7202u &&
                        rec1 != nullptr && rec1->Reserved == micant::abi::MICA_EVENTLOG_RECORD_MAGIC &&
                        rec1->EventID == 7201u && readRaw == rawMagic);
        }
        if (hLog) CloseEventLog(hLog);

        bool ok = r1 && metaOk && probe122 && readOk && recValid;
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Ring-0 Classic Event Log (recs="); AppDec(totalRecs);
        AppStr(" probe122="); AppDec(probe122 ? 1u : 0u);
        AppStr(" bytes="); AppDec(bRead);
        AppStr(" valid="); AppDec(recValid ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 4: Sovereign wevtapi.dll Modern XML Eventing (26th Known DLL)
    // ------------------------------------------------------------------------
    {
        void* hEnum = EvtOpenChannelEnum(nullptr, 0u);
        uint32_t chCount = 0u;
        bool sawSys = false, sawApp = false;
        if (hEnum) {
            wchar_t chBuf[64]{};
            uint32_t used = 0u;
            while (EvtNextChannelPath(hEnum, 64u, chBuf, &used) != 0) {
                ++chCount;
                if (WStrEq(chBuf, L"System")) sawSys = true;
                if (WStrEq(chBuf, L"Application")) sawApp = true;
            }
            EvtClose(hEnum);
        }

        void* hLog = EvtOpenLog(nullptr, L"Application", 1u);
        uint64_t infoCount = 0ULL;
        if (hLog) {
            Win64EvtVariant v{};
            uint32_t used = 0u;
            if (EvtGetLogInfo(hLog, 5u /*EvtLogNumberOfLogRecords*/, sizeof(v), &v, &used) != 0 && v.type == 10u) {
                infoCount = v.uint64Val;
            }
            EvtClose(hLog);
        }

        void* hQ = EvtQuery(nullptr, L"Application", L"*[System[(EventID=7201)]]", 0x201u);
        bool xmlProbe = false, xmlOk = false;
        if (hQ) {
            void* evs[4]{};
            uint32_t ret = 0u;
            if (EvtNext(hQ, 4u, evs, 1000u, 0u, &ret) != 0 && ret == 1u) {
                uint32_t used = 0u, props = 0u;
                wchar_t smallXml[4]{};
                xmlProbe = (EvtRender(nullptr, evs[0], 1u, sizeof(smallXml), smallXml, &used, &props) == 0 &&
                            GetLastError() == 122u && used > 64u);
                wchar_t xml[512]{};
                if (EvtRender(nullptr, evs[0], 1u, sizeof(xml), xml, &used, &props) != 0) {
                    xmlOk = WContains(xml, L"<EventID>7201</EventID>") &&
                            WContains(xml, L"MicaEvt72Test") &&
                            WContains(xml, L"M72 info event payload");
                }
                EvtClose(evs[0]);
            }
            EvtClose(hQ);
        }

        bool ok = (chCount == 4u && sawSys && sawApp && infoCount >= 3ULL && xmlProbe && xmlOk);
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign wevtapi.dll XML (ch="); AppDec(chCount);
        AppStr(" recs="); AppDec(infoCount);
        AppStr(" probe122="); AppDec(xmlProbe ? 1u : 0u);
        AppStr(" xml="); AppDec(xmlOk ? 1u : 0u);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 5: Multi-Core AP EventLog Concurrency & Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        ApEvtWorkerCtx ctx{};
        uint32_t tid = 0u;
        void* hTh = CreateThread(nullptr, 0u, &ApEvtWorkerProc, &ctx, 0u, &tid);
        if (hTh) { WaitForSingleObject(hTh, 5000u); CloseHandle(hTh); }

        micant::abi::MicaRpcEvt72Telemetry tBefore{}, tAfter{};
        QueryRpcEvt72TelemetryMica(&tBefore);

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        uint32_t leakExit = 0u;
        wchar_t cmd[] = L"C:\\Windows\\System32\\win32_rpc_evt72_test.exe /evt-leak";
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_rpc_evt72_test.exe", cmd,
                           nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 5000u);
            GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        QueryRpcEvt72TelemetryMica(&tAfter);
        uint32_t reclaimedDelta = (tAfter.evtHandlesAutoReclaimed >= tBefore.evtHandlesAutoReclaimed)
            ? (tAfter.evtHandlesAutoReclaimed - tBefore.evtHandlesAutoReclaimed) : 0u;

        bool ok = (ctx.ok == 1u && ctx.cpuId != 0u && leakExit == 0x7Bu &&
                   reclaimedDelta >= 2u && tAfter.evtHandlesActive == 0u);
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: AP-Core EventLog & Auto-Reclaim (AP="); AppDec(ctx.cpuId);
        AppStr(" apOk="); AppDec(ctx.ok);
        AppStr(" reclaimed="); AppDec(reclaimedDelta);
        AppStr(" active="); AppDec(tAfter.evtHandlesActive);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 6: Unmodified Retail C++23 RPC & EventLog App (unmod_rpc_evt_cxx23.exe)
    // ------------------------------------------------------------------------
    {
        void *hRd = nullptr, *hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        bool pipeOk = (CreatePipe(&hRd, &hWr, &sa, 4096u) != 0);
        StartupInfoW si{}; si.cb = sizeof(si); si.dwFlags = 0x00000100u; si.hStdOutput = hWr; si.hStdError = hWr;
        ProcessInfo pi{};
        wchar_t cmd[] = L"C:\\Windows\\System32\\unmod_rpc_evt_cxx23.exe";
        uint32_t exitCode = 0u, totalOut = 0u;
        char capBuf[512]{};
        bool spawned = pipeOk && (CreateProcessW(L"C:\\Windows\\System32\\unmod_rpc_evt_cxx23.exe", cmd,
                                                 nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi) != 0);
        if (hWr) CloseHandle(hWr);
        if (spawned) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &exitCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            for (uint32_t i = 0u; i < 8u && totalOut + 1u < sizeof(capBuf); ++i) {
                uint32_t got = 0u;
                if (ReadFile(hRd, capBuf + totalOut, static_cast<uint32_t>(sizeof(capBuf) - 1u - totalOut), &got, nullptr) == 0 || got == 0u) break;
                totalOut += got;
            }
        }
        if (hRd) CloseHandle(hRd);

        bool ok = spawned && (exitCode == 0x72u) &&
                  ContainsStr(capBuf, totalOut, "[UNMOD_RPC_EVT_CXX23] PASS") &&
                  ContainsStr(capBuf, totalOut, "wevt=OK");
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 RPC/EventLog App (exit="); AppHex(exitCode, 2u);
        AppStr(" outBytes="); AppDec(totalOut);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 7: Landmark 208-Export WDK Audit (micadiag.sys 204 IAT) + Ring-3 Readback of Kernel Error Log!
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaRpcEvt72WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) io.deviceName[i] = kDev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_RPCEVT72_WDK_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        bool ioOk = (DeviceIoControlMica(&io) != 0 &&
                     rep.magic == micant::abi::MICA_RPC_EVT72_MAGIC &&
                     rep.exportsTested == 8u &&
                     rep.errLogWrittenOk == 1u &&
                     rep.errLogFreedOk == 1u &&
                     rep.exUuidOk == 1u &&
                     rep.uuidVersion == 4u &&
                     rep.guidRoundTripOk == 1u &&
                     rep.rtlCmpMemPartial == 5u &&
                     rep.rtlCmpMemFull == 16u &&
                     rep.wdkTotalExports >= 208u);

        // Immediately verify Ring-0 driver IoWriteErrorLogEntry (0xC0040072 = 3221487730) via wevtapi.dll in Ring-3!
        bool r3ReadKernelErrOk = false;
        void* hQ = EvtQuery(nullptr, L"System", L"*[System[(EventID=3221487730)]]", 0x201u);
        if (hQ) {
            void* evs[4]{};
            uint32_t ret = 0u;
            if (EvtNext(hQ, 4u, evs, 1000u, 0u, &ret) != 0 && ret >= 1u) {
                wchar_t xml[512]{};
                uint32_t used = 0u, props = 0u;
                if (EvtRender(nullptr, evs[0], 1u, sizeof(xml), xml, &used, &props) != 0) {
                    r3ReadKernelErrOk = WContains(xml, L"<EventID>3221487730</EventID>") &&
                                        WContains(xml, L"MicaDiag") &&
                                        WContains(xml, L"<Level>2</Level>");
                }
                for (uint32_t i = 0u; i < ret; ++i) EvtClose(evs[i]);
            }
            EvtClose(hQ);
        }

        bool ok = ioOk && r3ReadKernelErrOk;
        if (ok) ++pass;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 208-Export WDK Audit (errLog="); AppDec(rep.errLogWrittenOk);
        AppStr("/"); AppDec(rep.errLogFreedOk);
        AppStr(" r3Read="); AppDec(r3ReadKernelErrOk ? 1u : 0u);
        AppStr(" uuidV="); AppDec(rep.uuidVersion);
        AppStr(" guidRT="); AppDec(rep.guidRoundTripOk);
        AppStr(" cmp="); AppDec(rep.rtlCmpMemPartial);
        AppStr("/"); AppDec(rep.rtlCmpMemFull);
        AppStr(" total="); AppDec(rep.wdkTotalExports);
        AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // TEST 8: Zero-Leak M72 Telemetry (SSN 0x102)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaRpcEvt72Telemetry tel{};
        bool qOk = (QueryRpcEvt72TelemetryMica(&tel) != 0 &&
                    tel.magic == micant::abi::MICA_RPC_EVT72_MAGIC &&
                    tel.evtHandlesOpened >= 8u &&
                    tel.evtHandlesActive == 0u &&
                    tel.evtRecordsWritten >= 9u &&
                    tel.evtRecordsRead >= 5u &&
                    tel.evtHandlesAutoReclaimed >= 2u &&
                    tel.kernelErrorLogEntries >= 1u &&
                    tel.exUuidCreated >= 6u &&
                    tel.alpcRpcApCalls >= 2u &&
                    tel.wdkRpcEvtCalls >= 8u &&
                    tel.wdkExportCount >= 208u);
        if (qOk) ++pass;
        AppStr(qOk ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M72 Telemetry (evtH="); AppDec(tel.evtHandlesOpened);
        AppStr("/"); AppDec(tel.evtHandlesActive);
        AppStr(" wr="); AppDec(tel.evtRecordsWritten);
        AppStr(" recl="); AppDec(tel.evtHandlesAutoReclaimed);
        AppStr(" kErr="); AppDec(tel.kernelErrorLogEntries);
        AppStr(" uuid="); AppDec(tel.exUuidCreated);
        AppStr(" apAlpc="); AppDec(tel.alpcRpcApCalls);
        AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 72] RESULT: "); AppDec(pass); AppStr("/"); AppDec(total); AppStr(" PASSED ===\r\n");
    Flush(hOut);
    ExitProcess((pass == total) ? 0u : 1u);
}

} // extern "C"
