/**
 * @file win32_net_wts75_test.cpp
 * @brief Milestone 75 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign netapi32.dll (29th Known DLL: LAN Manager Users/Groups/Shares/Server/Wksta),
 *        Sovereign wtsapi32.dll (30th Known DLL: Terminal Sessions/Processes/QuerySessionInfo),
 *        AP-Core Concurrency & WTS Handle Auto-Reclaim, Unmodified Retail C++23 Admin Binary,
 *        & Landmark 232-Export WDK Rundown Protection / Unicode Audit!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/net_wts.hpp"

extern "C" {

struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };

struct Win64UserInfo1 {
    wchar_t* usri1_name; wchar_t* usri1_password;
    uint32_t usri1_password_age, usri1_priv;
    wchar_t* usri1_home_dir; wchar_t* usri1_comment;
    uint32_t usri1_flags, pad0; wchar_t* usri1_script_path;
};
struct Win64UserInfo10 {
    wchar_t *usri10_name, *usri10_comment, *usri10_usr_comment, *usri10_full_name;
};
struct Win64LocalGroupInfo1 { wchar_t *lgrpi1_name, *lgrpi1_comment; };
struct Win64LocalGroupUsersInfo0 { wchar_t* lgrui0_name; };
struct Win64ServerInfo101 {
    uint32_t sv101_platform_id, pad0; wchar_t* sv101_name;
    uint32_t sv101_version_major, sv101_version_minor, sv101_type, pad1;
    wchar_t* sv101_comment;
};
struct Win64WkstaInfo102 {
    uint32_t wki102_platform_id, pad0; wchar_t *wki102_computername, *wki102_langroup;
    uint32_t wki102_ver_major, wki102_ver_minor; wchar_t* wki102_lanroot;
    uint32_t wki102_logged_on_users, pad1;
};
struct Win64ShareInfo2 {
    wchar_t* shi2_netname; uint32_t shi2_type, pad0; wchar_t* shi2_remark;
    uint32_t shi2_permissions, shi2_max_uses, shi2_current_uses, pad1;
    wchar_t *shi2_path, *shi2_passwd;
};
struct Win64WtsSessionInfoW { uint32_t SessionId, pad0; wchar_t* pWinStationName; uint32_t State, pad1; };
struct Win64WtsSessionInfoA { uint32_t SessionId, pad0; char* pWinStationName; uint32_t State, pad1; };
struct Win64WtsProcessInfoW { uint32_t SessionId, ProcessId; wchar_t* pProcessName; void* pUserSid; };
struct Win64WtsProcessInfoA { uint32_t SessionId, ProcessId; char* pProcessName; void* pUserSid; };

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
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
__declspec(dllimport) uint32_t WTSGetActiveConsoleSessionId() noexcept;
__declspec(dllimport) int32_t  ProcessIdToSessionId(uint32_t dwProcessId, uint32_t* pSessionId) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryNetWts75TelemetryMica(micant::abi::MicaNetWts75Telemetry* outTel) noexcept;

// --- Dynamic Imports: netapi32.dll (29th Known DLL!) ---
__declspec(dllimport) uint32_t NetApiBufferAllocate(uint32_t byteCount, void** buffer) noexcept;
__declspec(dllimport) uint32_t NetApiBufferReallocate(void* oldBuffer, uint32_t newByteCount, void** newBuffer) noexcept;
__declspec(dllimport) uint32_t NetApiBufferSize(void* buffer, uint32_t* byteCount) noexcept;
__declspec(dllimport) uint32_t NetApiBufferFree(void* buffer) noexcept;
__declspec(dllimport) uint32_t NetUserEnum(const wchar_t* srv, uint32_t lvl, uint32_t flt, uint8_t** buf, uint32_t max, uint32_t* rd, uint32_t* tot, uint32_t* res) noexcept;
__declspec(dllimport) uint32_t NetUserGetInfo(const wchar_t* srv, const wchar_t* user, uint32_t lvl, uint8_t** buf) noexcept;
__declspec(dllimport) uint32_t NetUserAdd(const wchar_t* srv, uint32_t lvl, uint8_t* buf, uint32_t* parmErr) noexcept;
__declspec(dllimport) uint32_t NetUserDel(const wchar_t* srv, const wchar_t* user) noexcept;
__declspec(dllimport) uint32_t NetUserGetLocalGroups(const wchar_t* srv, const wchar_t* user, uint32_t lvl, uint32_t flg, uint8_t** buf, uint32_t max, uint32_t* rd, uint32_t* tot) noexcept;
__declspec(dllimport) uint32_t NetLocalGroupEnum(const wchar_t* srv, uint32_t lvl, uint8_t** buf, uint32_t max, uint32_t* rd, uint32_t* tot, uintptr_t* res) noexcept;
__declspec(dllimport) uint32_t NetLocalGroupAdd(const wchar_t* srv, uint32_t lvl, uint8_t* buf, uint32_t* parmErr) noexcept;
__declspec(dllimport) uint32_t NetLocalGroupDel(const wchar_t* srv, const wchar_t* grp) noexcept;
__declspec(dllimport) uint32_t NetServerGetInfo(const wchar_t* srv, uint32_t lvl, uint8_t** buf) noexcept;
__declspec(dllimport) uint32_t NetWkstaGetInfo(const wchar_t* srv, uint32_t lvl, uint8_t** buf) noexcept;
__declspec(dllimport) uint32_t NetShareEnum(const wchar_t* srv, uint32_t lvl, uint8_t** buf, uint32_t max, uint32_t* rd, uint32_t* tot, uint32_t* res) noexcept;
__declspec(dllimport) uint32_t NetShareGetInfo(const wchar_t* srv, const wchar_t* name, uint32_t lvl, uint8_t** buf) noexcept;
__declspec(dllimport) uint32_t NetShareAdd(const wchar_t* srv, uint32_t lvl, uint8_t* buf, uint32_t* parmErr) noexcept;
__declspec(dllimport) uint32_t NetShareDel(const wchar_t* srv, const wchar_t* name, uint32_t res) noexcept;
__declspec(dllimport) uint32_t NetGetJoinInformation(const wchar_t* srv, wchar_t** nameBuf, uint32_t* type) noexcept;

// --- Dynamic Imports: wtsapi32.dll (30th Known DLL!) ---
__declspec(dllimport) void*    WTSOpenServerW(const wchar_t* name) noexcept;
__declspec(dllimport) void     WTSCloseServer(void* hServer) noexcept;
__declspec(dllimport) void     WTSFreeMemory(void* pMem) noexcept;
__declspec(dllimport) int32_t  WTSEnumerateSessionsW(void* hSrv, uint32_t rsv, uint32_t ver, Win64WtsSessionInfoW** pp, uint32_t* cnt) noexcept;
__declspec(dllimport) int32_t  WTSEnumerateSessionsA(void* hSrv, uint32_t rsv, uint32_t ver, Win64WtsSessionInfoA** pp, uint32_t* cnt) noexcept;
__declspec(dllimport) int32_t  WTSEnumerateProcessesW(void* hSrv, uint32_t rsv, uint32_t ver, Win64WtsProcessInfoW** pp, uint32_t* cnt) noexcept;
__declspec(dllimport) int32_t  WTSEnumerateProcessesA(void* hSrv, uint32_t rsv, uint32_t ver, Win64WtsProcessInfoA** pp, uint32_t* cnt) noexcept;
__declspec(dllimport) int32_t  WTSQuerySessionInformationW(void* hSrv, uint32_t sid, uint32_t cls, wchar_t** ppBuf, uint32_t* pBytes) noexcept;
__declspec(dllimport) int32_t  WTSQuerySessionInformationA(void* hSrv, uint32_t sid, uint32_t cls, char** ppBuf, uint32_t* pBytes) noexcept;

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
    if (!a || !b) return false;
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == 0 && b[i] == 0;
}
static bool StrEqA(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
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

struct ApNetWtsCtx {
    volatile uint32_t cpuId;
    volatile uint32_t ok;
};

static uint32_t ApNetWtsWorker(void* param) noexcept {
    auto* ctx = static_cast<ApNetWtsCtx*>(param);
    if (!ctx) return 1u;
    ctx->cpuId = GetCurrentProcessorNumber();

    void* hSrv = WTSOpenServerW(L"MICANT-WORKSTAT");
    Win64WtsSessionInfoW* pSess = nullptr;
    uint32_t cnt = 0u;
    bool sessOk = (hSrv != nullptr && WTSEnumerateSessionsW(hSrv, 0u, 1u, &pSess, &cnt) != 0 && pSess && cnt >= 3u);
    if (pSess) WTSFreeMemory(pSess);
    if (hSrv) WTSCloseServer(hSrv);

    uint8_t* uBuf = nullptr;
    uint32_t uRead = 0u, uTot = 0u;
    bool usrOk = (NetUserEnum(nullptr, 1u, 0u, &uBuf, 0xFFFFFFFFu, &uRead, &uTot, nullptr) == 0u && uBuf && uRead >= 3u);
    if (uBuf) NetApiBufferFree(uBuf);

    ctx->ok = (sessOk && usrOk) ? 1u : 0u;
    return ctx->ok ? 0u : 2u;
}

static void RunWtsLeakChild() noexcept {
    // Open 2 Ring-0 WTS server handles and intentionally exit WITHOUT closing -> Ring-0 auto-reclaim!
    void* h1 = WTSOpenServerW(L"MICANT-WORKSTAT");
    void* h2 = WTSOpenServerW(L"LOCALHOST");
    ExitProcess((h1 != nullptr && h2 != nullptr) ? 0x7Bu : 0xEEu);
}

} // namespace

void mainCRTStartup() noexcept {
    if (WContains(GetCommandLineW(), L"/wts-leak")) {
        RunWtsLeakChild();
        return;
    }

    void* hOut = GetStdHandle(0xFFFFFFF5u);
    AppStr("=== [MILESTONE 75] Sovereign netapi32.dll (29) + wtsapi32.dll (30) + Retail C++23 + 232-WDK ===\r\n");
    Flush(hOut);

    uint32_t passed = 0u;

    // ------------------------------------------------------------------------
    // Test 1: Sovereign wtsapi32.dll Sessions & QuerySessionInformationW/A
    // ------------------------------------------------------------------------
    {
        uint32_t activeSess = WTSGetActiveConsoleSessionId();
        uint32_t mySid = 99u, sysSid = 99u;
        bool pidOk = (ProcessIdToSessionId(GetCurrentProcessId(), &mySid) != 0 && mySid <= 1u &&
                      ProcessIdToSessionId(4u, &sysSid) != 0 && sysSid == 0u);

        void* hSrv = WTSOpenServerW(L"MICANT-WORKSTAT");
        Win64WtsSessionInfoW* pSW = nullptr;
        uint32_t cntW = 0u;
        bool sawS0 = false, sawS1 = false, sawRdp = false;
        if (hSrv && WTSEnumerateSessionsW(hSrv, 0u, 1u, &pSW, &cntW) != 0 && pSW) {
            for (uint32_t i = 0u; i < cntW; ++i) {
                if (pSW[i].SessionId == 0u && WStrEq(pSW[i].pWinStationName, L"Services")) sawS0 = true;
                if (pSW[i].SessionId == 1u && pSW[i].State == 0u && WStrEq(pSW[i].pWinStationName, L"Console")) sawS1 = true;
                if (pSW[i].SessionId == 65536u && pSW[i].State == 6u && WStrEq(pSW[i].pWinStationName, L"RDP-Tcp")) sawRdp = true;
            }
            WTSFreeMemory(pSW);
        }

        Win64WtsSessionInfoA* pSA = nullptr;
        uint32_t cntA = 0u;
        bool ansiSessOk = false;
        if (hSrv && WTSEnumerateSessionsA(hSrv, 0u, 1u, &pSA, &cntA) != 0 && pSA) {
            for (uint32_t i = 0u; i < cntA; ++i) {
                if (pSA[i].SessionId == 1u && StrEqA(pSA[i].pWinStationName, "Console")) ansiSessOk = true;
            }
            WTSFreeMemory(pSA);
        }

        wchar_t* uW = nullptr; char* dA = nullptr; wchar_t* stBuf = nullptr; wchar_t* prBuf = nullptr;
        uint32_t b1 = 0u, b2 = 0u, b3 = 0u, b4 = 0u;
        bool qOk = (WTSQuerySessionInformationW(hSrv, 0xFFFFFFFFu, 5u /*WTSUserName*/, &uW, &b1) != 0 && WStrEq(uW, L"Daniel")) &&
                   (WTSQuerySessionInformationA(hSrv, 0xFFFFFFFFu, 7u /*WTSDomainName*/, &dA, &b2) != 0 && StrEqA(dA, "MICANT")) &&
                   (WTSQuerySessionInformationW(hSrv, 1u, 8u /*WTSConnectState*/, &stBuf, &b3) != 0 && b3 == 4u && *reinterpret_cast<uint32_t*>(stBuf) == 0u) &&
                   (WTSQuerySessionInformationW(hSrv, 65536u, 16u /*WTSClientProtocolType*/, &prBuf, &b4) != 0 && b4 == 2u && *reinterpret_cast<uint16_t*>(prBuf) == 2u);
        if (uW) WTSFreeMemory(uW);
        if (dA) WTSFreeMemory(dA);
        if (stBuf) WTSFreeMemory(stBuf);
        if (prBuf) WTSFreeMemory(prBuf);
        if (hSrv) WTSCloseServer(hSrv);

        bool ok = (activeSess == 1u && pidOk && sawS0 && sawS1 && sawRdp && ansiSessOk && qOk);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign wtsapi32.dll Sessions & Query (cnt=");
        AppDec(cntW); AppStr(" active="); AppDec(activeSess);
        AppStr(" pidSess="); AppDec(mySid); AppStr("/"); AppDec(sysSid);
        AppStr(" qOk="); AppDec(qOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 2: Sovereign wtsapi32.dll Live Process Enumeration (W & A + SIDs)
    // ------------------------------------------------------------------------
    {
        uint32_t selfPid = GetCurrentProcessId();
        Win64WtsProcessInfoW* pPW = nullptr;
        uint32_t cntW = 0u;
        bool sawSelfW = false, sawSysW = false;
        if (WTSEnumerateProcessesW(nullptr, 0u, 1u, &pPW, &cntW) != 0 && pPW) {
            for (uint32_t i = 0u; i < cntW; ++i) {
                if (pPW[i].ProcessId == selfPid && pPW[i].SessionId == 1u && pPW[i].pUserSid != nullptr) sawSelfW = true;
                if (pPW[i].ProcessId == 4u && pPW[i].SessionId == 0u && pPW[i].pUserSid != nullptr) sawSysW = true;
            }
            WTSFreeMemory(pPW);
        }

        Win64WtsProcessInfoA* pPA = nullptr;
        uint32_t cntA = 0u;
        bool sawSelfA = false;
        if (WTSEnumerateProcessesA(nullptr, 0u, 1u, &pPA, &cntA) != 0 && pPA) {
            for (uint32_t i = 0u; i < cntA; ++i) {
                if (pPA[i].ProcessId == selfPid && pPA[i].SessionId == 1u && pPA[i].pProcessName != nullptr) sawSelfA = true;
            }
            WTSFreeMemory(pPA);
        }

        bool ok = (cntW >= 3u && cntW == cntA && sawSelfW && sawSysW && sawSelfA);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Sovereign wtsapi32.dll Process Enum (procs=");
        AppDec(cntW); AppStr(" selfW="); AppDec(sawSelfW ? 1u : 0u);
        AppStr(" sys0="); AppDec(sawSysW ? 1u : 0u); AppStr(" selfA="); AppDec(sawSelfA ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 3: Sovereign netapi32.dll Server, Workstation & Share CRUD
    // ------------------------------------------------------------------------
    {
        uint8_t* pSrvRaw = nullptr;
        bool srvOk = false;
        if (NetServerGetInfo(nullptr, 101u, &pSrvRaw) == 0u && pSrvRaw) {
            auto* s = reinterpret_cast<Win64ServerInfo101*>(pSrvRaw);
            srvOk = (s->sv101_platform_id == 500u && s->sv101_version_major == 10u &&
                     WStrEq(s->sv101_name, L"MICANT-WORKSTAT"));
            NetApiBufferFree(pSrvRaw);
        }

        uint8_t* pWkRaw = nullptr;
        bool wkOk = false;
        if (NetWkstaGetInfo(nullptr, 102u, &pWkRaw) == 0u && pWkRaw) {
            auto* w = reinterpret_cast<Win64WkstaInfo102*>(pWkRaw);
            wkOk = (w->wki102_platform_id == 500u && WStrEq(w->wki102_langroup, L"WORKGROUP") &&
                    WStrEq(w->wki102_lanroot, L"C:\\Windows") && w->wki102_logged_on_users >= 1u);
            NetApiBufferFree(pWkRaw);
        }

        wchar_t* joinName = nullptr;
        uint32_t joinType = 0u;
        bool joinOk = (NetGetJoinInformation(nullptr, &joinName, &joinType) == 0u &&
                       joinName && WStrEq(joinName, L"WORKGROUP") && joinType == 2u);
        if (joinName) NetApiBufferFree(joinName);

        // Share CRUD: Add M75Share -> GetInfo -> Enum -> Del -> verify NERR_NetNameNotFound (2310)
        wchar_t shName[] = L"M75Share";
        wchar_t shRem[]  = L"Milestone 75 Test Share";
        wchar_t shPath[] = L"C:\\MicaNT";
        Win64ShareInfo2 addSh{};
        addSh.shi2_netname     = shName;
        addSh.shi2_type        = 0u;
        addSh.shi2_remark      = shRem;
        addSh.shi2_permissions = 0x1Fu;
        addSh.shi2_max_uses    = 0xFFFFFFFFu;
        addSh.shi2_path        = shPath;
        uint32_t stAdd = NetShareAdd(nullptr, 2u, reinterpret_cast<uint8_t*>(&addSh), nullptr);

        uint8_t* pShGet = nullptr;
        bool getShOk = false;
        if (stAdd == 0u && NetShareGetInfo(nullptr, L"M75Share", 2u, &pShGet) == 0u && pShGet) {
            auto* g = reinterpret_cast<Win64ShareInfo2*>(pShGet);
            getShOk = (WStrEq(g->shi2_netname, L"M75Share") && WStrEq(g->shi2_path, L"C:\\MicaNT"));
            NetApiBufferFree(pShGet);
        }

        uint8_t* pShEnum = nullptr;
        uint32_t shRd = 0u, shTot = 0u;
        bool enumShOk = false;
        if (NetShareEnum(nullptr, 2u, &pShEnum, 0xFFFFFFFFu, &shRd, &shTot, nullptr) == 0u && pShEnum) {
            enumShOk = (shRd >= 5u);
            NetApiBufferFree(pShEnum);
        }

        uint32_t stDel = NetShareDel(nullptr, L"M75Share", 0u);
        uint8_t* pGone = nullptr;
        uint32_t stGone = NetShareGetInfo(nullptr, L"M75Share", 2u, &pGone);
        if (pGone) NetApiBufferFree(pGone);

        bool ok = (srvOk && wkOk && joinOk && stAdd == 0u && getShOk && enumShOk && stDel == 0u && stGone == 2310u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Sovereign netapi32.dll Server/Wksta/Share CRUD (srv=");
        AppDec(srvOk ? 1u : 0u); AppStr(" wk="); AppDec(wkOk ? 1u : 0u);
        AppStr(" shares="); AppDec(shRd); AppStr(" delGone="); AppDec(stGone); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 4: Sovereign netapi32.dll Users, Groups & NetApiBuffer* CRUD
    // ------------------------------------------------------------------------
    {
        // NetApiBufferAllocate -> Reallocate -> Size -> Free
        void* nb = nullptr;
        uint32_t nbSz = 0u;
        bool bufOk = (NetApiBufferAllocate(64u, &nb) == 0u && nb != nullptr);
        if (bufOk) {
            bufOk = (NetApiBufferReallocate(nb, 256u, &nb) == 0u &&
                     NetApiBufferSize(nb, &nbSz) == 0u && nbSz >= 256u &&
                     NetApiBufferFree(nb) == 0u);
        }

        // User CRUD: Add M75Admin -> Dup 2224 -> GetInfo(10) -> GetLocalGroups -> Del -> Gone 2221
        wchar_t uName[] = L"M75Admin";
        wchar_t uComm[] = L"Temp M75 Admin Account";
        wchar_t uHome[] = L"C:\\Users\\M75Admin";
        Win64UserInfo1 u1{};
        u1.usri1_name     = uName;
        u1.usri1_priv     = 2u; // USER_PRIV_ADMIN
        u1.usri1_home_dir = uHome;
        u1.usri1_comment  = uComm;
        u1.usri1_flags    = 0x201u;
        uint32_t stUAdd = NetUserAdd(nullptr, 1u, reinterpret_cast<uint8_t*>(&u1), nullptr);
        uint32_t stUDup = NetUserAdd(nullptr, 1u, reinterpret_cast<uint8_t*>(&u1), nullptr);

        uint8_t* pU10 = nullptr;
        bool uGetOk = false;
        if (stUAdd == 0u && NetUserGetInfo(nullptr, L"M75Admin", 10u, &pU10) == 0u && pU10) {
            auto* g10 = reinterpret_cast<Win64UserInfo10*>(pU10);
            uGetOk = (WStrEq(g10->usri10_name, L"M75Admin") && WStrEq(g10->usri10_comment, L"Temp M75 Admin Account"));
            NetApiBufferFree(pU10);
        }

        uint8_t* pUG = nullptr;
        uint32_t ugRd = 0u, ugTot = 0u;
        bool ugOk = false;
        if (NetUserGetLocalGroups(nullptr, L"M75Admin", 0u, 0u, &pUG, 0xFFFFFFFFu, &ugRd, &ugTot) == 0u && pUG) {
            auto* arr = reinterpret_cast<Win64LocalGroupUsersInfo0*>(pUG);
            for (uint32_t i = 0u; i < ugRd; ++i) {
                if (WStrEq(arr[i].lgrui0_name, L"Administrators")) ugOk = true;
            }
            NetApiBufferFree(pUG);
        }

        uint32_t stUDel  = NetUserDel(nullptr, L"M75Admin");
        uint8_t* pUGone  = nullptr;
        uint32_t stUGone = NetUserGetInfo(nullptr, L"M75Admin", 10u, &pUGone);
        if (pUGone) NetApiBufferFree(pUGone);

        // LocalGroup CRUD: Add M75Group -> Enum -> Del
        wchar_t gName[] = L"M75Devs";
        wchar_t gComm[] = L"Milestone 75 Developers";
        Win64LocalGroupInfo1 g1{ gName, gComm };
        uint32_t stGAdd = NetLocalGroupAdd(nullptr, 1u, reinterpret_cast<uint8_t*>(&g1), nullptr);
        uint8_t* pGEnum = nullptr;
        uint32_t gRd = 0u, gTot = 0u;
        bool gEnumOk = (stGAdd == 0u && NetLocalGroupEnum(nullptr, 1u, &pGEnum, 0xFFFFFFFFu, &gRd, &gTot, nullptr) == 0u && pGEnum && gRd >= 5u);
        if (pGEnum) NetApiBufferFree(pGEnum);
        uint32_t stGDel = NetLocalGroupDel(nullptr, L"M75Devs");

        bool ok = (bufOk && stUAdd == 0u && stUDup == 2224u && uGetOk && ugOk &&
                   stUDel == 0u && stUGone == 2221u && gEnumOk && stGDel == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign netapi32.dll Users/Groups CRUD (dup=");
        AppDec(stUDup); AppStr(" gone="); AppDec(stUGone);
        AppStr(" grps="); AppDec(gRd); AppStr(" bufSz="); AppDec(nbSz); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 5: AP-Core WTS/LM Concurrency & Process-Exit WTS Handle Auto-Reclaim
    // ------------------------------------------------------------------------
    {
        ApNetWtsCtx apCtx{ 0u, 0u };
        uint32_t apTid = 0u;
        void* hTh = CreateThread(nullptr, 0u, &ApNetWtsWorker, &apCtx, 0u, &apTid);
        if (hTh) { WaitForSingleObject(hTh, 10000u); CloseHandle(hTh); }

        micant::abi::MicaNetWts75Telemetry tBefore{}, tAfter{};
        QueryNetWts75TelemetryMica(&tBefore);

        StartupInfoW si{}; si.cb = sizeof(si);
        ProcessInfo pi{};
        uint32_t leakCode = 0u;
        wchar_t leakCmd[] = L"C:\\Windows\\System32\\win32_net_wts75_test.exe /wts-leak";
        if (CreateProcessW(L"C:\\Windows\\System32\\win32_net_wts75_test.exe", leakCmd,
                           nullptr, nullptr, 0, 0u, nullptr, nullptr, &si, &pi) != 0) {
            WaitForSingleObject(pi.hProcess, 10000u);
            GetExitCodeProcess(pi.hProcess, &leakCode);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        QueryNetWts75TelemetryMica(&tAfter);
        uint32_t reclDelta = (tAfter.wtsHandlesAutoReclaimed >= tBefore.wtsHandlesAutoReclaimed)
            ? (tAfter.wtsHandlesAutoReclaimed - tBefore.wtsHandlesAutoReclaimed) : 0u;

        bool ok = (apCtx.ok == 1u && apCtx.cpuId != 0u && leakCode == 0x7Bu &&
                   reclDelta >= 2u && tAfter.wtsHandlesActive == 0u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: AP-Core WTS/LM & Handle Auto-Reclaim (apCpu=");
        AppDec(apCtx.cpuId); AppStr(" leakExit="); AppHex(leakCode, 2u);
        AppStr(" recl=+"); AppDec(reclDelta); AppStr(" active="); AppDec(tAfter.wtsHandlesActive); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 6: Unmodified Retail C++23 Admin Binary (unmod_net_wts_cxx23.exe)
    // ------------------------------------------------------------------------
    {
        void* hRd = nullptr; void* hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        char capBuf[1024]{};
        uint32_t totalRead = 0u;
        uint32_t exitCode = 0u;
        if (CreatePipe(&hRd, &hWr, &sa, 4096u) != 0) {
            StartupInfoW si{}; si.cb = sizeof(si);
            si.dwFlags = 0x100u;
            si.hStdOutput = hWr; si.hStdError = hWr;
            ProcessInfo pi{};
            wchar_t appCmd[] = L"C:\\Windows\\System32\\unmod_net_wts_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_net_wts_cxx23.exe", appCmd,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi) != 0) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t nr = 0u;
                while (totalRead + 1u < sizeof(capBuf) &&
                       ReadFile(hRd, capBuf + totalRead, static_cast<uint32_t>(sizeof(capBuf) - 1u - totalRead), &nr, nullptr) != 0 &&
                       nr > 0u) {
                    totalRead += nr;
                }
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
            if (hWr) CloseHandle(hWr);
            CloseHandle(hRd);
        }
        bool ok = (exitCode == 0x75u && ContainsStr(capBuf, totalRead, "[UNMOD_NET_WTS_CXX23] PASS"));
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 Admin Binary (exit=");
        AppHex(exitCode, 2u); AppStr(" stdoutBytes="); AppDec(totalRead); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 7: Landmark 232-Export WDK Rundown Protection & Unicode Audit
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaNetWts75WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq io{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) io.deviceName[i] = kDev[i];
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_NETWTS75_WDK_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        io.outputLength  = sizeof(rep);
        int32_t ioOk = DeviceIoControlMica(&io);

        bool ok = (ioOk != 0 &&
                   rep.magic == micant::abi::MICA_NET_WTS75_MAGIC &&
                   rep.exportsTested == 8u &&
                   rep.rundownWaitOk == 1u &&
                   rep.rundownRejectAfterOk == 1u &&
                   rep.rundownReinitOk == 1u &&
                   rep.rundownReleaseApicId != 0u &&
                   rep.rtlCreateUniOk == 1u &&
                   rep.rtlCopyUniOk == 1u &&
                   rep.rtlUpcaseUniOk == 1u &&
                   rep.wdkTotalExports >= 232u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 232-Export WDK Rundown & Unicode Audit (exports=");
        AppDec(rep.wdkTotalExports); AppStr(" rdApic="); AppDec(rep.rundownReleaseApicId);
        AppStr(" rdOk="); AppDec(rep.rundownWaitOk && rep.rundownRejectAfterOk && rep.rundownReinitOk ? 1u : 0u);
        AppStr(" uniOk="); AppDec(rep.rtlCreateUniOk && rep.rtlCopyUniOk && rep.rtlUpcaseUniOk ? 1u : 0u); AppStr(")\r\n");
        Flush(hOut);
    }

    // ------------------------------------------------------------------------
    // Test 8: Zero-Leak M75 Telemetry Snapshot (SSN 0x107)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaNetWts75Telemetry tel{};
        int32_t tOk = QueryNetWts75TelemetryMica(&tel);
        bool ok = (tOk != 0 &&
                   tel.magic == micant::abi::MICA_NET_WTS75_MAGIC &&
                   tel.wtsSessionsTotal >= 3u &&
                   tel.wtsHandlesOpened >= 4u &&
                   tel.wtsHandlesActive == 0u &&
                   tel.wtsHandlesAutoReclaimed >= 2u &&
                   tel.wtsQueriesTotal >= 6u &&
                   tel.lmUsersCount == 3u &&
                   tel.lmGroupsCount == 4u &&
                   tel.lmSharesCount == 4u &&
                   tel.lmCrudOpsTotal >= 10u &&
                   tel.apNetWtsCalls >= 2u &&
                   tel.wdkNetWtsCalls >= 8u &&
                   tel.wdkExportCount >= 232u &&
                   tel.knownDllCount >= 30u);
        if (ok) ++passed;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M75 Telemetry (wtsAct=");
        AppDec(tel.wtsHandlesActive); AppStr(" recl="); AppDec(tel.wtsHandlesAutoReclaimed);
        AppStr(" lmU/G/S="); AppDec(tel.lmUsersCount); AppStr("/"); AppDec(tel.lmGroupsCount); AppStr("/"); AppDec(tel.lmSharesCount);
        AppStr(" ap="); AppDec(tel.apNetWtsCalls); AppStr(" wdk="); AppDec(tel.wdkExportCount);
        AppStr(" dlls="); AppDec(tel.knownDllCount); AppStr(")\r\n");
        Flush(hOut);
    }

    AppStr("=== [MILESTONE 75] RESULT: ");
    AppDec(passed);
    AppStr("/8 PASSED ===\r\n");
    Flush(hOut);
    ExitProcess(passed == 8u ? 0u : 1u);
}

} // extern "C"
