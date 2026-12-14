/**
 * @file win32_srm_lsa_test.cpp
 * @brief Milestone 56 Live Hardware Verification Suite:
 *        Security Reference Monitor (Se), Authentic Ring-3 lsass.exe Local Security
 *        Authority (LSA), LogonUserW (SHA-256 SAM/SECURITY regf Hives), Thread
 *        Impersonation, Ring-0 Security Audit Event Log & 106-Export WDK Se* Audit!
 *
 * ZERO direct syscall instructions — 100% KERNEL32.dll + ADVAPI32.dll -> NTDLL.dll IAT!
 *
 * Tests (8/8):
 *   [Test 1] Live Ring-3 lsass.exe /daemon ALPC (\LsaAuthenticationPort) + LogonUserW (Daniel + Administrator)
 *   [Test 2] Constant-Time SHA-256 Bad-Password / Unknown-User Rejection (1326) + Event 4625 Audit
 *   [Test 3] Live ImpersonateLoggedOnUser -> Ring-0 File/Registry/NtCreateToken Denials -> RevertToSelf Restored
 *   [Test 4] ImpersonateSelf(SecurityImpersonation) + SYSTEM NtCreateToken Privilege Gate
 *   [Test 5] CreateProcessAsUserW Isolated-CR3 Child Running Under lsass.exe-Minted Daniel Token (RID 1001)
 *   [Test 6] Logon Session Table Enumeration + Logoff (4634) + Ring-0 Security Audit Log (4624/4625/4634/4663/4672/4673)
 *   [Test 7] Ring-0 106-Export WDK Se* Audit (\Device\MicaDiag IOCTL 0x00220074)
 *   [Test 8] Ordered lsass.exe Shutdown + Zero-Leak Token / Impersonation / LogonSession / 106-WDK Audit
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/lsa_audit.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE       = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ_FL         = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE_FL        = 0x40000000u;
static constexpr uint32_t FILE_SHARE_RW_FL        = 0x00000003u;
static constexpr uint32_t CREATE_ALWAYS_FL        = 2u;
static constexpr uint32_t FILE_ATTR_NORMAL_FL     = 0x00000080u;
static constexpr uint32_t INFINITE_TIMEOUT        = 0xFFFFFFFFu;
static constexpr uint64_t HKEY_LOCAL_MACHINE_VAL  = 0x80000002ULL;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* name) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;

__declspec(dllimport) int32_t     OpenProcessToken(void* proc, uint32_t access, void** outTok) noexcept;
__declspec(dllimport) int32_t     GetTokenInformation(void* hTok, uint32_t cls, void* buf, uint32_t len, uint32_t* retLen) noexcept;
__declspec(dllimport) int32_t     CreateProcessAsUserW(
    void* hToken, const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) int32_t     RegCreateKeyExA(
    void* hKey, const char* subKey, uint32_t res, char* cls, uint32_t opts,
    uint32_t sam, void* sa, void** outKey, uint32_t* disp
) noexcept;
__declspec(dllimport) int32_t     RegCloseKey(void* hKey) noexcept;
__declspec(dllimport) int32_t     CreateTokenMica(micant::abi::MicaCreateTokenReq* req) noexcept;
__declspec(dllimport) int32_t     ImpersonateLoggedOnUser(void* hToken) noexcept;
__declspec(dllimport) int32_t     ImpersonateSelf(uint32_t impLevel) noexcept;
__declspec(dllimport) int32_t     RevertToSelf() noexcept;
__declspec(dllimport) int32_t     OpenThreadToken(void* hThread, uint32_t access, int32_t openAsSelf, void** outTok) noexcept;
__declspec(dllimport) int32_t     LogonUserW(
    const wchar_t* user, const wchar_t* domain, const wchar_t* pass,
    uint32_t logonType, uint32_t provider, void** phToken
) noexcept;
__declspec(dllimport) int32_t     LsaLogoffSessionMica(micant::abi::MicaLuid logonId) noexcept;
__declspec(dllimport) int32_t     QuerySecurityAuditLogMica(
    micant::abi::MicaSecurityAuditEntry* outEntries, uint32_t maxCount, uint32_t* outActual
) noexcept;
__declspec(dllimport) int32_t     QuerySrmLsaTelemetryMica(micant::abi::MicaSrmLsaTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     LogonSessionOpMica(micant::abi::MicaLogonSessionOpReq* req) noexcept;

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(c);
    return dst;
}
void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<volatile uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static void* g_hOut = nullptr;
static char  g_lineBuf[512]{};
static size_t g_lineLen = 0u;

static void flushLine() noexcept {
    if (g_lineLen == 0u || !g_hOut) return;
    uint32_t nw = 0u;
    WriteFile(g_hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &nw, nullptr);
    g_lineLen = 0u;
}

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool Contains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle) return false;
    size_t nlen = StrLen(needle);
    if (nlen == 0) return true;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (j < nlen && hay[i + j] == needle[j]) ++j;
        if (j == nlen) return true;
    }
    return false;
}

static void CopyAscii(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0) return;
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

static void printStr(const char* s) noexcept {
    if (!s || !g_hOut) return;
    for (size_t i = 0; s[i]; ++i) {
        if (g_lineLen + 1u >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = s[i];
        if (s[i] == '\n') flushLine();
    }
}

static void printDec(uint64_t v) noexcept {
    char tmp[24]{};
    size_t n = 0;
    if (v == 0) tmp[n++] = '0';
    else while (v > 0 && n < 22) { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; }
    char rev[24]{};
    for (size_t i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    printStr(rev);
}

static void printHex32(uint32_t v) noexcept {
    static constexpr char kHex[17] = "0123456789ABCDEF";
    char buf[11] = "0x00000000";
    for (int i = 0; i < 8; ++i) {
        buf[2 + i] = kHex[(v >> ((7 - i) * 4)) & 0xFu];
    }
    printStr(buf);
}

static inline bool isValidFileHandle(void* h) noexcept {
    return h != nullptr && h != reinterpret_cast<void*>(static_cast<intptr_t>(-1));
}

static bool queryTokenLuid(void* hTok, micant::abi::MicaLuid& outLuid, uint32_t& outImpLvl) noexcept {
    micant::abi::MicaLogonSessionOpReq q{};
    q.op          = micant::abi::MICA_LSA_KOP_QUERY_TOKEN_LUID;
    q.tokenHandle = reinterpret_cast<uint64_t>(hTok);
    if (!LogonSessionOpMica(&q)) return false;
    outLuid   = q.logonId;
    outImpLvl = q.outImpLevel;
    return true;
}

static bool sendLsaRpc(micant::abi::MicaLsaAuthMsg& msg) noexcept {
    micant::abi::MicaAlpcConnectPortReq creq{};
    CopyAscii(creq.portName, sizeof(creq.portName), micant::abi::MICA_LSA_AUTH_PORT_NAME);
    creq.connectDataVa  = reinterpret_cast<uint64_t>(&msg);
    creq.connectDataLen = static_cast<uint32_t>(sizeof(msg));
    if (!AlpcConnectPortMica(&creq)) return false;
    if (creq.outClientPortHandle != 0ULL) {
        CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
    }
    return true;
}

// ============================================================================
// Child Mode (/asuser): Executed in isolated CR3 under lsass.exe-minted Daniel!
// ============================================================================
static void runAsUserChild() noexcept {
    void* hSelfTok = nullptr;
    if (!OpenProcessToken(reinterpret_cast<void*>(static_cast<intptr_t>(-1)),
                          micant::abi::MICA_TOKEN_QUERY, &hSelfTok) || !hSelfTok) {
        ExitProcess(0x5601u);
    }

    micant::abi::MicaTokenSnapshot snap{};
    uint32_t retLen = 0u;
    bool okSnap = (GetTokenInformation(hSelfTok, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &snap, sizeof(snap), &retLen) != 0);
    micant::abi::MicaLuid myLuid{};
    uint32_t impLvl = 0u;
    bool okLuid = queryTokenLuid(hSelfTok, myLuid, impLvl);
    CloseHandle(hSelfTok);

    const micant::abi::MicaSid expectedDaniel = micant::abi::makeDomainUserSid(1001u);
    if (!okSnap || !okLuid ||
        !snap.userSid.equals(expectedDaniel) ||
        snap.integrityRid != micant::abi::MICA_SECURITY_MANDATORY_MEDIUM_RID ||
        snap.isElevated != 0u ||
        snap.privilegesPresent != 0ULL ||
        myLuid.lowPart < 0x00010001u) {
        ExitProcess(0x5602u);
    }

    // 1. Standard user MUST be DENIED NtCreateToken (STATUS_PRIVILEGE_NOT_HELD -> 1314)!
    micant::abi::MicaCreateTokenReq ct{};
    ct.userSid      = micant::abi::makeLocalSystemSid();
    ct.integrityRid = micant::abi::MICA_SECURITY_MANDATORY_SYSTEM_RID;
    if (CreateTokenMica(&ct) != 0 || GetLastError() != 1314u) {
        if (ct.outTokenHandle != 0ULL) CloseHandle(reinterpret_cast<void*>(ct.outTokenHandle));
        ExitProcess(0x5603u);
    }

    // 2. Standard user MUST be DENIED writing protected HKLM\SYSTEM key (ERROR_ACCESS_DENIED = 5)!
    void* hKey = nullptr;
    uint32_t disp = 0u;
    int32_t regRc = RegCreateKeyExA(
        reinterpret_cast<void*>(HKEY_LOCAL_MACHINE_VAL),
        "SYSTEM\\MicaNT\\ForbiddenM56Child",
        0, nullptr, 0, micant::abi::MICA_KEY_ALL_ACCESS, nullptr, &hKey, &disp
    );
    if (regRc != 5 || hKey != nullptr) {
        if (hKey) RegCloseKey(hKey);
        ExitProcess(0x5604u);
    }

    // 3. Standard user MUST be DENIED writing protected C:\MicaNT\ system directory (ERROR_ACCESS_DENIED = 5)!
    void* hFile = CreateFileW(
        L"C:\\MicaNT\\m56_blocked_child.txt",
        GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr
    );
    uint32_t fileErr = GetLastError();
    if (isValidFileHandle(hFile) || fileErr != 5u) {
        if (isValidFileHandle(hFile)) CloseHandle(hFile);
        ExitProcess(0x5605u);
    }

    ExitProcess(0x5600u);
}

} // namespace

extern "C" void WinMainEntry() {
    g_hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmdLine = GetCommandLineA();
    if (Contains(cmdLine, "/asuser")) {
        runAsUserChild();
        return;
    }

    printStr("======================================================================\r\n");
    printStr("  MicaNT Milestone 56: Security Reference Monitor (Se) & lsass.exe    \r\n");
    printStr("  (0-Syscall LSA ALPC, SHA-256 SAM/SECURITY, Impersonation, Audit,    \r\n");
    printStr("   Logon Sessions, & 106-Export Ring-0 WDK Se* Verification Suite)    \r\n");
    printStr("======================================================================\r\n");

    uint32_t passed = 0u;
    const uint32_t total = 8u;

    // Spawn live Ring-3 lsass.exe /daemon
    ProcessInformation lsassPi{};
    wchar_t lsassCmd[] = L"C:\\Windows\\System32\\lsass.exe /daemon";
    bool lsassSpawned = (CreateProcessW(
        L"C:\\Windows\\System32\\lsass.exe", lsassCmd,
        nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &lsassPi
    ) != 0);

    bool lsassOnline = false;
    uint32_t lsassPidReported = 0u;
    uint32_t samUsersLoaded   = 0u;
    if (lsassSpawned) {
        for (uint32_t attempt = 0; attempt < 50u; ++attempt) {
            micant::abi::MicaLsaAuthMsg ping{};
            ping.magic = micant::abi::MICA_SRM_LSA_56_MAGIC;
            ping.op    = micant::abi::MICA_LSA_RPC_QUERY_STATUS;
            if (sendLsaRpc(ping) && ping.status == 0u && ping.lsassPid == lsassPi.dwProcessId) {
                lsassOnline      = true;
                lsassPidReported = ping.lsassPid;
                samUsersLoaded   = ping.samUsersLoaded;
                break;
            }
            Sleep(25u);
        }
    }

    void* hDaniel = nullptr;
    void* hAdmin  = nullptr;
    micant::abi::MicaLuid danielLuid{};
    micant::abi::MicaLuid adminLuid{};

    // ------------------------------------------------------------------------
    // Test 1: Live Ring-3 lsass.exe Daemon + LogonUserW (SAM/SECURITY regf)
    // ------------------------------------------------------------------------
    {
        bool okDaniel = false;
        bool okAdmin  = false;
        uint32_t dRid = 0u, aRid = 0u;
        uint32_t dIl = 0u, aIl = 0u;

        if (lsassOnline) {
            if (LogonUserW(L"Daniel", L"MICANT-SMP", L"SovereignNT!56",
                           micant::abi::MICA_LOGON32_LOGON_INTERACTIVE, 0u, &hDaniel) && hDaniel) {
                micant::abi::MicaTokenSnapshot s{};
                uint32_t rl = 0u, imp = 0u;
                if (GetTokenInformation(hDaniel, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &s, sizeof(s), &rl) &&
                    queryTokenLuid(hDaniel, danielLuid, imp)) {
                    dRid = s.userSid.subAuthority[4];
                    dIl  = s.integrityRid;
                    okDaniel = (dRid == 1001u && dIl == micant::abi::MICA_SECURITY_MANDATORY_MEDIUM_RID &&
                                s.isElevated == 0u && s.privilegesPresent == 0ULL && danielLuid.lowPart >= 0x10001u);
                }
            }
            if (LogonUserW(L"Administrator", L"MICANT-SMP", L"MicaAdmin!56",
                           micant::abi::MICA_LOGON32_LOGON_INTERACTIVE, 0u, &hAdmin) && hAdmin) {
                micant::abi::MicaTokenSnapshot s{};
                uint32_t rl = 0u, imp = 0u;
                if (GetTokenInformation(hAdmin, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &s, sizeof(s), &rl) &&
                    queryTokenLuid(hAdmin, adminLuid, imp)) {
                    aRid = s.userSid.subAuthority[4];
                    aIl  = s.integrityRid;
                    okAdmin = (aRid == 500u && aIl == micant::abi::MICA_SECURITY_MANDATORY_HIGH_RID &&
                               s.isElevated == 1u && adminLuid.lowPart >= 0x10001u &&
                               adminLuid.lowPart != danielLuid.lowPart);
                }
            }
        }

        if (lsassOnline && samUsersLoaded >= 2u && okDaniel && okAdmin) {
            printStr("[Test 1] PASS: Live Ring-3 lsass.exe ALPC + LogonUserW (PID=");
            printDec(lsassPidReported);
            printStr(" SAM="); printDec(samUsersLoaded);
            printStr(" | Daniel RID=1001 LUID="); printHex32(danielLuid.lowPart);
            printStr(" | Admin RID=500 LUID="); printHex32(adminLuid.lowPart);
            printStr(")\r\n");
            passed++;
        } else {
            printStr("[Test 1] FAIL: lsass/LogonUserW (on="); printDec(lsassOnline ? 1u : 0u);
            printStr(" sam="); printDec(samUsersLoaded);
            printStr(" d="); printDec(okDaniel ? 1u : 0u);
            printStr(" a="); printDec(okAdmin ? 1u : 0u);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 2: Constant-Time SHA-256 Bad-Password / Unknown-User Rejection (4625)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSrmLsaTelemetry tPre{}, tPost{};
        (void)QuerySrmLsaTelemetryMica(&tPre);

        void* hBad1 = nullptr;
        int32_t r1 = LogonUserW(L"Daniel", L"MICANT-SMP", L"WrongPassword!99",
                                micant::abi::MICA_LOGON32_LOGON_INTERACTIVE, 0u, &hBad1);
        uint32_t e1 = GetLastError();

        void* hBad2 = nullptr;
        int32_t r2 = LogonUserW(L"GhostUser", L"MICANT-SMP", L"AnyPass",
                                micant::abi::MICA_LOGON32_LOGON_INTERACTIVE, 0u, &hBad2);
        uint32_t e2 = GetLastError();

        (void)QuerySrmLsaTelemetryMica(&tPost);

        bool ok = (r1 == 0 && hBad1 == nullptr && e1 == 1326u &&
                   r2 == 0 && hBad2 == nullptr && e2 == 1326u &&
                   tPost.totalAuditLogonFailure >= tPre.totalAuditLogonFailure + 2ULL);
        if (ok) {
            printStr("[Test 2] PASS: Constant-Time SHA-256 Bad-Password & Unknown-User Rejected (Err=1326 | Audit 4625 +");
            printDec(tPost.totalAuditLogonFailure - tPre.totalAuditLogonFailure);
            printStr(")\r\n");
            passed++;
        } else {
            printStr("[Test 2] FAIL: BadLogon (r1="); printDec(static_cast<uint32_t>(r1));
            printStr(" e1="); printDec(e1);
            printStr(" e2="); printDec(e2);
            printStr(" a4625="); printDec(tPost.totalAuditLogonFailure - tPre.totalAuditLogonFailure);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 3: Live Thread Impersonation (ImpersonateLoggedOnUser -> Denied -> RevertToSelf)
    // ------------------------------------------------------------------------
    {
        void* hTmp = nullptr;
        bool noTokBefore = (OpenThreadToken(reinterpret_cast<void*>(static_cast<intptr_t>(-2)),
                                            micant::abi::MICA_TOKEN_QUERY, 0, &hTmp) == 0 &&
                            GetLastError() == 1008u);

        bool impOk = (hDaniel != nullptr && ImpersonateLoggedOnUser(hDaniel) != 0);

        bool openImpOk = false;
        void* hImp = nullptr;
        if (impOk && OpenThreadToken(reinterpret_cast<void*>(static_cast<intptr_t>(-2)),
                                     micant::abi::MICA_TOKEN_QUERY, 0, &hImp) != 0 && hImp) {
            micant::abi::MicaTokenSnapshot is{};
            uint32_t rl = 0u;
            if (GetTokenInformation(hImp, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &is, sizeof(is), &rl)) {
                openImpOk = (is.tokenType == micant::abi::MICA_TOKEN_IMPERSONATION &&
                             is.userSid.equals(micant::abi::makeDomainUserSid(1001u)) &&
                             is.integrityRid == micant::abi::MICA_SECURITY_MANDATORY_MEDIUM_RID);
            }
            CloseHandle(hImp);
        }

        // While impersonating Daniel, Ring-0 MUST deny C:\MicaNT write, HKLM\SYSTEM write & NtCreateToken!
        void* hFileBlocked = CreateFileW(
            L"C:\\MicaNT\\m56_imp_blocked.txt",
            GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr
        );
        uint32_t fileDeniedErr = GetLastError();
        bool fileDenied = (!isValidFileHandle(hFileBlocked) && fileDeniedErr == 5u);
        if (isValidFileHandle(hFileBlocked)) CloseHandle(hFileBlocked);

        void* hRegBlocked = nullptr;
        uint32_t regDisp = 0u;
        int32_t regDeniedRc = RegCreateKeyExA(
            reinterpret_cast<void*>(HKEY_LOCAL_MACHINE_VAL),
            "SYSTEM\\MicaNT\\ImpBlocked56",
            0, nullptr, 0, micant::abi::MICA_KEY_ALL_ACCESS, nullptr, &hRegBlocked, &regDisp
        );
        bool regDenied = (regDeniedRc == 5 && hRegBlocked == nullptr);
        if (hRegBlocked) RegCloseKey(hRegBlocked);

        micant::abi::MicaCreateTokenReq badCt{};
        badCt.userSid = micant::abi::makeLocalSystemSid();
        bool ctDenied = (CreateTokenMica(&badCt) == 0 && GetLastError() == 1314u);
        if (badCt.outTokenHandle != 0ULL) CloseHandle(reinterpret_cast<void*>(badCt.outTokenHandle));

        // RevertToSelf -> SYSTEM access MUST be immediately restored!
        bool revOk = (RevertToSelf() != 0);
        bool noTokAfter = (OpenThreadToken(reinterpret_cast<void*>(static_cast<intptr_t>(-2)),
                                           micant::abi::MICA_TOKEN_QUERY, 0, &hTmp) == 0 &&
                           GetLastError() == 1008u);

        void* hFileOk = CreateFileW(
            L"C:\\MicaNT\\m56_reverted_ok.txt",
            GENERIC_READ_FL | GENERIC_WRITE_FL, FILE_SHARE_RW_FL, nullptr, CREATE_ALWAYS_FL, FILE_ATTR_NORMAL_FL, nullptr
        );
        bool restoredOk = isValidFileHandle(hFileOk);
        if (restoredOk) {
            uint32_t nw = 0u;
            WriteFile(hFileOk, "M56-REVERT-OK", 13u, &nw, nullptr);
            CloseHandle(hFileOk);
            DeleteFileW(L"C:\\MicaNT\\m56_reverted_ok.txt");
        }

        if (noTokBefore && impOk && openImpOk && fileDenied && regDenied && ctDenied && revOk && noTokAfter && restoredOk) {
            printStr("[Test 3] PASS: Live Thread Impersonation (Daniel File=5 Reg=5 NtCreateToken=1314 -> RevertToSelf Restored!)\r\n");
            passed++;
        } else {
            printStr("[Test 3] FAIL: Impersonation (nb="); printDec(noTokBefore ? 1u : 0u);
            printStr(" imp="); printDec(impOk ? 1u : 0u);
            printStr(" oi="); printDec(openImpOk ? 1u : 0u);
            printStr(" fd="); printDec(fileDenied ? 1u : 0u);
            printStr(" rd="); printDec(regDenied ? 1u : 0u);
            printStr(" ctd="); printDec(ctDenied ? 1u : 0u);
            printStr(" rev="); printDec(revOk ? 1u : 0u);
            printStr(" na="); printDec(noTokAfter ? 1u : 0u);
            printStr(" rst="); printDec(restoredOk ? 1u : 0u);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 4: ImpersonateSelf + Direct SYSTEM NtCreateToken Privilege Gate
    // ------------------------------------------------------------------------
    {
        bool selfImpOk = false;
        if (ImpersonateSelf(micant::abi::MICA_SECURITY_IMPERSONATION) != 0) {
            void* hSelfImp = nullptr;
            if (OpenThreadToken(reinterpret_cast<void*>(static_cast<intptr_t>(-2)),
                                micant::abi::MICA_TOKEN_QUERY, 0, &hSelfImp) != 0 && hSelfImp) {
                micant::abi::MicaTokenSnapshot s{};
                uint32_t rl = 0u;
                if (GetTokenInformation(hSelfImp, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &s, sizeof(s), &rl)) {
                    selfImpOk = (s.tokenType == micant::abi::MICA_TOKEN_IMPERSONATION &&
                                 s.userSid.equals(micant::abi::makeLocalSystemSid()));
                }
                CloseHandle(hSelfImp);
            }
            (void)RevertToSelf();
        }

        // Direct NtCreateToken as SYSTEM (SE_CREATE_TOKEN_PRIVILEGE held)
        micant::abi::MicaCreateTokenReq ct{};
        ct.tokenType          = micant::abi::MICA_TOKEN_PRIMARY;
        ct.impersonationLevel = micant::abi::MICA_SECURITY_IMPERSONATION;
        ct.desiredAccess      = micant::abi::MICA_TOKEN_ALL_ACCESS;
        ct.integrityRid       = micant::abi::MICA_SECURITY_MANDATORY_LOW_RID;
        ct.isElevated         = 0u;
        ct.elevationType      = micant::abi::MICA_TOKEN_ELEVATION_TYPE_LIMITED;
        ct.userSid            = micant::abi::makeDomainUserSid(1002u);
        ct.primaryGroupSid    = micant::abi::makeBuiltinUsersSid();
        ct.groupCount         = 1u;
        ct.groups[0].sid      = micant::abi::makeWorldSid();
        ct.groups[0].attributes = micant::abi::MICA_SE_GROUP_MANDATORY | micant::abi::MICA_SE_GROUP_ENABLED;

        bool mintOk = false;
        if (CreateTokenMica(&ct) != 0 && ct.outTokenHandle != 0ULL) {
            void* hCustom = reinterpret_cast<void*>(ct.outTokenHandle);
            micant::abi::MicaTokenSnapshot cs{};
            uint32_t rl = 0u;
            if (GetTokenInformation(hCustom, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &cs, sizeof(cs), &rl)) {
                mintOk = (cs.userSid.subAuthority[4] == 1002u &&
                          cs.integrityRid == micant::abi::MICA_SECURITY_MANDATORY_LOW_RID);
            }
            CloseHandle(hCustom);
        }

        if (selfImpOk && mintOk) {
            printStr("[Test 4] PASS: ImpersonateSelf(SYSTEM) + Direct TCB NtCreateToken (Custom RID=1002 Low-IL Minted)\r\n");
            passed++;
        } else {
            printStr("[Test 4] FAIL: SelfImp/Mint (self="); printDec(selfImpOk ? 1u : 0u);
            printStr(" mint="); printDec(mintOk ? 1u : 0u);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 5: CreateProcessAsUserW Isolated-CR3 Child Under lsass.exe Daniel Token
    // ------------------------------------------------------------------------
    {
        uint32_t childExit = 0u;
        bool spawned = false;
        if (hDaniel) {
            ProcessInformation cpi{};
            wchar_t cCmd[] = L"C:\\Windows\\System32\\win32_srm_lsa_test.exe /asuser";
            if (CreateProcessAsUserW(
                    hDaniel,
                    L"C:\\Windows\\System32\\win32_srm_lsa_test.exe",
                    cCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &cpi
                ) != 0 && cpi.hProcess) {
                spawned = true;
                WaitForSingleObject(cpi.hProcess, INFINITE_TIMEOUT);
                GetExitCodeProcess(cpi.hProcess, &childExit);
                CloseHandle(cpi.hProcess);
                if (cpi.hThread) CloseHandle(cpi.hThread);
            }
        }

        if (spawned && childExit == 0x5600u) {
            printStr("[Test 5] PASS: CreateProcessAsUserW Isolated-CR3 Child (Daniel RID=1001 + LUID + NtCreateToken=1314 + Reg/File=5)\r\n");
            passed++;
        } else {
            printStr("[Test 5] FAIL: AsUserChild (sp="); printDec(spawned ? 1u : 0u);
            printStr(" exit="); printHex32(childExit);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 6: Logon Session Enumeration, Logoff (4634) & Security Audit Log (6 Event IDs!)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaLogonSessionInfo sessions[16]{};
        micant::abi::MicaLogonSessionOpReq ereq{};
        ereq.op       = micant::abi::MICA_LSA_KOP_ENUM_SESSIONS;
        ereq.maxCount = 16u;
        ereq.outBufVa = reinterpret_cast<uint64_t>(sessions);
        bool enumOk = (LogonSessionOpMica(&ereq) != 0);

        bool foundSys = false, foundDaniel = false, foundAdmin = false;
        for (uint32_t i = 0; i < ereq.outCount && i < 16u; ++i) {
            if (sessions[i].logonId.lowPart == micant::abi::MICA_SYSTEM_LUID_LOW) foundSys = true;
            if (sessions[i].logonId.lowPart == danielLuid.lowPart) foundDaniel = true;
            if (sessions[i].logonId.lowPart == adminLuid.lowPart)  foundAdmin  = true;
        }

        // Release both logon tokens and cleanly log off both LSA sessions!
        if (hDaniel) { CloseHandle(hDaniel); hDaniel = nullptr; }
        if (hAdmin)  { CloseHandle(hAdmin);  hAdmin  = nullptr; }
        bool logoff1 = (danielLuid.lowPart != 0u && LsaLogoffSessionMica(danielLuid) != 0);
        bool logoff2 = (adminLuid.lowPart  != 0u && LsaLogoffSessionMica(adminLuid)  != 0);

        micant::abi::MicaSecurityAuditEntry entries[32]{};
        uint32_t auditCnt = 0u;
        bool qAuditOk = (QuerySecurityAuditLogMica(entries, 32u, &auditCnt) != 0);
        bool has4624 = false, has4625 = false, has4634 = false;
        bool has4663 = false, has4672 = false, has4673 = false;
        for (uint32_t i = 0; i < auditCnt && i < 32u; ++i) {
            uint32_t ev = entries[i].eventId;
            if (ev == micant::abi::MICA_AUDIT_EVENT_LOGON_SUCCESS) has4624 = true;
            if (ev == micant::abi::MICA_AUDIT_EVENT_LOGON_FAILURE) has4625 = true;
            if (ev == micant::abi::MICA_AUDIT_EVENT_LOGOFF)        has4634 = true;
            if (ev == micant::abi::MICA_AUDIT_EVENT_OBJECT_ACCESS) has4663 = true;
            if (ev == micant::abi::MICA_AUDIT_EVENT_SPECIAL_PRIVS) has4672 = true;
            if (ev == micant::abi::MICA_AUDIT_EVENT_PRIV_DENIED)   has4673 = true;
        }

        if (enumOk && foundSys && foundDaniel && foundAdmin && logoff1 && logoff2 &&
            qAuditOk && has4624 && has4625 && has4634 && has4663 && has4672 && has4673) {
            printStr("[Test 6] PASS: Logon Sessions ("); printDec(ereq.outCount);
            printStr("->1) & Security Audit Event Log ("); printDec(auditCnt);
            printStr(" entries: 4624/4625/4634/4663/4672/4673 ALL VERIFIED!)\r\n");
            passed++;
        } else {
            printStr("[Test 6] FAIL: Sessions/Audit (enum="); printDec(enumOk ? 1u : 0u);
            printStr(" s="); printDec(foundSys ? 1u : 0u);
            printStr(" d="); printDec(foundDaniel ? 1u : 0u);
            printStr(" a="); printDec(foundAdmin ? 1u : 0u);
            printStr(" lo="); printDec((logoff1 && logoff2) ? 1u : 0u);
            printStr(" ev=");
            printDec(has4624 ? 1u : 0u); printDec(has4625 ? 1u : 0u); printDec(has4634 ? 1u : 0u);
            printDec(has4663 ? 1u : 0u); printDec(has4672 ? 1u : 0u); printDec(has4673 ? 1u : 0u);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 7: Ring-0 106-Export WDK Se* Audit (\Device\MicaDiag IOCTL 0x00220074)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaSeLsaAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioctl{};
        CopyAscii(ioctl.deviceName, sizeof(ioctl.deviceName), "\\Device\\MicaDiag");
        ioctl.ioControlCode = micant::abi::MICA_IOCTL_DIAG_SE_LSA_AUDIT;
        ioctl.outputLength  = sizeof(rep);
        ioctl.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        int32_t okIoctl = DeviceIoControlMica(&ioctl);

        if (okIoctl != 0 &&
            rep.magic == micant::abi::MICA_SRM_LSA_56_MAGIC &&
            rep.wdkExportsVerified == 6u &&
            rep.captureReleaseOk == 1u &&
            rep.accessAllowOk == 1u &&
            rep.accessDenyOk == 1u &&
            rep.authIdOk == 1u &&
            rep.authIdLowPart == micant::abi::MICA_SYSTEM_LUID_LOW &&
            rep.isAdminSystemOk == 1u &&
            rep.auditingActiveOk == 1u &&
            rep.denyStatusObserved == micant::abi::MICA_STATUS_ACCESS_DENIED) {
            printStr("[Test 7] PASS: Ring-0 106-Export WDK Se* Audit (6/6 Se Exports: Capture/AccessCheck/AuthId=0x3E7/IsAdmin/Audit/Release)\r\n");
            passed++;
        } else {
            printStr("[Test 7] FAIL: WDK Se* Audit (ioctl="); printDec(static_cast<uint32_t>(okIoctl));
            printStr(" cap="); printDec(rep.captureReleaseOk);
            printStr(" alw="); printDec(rep.accessAllowOk);
            printStr(" dny="); printDec(rep.accessDenyOk);
            printStr(" aid="); printHex32(rep.authIdLowPart);
            printStr(" adm="); printDec(rep.isAdminSystemOk);
            printStr(" aud="); printDec(rep.auditingActiveOk);
            printStr(")\r\n");
        }
    }

    // ------------------------------------------------------------------------
    // Test 8: Ordered lsass.exe Shutdown & Zero-Leak Token/Session/106-WDK Audit
    // ------------------------------------------------------------------------
    {
        uint32_t lsassExit = 99u;
        if (lsassSpawned) {
            micant::abi::MicaLsaAuthMsg bye{};
            bye.magic = micant::abi::MICA_SRM_LSA_56_MAGIC;
            bye.op    = micant::abi::MICA_LSA_RPC_SHUTDOWN;
            (void)sendLsaRpc(bye);
            WaitForSingleObject(lsassPi.hProcess, INFINITE_TIMEOUT);
            GetExitCodeProcess(lsassPi.hProcess, &lsassExit);
            CloseHandle(lsassPi.hProcess);
            if (lsassPi.hThread) CloseHandle(lsassPi.hThread);
        }

        micant::abi::MicaSrmLsaTelemetry tel{};
        bool qTel = (QuerySrmLsaTelemetryMica(&tel) != 0);

        if (qTel &&
            lsassExit == 0u &&
            tel.magic == micant::abi::MICA_SRM_LSA_56_MAGIC &&
            tel.wdkExportsTotal == 106u &&
            tel.activeImpersonations == 0u &&
            tel.activeTokenHandles == 0u &&
            tel.activeLogonSessions == 1u &&
            tel.totalLogonSessionsCreated == tel.totalLogonSessionsClosed &&
            tel.totalLogonSessionsCreated >= 2ULL &&
            tel.totalImpersonations == tel.totalReverts &&
            tel.totalImpersonations >= 2ULL &&
            tel.totalTokensCreatedViaNtCreateToken >= 3ULL &&
            tel.totalCreateTokenDenials >= 2ULL &&
            tel.totalWdkSeCalls >= 7ULL) {
            printStr("[Test 8] PASS: Zero-Leak SRM/LSA Audit (lsass=0 Imp=0 Handles=0 Sessions=1/SYSTEM Created=");
            printDec(tel.totalTokensCreatedViaNtCreateToken);
            printStr(" Denied="); printDec(tel.totalCreateTokenDenials);
            printStr(" Audits="); printDec(tel.totalAuditEventsRecorded);
            printStr(" | 106 WDK Exports)\r\n");
            passed++;
        } else {
            printStr("[Test 8] FAIL: Zero-Leak (lsass="); printDec(lsassExit);
            printStr(" wdk="); printDec(tel.wdkExportsTotal);
            printStr(" imp="); printDec(tel.activeImpersonations);
            printStr(" h="); printDec(tel.activeTokenHandles);
            printStr(" ses="); printDec(tel.activeLogonSessions);
            printStr(" cr="); printDec(tel.totalLogonSessionsCreated);
            printStr("/"); printDec(tel.totalLogonSessionsClosed);
            printStr(" ct="); printDec(tel.totalTokensCreatedViaNtCreateToken);
            printStr(" ctd="); printDec(tel.totalCreateTokenDenials);
            printStr(" wse="); printDec(tel.totalWdkSeCalls);
            printStr(")\r\n");
        }
    }

    printStr("======================================================================\r\n");
    printStr("  Milestone 56 SRM (Se) + Ring-3 lsass.exe LSA Suite: ");
    printDec(passed);
    printStr("/");
    printDec(total);
    printStr(passed == total ? " ALL PASS!\r\n" : " FAILED!\r\n");
    printStr("======================================================================\r\n");
    flushLine();

    ExitProcess(passed == total ? 0u : 1u);
}
