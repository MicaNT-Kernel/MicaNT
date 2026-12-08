/**
 * @file win32_srm_security_test.cpp
 * @brief Authentic 0-Syscall Native Win32 Security Reference Monitor (Se) Suite (Milestone 38):
 *        Per-Process Access Tokens, SIDs, Privileges, Restricted Tokens,
 *        Ring-0 SeAccessCheck (DACL + USE_FOR_DENY_ONLY + MIC NO_WRITE_UP),
 *        & CreateProcessAsUserW Cross-CR3 Enforcement.
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll + ADVAPI32.dll:
 *   Test 1: SYSTEM Primary Token Inspection (S-1-5-18, High/System IL 0x4000, Admins Member)
 *           + AdjustTokenPrivileges (Disable SeLoadDriverPrivilege -> NtLoadDriver DENIED 1314,
 *           Re-enable, Removed Priv -> ERROR_NOT_ALL_ASSIGNED 1300).
 *   Test 2: Ring-0 SeAccessCheck Matrix via NtAccessCheck + Non-Escalation Guard
 *           (NULL DACL, Empty DACL, Explicit DENY before ALLOW w/ USE_FOR_DENY_ONLY Admins SID,
 *           Mandatory Integrity NO_WRITE_UP, & Restricted-SID Dual-Pass Check).
 *   Test 3: CreateProcessAsUserW Restricted Medium-IL Child Process (Isolated CR3) enforcing:
 *           - Driver Load DENIED (ERROR_PRIVILEGE_NOT_HELD 1314)
 *           - HKLM\SYSTEM Registry Read OK / Write & Delete DENIED (ERROR_ACCESS_DENIED 5)
 *           - C:\MicaNT\system.ini Read OK / Write & Delete DENIED (ERROR_ACCESS_DENIED 5)
 *           - Cross-Process Parent SYSTEM Token Open DENIED (ERROR_ACCESS_DENIED 5)
 *   Test 4: Crash-Isolated Child Holding 3 Open Token Handles (#PF 0xC0000005) -> 0 Leaks!
 *   Test 5: Zero-Leak SRM Telemetry Audit (activeTokenHandles=0, activeTokens delta=0).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/security.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE          = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ               = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE              = 0x40000000u;
static constexpr uint32_t OPEN_EXISTING              = 3u;
static constexpr uint32_t INFINITE_MS                = 0xFFFFFFFFu;
static constexpr uint32_t ERROR_SUCCESS_VAL          = 0u;
static constexpr uint32_t ERROR_ACCESS_DENIED_VAL    = 5u;
static constexpr uint32_t ERROR_NOT_ALL_ASSIGNED_VAL = 1300u;
static constexpr uint32_t ERROR_PRIV_NOT_HELD_VAL    = 1314u;

static void* const HKEY_LOCAL_MACHINE_VAL = reinterpret_cast<void*>(0x80000002ULL);

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct Win32TokenPrivileges {
    uint32_t privilegeCount;
    micant::abi::MicaLuidAndAttributes privileges[16];
};

// KERNEL32.dll dynamic imports
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* lpName, uint32_t acc, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     DeleteFileW(const wchar_t* lpFileName) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* lpExitCode) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;

// ADVAPI32.dll dynamic imports
__declspec(dllimport) int32_t     OpenProcessToken(void* ProcessHandle, uint32_t DesiredAccess, void** TokenHandle) noexcept;
__declspec(dllimport) int32_t     GetTokenInformation(void* TokenHandle, uint32_t InfoClass, void* Buf, uint32_t BufLen, uint32_t* ReturnLength) noexcept;
__declspec(dllimport) int32_t     AdjustTokenPrivileges(void* TokenHandle, int32_t DisableAll, const Win32TokenPrivileges* NewState, uint32_t BufLen, void* PrevState, uint32_t* RetLen) noexcept;
__declspec(dllimport) int32_t     DuplicateTokenEx(void* hExisting, uint32_t acc, void* attr, uint32_t impLvl, uint32_t tokType, void** phNew) noexcept;
__declspec(dllimport) int32_t     CreateRestrictedToken(void* Existing, uint32_t Flags, uint32_t DisCnt, const micant::abi::MicaSidAndAttributes* DisSids, uint32_t DelCnt, const micant::abi::MicaLuidAndAttributes* DelPrivs, uint32_t ResCnt, const micant::abi::MicaSidAndAttributes* ResSids, void** NewTok) noexcept;
__declspec(dllimport) int32_t     FilterTokenMica(micant::abi::MicaFilterTokenReq* req) noexcept;
__declspec(dllimport) int32_t     CheckTokenMembership(void* TokenHandle, const micant::abi::MicaSid* SidToCheck, int32_t* IsMember) noexcept;
__declspec(dllimport) int32_t     AccessCheckMica(void* TokenHandle, const micant::abi::MicaSecurityDescriptor* Sd, uint32_t DesiredAccess, uint32_t* GrantedAccess, int32_t* AccessStatus) noexcept;
__declspec(dllimport) int32_t     CreateProcessAsUserW(void* hToken, const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInformation* pi) noexcept;
__declspec(dllimport) int32_t     QuerySecurityTelemetryMica(micant::abi::MicaSrmTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     RegOpenKeyExW(void* hKey, const wchar_t* lpSubKey, uint32_t ulOpt, uint32_t sam, void** phkRes) noexcept;
__declspec(dllimport) int32_t     RegCreateKeyExW(void* hKey, const wchar_t* lpSubKey, uint32_t res, wchar_t* lpClass, uint32_t opt, uint32_t sam, void* sa, void** phkRes, uint32_t* disp) noexcept;
__declspec(dllimport) int32_t     RegQueryValueExW(void* hKey, const wchar_t* lpValName, uint32_t* lpRes, uint32_t* lpType, uint8_t* lpData, uint32_t* lpcbData) noexcept;
__declspec(dllimport) int32_t     RegSetValueExW(void* hKey, const wchar_t* lpValName, uint32_t res, uint32_t dwType, const uint8_t* lpData, uint32_t cbData) noexcept;
__declspec(dllimport) int32_t     RegDeleteValueW(void* hKey, const wchar_t* lpValName) noexcept;
__declspec(dllimport) int32_t     RegCloseKey(void* hKey) noexcept;

void* memset(void* dst, int ch, size_t n) {
    volatile uint8_t* p = reinterpret_cast<volatile uint8_t*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) {
    volatile uint8_t* d = reinterpret_cast<volatile uint8_t*>(dst);
    const uint8_t* s = reinterpret_cast<const uint8_t*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

} // extern "C"

namespace {

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
}

static bool ContainsSubstr(const char* hay, const char* needle) noexcept {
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

static void AppendStr(char* buf, size_t cap, const char* s) noexcept {
    size_t len = StrLen(buf);
    size_t i = 0;
    while (s && s[i] && len + 1 < cap) buf[len++] = s[i++];
    buf[len] = '\0';
}

static void AppendU32(char* buf, size_t cap, uint32_t v) noexcept {
    char tmp[16];
    int n = 0;
    if (v == 0) tmp[n++] = '0';
    else { while (v > 0 && n < 15) { tmp[n++] = static_cast<char>('0' + (v % 10)); v /= 10; } }
    size_t len = StrLen(buf);
    while (n > 0 && len + 1 < cap) buf[len++] = tmp[--n];
    buf[len] = '\0';
}

static void AppendHex32(char* buf, size_t cap, uint32_t v) noexcept {
    static const char* H = "0123456789ABCDEF";
    AppendStr(buf, cap, "0x");
    size_t len = StrLen(buf);
    for (int i = 7; i >= 0 && len + 1 < cap; --i) {
        buf[len++] = H[(v >> (i * 4)) & 0xFu];
    }
    buf[len] = '\0';
}

static void PrintLine(const char* msg) noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    char line[224]{};
    AppendStr(line, sizeof(line), msg);
    AppendStr(line, sizeof(line), "\r\n");
    uint32_t wr = 0;
    WriteFile(hOut, line, static_cast<uint32_t>(StrLen(line)), &wr, nullptr);
}

static uint32_t ParseDecimalAfter(const char* cmd, const char* prefix) noexcept {
    size_t plen = StrLen(prefix);
    for (size_t i = 0; cmd && cmd[i]; ++i) {
        size_t j = 0;
        while (j < plen && cmd[i + j] == prefix[j]) ++j;
        if (j == plen) {
            uint32_t v = 0;
            const char* p = cmd + i + plen;
            while (*p >= '0' && *p <= '9') { v = v * 10u + static_cast<uint32_t>(*p - '0'); ++p; }
            return v;
        }
    }
    return 0;
}

static void BuildWideCmdWithPid(wchar_t* dst, size_t cap, const wchar_t* prefix, uint32_t pid) noexcept {
    size_t i = 0;
    while (prefix[i] && i + 1 < cap) { dst[i] = prefix[i]; ++i; }
    char num[16];
    int n = 0;
    if (pid == 0) num[n++] = '0';
    else { while (pid > 0 && n < 15) { num[n++] = static_cast<char>('0' + (pid % 10)); pid /= 10; } }
    while (n > 0 && i + 1 < cap) dst[i++] = static_cast<wchar_t>(num[--n]);
    dst[i] = 0;
}

// ============================================================================
// Child Mode 1: /restricted-child <parentPid>
// Runs under a Medium-IL Restricted Token assigned via CreateProcessAsUserW!
// ============================================================================
static void RunRestrictedChild(uint32_t parentPid) noexcept {
    using namespace micant::abi;

    // 1. Inspect own restricted primary token
    void* hTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), MICA_TOKEN_QUERY, &hTok) || !hTok) ExitProcess(101);

    MicaTokenSnapshot snap{};
    uint32_t retLen = 0;
    if (!GetTokenInformation(hTok, MICA_TOKEN_INFO_MICA_SNAPSHOT, &snap, sizeof(snap), &retLen)) ExitProcess(102);

    uint32_t isElev = 99u, isRes = 99u;
    MicaSidAndAttributes ilLabel{};
    if (!GetTokenInformation(hTok, MICA_TOKEN_INFO_ELEVATION, &isElev, sizeof(isElev), &retLen)) ExitProcess(103);
    if (!GetTokenInformation(hTok, MICA_TOKEN_INFO_IS_RESTRICTED, &isRes, sizeof(isRes), &retLen)) ExitProcess(104);
    if (!GetTokenInformation(hTok, MICA_TOKEN_INFO_INTEGRITY_LEVEL, &ilLabel, sizeof(ilLabel), &retLen)) ExitProcess(105);

    int32_t isAdmin = 99;
    MicaSid adminsSid = makeAdministratorsSid();
    if (!CheckTokenMembership(hTok, &adminsSid, &isAdmin)) ExitProcess(106);
    CloseHandle(hTok);

    if (isElev != 0u || isRes != 1u || isAdmin != 0 ||
        ilLabel.sid.subAuthority[0] != MICA_SECURITY_MANDATORY_MEDIUM_RID ||
        !snap.userSid.equals(makeStandardUserSid()) ||
        snap.privilegesPresent != 0ULL) {
        ExitProcess(107);
    }

    // 2. Driver Load MUST BE DENIED with ERROR_PRIVILEGE_NOT_HELD (1314)
    if (LoadDriverMica("C:\\Windows\\System32\\drivers\\micacrypto.sys", "micacrypto") != 0) ExitProcess(108);
    if (GetLastError() != ERROR_PRIV_NOT_HELD_VAL) ExitProcess(109);

    // 3. HKLM\SYSTEM\MicaNT Read MUST SUCCEED, Write & Delete MUST BE DENIED (ERROR_ACCESS_DENIED = 5)
    void* hKey = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE_VAL, L"SYSTEM\\MicaNT", 0, MICA_KEY_READ, &hKey) != 0 || !hKey) ExitProcess(110);

    uint32_t regType = 0;
    uint8_t valBuf[64]{};
    uint32_t valLen = sizeof(valBuf);
    if (RegQueryValueExW(hKey, L"SrmReadProbe", nullptr, &regType, valBuf, &valLen) != 0) {
        RegCloseKey(hKey);
        ExitProcess(111);
    }
    const wchar_t badVal[] = L"BlockedWrite";
    int32_t setRc = RegSetValueExW(hKey, L"SrmBlocked", 0, 1u,
                                   reinterpret_cast<const uint8_t*>(badVal), sizeof(badVal));
    if (setRc != static_cast<int32_t>(ERROR_ACCESS_DENIED_VAL)) {
        RegCloseKey(hKey);
        ExitProcess(112);
    }
    int32_t delRc = RegDeleteValueW(hKey, L"SrmReadProbe");
    RegCloseKey(hKey);
    if (delRc != static_cast<int32_t>(ERROR_ACCESS_DENIED_VAL)) ExitProcess(113);

    void* hBlockedSub = nullptr;
    uint32_t subDisp = 0;
    int32_t creRc = RegCreateKeyExW(HKEY_LOCAL_MACHINE_VAL, L"SYSTEM\\MicaNT\\BlockedSub", 0, nullptr, 0,
                                    MICA_KEY_ALL_ACCESS, nullptr, &hBlockedSub, &subDisp);
    if (creRc != static_cast<int32_t>(ERROR_ACCESS_DENIED_VAL)) {
        if (hBlockedSub) RegCloseKey(hBlockedSub);
        ExitProcess(122);
    }

    // 4. Protected System File C:\MicaNT\system.ini: Read MUST SUCCEED, Write & Delete MUST BE DENIED (5)
    void* hRead = CreateFileW(L"C:\\MicaNT\\system.ini", GENERIC_READ, 1u, nullptr, OPEN_EXISTING, 0x80u, nullptr);
    if (hRead == reinterpret_cast<void*>(-1)) ExitProcess(114);
    char fileBuf[64]{};
    uint32_t nRead = 0;
    int32_t rOk = ReadFile(hRead, fileBuf, sizeof(fileBuf) - 1, &nRead, nullptr);
    CloseHandle(hRead);
    if (!rOk || nRead < 8 || !ContainsSubstr(fileBuf, "MicaNT")) ExitProcess(115);

    void* hWrite = CreateFileW(L"C:\\MicaNT\\system.ini", GENERIC_WRITE, 0u, nullptr, OPEN_EXISTING, 0x80u, nullptr);
    if (hWrite != reinterpret_cast<void*>(-1)) { CloseHandle(hWrite); ExitProcess(116); }
    if (GetLastError() != ERROR_ACCESS_DENIED_VAL) ExitProcess(117);

    if (DeleteFileW(L"C:\\MicaNT\\system.ini") != 0) ExitProcess(118);
    if (GetLastError() != ERROR_ACCESS_DENIED_VAL) ExitProcess(119);

    // 5. Cross-Process Parent Elevated SYSTEM Token Open MUST BE DENIED (ERROR_ACCESS_DENIED = 5)
    if (parentPid != 0) {
        void* hParentTok = nullptr;
        if (OpenProcessToken(reinterpret_cast<void*>(static_cast<uintptr_t>(parentPid)), MICA_TOKEN_QUERY, &hParentTok) != 0) {
            if (hParentTok) CloseHandle(hParentTok);
            ExitProcess(120);
        }
        if (GetLastError() != ERROR_ACCESS_DENIED_VAL) ExitProcess(121);
    }

    ExitProcess(0);
}

// ============================================================================
// Child Mode 2: /token-crash
// Opens 3 token handles (own token + 2 duplicated/filtered tokens) and faults (#PF)!
// ============================================================================
static void RunTokenCrashChild() noexcept {
    using namespace micant::abi;
    void* hOwn = nullptr;
    void* hDup1 = nullptr;
    void* hDup2 = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), MICA_TOKEN_ALL_ACCESS, &hOwn) || !hOwn) ExitProcess(201);
    if (!DuplicateTokenEx(hOwn, MICA_TOKEN_ALL_ACCESS, nullptr, 2u, MICA_TOKEN_PRIMARY, &hDup1) || !hDup1) ExitProcess(202);
    if (!DuplicateTokenEx(hOwn, MICA_TOKEN_QUERY, nullptr, 2u, MICA_TOKEN_PRIMARY, &hDup2) || !hDup2) ExitProcess(203);

    // Deliberate Ring-3 #PF (0xC0000005) while holding 3 live kernel token handles!
    volatile uint32_t* bad = reinterpret_cast<volatile uint32_t*>(0x1000ULL);
    *bad = 0xDEADBEEFu;
    ExitProcess(204);
}

} // anonymous namespace

extern "C" void WinMainEntry() {
    using namespace micant::abi;

    const char* cmd = GetCommandLineA();
    if (ContainsSubstr(cmd, "/restricted-child")) {
        RunRestrictedChild(ParseDecimalAfter(cmd, "/restricted-child "));
        return;
    }
    if (ContainsSubstr(cmd, "/token-crash")) {
        RunTokenCrashChild();
        return;
    }

    PrintLine("=== MicaNT Milestone 38: Security Reference Monitor (Se) Tokens, Privileges & SeAccessCheck ===");

    MicaSrmTelemetry telBaseline{};
    if (!QuerySecurityTelemetryMica(&telBaseline)) {
        PrintLine("[FAIL] Baseline QuerySecurityTelemetryMica failed!");
        ExitProcess(1);
    }

    // ------------------------------------------------------------------------
    // Test 1: Primary SYSTEM Token Inspection + Live AdjustTokenPrivileges Gate
    // ------------------------------------------------------------------------
    void* hSysTok = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), MICA_TOKEN_ALL_ACCESS, &hSysTok) || !hSysTok) {
        PrintLine("[Test 1] FAIL: OpenProcessToken failed!");
        ExitProcess(10);
    }

    MicaSid userSid{};
    uint32_t retLen = 0, elev = 0, elevType = 0, isRestr = 99;
    MicaSidAndAttributes ilLabel{};
    int32_t isAdminMember = 0;
    const MicaSid adminsSid = makeAdministratorsSid();
    if (!GetTokenInformation(hSysTok, MICA_TOKEN_INFO_USER, &userSid, sizeof(userSid), &retLen) ||
        !userSid.equals(makeLocalSystemSid()) ||
        !GetTokenInformation(hSysTok, MICA_TOKEN_INFO_ELEVATION, &elev, sizeof(elev), &retLen) || elev != 1u ||
        !GetTokenInformation(hSysTok, MICA_TOKEN_INFO_ELEVATION_TYPE, &elevType, sizeof(elevType), &retLen) || elevType != MICA_TOKEN_ELEVATION_TYPE_FULL ||
        !GetTokenInformation(hSysTok, MICA_TOKEN_INFO_IS_RESTRICTED, &isRestr, sizeof(isRestr), &retLen) || isRestr != 0u ||
        !GetTokenInformation(hSysTok, MICA_TOKEN_INFO_INTEGRITY_LEVEL, &ilLabel, sizeof(ilLabel), &retLen) ||
        ilLabel.sid.subAuthority[0] != MICA_SECURITY_MANDATORY_SYSTEM_RID ||
        !CheckTokenMembership(hSysTok, &adminsSid, &isAdminMember) || isAdminMember != 1) {
        PrintLine("[Test 1] FAIL: SYSTEM Token metadata mismatch!");
        CloseHandle(hSysTok);
        ExitProcess(11);
    }

    // Disable SeLoadDriverPrivilege -> NtLoadDriver MUST fail with ERROR_PRIVILEGE_NOT_HELD (1314)!
    Win32TokenPrivileges tp{};
    tp.privilegeCount = 1u;
    tp.privileges[0].luid.lowPart = MICA_SE_LOAD_DRIVER_PRIVILEGE;
    tp.privileges[0].attributes   = 0u; // Disable
    if (!AdjustTokenPrivileges(hSysTok, 0, &tp, sizeof(tp), nullptr, nullptr) || GetLastError() != ERROR_SUCCESS_VAL) {
        PrintLine("[Test 1] FAIL: Disable SeLoadDriverPrivilege failed!");
        CloseHandle(hSysTok);
        ExitProcess(12);
    }
    if (LoadDriverMica("C:\\Windows\\System32\\drivers\\micacrypto.sys", "micacrypto") != 0 ||
        GetLastError() != ERROR_PRIV_NOT_HELD_VAL) {
        PrintLine("[Test 1] FAIL: Disabled SeLoadDriverPrivilege did not block NtLoadDriver (1314)!");
        CloseHandle(hSysTok);
        ExitProcess(13);
    }

    // Re-enable SeLoadDriverPrivilege
    tp.privileges[0].attributes = MICA_SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(hSysTok, 0, &tp, sizeof(tp), nullptr, nullptr) || GetLastError() != ERROR_SUCCESS_VAL) {
        PrintLine("[Test 1] FAIL: Re-enable SeLoadDriverPrivilege failed!");
        CloseHandle(hSysTok);
        ExitProcess(14);
    }

    // Permanently remove SeCreateTokenPrivilege then attempt to re-enable -> MUST return 1 with ERROR_NOT_ALL_ASSIGNED (1300)!
    tp.privileges[0].luid.lowPart = MICA_SE_CREATE_TOKEN_PRIVILEGE;
    tp.privileges[0].attributes   = MICA_SE_PRIVILEGE_REMOVED;
    if (!AdjustTokenPrivileges(hSysTok, 0, &tp, sizeof(tp), nullptr, nullptr)) {
        PrintLine("[Test 1] FAIL: Remove SeCreateTokenPrivilege failed!");
        CloseHandle(hSysTok);
        ExitProcess(15);
    }
    tp.privileges[0].attributes = MICA_SE_PRIVILEGE_ENABLED;
    if (!AdjustTokenPrivileges(hSysTok, 0, &tp, sizeof(tp), nullptr, nullptr) ||
        GetLastError() != ERROR_NOT_ALL_ASSIGNED_VAL) {
        PrintLine("[Test 1] FAIL: Enabling removed privilege did not yield ERROR_NOT_ALL_ASSIGNED (1300)!");
        CloseHandle(hSysTok);
        ExitProcess(16);
    }

    PrintLine("[Test 1] SYSTEM Token (S-1-5-18 IL=0x4000) + AdjustTokenPrivileges (1314 & 1300) PASS!");

    // ------------------------------------------------------------------------
    // Test 2: Ring-0 SeAccessCheck Matrix + Restricted Token + MIC NO_WRITE_UP
    // ------------------------------------------------------------------------
    MicaFilterTokenReq fReq{};
    fReq.existingTokenHandle = reinterpret_cast<uint64_t>(hSysTok);
    fReq.flags               = MICA_FILTER_LUA_TOKEN | MICA_FILTER_DISABLE_MAX_PRIVILEGE |
                               MICA_FILTER_SET_INTEGRITY_LEVEL | MICA_FILTER_SET_STANDARD_USER;
    fReq.desiredAccess       = MICA_TOKEN_ALL_ACCESS;
    fReq.newTokenType        = MICA_TOKEN_PRIMARY;
    fReq.newIntegrityRid     = MICA_SECURITY_MANDATORY_MEDIUM_RID;
    if (!FilterTokenMica(&fReq) || fReq.outNewTokenHandle == 0) {
        PrintLine("[Test 2] FAIL: FilterTokenMica (LUA Medium-IL) failed!");
        CloseHandle(hSysTok);
        ExitProcess(20);
    }
    void* hMedTok = reinterpret_cast<void*>(fReq.outNewTokenHandle);

    // Non-Escalation Guard: Raising Medium-IL token up to High-IL MUST fail with ERROR_ACCESS_DENIED (5)!
    MicaFilterTokenReq escReq{};
    escReq.existingTokenHandle = reinterpret_cast<uint64_t>(hMedTok);
    escReq.flags               = MICA_FILTER_SET_INTEGRITY_LEVEL;
    escReq.desiredAccess       = MICA_TOKEN_ALL_ACCESS;
    escReq.newTokenType        = MICA_TOKEN_PRIMARY;
    escReq.newIntegrityRid     = MICA_SECURITY_MANDATORY_HIGH_RID;
    if (FilterTokenMica(&escReq) != 0 || GetLastError() != ERROR_ACCESS_DENIED_VAL) {
        PrintLine("[Test 2] FAIL: Integrity elevation guard failed!");
        CloseHandle(hMedTok);
        CloseHandle(hSysTok);
        ExitProcess(21);
    }

    int32_t medAdmin = 1;
    if (!CheckTokenMembership(hMedTok, &adminsSid, &medAdmin) || medAdmin != 0) {
        PrintLine("[Test 2] FAIL: Restricted LUA token still reports Admin membership!");
        CloseHandle(hMedTok);
        CloseHandle(hSysTok);
        ExitProcess(22);
    }

    uint32_t granted = 0;
    int32_t  allowed = 0;

    // Case 2a: NULL DACL -> Medium token GRANTED GENERIC_WRITE
    MicaSecurityDescriptor sdNull{};
    sdNull.control = 0u; // NULL DACL
    sdNull.mandatoryIntegrityRid = MICA_SECURITY_MANDATORY_LOW_RID;
    if (!AccessCheckMica(hMedTok, &sdNull, MICA_ACCESS_GENERIC_WRITE, &granted, &allowed) || allowed != 1) {
        PrintLine("[Test 2] FAIL: NULL DACL should allow!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(23);
    }

    // Case 2b: Empty DACL (SE_DACL_PRESENT, aceCount=0) -> Even SYSTEM DENIED!
    MicaSecurityDescriptor sdEmpty{};
    sdEmpty.control = MICA_SE_DACL_PRESENT;
    sdEmpty.ownerSid = makeStandardUserSid(); // not SYSTEM
    sdEmpty.dacl.aceCount = 0u;
    if (!AccessCheckMica(hSysTok, &sdEmpty, MICA_ACCESS_GENERIC_READ, &granted, &allowed) || allowed != 0) {
        PrintLine("[Test 2] FAIL: Empty DACL should deny all!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(24);
    }

    // Case 2c: Explicit DENY (Administrators GENERIC_WRITE) before ALLOW (Everyone GENERIC_ALL)
    // Authentic NT rule: hMedTok has Administrators as USE_FOR_DENY_ONLY -> MUST STILL BE DENIED WRITE, GRANTED READ!
    MicaSecurityDescriptor sdDeny{};
    sdDeny.control = MICA_SE_DACL_PRESENT;
    sdDeny.ownerSid = makeLocalSystemSid();
    sdDeny.mandatoryIntegrityRid = MICA_SECURITY_MANDATORY_LOW_RID;
    sdDeny.dacl.aceCount = 2u;
    sdDeny.dacl.aces[0].aceType    = MICA_ACCESS_DENIED_ACE_TYPE;
    sdDeny.dacl.aces[0].accessMask = MICA_ACCESS_GENERIC_WRITE;
    sdDeny.dacl.aces[0].sid        = makeAdministratorsSid();
    sdDeny.dacl.aces[1].aceType    = MICA_ACCESS_ALLOWED_ACE_TYPE;
    sdDeny.dacl.aces[1].accessMask = MICA_ACCESS_GENERIC_ALL;
    sdDeny.dacl.aces[1].sid        = makeWorldSid();
    if (!AccessCheckMica(hMedTok, &sdDeny, MICA_ACCESS_GENERIC_WRITE, &granted, &allowed) || allowed != 0) {
        PrintLine("[Test 2] FAIL: USE_FOR_DENY_ONLY Admins SID failed to trigger DENY ACE!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(25);
    }
    if (!AccessCheckMica(hMedTok, &sdDeny, MICA_ACCESS_GENERIC_READ, &granted, &allowed) || allowed != 1) {
        PrintLine("[Test 2] FAIL: READ should succeed past WRITE-only DENY ACE!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(26);
    }

    // Case 2d: Mandatory Integrity NO_WRITE_UP (SD IL=HIGH + Allow Everyone Full -> Med IL READ OK, WRITE DENIED!)
    MicaSecurityDescriptor sdHighIl{};
    sdHighIl.control = MICA_SE_DACL_PRESENT;
    sdHighIl.ownerSid = makeLocalSystemSid();
    sdHighIl.mandatoryIntegrityRid = MICA_SECURITY_MANDATORY_HIGH_RID;
    sdHighIl.dacl.aceCount = 1u;
    sdHighIl.dacl.aces[0].aceType    = MICA_ACCESS_ALLOWED_ACE_TYPE;
    sdHighIl.dacl.aces[0].accessMask = MICA_ACCESS_GENERIC_ALL;
    sdHighIl.dacl.aces[0].sid        = makeWorldSid();
    if (!AccessCheckMica(hMedTok, &sdHighIl, MICA_ACCESS_GENERIC_WRITE, &granted, &allowed) || allowed != 0) {
        PrintLine("[Test 2] FAIL: Mandatory Integrity NO_WRITE_UP did not block Med->High write!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(27);
    }
    if (!AccessCheckMica(hMedTok, &sdHighIl, MICA_ACCESS_GENERIC_READ, &granted, &allowed) || allowed != 1) {
        PrintLine("[Test 2] FAIL: Med->High READ should succeed!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(28);
    }

    // Case 2e: Restricted Token Dual-Pass SID Check (CreateRestrictedToken with Restricting SID = Everyone)
    MicaSidAndAttributes restrictList[1]{};
    restrictList[0].sid = makeWorldSid();
    void* hDualTok = nullptr;
    if (!CreateRestrictedToken(hMedTok, MICA_FILTER_DISABLE_MAX_PRIVILEGE, 0, nullptr, 0, nullptr, 1, restrictList, &hDualTok) || !hDualTok) {
        PrintLine("[Test 2] FAIL: CreateRestrictedToken (Restricting SID) failed!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(29);
    }
    MicaSecurityDescriptor sdUserOnly{};
    sdUserOnly.control = MICA_SE_DACL_PRESENT;
    sdUserOnly.ownerSid = makeLocalSystemSid();
    sdUserOnly.mandatoryIntegrityRid = MICA_SECURITY_MANDATORY_LOW_RID;
    sdUserOnly.dacl.aceCount = 1u;
    sdUserOnly.dacl.aces[0].aceType    = MICA_ACCESS_ALLOWED_ACE_TYPE;
    sdUserOnly.dacl.aces[0].accessMask = MICA_ACCESS_GENERIC_READ;
    sdUserOnly.dacl.aces[0].sid        = makeStandardUserSid(); // Primary matches, Restricting [Everyone] does NOT!
    if (!AccessCheckMica(hDualTok, &sdUserOnly, MICA_ACCESS_GENERIC_READ, &granted, &allowed) || allowed != 0) {
        PrintLine("[Test 2] FAIL: Restricted SID dual-pass check did not deny!");
        CloseHandle(hDualTok); CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(30);
    }
    CloseHandle(hDualTok);

    PrintLine("[Test 2] Ring-0 SeAccessCheck (NULL/Empty DACL + USE_FOR_DENY_ONLY + MIC NO_WRITE_UP + Dual-SID) PASS!");

    // ------------------------------------------------------------------------
    // Test 3: CreateProcessAsUserW Cross-CR3 Restricted Child Kernel Enforcement
    // ------------------------------------------------------------------------
    // Ensure HKLM\SYSTEM\MicaNT exists & write a temporary probe value as SYSTEM so restricted child proves Read=OK & Create/Write/Del=DENIED!
    void* hRegKey = nullptr;
    uint32_t regDisp = 0;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE_VAL, L"SYSTEM\\MicaNT", 0, nullptr, 0,
                        MICA_KEY_ALL_ACCESS, nullptr, &hRegKey, &regDisp) != 0 || !hRegKey) {
        PrintLine("[Test 3] FAIL: SYSTEM RegCreateKeyExW failed!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(31);
    }
    const wchar_t probeStr[] = L"M38-SRM-OK";
    if (RegSetValueExW(hRegKey, L"SrmReadProbe", 0, 1u,
                       reinterpret_cast<const uint8_t*>(probeStr), sizeof(probeStr)) != 0) {
        PrintLine("[Test 3] FAIL: SYSTEM RegSetValueExW failed!");
        RegCloseKey(hRegKey); CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(32);
    }

    wchar_t childCmd[128]{};
    BuildWideCmdWithPid(childCmd, 128, L"win32_srm_security_test.exe /restricted-child ", GetCurrentProcessId());
    ProcessInformation pi{};
    if (!CreateProcessAsUserW(
            hMedTok, L"C:\\Windows\\System32\\win32_srm_security_test.exe", childCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintLine("[Test 3] FAIL: CreateProcessAsUserW failed!");
        RegDeleteValueW(hRegKey, L"SrmReadProbe"); RegCloseKey(hRegKey);
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(33);
    }
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t childExit = 999u;
    GetExitCodeProcess(pi.hProcess, &childExit);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    // Clean up temporary probe registry value as SYSTEM
    RegDeleteValueW(hRegKey, L"SrmReadProbe");
    RegCloseKey(hRegKey);

    if (childExit != 0u) {
        char emsg[128]{};
        AppendStr(emsg, sizeof(emsg), "[Test 3] FAIL: Restricted child exited with code=");
        AppendU32(emsg, sizeof(emsg), childExit);
        PrintLine(emsg);
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(34);
    }

    PrintLine("[Test 3] CreateProcessAsUserW Restricted Child (Driver 1314 + Reg/File Write 5 + ParentToken 5) PASS!");

    // ------------------------------------------------------------------------
    // Test 4: Crash-Isolated Child Holding 3 Open Token Handles (#PF 0xC0000005)
    // ------------------------------------------------------------------------
    wchar_t crashCmd[] = L"win32_srm_security_test.exe /token-crash";
    ProcessInformation cpi{};
    if (!CreateProcessW(
            L"C:\\Windows\\System32\\win32_srm_security_test.exe", crashCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &cpi)) {
        PrintLine("[Test 4] FAIL: Spawn /token-crash child failed!");
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(40);
    }
    WaitForSingleObject(cpi.hProcess, INFINITE_MS);
    uint32_t crashExit = 0;
    GetExitCodeProcess(cpi.hProcess, &crashExit);
    CloseHandle(cpi.hProcess);
    CloseHandle(cpi.hThread);
    if (crashExit != 0xC0000005u) {
        char emsg[128]{};
        AppendStr(emsg, sizeof(emsg), "[Test 4] FAIL: Expected crash 0xC0000005, got ");
        AppendHex32(emsg, sizeof(emsg), crashExit);
        PrintLine(emsg);
        CloseHandle(hMedTok); CloseHandle(hSysTok); ExitProcess(41);
    }

    PrintLine("[Test 4] Crash-Isolated Token Holder (0xC0000005) -> All 3 Token Handles + Primary Token Reclaimed PASS!");

    // ------------------------------------------------------------------------
    // Test 5: Zero-Leak SRM Telemetry Audit
    // ------------------------------------------------------------------------
    CloseHandle(hMedTok);
    CloseHandle(hSysTok);

    MicaSrmTelemetry telAfter{};
    if (!QuerySecurityTelemetryMica(&telAfter)) {
        PrintLine("[Test 5] FAIL: Final QuerySecurityTelemetryMica failed!");
        ExitProcess(50);
    }

    if (telAfter.activeTokenHandles != 0u ||
        telAfter.activeTokens != telBaseline.activeTokens ||
        telAfter.totalAccessChecks < 8u ||
        telAfter.totalAccessDenials < 6u ||
        telAfter.totalPrivilegeDenials < 2u ||
        telAfter.totalMandatoryLabelDenials < 2u) {
        char emsg[192]{};
        AppendStr(emsg, sizeof(emsg), "[Test 5] FAIL: Leak or telemetry mismatch! Tok=");
        AppendU32(emsg, sizeof(emsg), telAfter.activeTokens);
        AppendStr(emsg, sizeof(emsg), "/");
        AppendU32(emsg, sizeof(emsg), telBaseline.activeTokens);
        AppendStr(emsg, sizeof(emsg), " H=");
        AppendU32(emsg, sizeof(emsg), telAfter.activeTokenHandles);
        AppendStr(emsg, sizeof(emsg), " AC=");
        AppendU32(emsg, sizeof(emsg), static_cast<uint32_t>(telAfter.totalAccessChecks));
        AppendStr(emsg, sizeof(emsg), " Deny=");
        AppendU32(emsg, sizeof(emsg), static_cast<uint32_t>(telAfter.totalAccessDenials));
        AppendStr(emsg, sizeof(emsg), " PrivD=");
        AppendU32(emsg, sizeof(emsg), static_cast<uint32_t>(telAfter.totalPrivilegeDenials));
        AppendStr(emsg, sizeof(emsg), " MicD=");
        AppendU32(emsg, sizeof(emsg), static_cast<uint32_t>(telAfter.totalMandatoryLabelDenials));
        PrintLine(emsg);
        ExitProcess(51);
    }

    char okLine[192]{};
    AppendStr(okLine, sizeof(okLine), "[Test 5] Zero-Leak SRM Audit PASS! (TokH=0 AC=");
    AppendU32(okLine, sizeof(okLine), static_cast<uint32_t>(telAfter.totalAccessChecks));
    AppendStr(okLine, sizeof(okLine), " Deny=");
    AppendU32(okLine, sizeof(okLine), static_cast<uint32_t>(telAfter.totalAccessDenials));
    AppendStr(okLine, sizeof(okLine), " PrivDeny=");
    AppendU32(okLine, sizeof(okLine), static_cast<uint32_t>(telAfter.totalPrivilegeDenials));
    AppendStr(okLine, sizeof(okLine), " MicDeny=");
    AppendU32(okLine, sizeof(okLine), static_cast<uint32_t>(telAfter.totalMandatoryLabelDenials));
    AppendStr(okLine, sizeof(okLine), ")");
    PrintLine(okLine);

    PrintLine("[win32_srm_security_test] ALL MILESTONE 38 SECURITY REFERENCE MONITOR TESTS PASSED!");
    ExitProcess(0);
}
