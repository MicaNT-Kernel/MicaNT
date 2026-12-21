/**
 * @file win32_proc_env71_test.cpp
 * @brief Milestone 71 Bare-Metal Hardware Suite (8 Tests, 0 Direct Syscalls, -Wall -Wextra -Werror):
 *        Sovereign userenv.dll (24 Known DLLs), Upgraded Live-FS shlwapi.dll,
 *        Ring-0 PEB Environment & CWD Inheritance, CREATE_SUSPENDED Pre-Exec Memory Patching,
 *        Unmodified Retail C++23 Shell/Env/Subprocess App, & Landmark 200-Export WDK!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/proc_env.hpp"

extern "C" {

// --- Minimal Win32 Types ---
struct SecAttr { uint32_t nLength; void* lpSecurityDescriptor; int32_t bInheritHandle; };
struct StartupInfoW {
    uint32_t cb, pad0; wchar_t *r0, *r1, *r2;
    uint32_t a, b, c, d, e, f, g, dwFlags;
    uint16_t show, cb2; uint32_t pad1; uint8_t* r3;
    void *hStdInput, *hStdOutput, *hStdError;
};
struct ProcessInfo { void* hProcess; void* hThread; uint32_t dwProcessId; uint32_t dwThreadId; };
struct UserProfileInfoW {
    uint32_t dwSize, dwFlags;
    const wchar_t *lpUserName, *lpProfilePath, *lpDefaultPath, *lpServerName, *lpPolicyPath;
    void* hProfile;
};

// --- Dynamic Imports: kernel32.dll ---
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* outWritten, void* ov) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* outRead, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* h) noexcept;
__declspec(dllimport) int32_t  DeleteFileW(const wchar_t* path) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t code) noexcept;
__declspec(dllimport) uint32_t GetLastError() noexcept;
__declspec(dllimport) void*    GetCurrentProcess() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) const wchar_t* GetCommandLineW() noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, SecAttr* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(
    const wchar_t* app, wchar_t* cmd, void* pa, void* ta, int32_t inh, uint32_t flags,
    void* env, const wchar_t* cwd, void* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) int32_t  CreateProcessA(
    const char* app, char* cmd, void* pa, void* ta, int32_t inh, uint32_t flags,
    void* env, const char* cwd, void* si, ProcessInfo* pi
) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* h, uint32_t ms) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* h, uint32_t* code) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stack, uint32_t (*fn)(void*), void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t SuspendThread(void* hThread) noexcept;
__declspec(dllimport) uint32_t ResumeThread(void* hThread) noexcept;
__declspec(dllimport) int32_t  ReadProcessMemory(void* hProc, const void* base, void* buf, size_t sz, size_t* outRead) noexcept;
__declspec(dllimport) int32_t  WriteProcessMemory(void* hProc, void* base, const void* buf, size_t sz, size_t* outWritten) noexcept;
__declspec(dllimport) uint32_t GetEnvironmentVariableW(const wchar_t* name, wchar_t* buf, uint32_t n) noexcept;
__declspec(dllimport) int32_t  SetEnvironmentVariableW(const wchar_t* name, const wchar_t* val) noexcept;
__declspec(dllimport) uint32_t ExpandEnvironmentStringsW(const wchar_t* src, wchar_t* dst, uint32_t n) noexcept;
__declspec(dllimport) uint32_t ExpandEnvironmentStringsA(const char* src, char* dst, uint32_t n) noexcept;
__declspec(dllimport) char*    GetEnvironmentStringsA() noexcept;
__declspec(dllimport) int32_t  FreeEnvironmentStringsA(char* blk) noexcept;
__declspec(dllimport) uint32_t GetCurrentDirectoryW(uint32_t n, wchar_t* buf) noexcept;
__declspec(dllimport) int32_t  SetCurrentDirectoryW(const wchar_t* path) noexcept;
__declspec(dllimport) uint32_t SearchPathW(const wchar_t* p, const wchar_t* f, const wchar_t* e, uint32_t n, wchar_t* b, wchar_t** fp) noexcept;
__declspec(dllimport) uint32_t SearchPathA(const char* p, const char* f, const char* e, uint32_t n, char* b, char** fp) noexcept;
__declspec(dllimport) uint32_t GetTempPathW(uint32_t n, wchar_t* buf) noexcept;
__declspec(dllimport) uint32_t GetTempFileNameW(const wchar_t* p, const wchar_t* pref, uint32_t uniq, wchar_t* out) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t  QueryProcEnv71TelemetryMica(micant::abi::MicaProcEnv71Telemetry* outTel) noexcept;
__declspec(dllimport) int32_t  QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* outTel) noexcept;

// --- Dynamic Imports: advapi32.dll ---
__declspec(dllimport) int32_t  OpenProcessToken(void* hProc, uint32_t desiredAccess, void** outTok) noexcept;

// --- Dynamic Imports: userenv.dll (24th Known DLL!) ---
__declspec(dllimport) int32_t  GetUserProfileDirectoryW(void* hTok, wchar_t* dst, uint32_t* cch) noexcept;
__declspec(dllimport) int32_t  GetUserProfileDirectoryA(void* hTok, char* dst, uint32_t* cch) noexcept;
__declspec(dllimport) int32_t  GetAllUsersProfileDirectoryW(wchar_t* dst, uint32_t* cch) noexcept;
__declspec(dllimport) int32_t  GetDefaultUserProfileDirectoryW(wchar_t* dst, uint32_t* cch) noexcept;
__declspec(dllimport) int32_t  GetProfilesDirectoryW(wchar_t* dst, uint32_t* cch) noexcept;
__declspec(dllimport) int32_t  GetProfileType(uint32_t* dwFlags) noexcept;
__declspec(dllimport) int32_t  CreateEnvironmentBlock(void** lpEnv, void* hTok, int32_t bInherit) noexcept;
__declspec(dllimport) int32_t  DestroyEnvironmentBlock(void* lpEnv) noexcept;
__declspec(dllimport) int32_t  ExpandEnvironmentStringsForUserW(void* hTok, const wchar_t* src, wchar_t* dst, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  ExpandEnvironmentStringsForUserA(void* hTok, const char* src, char* dst, uint32_t sz) noexcept;
__declspec(dllimport) int32_t  LoadUserProfileW(void* hTok, UserProfileInfoW* info) noexcept;
__declspec(dllimport) int32_t  UnloadUserProfile(void* hTok, void* hProf) noexcept;

// --- Dynamic Imports: shlwapi.dll ---
__declspec(dllimport) int32_t  PathFileExistsW(const wchar_t* p) noexcept;
__declspec(dllimport) int32_t  PathFileExistsA(const char* p) noexcept;
__declspec(dllimport) int32_t  PathIsDirectoryW(const wchar_t* p) noexcept;
__declspec(dllimport) int32_t  PathIsDirectoryA(const char* p) noexcept;
__declspec(dllimport) int32_t  PathIsRelativeW(const wchar_t* p) noexcept;
__declspec(dllimport) int32_t  PathIsRootW(const wchar_t* p) noexcept;
__declspec(dllimport) int32_t  PathCanonicalizeW(wchar_t* dst, const wchar_t* src) noexcept;
__declspec(dllimport) wchar_t* PathCombineW(wchar_t* dst, const wchar_t* dir, const wchar_t* file) noexcept;
__declspec(dllimport) int32_t  PathAppendW(wchar_t* path, const wchar_t* more) noexcept;
__declspec(dllimport) int32_t  PathRemoveFileSpecW(wchar_t* path) noexcept;
__declspec(dllimport) void     PathStripPathW(wchar_t* path) noexcept;
__declspec(dllimport) void     PathRemoveExtensionW(wchar_t* path) noexcept;
__declspec(dllimport) int32_t  PathRenameExtensionW(wchar_t* path, const wchar_t* ext) noexcept;
__declspec(dllimport) wchar_t* PathAddBackslashW(wchar_t* path) noexcept;
__declspec(dllimport) wchar_t* PathRemoveBackslashW(wchar_t* path) noexcept;
__declspec(dllimport) int32_t  PathMatchSpecW(const wchar_t* file, const wchar_t* spec) noexcept;
__declspec(dllimport) int32_t  StrCmpIW(const wchar_t* a, const wchar_t* b) noexcept;
__declspec(dllimport) wchar_t* StrStrIW(const wchar_t* hay, const wchar_t* needle) noexcept;
__declspec(dllimport) int32_t  UrlEscapeW(const wchar_t* url, wchar_t* esc, uint32_t* cch, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  UrlUnescapeW(wchar_t* url, wchar_t* unesc, uint32_t* cch, uint32_t flags) noexcept;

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

// Target memory word patched by parent via WriteProcessMemory BEFORE suspended child executes 1 instruction!
static volatile uint32_t g_suspPatchTarget = 0x11111111u;

namespace {

static char   s_outBuf[512]{};
static size_t s_outLen = 0u;

static void AppCh(char c) noexcept { if (s_outLen + 1u < sizeof(s_outBuf)) s_outBuf[s_outLen++] = c; }
static void AppStr(const char* s) noexcept { while (*s) AppCh(*s++); }
static void AppWStr(const wchar_t* s) noexcept { while (*s) AppCh(static_cast<char>(*s++ & 0xFFu)); }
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
static bool StrEq(const char* a, const char* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == '\0' && b[i] == '\0';
}
static bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    size_t i = 0u;
    while (a[i] && b[i]) { if (a[i] != b[i]) return false; ++i; }
    return a[i] == L'\0' && b[i] == L'\0';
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
static bool WContains(const wchar_t* hay, const wchar_t* needle) noexcept {
    if (!hay || !needle) return false;
    for (size_t i = 0u; hay[i]; ++i) {
        size_t j = 0u;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (needle[j] == 0) return true;
    }
    return false;
}
static bool EnvBlockContainsW(const wchar_t* blk, const wchar_t* kv) noexcept {
    if (!blk || !kv) return false;
    const wchar_t* p = blk;
    while (*p != 0) {
        if (WStrEq(p, kv)) return true;
        while (*p != 0) ++p;
        ++p;
    }
    return false;
}

struct ApResumeCtx {
    void*             hThread;
    volatile uint32_t cpuId;
    volatile uint32_t prevSuspend;
};

static uint32_t ApResumeWorker(void* arg) noexcept {
    auto* c = static_cast<ApResumeCtx*>(arg);
    c->cpuId       = GetCurrentProcessorNumber();
    c->prevSuspend = ResumeThread(c->hThread);
    return 0u;
}

} // namespace

void mainCRTStartup() noexcept {
    const wchar_t* cmdW = GetCommandLineW();
    void* hOut = GetStdHandle(0xFFFFFFF5u);

    // Child mode 1: report inherited/custom Environment & CWD over redirected stdout pipe
    if (WContains(cmdW, L"/child-env")) {
        wchar_t vInh[64]{}, vCus[64]{}, cwd[260]{};
        uint32_t lInh = GetEnvironmentVariableW(L"MICANT_INH_71", vInh, 64u);
        uint32_t lCus = GetEnvironmentVariableW(L"MICANT_CUS_71", vCus, 64u);
        (void)GetCurrentDirectoryW(260u, cwd);
        AppStr("INH="); AppWStr(lInh > 0u ? vInh : L"NONE");
        AppStr("|CUS="); AppWStr(lCus > 0u ? vCus : L"NONE");
        AppStr("|CWD="); AppWStr(cwd);
        AppStr("\r\n");
        Flush(hOut);
        ExitProcess(0x7Bu);
    }

    // Child mode 2: verify parent WriteProcessMemory patch arrived while suspended BEFORE 1st instruction!
    if (WContains(cmdW, L"/child-susp")) {
        uint32_t observed = g_suspPatchTarget;
        ExitProcess((observed == 0x71717171u) ? 0x7Cu : 0xEEu);
    }

    uint32_t pass = 0u;
    constexpr uint32_t total = 8u;

    AppStr("=== [MILESTONE 71] USERENV, SHLWAPI, PEB ENV/CWD, CREATE_SUSPENDED & 200-WDK SUITE ===\r\n");
    Flush(hOut);

    // ------------------------------------------------------------------------
    // TEST 1: Sovereign userenv.dll (24th Known DLL)
    // ------------------------------------------------------------------------
    {
        void* hTok = nullptr;
        bool tokOk = (OpenProcessToken(GetCurrentProcess(), 0x0008u, &hTok) != 0 && hTok != nullptr);

        uint32_t szProbe = 4u;
        wchar_t tiny[4]{};
        bool probe122 = (tokOk && GetUserProfileDirectoryW(hTok, tiny, &szProbe) == 0 &&
                         GetLastError() == 122u && szProbe == 23u);

        wchar_t upW[64]{}, allW[64]{}, defW[64]{}, profsW[64]{};
        char upA[64]{};
        uint32_t cUpW = 64u, cUpA = 64u, cAll = 64u, cDef = 64u, cProfs = 64u, pType = 99u;
        bool dirsOk = probe122 &&
                      GetUserProfileDirectoryW(hTok, upW, &cUpW) != 0 && WStrEq(upW, L"C:\\Users\\Administrator") &&
                      GetUserProfileDirectoryA(hTok, upA, &cUpA) != 0 && StrEq(upA, "C:\\Users\\Administrator") &&
                      GetAllUsersProfileDirectoryW(allW, &cAll) != 0 && WStrEq(allW, L"C:\\ProgramData") &&
                      GetDefaultUserProfileDirectoryW(defW, &cDef) != 0 && WStrEq(defW, L"C:\\Users\\Default") &&
                      GetProfilesDirectoryW(profsW, &cProfs) != 0 && WStrEq(profsW, L"C:\\Users") &&
                      GetProfileType(&pType) != 0 && pType == 0u;

        (void)SetEnvironmentVariableW(L"MICANT_UENV_SEED", L"SEED71");
        void* envBlk = nullptr;
        bool blkOk = (CreateEnvironmentBlock(&envBlk, hTok, 1) != 0 && envBlk != nullptr &&
                      EnvBlockContainsW(static_cast<const wchar_t*>(envBlk), L"USERPROFILE=C:\\Users\\Administrator") &&
                      EnvBlockContainsW(static_cast<const wchar_t*>(envBlk), L"ALLUSERSPROFILE=C:\\ProgramData") &&
                      EnvBlockContainsW(static_cast<const wchar_t*>(envBlk), L"MICANT_UENV_SEED=SEED71") &&
                      DestroyEnvironmentBlock(envBlk) != 0);
        (void)SetEnvironmentVariableW(L"MICANT_UENV_SEED", nullptr);

        wchar_t expW[128]{}; char expA[128]{};
        bool expOk = (ExpandEnvironmentStringsForUserW(hTok, L"%USERPROFILE%\\%NO_SUCH_71%", expW, 128u) != 0 &&
                      WStrEq(expW, L"C:\\Users\\Administrator\\%NO_SUCH_71%") &&
                      ExpandEnvironmentStringsForUserA(hTok, "%ALLUSERSPROFILE%\\MicaNT", expA, 128u) != 0 &&
                      StrEq(expA, "C:\\ProgramData\\MicaNT"));

        UserProfileInfoW upi{};
        upi.dwSize = sizeof(upi);
        upi.lpUserName = L"Administrator";
        bool lpOk = (tokOk && LoadUserProfileW(hTok, &upi) != 0 && upi.hProfile != nullptr &&
                     UnloadUserProfile(hTok, upi.hProfile) != 0);
        if (hTok) CloseHandle(hTok);

        bool ok = dirsOk && blkOk && expOk && lpOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: Sovereign userenv.dll (dirs="); AppDec(dirsOk ? 1u : 0u);
        AppStr(" envBlk="); AppDec(blkOk ? 1u : 0u);
        AppStr(" expWA="); AppDec(expOk ? 1u : 0u);
        AppStr(" prof="); AppDec(lpOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 2: Upgraded shlwapi.dll Real NTFS Path, String & URL Engine
    // ------------------------------------------------------------------------
    {
        bool fsOk = (PathFileExistsW(L"C:\\Windows\\System32\\ntoskrnl.exe") == 1 &&
                     PathFileExistsA("C:\\Windows\\System32\\userenv.dll") == 1 &&
                     PathFileExistsW(L"C:\\Windows\\System32\\missing_71.bin") == 0 &&
                     PathIsDirectoryW(L"C:\\Windows\\System32") == 1 &&
                     PathIsDirectoryA("C:\\Windows\\System32\\ntoskrnl.exe") == 0);

        wchar_t pBuf[260]{}, cBuf[260]{};
        bool pathOpsOk = (PathCombineW(pBuf, L"C:\\Windows", L"System32\\..\\System32\\.\\cmd.exe") != nullptr &&
                          WStrEq(pBuf, L"C:\\Windows\\System32\\cmd.exe") &&
                          PathCanonicalizeW(cBuf, L"C:\\A\\B\\..\\C\\.\\D.txt") != 0 &&
                          WStrEq(cBuf, L"C:\\A\\C\\D.txt") &&
                          PathIsRelativeW(L"rel\\path") == 1 && PathIsRelativeW(L"C:\\abs") == 0 &&
                          PathIsRootW(L"C:\\") == 1 && PathIsRootW(L"C:\\Windows") == 0);

        PathRemoveFileSpecW(pBuf); // -> C:\Windows\System32
        bool mutOk = WStrEq(pBuf, L"C:\\Windows\\System32") &&
                     PathAddBackslashW(pBuf) != nullptr && WStrEq(pBuf, L"C:\\Windows\\System32\\") &&
                     PathRemoveBackslashW(pBuf) != nullptr && WStrEq(pBuf, L"C:\\Windows\\System32") &&
                     PathAppendW(pBuf, L"shlwapi.dll") != 0 && WStrEq(pBuf, L"C:\\Windows\\System32\\shlwapi.dll");
        PathRemoveExtensionW(pBuf);
        mutOk = mutOk && WStrEq(pBuf, L"C:\\Windows\\System32\\shlwapi") &&
                PathRenameExtensionW(pBuf, L".sys") != 0 && WStrEq(pBuf, L"C:\\Windows\\System32\\shlwapi.sys");
        PathStripPathW(pBuf);
        mutOk = mutOk && WStrEq(pBuf, L"shlwapi.sys");

        bool matchStrOk = (PathMatchSpecW(L"micadiag.sys", L"*.dll;*.sys") == 1 &&
                           PathMatchSpecW(L"micadiag.sys", L"*.exe;*.txt") == 0 &&
                           StrCmpIW(L"MicaNT", L"micant") == 0 &&
                           StrStrIW(L"Sovereign MicaNT Kernel", L"micant") != nullptr);

        wchar_t esc[128]{}, unesc[128]{};
        uint32_t cEsc = 128u, cUn = 128u;
        bool urlOk = (UrlEscapeW(L"http://mica.nt/a b?k=1", esc, &cEsc, 0u) == 0 &&
                      WStrEq(esc, L"http://mica.nt/a%20b?k=1") &&
                      UrlUnescapeW(esc, unesc, &cUn, 0u) == 0 &&
                      WStrEq(unesc, L"http://mica.nt/a b?k=1"));

        bool ok = fsOk && pathOpsOk && mutOk && matchStrOk && urlOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Upgraded shlwapi.dll (fs="); AppDec(fsOk ? 1u : 0u);
        AppStr(" canon="); AppDec(pathOpsOk ? 1u : 0u);
        AppStr(" mut="); AppDec(mutOk ? 1u : 0u);
        AppStr(" spec="); AppDec(matchStrOk ? 1u : 0u);
        AppStr(" url="); AppDec(urlOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 3: ExpandEnvironmentStrings, ANSI Env, SearchPath & GetTempFileName
    // ------------------------------------------------------------------------
    {
        wchar_t expW[128]{}; char expA[128]{};
        uint32_t needW = ExpandEnvironmentStringsW(L"%SYSTEMROOT%\\System32\\%KEEP_ME%", nullptr, 0u);
        uint32_t gotW  = ExpandEnvironmentStringsW(L"%SYSTEMROOT%\\System32\\%KEEP_ME%", expW, 128u);
        uint32_t gotA  = ExpandEnvironmentStringsA("%WINDIR%\\Temp", expA, 128u);
        bool expOk = (needW == gotW && gotW == 30u &&
                      WStrEq(expW, L"C:\\Windows\\System32\\%KEEP_ME%") &&
                      gotA == 16u && StrEq(expA, "C:\\Windows\\Temp"));

        char* aBlk = GetEnvironmentStringsA();
        bool aEnvOk = (aBlk != nullptr && aBlk[0] != '\0' && FreeEnvironmentStringsA(aBlk) != 0);

        wchar_t spW[260]{}; wchar_t* fpW = nullptr;
        char spA[260]{}; char* fpA = nullptr;
        uint32_t slW = SearchPathW(nullptr, L"cmd", L".exe", 260u, spW, &fpW);
        uint32_t slA = SearchPathA(nullptr, "userenv", ".dll", 260u, spA, &fpA);
        bool spOk = (slW > 0u && WStrEq(spW, L"C:\\Windows\\System32\\cmd.exe") && fpW && WStrEq(fpW, L"cmd.exe") &&
                     slA > 0u && StrEq(spA, "C:\\Windows\\System32\\userenv.dll") && fpA && StrEq(fpA, "userenv.dll"));

        // Verify GetTempPathW honors %TEMP% override + GetTempFileNameW creates & cleans real NTFS temp file
        (void)SetEnvironmentVariableW(L"TEMP", L"C:\\MicaNT");
        wchar_t tpOvr[128]{}, tpDef[128]{}, tfName[260]{};
        uint32_t lOvr = GetTempPathW(128u, tpOvr);
        (void)SetEnvironmentVariableW(L"TEMP", nullptr);
        uint32_t lDef = GetTempPathW(128u, tpDef);
        uint32_t tfId = GetTempFileNameW(tpDef, L"m71", 0u, tfName);
        bool tfCreated = (tfId != 0u && PathFileExistsW(tfName) == 1);
        if (tfId != 0u) (void)DeleteFileW(tfName);
        bool tmpOk = (lOvr > 0u && WStrEq(tpOvr, L"C:\\MicaNT\\") &&
                      lDef > 0u && WStrEq(tpDef, L"C:\\Windows\\Temp\\") && tfCreated);

        bool ok = expOk && aEnvOk && spOk && tmpOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: EnvExpand/SearchPath/TempFile (exp="); AppDec(expOk ? 1u : 0u);
        AppStr(" aEnv="); AppDec(aEnvOk ? 1u : 0u);
        AppStr(" search="); AppDec(spOk ? 1u : 0u);
        AppStr(" tmpId="); AppDec(tfId);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 4: Ring-0 PEB Environment & CWD Inheritance + Explicit Override
    // ------------------------------------------------------------------------
    {
        auto runEnvChild = [&](wchar_t* cmdLine, uint32_t flags, void* envBlk, const wchar_t* cwdArg,
                               char* outBuf, size_t outCap, uint32_t& outLen, uint32_t& outExit) noexcept -> bool {
            void* hRd = nullptr; void* hWr = nullptr;
            SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
            if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;
            StartupInfoW si{}; si.cb = sizeof(si); si.dwFlags = 0x100u; si.hStdOutput = hWr; si.hStdError = hWr;
            ProcessInfo pi{};
            bool ok = false;
            if (CreateProcessW(nullptr, cmdLine, nullptr, nullptr, 1, flags, envBlk, cwdArg, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 8000u);
                (void)GetExitCodeProcess(pi.hProcess, &outExit);
                outLen = 0u;
                uint32_t nr = 0u;
                while (outLen + 1u < outCap) {
                    if (!ReadFile(hRd, outBuf + outLen, static_cast<uint32_t>(outCap - 1u - outLen), &nr, nullptr) || nr == 0u) break;
                    outLen += nr;
                }
                outBuf[outLen] = '\0';
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                ok = true;
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
            return ok;
        };

        // Part A: Inherited parent Env & parent CWD (lpApplicationName=nullptr -> SearchPathW!)
        (void)SetEnvironmentVariableW(L"MICANT_INH_71", L"INHERITED_OK");
        (void)SetCurrentDirectoryW(L"C:\\Windows\\System32");
        wchar_t cmdA[] = L"win32_proc_env71_test.exe /child-env";
        char outA[256]{}; uint32_t lenA = 0u, exA = 0u;
        bool inhOk = runEnvChild(cmdA, 0u, nullptr, nullptr, outA, sizeof(outA), lenA, exA) &&
                     exA == 0x7Bu &&
                     ContainsStr(outA, lenA, "INH=INHERITED_OK|CUS=NONE|CWD=C:\\Windows\\System32");

        // Part B: Explicit custom UTF-16LE lpEnvironment + explicit lpCurrentDirectory=C:\MicaNT
        static constexpr wchar_t kCustEnv[] = L"MICANT_CUS_71=CUSTOM_BLK_OK\0SYSTEMROOT=C:\\Windows\0";
        wchar_t cmdB[] = L"win32_proc_env71_test.exe /child-env";
        char outB[256]{}; uint32_t lenB = 0u, exB = 0u;
        bool cusOk = runEnvChild(cmdB, micant::abi::MICA_CREATE_UNICODE_ENVIRONMENT,
                                 const_cast<wchar_t*>(kCustEnv), L"C:\\MicaNT",
                                 outB, sizeof(outB), lenB, exB) &&
                     exB == 0x7Bu &&
                     ContainsStr(outB, lenB, "INH=NONE|CUS=CUSTOM_BLK_OK|CWD=C:\\MicaNT");

        // Restore parent CWD & env cleanly
        (void)SetCurrentDirectoryW(L"C:\\");
        (void)SetEnvironmentVariableW(L"MICANT_INH_71", nullptr);

        bool ok = inhOk && cusOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Ring-0 PEB Env & CWD Inheritance (inh="); AppDec(inhOk ? 1u : 0u);
        AppStr(" custom="); AppDec(cusOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 5: CREATE_SUSPENDED Spawn + Pre-Exec Memory Patch + Multi-Suspend + AP Resume
    // ------------------------------------------------------------------------
    {
        ProcessInfo pi{};
        char cmdA[] = "win32_proc_env71_test.exe /child-susp";
        bool spawned = (CreateProcessA(nullptr, cmdA, nullptr, nullptr, 0,
                                       micant::abi::MICA_PROC_CREATE_SUSPENDED, nullptr, nullptr, nullptr, &pi) != 0);
        bool stayedSusp0 = false, susp2Ok = false, patchOk = false, stayedSusp1 = false, apResumeOk = false;
        uint32_t childExit = 0u, apCpu = 0u;
        if (spawned) {
            uint32_t w0 = WaitForSingleObject(pi.hProcess, 40u);
            uint32_t st0 = 0u;
            (void)GetExitCodeProcess(pi.hProcess, &st0);
            stayedSusp0 = (w0 == 0x102u /*WAIT_TIMEOUT*/ && st0 == 259u /*STILL_ACTIVE*/);

            // Bump primary suspendCount 1 -> 2
            uint32_t pSusp = SuspendThread(pi.hThread);
            susp2Ok = (pSusp == 1u);

            // Read & patch child's static variable BEFORE a single instruction runs!
            uint32_t origVal = 0u, newVal = 0x71717171u;
            size_t nR = 0u, nW = 0u;
            patchOk = (ReadProcessMemory(pi.hProcess, const_cast<const uint32_t*>(&g_suspPatchTarget), &origVal, sizeof(origVal), &nR) != 0 &&
                       origVal == 0x11111111u &&
                       WriteProcessMemory(pi.hProcess, const_cast<uint32_t*>(&g_suspPatchTarget), &newVal, sizeof(newVal), &nW) != 0 &&
                       nW == sizeof(newVal));

            // First ResumeThread: 2 -> 1 (child MUST remain suspended!)
            uint32_t pRes1 = ResumeThread(pi.hThread);
            uint32_t w1 = WaitForSingleObject(pi.hProcess, 35u);
            stayedSusp1 = (pRes1 == 2u && w1 == 0x102u);

            // Second ResumeThread executed from a Physical AP Core (1 -> 0 -> dispatches child!)
            ApResumeCtx rctx{ pi.hThread, 0u, 99u };
            uint32_t tid = 0u;
            void* hTh = CreateThread(nullptr, 0u, ApResumeWorker, &rctx, 0u, &tid);
            if (hTh) { WaitForSingleObject(hTh, 3000u); CloseHandle(hTh); }
            apCpu = rctx.cpuId;

            uint32_t w2 = WaitForSingleObject(pi.hProcess, 8000u);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            apResumeOk = (rctx.prevSuspend == 1u && w2 == 0u && childExit == 0x7Cu);

            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        bool ok = spawned && stayedSusp0 && susp2Ok && patchOk && stayedSusp1 && apResumeOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: CREATE_SUSPENDED & Pre-Exec Patch (susp0/2/1=");
        AppDec(stayedSusp0 ? 1u : 0u); AppStr("/"); AppDec(susp2Ok ? 1u : 0u); AppStr("/"); AppDec(stayedSusp1 ? 1u : 0u);
        AppStr(" patch="); AppDec(patchOk ? 1u : 0u);
        AppStr(" apResCPU="); AppDec(apCpu);
        AppStr(" exit="); AppHex(childExit, 2u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 6: Unmodified Retail C++23 Shell/UserEnv/Shlwapi/Suspended App (Exit=0x71)
    // ------------------------------------------------------------------------
    {
        void* hRd = nullptr; void* hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        bool childOk = false;
        uint32_t exitCode = 0u;
        char childOut[512]{};
        uint32_t outLen = 0u;

        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            StartupInfoW si{}; si.cb = sizeof(si); si.dwFlags = 0x100u; si.hStdOutput = hWr; si.hStdError = hWr;
            ProcessInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_shell_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_shell_cxx23.exe", cmdLine,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr); hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                (void)GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t nr = 0u;
                while (outLen + 1u < sizeof(childOut)) {
                    if (!ReadFile(hRd, childOut + outLen, static_cast<uint32_t>(sizeof(childOut) - 1u - outLen), &nr, nullptr) || nr == 0u) break;
                    outLen += nr;
                }
                childOut[outLen] = '\0';
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                childOk = (exitCode == 0x71u &&
                           ContainsStr(childOut, outLen, "[UNMOD_SHELL_CXX23] PASS") &&
                           ContainsStr(childOut, outLen, "userenv=OK") &&
                           ContainsStr(childOut, outLen, "shlwapi=OK") &&
                           ContainsStr(childOut, outLen, "shell32=OK") &&
                           ContainsStr(childOut, outLen, "susp=OK") &&
                           ContainsStr(childOut, outLen, "child=0x55"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }

        AppStr(childOk ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail C++23 Shell/Env/Susp App (exit="); AppHex(exitCode, 2u);
        AppStr(" outBytes="); AppDec(outLen);
        AppStr(")\r\n"); Flush(hOut);
        if (childOk) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 7: Landmark 200-Export WDK Live Audit (micadiag.sys 196 IAT, IOCTL 0x002200E4)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaProcEnv71WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioReq{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) ioReq.deviceName[i] = kDev[i];
        ioReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_PROCENV71_WDK_AUDIT;
        ioReq.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        ioReq.outputLength  = sizeof(rep);

        bool ok = (DeviceIoControlMica(&ioReq) != 0 &&
                   ioReq.outBytesReturned == sizeof(rep) &&
                   rep.magic == micant::abi::MICA_PROC_ENV71_MAGIC &&
                   rep.exportsTested == 8u &&
                   rep.curProcNonNull == 1u &&
                   rep.callerPid == GetCurrentProcessId() &&
                   rep.exitStatusPending == 1u &&
                   rep.isSystemThreadVal == 0u &&
                   rep.ntGlobalFlags == 0x00000400u &&
                   rep.appendUniToStrOk == 1u &&
                   rep.appendUniStrToStrOk == 1u &&
                   rep.hashCaseInsensitiveEq == 1u &&
                   rep.hashValue != 0u &&
                   rep.wdkTotalExports >= 200u);

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 200-Export WDK Audit (pid="); AppDec(rep.callerPid);
        AppStr(" pend="); AppDec(rep.exitStatusPending);
        AppStr(" sysTh="); AppDec(rep.isSystemThreadVal);
        AppStr(" app="); AppDec(rep.appendUniToStrOk); AppStr("/"); AppDec(rep.appendUniStrToStrOk);
        AppStr(" hash="); AppHex(rep.hashValue, 8u);
        AppStr(" total="); AppDec(rep.wdkTotalExports);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 8: Zero-Leak M71 Telemetry (SSN 0x100 + MT ThreadPool)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaProcEnv71Telemetry tel71{};
        micant::abi::MicaMtThreadTelemetry  telMt{};
        bool q71 = (QueryProcEnv71TelemetryMica(&tel71) != 0);
        bool qMt = (QueryMtThreadTelemetryMica(&telMt) != 0);

        bool ok = q71 && qMt &&
                  tel71.magic == micant::abi::MICA_PROC_ENV71_MAGIC &&
                  tel71.processesCreatedWithExt >= 5u &&
                  tel71.envBlocksPropagated >= 5u &&
                  tel71.cwdOverridesApplied >= 5u &&
                  tel71.suspendedProcessesCreated >= 2u &&
                  tel71.primaryThreadsSuspended >= 1u &&
                  tel71.primaryThreadsResumed >= 3u &&
                  tel71.activeSuspendedProcesses == 0u &&
                  tel71.wdkProcEnvCalls >= 8u &&
                  tel71.wdkExportCount >= 200u &&
                  tel71.ntGlobalFlags == 0x00000400u &&
                  telMt.activeThreadsNow == 0u;

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M71 Telemetry (ext="); AppDec(tel71.processesCreatedWithExt);
        AppStr(" env="); AppDec(tel71.envBlocksPropagated);
        AppStr(" cwd="); AppDec(tel71.cwdOverridesApplied);
        AppStr(" susp="); AppDec(tel71.suspendedProcessesCreated); AppStr("/"); AppDec(tel71.activeSuspendedProcesses);
        AppStr(" res="); AppDec(tel71.primaryThreadsResumed);
        AppStr(" wdk="); AppDec(tel71.wdkExportCount);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    AppStr("=== [MILESTONE 71] RESULT: ");
    AppDec(pass); AppStr("/"); AppDec(total);
    AppStr(pass == total ? " PASSED ===\r\n" : " FAILED ===\r\n");
    Flush(hOut);

    ExitProcess(pass == total ? 0u : 1u);
}

} // extern "C"
