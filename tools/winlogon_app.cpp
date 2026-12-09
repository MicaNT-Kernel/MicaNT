/**
 * @file winlogon_app.cpp
 * @brief Authentic 0-Syscall Dynamic Ring-3 Windows Logon Process (C:\Windows\System32\winlogon.exe).
 *
 * Milestone 40 — Live Logon Handshake & CreateProcessAsUserW Session Handoff:
 *   - ZERO direct syscall instructions (100% KERNEL32.dll + ADVAPI32.dll -> NTDLL.dll IAT!)
 *   - Verifies NT AUTHORITY\SYSTEM primary token (S-1-5-18, IL=0x4000) via OpenProcessToken/GetTokenInformation
 *   - Registers with smss.exe (\SmApiPort), performs WinSta0 Session 1 logon handshake with
 *     csrss.exe (\Windows\ApiPort), and verifies live SCM (\\.\pipe\ntsvcs)
 *   - Duplicates primary token & launches authenticated user session via CreateProcessAsUserW:
 *       * /verify -> C:\Windows\System32\win32_seh_session_test.exe /session
 *       * /shell  -> C:\Windows\System32\cmd.exe
 *   - Waits for session completion, sends ordered shutdown RPC to \SmApiPort, exits cleanly!
 *
 * Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/security.hpp"
#include "micant/shared/abi/seh.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ      = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE     = 0x40000000u;
static constexpr uint32_t OPEN_EXISTING     = 3u;
static constexpr uint32_t INFINITE_TIMEOUT  = 0xFFFFFFFFu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* buf, uint32_t nBytes, uint32_t* readOut, void* ov) noexcept;
__declspec(dllimport) void*       CreateFileW(const wchar_t* name, uint32_t access, uint32_t share, void* sa, uint32_t disp, uint32_t flags, void* tmpl) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;

__declspec(dllimport) int32_t     OpenProcessToken(void* processHandle, uint32_t desiredAccess, void** outToken) noexcept;
__declspec(dllimport) int32_t     GetTokenInformation(void* hTok, uint32_t infoClass, void* buf, uint32_t len, uint32_t* retLen) noexcept;
__declspec(dllimport) int32_t     DuplicateTokenEx(void* existing, uint32_t access, void* sa, uint32_t impLevel, uint32_t tokType, void** newTok) noexcept;
__declspec(dllimport) int32_t     CreateProcessAsUserW(
    void* hToken, const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;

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

static void CopyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    if (cap > 0) dst[i] = '\0';
}

static void AppendStr(char* dst, size_t cap, const char* src) noexcept {
    size_t n = StrLen(dst);
    for (size_t i = 0; src && src[i] && n + 1 < cap; ++i) dst[n++] = src[i];
    if (n < cap) dst[n] = '\0';
}

static void AppendU32(char* dst, size_t cap, uint32_t v) noexcept {
    char tmp[16]{};
    size_t n = 0;
    if (v == 0) tmp[n++] = '0';
    else while (v > 0 && n < 14) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
    char rev[16]{};
    for (size_t i = 0; i < n; ++i) rev[i] = tmp[n - 1 - i];
    rev[n] = '\0';
    AppendStr(dst, cap, rev);
}

static void PrintLine(void* hOut, const char* s) noexcept {
    char buf[200];
    size_t n = 0;
    while (s && s[n] && n + 3 < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r'; buf[n++] = '\n';
    uint32_t w = 0;
    WriteFile(hOut, buf, static_cast<uint32_t>(n), &w, nullptr);
}

static void NotifySmssShutdown() noexcept {
    micant::abi::MicaSmssIpcMsg msg{};
    msg.op        = micant::abi::MICA_SMSS_OP_SHUTDOWN;
    msg.subsysId  = micant::abi::MICA_SUBSYS_WINLOGON;
    msg.sessionId = 1u;
    micant::abi::MicaAlpcConnectPortReq creq{};
    CopyStr(creq.portName, sizeof(creq.portName), "\\SmApiPort");
    creq.connectDataVa  = reinterpret_cast<uint64_t>(&msg);
    creq.connectDataLen = sizeof(msg);
    if (AlpcConnectPortMica(&creq) && creq.outClientPortHandle != 0) {
        CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
    }
}

} // namespace

extern "C" void WinMainEntry() {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const uint32_t myPid = GetCurrentProcessId();
    const char* cmdLine = GetCommandLineA();
    const bool verifyMode = Contains(cmdLine, "/verify");

    // 1. Verify authentic NT AUTHORITY\SYSTEM primary token via SRM
    void* hMyToken = nullptr;
    if (!OpenProcessToken(reinterpret_cast<void*>(static_cast<intptr_t>(-1)),
                          micant::abi::MICA_TOKEN_ALL_ACCESS, &hMyToken) || !hMyToken) {
        PrintLine(hOut, "[winlogon.exe] FAIL: OpenProcessToken failed!");
        NotifySmssShutdown();
        ExitProcess(40u);
    }
    micant::abi::MicaTokenSnapshot snap{};
    uint32_t retLen = 0;
    if (!GetTokenInformation(hMyToken, micant::abi::MICA_TOKEN_INFO_MICA_SNAPSHOT, &snap, sizeof(snap), &retLen) ||
        snap.integrityRid != micant::abi::MICA_SECURITY_MANDATORY_SYSTEM_RID) {
        PrintLine(hOut, "[winlogon.exe] FAIL: Expected SYSTEM (IL=0x4000) logon token!");
        CloseHandle(hMyToken);
        NotifySmssShutdown();
        ExitProcess(41u);
    }

    // 2. Register with smss.exe over \SmApiPort
    micant::abi::MicaSmssIpcMsg smRep{};
    {
        smRep.op        = micant::abi::MICA_SMSS_OP_REGISTER_SUBSYS;
        smRep.subsysId  = micant::abi::MICA_SUBSYS_WINLOGON;
        smRep.sessionId = 1u;
        micant::abi::MicaAlpcConnectPortReq creq{};
        CopyStr(creq.portName, sizeof(creq.portName), "\\SmApiPort");
        creq.connectDataVa  = reinterpret_cast<uint64_t>(&smRep);
        creq.connectDataLen = sizeof(smRep);
        if (!AlpcConnectPortMica(&creq) || smRep.status != 0u || smRep.registeredMask != 0x7u) {
            PrintLine(hOut, "[winlogon.exe] FAIL: SMSS ALPC registration failed!");
            CloseHandle(hMyToken);
            NotifySmssShutdown();
            ExitProcess(42u);
        }
        if (creq.outClientPortHandle != 0) {
            CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
        }
    }

    // 3. Perform live WinSta0 Session 1 logon handshake with csrss.exe (\Windows\ApiPort)
    micant::abi::MicaCsrssIpcMsg csRep{};
    {
        csRep.op        = micant::abi::MICA_CSRSS_OP_REGISTER_LOGON;
        csRep.sessionId = 1u;
        micant::abi::MicaAlpcConnectPortReq creq{};
        CopyStr(creq.portName, sizeof(creq.portName), "\\Windows\\ApiPort");
        creq.connectDataVa  = reinterpret_cast<uint64_t>(&csRep);
        creq.connectDataLen = sizeof(csRep);
        if (!AlpcConnectPortMica(&creq) || csRep.status != 0u || csRep.registeredLogons < 1u) {
            PrintLine(hOut, "[winlogon.exe] FAIL: CSRSS WinSta0 logon handshake failed!");
            CloseHandle(hMyToken);
            NotifySmssShutdown();
            ExitProcess(43u);
        }
        if (creq.outClientPortHandle != 0) {
            CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
        }
    }

    // 4. Query live SCM (services.exe \\.\pipe\ntsvcs)
    uint32_t scmCount = 0;
    {
        void* hScm = CreateFileW(
            L"\\\\.\\pipe\\ntsvcs",
            GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, 0, nullptr
        );
        if (!hScm || hScm == reinterpret_cast<void*>(static_cast<intptr_t>(-1))) {
            PrintLine(hOut, "[winlogon.exe] FAIL: Could not connect to SCM \\\\.\\pipe\\ntsvcs!");
            CloseHandle(hMyToken);
            NotifySmssShutdown();
            ExitProcess(44u);
        }
        micant::abi::MicaScmPipeReq sreq{};
        sreq.op = micant::abi::MICA_SCM_OP_ENUM_SERVICES;
        uint32_t wr = 0, rd = 0;
        WriteFile(hScm, &sreq, sizeof(sreq), &wr, nullptr);
        micant::abi::MicaScmPipeRep srep{};
        if (ReadFile(hScm, &srep, sizeof(srep), &rd, nullptr) && rd >= sizeof(srep) && srep.status == 0u) {
            scmCount = srep.serviceCount;
        }
        CloseHandle(hScm);
        if (scmCount < 5u) {
            PrintLine(hOut, "[winlogon.exe] FAIL: SCM returned unexpected service count!");
            CloseHandle(hMyToken);
            NotifySmssShutdown();
            ExitProcess(45u);
        }
    }

    {
        char line[190]{};
        CopyStr(line, sizeof(line), "[winlogon.exe] Authenticated WinSta0 Session 1 (PID=");
        AppendU32(line, sizeof(line), myPid);
        AppendStr(line, sizeof(line), " | SMSS=");
        AppendU32(line, sizeof(line), smRep.smssPid);
        AppendStr(line, sizeof(line), " CSRSS=");
        AppendU32(line, sizeof(line), csRep.csrssPid);
        AppendStr(line, sizeof(line), " SCM=");
        AppendU32(line, sizeof(line), smRep.servicesPid);
        AppendStr(line, sizeof(line), " Svcs=");
        AppendU32(line, sizeof(line), scmCount);
        AppendStr(line, sizeof(line), ")");
        PrintLine(hOut, line);
    }

    // 5. Duplicate authenticated primary token & launch interactive user session via CreateProcessAsUserW
    void* hUserToken = nullptr;
    if (!DuplicateTokenEx(hMyToken, micant::abi::MICA_TOKEN_ALL_ACCESS, nullptr, 2u, 1u, &hUserToken) || !hUserToken) {
        PrintLine(hOut, "[winlogon.exe] FAIL: DuplicateTokenEx failed!");
        CloseHandle(hMyToken);
        NotifySmssShutdown();
        ExitProcess(46u);
    }

    ProcessInformation userPi{};
    wchar_t verifyCmd[] = L"C:\\Windows\\System32\\win32_seh_session_test.exe /session";
    wchar_t shellCmd[]  = L"C:\\Windows\\System32\\cmd.exe";
    int32_t ok = CreateProcessAsUserW(
        hUserToken,
        verifyMode ? L"C:\\Windows\\System32\\win32_seh_session_test.exe" : L"C:\\Windows\\System32\\cmd.exe",
        verifyMode ? verifyCmd : shellCmd,
        nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &userPi
    );
    CloseHandle(hUserToken);
    CloseHandle(hMyToken);

    uint32_t userExit = 47u;
    if (ok) {
        WaitForSingleObject(userPi.hProcess, INFINITE_TIMEOUT);
        GetExitCodeProcess(userPi.hProcess, &userExit);
        CloseHandle(userPi.hProcess);
    } else {
        PrintLine(hOut, "[winlogon.exe] FAIL: CreateProcessAsUserW failed!");
    }

    NotifySmssShutdown();
    ExitProcess(userExit);
}
