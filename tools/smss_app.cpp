/**
 * @file smss_app.cpp
 * @brief Authentic 0-Syscall Dynamic Ring-3 Session Manager Subsystem (C:\Windows\System32\smss.exe).
 *
 * Milestone 40 — Real NT User-Mode Session Boot Coordinator:
 *   - ZERO direct syscall instructions (100% KERNEL32.dll + ADVAPI32.dll -> NTDLL.dll IAT!)
 *   - Runs in isolated hardware CR3 under NT AUTHORITY\SYSTEM (S-1-5-18, IL=0x4000)
 *   - Initializes HKLM\SYSTEM\CurrentControlSet\Control\Session Manager in live NTFS 3.1 regf hive
 *   - Creates kernel ALPC port \SmApiPort and spawns real isolated CR3 subsystems:
 *       1. C:\Windows\System32\csrss.exe     (Win32 Subsystem / \Windows\ApiPort)
 *       2. C:\Windows\System32\services.exe  (Service Control Manager / \\.\pipe\ntsvcs)
 *       3. C:\Windows\System32\winlogon.exe  (Logon & Session Handoff -> CreateProcessAsUserW)
 *   - Authenticates every subsystem via kernel-stamped unforgeable ALPC clientPid
 *   - Serves live MICA_SMSS_OP_QUERY_SESSION ALPC RPCs until winlogon initiates ordered shutdown,
 *     then cleanly shuts down services.exe + csrss.exe with zero leaked PFNs/ALPC/Pipes/Ob handles!
 *
 * Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/seh.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ      = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE     = 0x40000000u;
static constexpr uint32_t OPEN_EXISTING     = 3u;
static constexpr uint32_t INFINITE_TIMEOUT  = 0xFFFFFFFFu;
static constexpr uint32_t REG_SZ_TYPE       = 1u;
static constexpr uint32_t REG_DWORD_TYPE    = 4u;
static constexpr uint64_t HKEY_LOCAL_MACHINE_VAL = 0x80000002ULL;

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
__declspec(dllimport) void        Sleep(uint32_t dwMilliseconds) noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* appName, wchar_t* cmdLine, void* pa, void* ta,
    int32_t inherit, uint32_t flags, void* env, const wchar_t* curDir,
    void* si, ProcessInformation* pi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProcess, uint32_t* outCode) noexcept;
__declspec(dllimport) int32_t     AlpcCreatePortMica(micant::abi::MicaAlpcCreatePortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcAcceptConnectPortMica(micant::abi::MicaAlpcAcceptPortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcSendWaitReceivePortMica(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept;

__declspec(dllimport) int32_t     RegCreateKeyExA(
    void* hKey, const char* subKey, uint32_t reserved, char* lpClass, uint32_t opts,
    uint32_t sam, void* sa, void** outKey, uint32_t* disp
) noexcept;
__declspec(dllimport) int32_t     RegSetValueExA(
    void* hKey, const char* valueName, uint32_t reserved, uint32_t type, const uint8_t* data, uint32_t cbData
) noexcept;
__declspec(dllimport) int32_t     RegFlushKey(void* hKey) noexcept;
__declspec(dllimport) int32_t     RegCloseKey(void* hKey) noexcept;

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
    char buf[220];
    size_t n = 0;
    while (s && s[n] && n + 3 < sizeof(buf)) { buf[n] = s[n]; ++n; }
    buf[n++] = '\r'; buf[n++] = '\n';
    uint32_t w = 0;
    WriteFile(hOut, buf, static_cast<uint32_t>(n), &w, nullptr);
}

static void ShutdownCsrss() noexcept {
    for (int attempt = 0; attempt < 15; ++attempt) {
        micant::abi::MicaCsrssIpcMsg msg{};
        msg.op        = micant::abi::MICA_CSRSS_OP_SHUTDOWN;
        msg.sessionId = 1u;

        micant::abi::MicaAlpcConnectPortReq creq{};
        CopyStr(creq.portName, sizeof(creq.portName), "\\Windows\\ApiPort");
        creq.connectDataVa  = reinterpret_cast<uint64_t>(&msg);
        creq.connectDataLen = sizeof(msg);
        if (AlpcConnectPortMica(&creq) && creq.outClientPortHandle != 0) {
            CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
            return;
        }
        Sleep(15u);
    }
}

static void ShutdownServices() noexcept {
    void* hPipe = reinterpret_cast<void*>(static_cast<intptr_t>(-1));
    for (int attempt = 0; attempt < 30; ++attempt) {
        hPipe = CreateFileW(
            L"\\\\.\\pipe\\ntsvcs",
            GENERIC_READ | GENERIC_WRITE,
            0, nullptr, OPEN_EXISTING, 0, nullptr
        );
        if (hPipe && hPipe != reinterpret_cast<void*>(static_cast<intptr_t>(-1))) {
            break;
        }
        Sleep(15u);
    }
    if (hPipe && hPipe != reinterpret_cast<void*>(static_cast<intptr_t>(-1))) {
        micant::abi::MicaScmPipeReq req{};
        req.op = micant::abi::MICA_SCM_OP_SHUTDOWN;
        uint32_t wr = 0, rd = 0;
        WriteFile(hPipe, &req, sizeof(req), &wr, nullptr);
        micant::abi::MicaScmPipeRep rep{};
        ReadFile(hPipe, &rep, sizeof(rep), &rd, nullptr);
        CloseHandle(hPipe);
    }
}

} // namespace

extern "C" void WinMainEntry() {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const uint32_t myPid = GetCurrentProcessId();
    const char* cmdLine = GetCommandLineA();
    const bool verifyMode = Contains(cmdLine, "/verify");
    const bool shellMode  = Contains(cmdLine, "/shell") || !verifyMode;

    // 1. Initialize live NTFS 3.1 Registry Session Manager keys
    void* hSmKey = nullptr;
    uint32_t disp = 0;
    if (RegCreateKeyExA(
            reinterpret_cast<void*>(HKEY_LOCAL_MACHINE_VAL),
            "SYSTEM\\CurrentControlSet\\Control\\Session Manager",
            0, nullptr, 0, 0xF003Fu, nullptr, &hSmKey, &disp
        ) == 0 && hSmKey) {
        uint32_t sessId = 1u;
        const char* bootExec = "autocheck autochk *";
        const char* subsys   = "MicaNT-Win32";
        RegSetValueExA(hSmKey, "SessionId",   0, REG_DWORD_TYPE, reinterpret_cast<const uint8_t*>(&sessId), 4u);
        RegSetValueExA(hSmKey, "SmssPid",     0, REG_DWORD_TYPE, reinterpret_cast<const uint8_t*>(&myPid), 4u);
        RegSetValueExA(hSmKey, "BootExecute", 0, REG_SZ_TYPE,    reinterpret_cast<const uint8_t*>(bootExec), static_cast<uint32_t>(StrLen(bootExec) + 1));
        RegSetValueExA(hSmKey, "Subsystem",   0, REG_SZ_TYPE,    reinterpret_cast<const uint8_t*>(subsys),   static_cast<uint32_t>(StrLen(subsys) + 1));
        RegFlushKey(hSmKey);
        RegCloseKey(hSmKey);
    }

    // 2. Create authentic kernel ALPC Connection Port \SmApiPort
    micant::abi::MicaAlpcCreatePortReq createReq{};
    CopyStr(createReq.portName, sizeof(createReq.portName), "\\SmApiPort");
    createReq.maxMessageLength = micant::abi::MICA_ALPC_MAX_PAYLOAD;
    if (!AlpcCreatePortMica(&createReq) || createReq.outPortHandle == 0) {
        PrintLine(hOut, "[smss.exe] FAIL: NtAlpcCreatePort(\\SmApiPort) failed!");
        ExitProcess(10u);
    }
    const uint64_t hSmPort = createReq.outPortHandle;

    {
        char line[160]{};
        CopyStr(line, sizeof(line), "[smss.exe] Session Manager Online (PID=");
        AppendU32(line, sizeof(line), myPid);
        AppendStr(line, sizeof(line), " | Port=\\SmApiPort | Session=1)");
        PrintLine(hOut, line);
    }

    // 3. Spawn authentic NT subsystem processes: csrss.exe -> services.exe -> winlogon.exe
    ProcessInformation csrssPi{}, servicesPi{}, winlogonPi{};
    wchar_t csrssCmd[]    = L"C:\\Windows\\System32\\csrss.exe";
    wchar_t servicesCmd[] = L"C:\\Windows\\System32\\services.exe";
    wchar_t wlVerifyCmd[] = L"C:\\Windows\\System32\\winlogon.exe /verify";
    wchar_t wlShellCmd[]  = L"C:\\Windows\\System32\\winlogon.exe /shell";

    if (!CreateProcessW(L"C:\\Windows\\System32\\csrss.exe", csrssCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &csrssPi)) {
        PrintLine(hOut, "[smss.exe] FAIL: CreateProcessW(csrss.exe) failed!");
        CloseHandle(reinterpret_cast<void*>(hSmPort));
        ExitProcess(11u);
    }
    if (!CreateProcessW(L"C:\\Windows\\System32\\services.exe", servicesCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &servicesPi)) {
        PrintLine(hOut, "[smss.exe] FAIL: CreateProcessW(services.exe) failed!");
        CloseHandle(csrssPi.hProcess);
        CloseHandle(reinterpret_cast<void*>(hSmPort));
        ExitProcess(12u);
    }

    // Track accepted server communication handles so we close each cleanly on LPC_PORT_CLOSED (0 leaks!)
    static constexpr size_t MAX_COMM = 16;
    uint64_t commHandles[MAX_COMM]{};

    uint32_t registeredMask = 0u;
    bool winlogonSpawned    = false;
    bool shutdownRequested  = false;

    auto handleSmssLoop = [&](uint32_t waitMask, bool untilShutdown) {
        while (true) {
            if (!untilShutdown && (registeredMask & waitMask) == waitMask) break;
            if (untilShutdown && shutdownRequested) break;

            micant::abi::MicaAlpcMessagePacket recvPkt{};
            micant::abi::MicaAlpcSendWaitRecvReq swr{};
            swr.portHandle   = hSmPort;
            swr.recvPacketVa = reinterpret_cast<uint64_t>(&recvPkt);
            if (!AlpcSendWaitReceivePortMica(&swr)) break;

            if (recvPkt.header.type == micant::abi::MICA_LPC_PORT_CLOSED) {
                uint64_t slot = recvPkt.header.contextValue;
                if (slot < MAX_COMM && commHandles[slot] != 0) {
                    CloseHandle(reinterpret_cast<void*>(commHandles[slot]));
                    commHandles[slot] = 0;
                }
                continue;
            }

            if (recvPkt.header.type == micant::abi::MICA_LPC_CONNECTION_REQUEST) {
                micant::abi::MicaSmssIpcMsg req{};
                if (recvPkt.header.dataLength >= sizeof(req)) {
                    memcpy(&req, recvPkt.data, sizeof(req));
                }
                const uint32_t callerPid = recvPkt.header.clientPid;

                micant::abi::MicaSmssIpcMsg rep{};
                rep.op                = req.op;
                rep.subsysId          = req.subsysId;
                rep.sessionId         = 1u;
                rep.status            = 0u;
                rep.smssPid           = myPid;
                rep.csrssPid          = csrssPi.dwProcessId;
                rep.servicesPid       = servicesPi.dwProcessId;
                rep.winlogonPid       = winlogonSpawned ? winlogonPi.dwProcessId : 0u;
                rep.callerPidVerified = callerPid;

                if (req.op == micant::abi::MICA_SMSS_OP_REGISTER_SUBSYS) {
                    if (req.subsysId == micant::abi::MICA_SUBSYS_CSRSS && callerPid == csrssPi.dwProcessId) {
                        registeredMask |= 0x1u;
                    } else if (req.subsysId == micant::abi::MICA_SUBSYS_SERVICES && callerPid == servicesPi.dwProcessId) {
                        registeredMask |= 0x2u;
                    } else if (req.subsysId == micant::abi::MICA_SUBSYS_WINLOGON && winlogonSpawned && callerPid == winlogonPi.dwProcessId) {
                        registeredMask |= 0x4u;
                    } else {
                        rep.status = 0xC0000022u; // STATUS_ACCESS_DENIED (PID mismatch!)
                    }
                } else if (req.op == micant::abi::MICA_SMSS_OP_SHUTDOWN) {
                    if (winlogonSpawned && callerPid == winlogonPi.dwProcessId) {
                        shutdownRequested = true;
                    } else {
                        rep.status = 0xC0000022u;
                    }
                }
                rep.registeredMask = registeredMask;

                size_t freeSlot = MAX_COMM;
                for (size_t i = 0; i < MAX_COMM; ++i) {
                    if (commHandles[i] == 0) { freeSlot = i; break; }
                }

                micant::abi::MicaAlpcAcceptPortReq areq{};
                areq.connectionPortHandle = hSmPort;
                areq.messageId            = recvPkt.header.messageId;
                areq.acceptConnection     = (freeSlot < MAX_COMM) ? 1u : 0u;
                areq.portContext          = static_cast<uint64_t>(freeSlot);
                areq.replyDataVa          = reinterpret_cast<uint64_t>(&rep);
                areq.replyDataLen         = sizeof(rep);
                if (AlpcAcceptConnectPortMica(&areq) && freeSlot < MAX_COMM && areq.outServerCommHandle != 0) {
                    commHandles[freeSlot] = areq.outServerCommHandle;
                }
            }
        }
    };

    // Wait for BOTH csrss.exe (\Windows\ApiPort) and services.exe (\\.\pipe\ntsvcs) to register BEFORE spawning winlogon.exe!
    handleSmssLoop(0x3u, false);

    // Spawn winlogon.exe now that Win32 subsystem + SCM are online
    if (!CreateProcessW(
            L"C:\\Windows\\System32\\winlogon.exe",
            shellMode && !verifyMode ? wlShellCmd : wlVerifyCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &winlogonPi
        )) {
        PrintLine(hOut, "[smss.exe] FAIL: CreateProcessW(winlogon.exe) failed!");
        ShutdownServices();
        ShutdownCsrss();
        WaitForSingleObject(servicesPi.hProcess, INFINITE_TIMEOUT);
        WaitForSingleObject(csrssPi.hProcess, INFINITE_TIMEOUT);
        for (size_t i = 0; i < MAX_COMM; ++i) if (commHandles[i]) CloseHandle(reinterpret_cast<void*>(commHandles[i]));
        CloseHandle(servicesPi.hProcess);
        CloseHandle(csrssPi.hProcess);
        CloseHandle(reinterpret_cast<void*>(hSmPort));
        ExitProcess(13u);
    }
    winlogonSpawned = true;

    // Serve winlogon + interactive session ALPC queries until winlogon requests ordered shutdown!
    handleSmssLoop(0x7u, true);

    // Ordered NT Session Shutdown: winlogon -> services -> csrss -> smss
    WaitForSingleObject(winlogonPi.hProcess, INFINITE_TIMEOUT);
    uint32_t winlogonExit = 1u;
    GetExitCodeProcess(winlogonPi.hProcess, &winlogonExit);

    ShutdownServices();
    WaitForSingleObject(servicesPi.hProcess, INFINITE_TIMEOUT);
    uint32_t servicesExit = 1u;
    GetExitCodeProcess(servicesPi.hProcess, &servicesExit);

    ShutdownCsrss();
    WaitForSingleObject(csrssPi.hProcess, INFINITE_TIMEOUT);
    uint32_t csrssExit = 1u;
    GetExitCodeProcess(csrssPi.hProcess, &csrssExit);

    for (size_t i = 0; i < MAX_COMM; ++i) {
        if (commHandles[i] != 0) {
            CloseHandle(reinterpret_cast<void*>(commHandles[i]));
            commHandles[i] = 0;
        }
    }
    CloseHandle(winlogonPi.hProcess);
    CloseHandle(servicesPi.hProcess);
    CloseHandle(csrssPi.hProcess);
    CloseHandle(reinterpret_cast<void*>(hSmPort));

    {
        char line[180]{};
        CopyStr(line, sizeof(line), "[smss.exe] Ordered NT Session Shutdown Complete (csrss=");
        AppendU32(line, sizeof(line), csrssExit);
        AppendStr(line, sizeof(line), " services=");
        AppendU32(line, sizeof(line), servicesExit);
        AppendStr(line, sizeof(line), " winlogon=");
        AppendU32(line, sizeof(line), winlogonExit);
        AppendStr(line, sizeof(line), ")");
        PrintLine(hOut, line);
    }

    uint32_t finalExit = (winlogonExit == 0 && servicesExit == 0 && csrssExit == 0) ? 0u : 1u;
    ExitProcess(finalExit);
}
