/**
 * @file win32_ipc_pipe_alpc_test.cpp
 * @brief Authentic 0-Syscall Native Win32 IPC Verification Suite (Milestone 37):
 *        NPFS Named & Anonymous Pipes, ALPC Local Procedure Call Kernel Ports,
 *        & Win32 STARTF_USESTDHANDLES Child Stdio Redirection.
 *
 * Pure freestanding Win32 PE32+ executable dynamically importing ONLY KERNEL32.dll:
 *   Test 1: CreatePipe + STARTF_USESTDHANDLES capturing UNMODIFIED cksum.exe stdout
 *           (CRC32=0x60186D8E) + bidirectional stdin->stdout uppercase pipe child.
 *   Test 2: Cross-CR3 Duplex Message-Mode Named Pipe (\\.\pipe\MicaM37Msg) with
 *           ConnectNamedPipe, WaitNamedPipeW, CreateFileW, PeekNamedPipe,
 *           ERROR_MORE_DATA (234) partial-frame read, ERROR_BROKEN_PIPE (109),
 *           & DisconnectNamedPipe.
 *   Test 3: Cross-CR3 Authentic NT ALPC Port (\RPC Control\MicaM37Alpc) with
 *           NtAlpcCreatePort, NtAlpcConnectPort, NtAlpcAcceptConnectPort,
 *           kernel-stamped ClientId/MessageId/ContextValue, 3x atomic RPC round-trips,
 *           & LPC_PORT_CLOSED disconnect delivery.
 *   Test 4: Crash-Isolated Pipe Writer (#PF 0xC0000005) -> Parent reads buffered
 *           bytes + receives clean ERROR_BROKEN_PIPE (109) EOF with 0 leaks.
 *   Test 5: Zero-Leak IPC Telemetry Audit (activePipes=0, activeAlpcPorts=0).
 *
 * ZERO direct syscall instructions! Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/ipc.hpp"

extern "C" {

static constexpr uint32_t STD_INPUT_HANDLE   = static_cast<uint32_t>(-10);
static constexpr uint32_t STD_OUTPUT_HANDLE  = static_cast<uint32_t>(-11);
static constexpr uint32_t GENERIC_READ       = 0x80000000u;
static constexpr uint32_t GENERIC_WRITE      = 0x40000000u;
static constexpr uint32_t OPEN_EXISTING      = 3u;
static constexpr uint32_t INFINITE_MS        = 0xFFFFFFFFu;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct SecurityAttributes {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

struct StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX;
    uint32_t dwY;
    uint32_t dwXSize;
    uint32_t dwYSize;
    uint32_t dwXCountChars;
    uint32_t dwYCountChars;
    uint32_t dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow;
    uint16_t cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) const char* GetCommandLineA() noexcept;
__declspec(dllimport) uint32_t    GetCurrentProcessId() noexcept;
__declspec(dllimport) uint32_t    GetLastError() noexcept;
__declspec(dllimport) void        ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*       CreateFileW(
    const wchar_t* lpFileName, uint32_t dwDesiredAccess, uint32_t dwShareMode,
    void* lpSec, uint32_t dwDisp, uint32_t dwFlags, void* hTpl
) noexcept;
__declspec(dllimport) int32_t     CreateProcessW(
    const wchar_t* lpApp, wchar_t* lpCmd, void* lpPAttr, void* lpTAttr,
    int32_t bInherit, uint32_t dwFlags, void* lpEnv, const wchar_t* lpDir,
    void* lpSi, ProcessInformation* lpPi
) noexcept;
__declspec(dllimport) uint32_t    WaitForSingleObject(void* hHandle, uint32_t dwMs) noexcept;
__declspec(dllimport) int32_t     GetExitCodeProcess(void* hProc, uint32_t* lpCode) noexcept;
__declspec(dllimport) int32_t     SetHandleInformation(void* hObj, uint32_t dwMask, uint32_t dwFlags) noexcept;
__declspec(dllimport) int32_t     CreatePipe(void** hRead, void** hWrite, void* lpAttr, uint32_t nSize) noexcept;
__declspec(dllimport) void*       CreateNamedPipeW(
    const wchar_t* lpName, uint32_t openMode, uint32_t pipeMode, uint32_t maxInst,
    uint32_t outSz, uint32_t inSz, uint32_t defTo, void* lpSec
) noexcept;
__declspec(dllimport) int32_t     ConnectNamedPipe(void* hPipe, void* lpOv) noexcept;
__declspec(dllimport) int32_t     DisconnectNamedPipe(void* hPipe) noexcept;
__declspec(dllimport) int32_t     PeekNamedPipe(
    void* hPipe, void* lpBuf, uint32_t nBufSz, uint32_t* lpRead, uint32_t* lpAvail, uint32_t* lpLeft
) noexcept;
__declspec(dllimport) int32_t     WaitNamedPipeW(const wchar_t* lpName, uint32_t nTimeOut) noexcept;
__declspec(dllimport) int32_t     AlpcCreatePortMica(micant::abi::MicaAlpcCreatePortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcAcceptConnectPortMica(micant::abi::MicaAlpcAcceptPortReq* req) noexcept;
__declspec(dllimport) int32_t     AlpcSendWaitReceivePortMica(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept;
__declspec(dllimport) int32_t     QueryIpcTelemetryMica(micant::abi::MicaIpcTelemetry* outTel) noexcept;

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

static bool StrEqual(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == *b;
}

static void CopyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

static void AppendStr(char* dst, size_t cap, const char* s) noexcept {
    if (!dst || !s || cap == 0) return;
    size_t len = StrLen(dst);
    for (size_t i = 0; s[i] && len + 1 < cap; ++i) dst[len++] = s[i];
    dst[len] = '\0';
}

static void AppendDec(char* dst, size_t cap, uint64_t v) noexcept {
    char tmp[24]{};
    int t = 0;
    if (v == 0) tmp[t++] = '0';
    else while (v > 0) { tmp[t++] = static_cast<char>('0' + (v % 10)); v /= 10; }
    char buf[24]{};
    int p = 0;
    while (t > 0) buf[p++] = tmp[--t];
    buf[p] = '\0';
    AppendStr(dst, cap, buf);
}

static void PrintLine(const char* s) noexcept {
    if (!s) return;
    uint32_t written = 0;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, static_cast<uint32_t>(StrLen(s)), &written, nullptr);
}

struct RpcMathReq {
    uint32_t op;
    uint32_t a;
    uint32_t b;
};

struct RpcMathResp {
    uint32_t result;
    uint32_t echoPid;
};

// ============================================================================
// Child Process Modes (Isolated Hardware CR3s!)
// ============================================================================

static int RunStdioUpperChild() noexcept {
    void* hIn  = GetStdHandle(STD_INPUT_HANDLE);
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    char buf[128]{};
    uint32_t total = 0;
    while (total + 1 < sizeof(buf)) {
        uint32_t got = 0;
        if (!ReadFile(hIn, buf + total, static_cast<uint32_t>(sizeof(buf) - 1 - total), &got, nullptr)) {
            if (GetLastError() == 109u) break; // ERROR_BROKEN_PIPE EOF
            return 11;
        }
        if (got == 0) break;
        total += got;
    }
    for (uint32_t i = 0; i < total; ++i) {
        if (buf[i] >= 'a' && buf[i] <= 'z') buf[i] = static_cast<char>(buf[i] - ('a' - 'A'));
    }
    uint32_t written = 0;
    if (!WriteFile(hOut, buf, total, &written, nullptr) || written != total) return 12;
    return 0;
}

static int RunNamedPipeClientChild() noexcept {
    if (!WaitNamedPipeW(L"\\\\.\\pipe\\MicaM37Msg", 5000u)) return 21;
    void* hPipe = CreateFileW(L"\\\\.\\pipe\\MicaM37Msg", GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (!hPipe || hPipe == reinterpret_cast<void*>(-1)) return 22;

    const char msg1[] = "ALPHA-FRAME-123456"; // 18 bytes
    const char msg2[] = "BETA-FRAME";         // 10 bytes
    uint32_t wr = 0;
    if (!WriteFile(hPipe, msg1, 18u, &wr, nullptr) || wr != 18u) return 23;
    if (!WriteFile(hPipe, msg2, 10u, &wr, nullptr) || wr != 10u) return 24;

    char reply[64]{};
    uint32_t rd = 0;
    if (!ReadFile(hPipe, reply, sizeof(reply) - 1, &rd, nullptr) || rd != 12u) return 25;
    reply[rd] = '\0';
    if (!StrEqual(reply, "PIPE-ACK-M37")) return 26;

    CloseHandle(hPipe);
    return 0;
}

static int RunAlpcClientChild() noexcept {
    char connPayload[64]{};
    CopyStr(connPayload, sizeof(connPayload), "HELLO-ALPC-37");

    micant::abi::MicaAlpcConnectPortReq creq{};
    CopyStr(creq.portName, sizeof(creq.portName), "\\RPC Control\\MicaM37Alpc");
    creq.connectDataVa  = reinterpret_cast<uint64_t>(connPayload);
    creq.connectDataLen = 13u;
    if (!AlpcConnectPortMica(&creq) || creq.outClientPortHandle == 0) return 31;
    if (creq.outConnectDataLen != 12u) return 32;
    connPayload[12] = '\0';
    if (!StrEqual(connPayload, "ACCEPT-37-OK")) return 33;

    const RpcMathReq tests[3] = {
        {1u, 100u, 37u},          // 100 + 37 = 137
        {2u, 42u, 10u},           // 42 * 10 = 420
        {3u, 0x3737u, 0x1111u}    // 0x3737 ^ 0x1111 = 0x2626
    };
    const uint32_t expected[3] = {137u, 420u, 0x2626u};
    uint32_t myPid = GetCurrentProcessId();

    for (int i = 0; i < 3; ++i) {
        micant::abi::MicaAlpcMessagePacket sendPkt{};
        micant::abi::MicaAlpcMessagePacket recvPkt{};
        sendPkt.header.type       = micant::abi::MICA_LPC_REQUEST;
        sendPkt.header.dataLength = sizeof(RpcMathReq);
        // Deliberately try to spoof clientPid=9999 -> kernel MUST overwrite with real myPid!
        sendPkt.header.clientPid  = 9999u;
        auto* payload = reinterpret_cast<RpcMathReq*>(sendPkt.data);
        *payload = tests[i];

        micant::abi::MicaAlpcSendWaitRecvReq swr{};
        swr.portHandle   = creq.outClientPortHandle;
        swr.sendPacketVa = reinterpret_cast<uint64_t>(&sendPkt);
        swr.recvPacketVa = reinterpret_cast<uint64_t>(&recvPkt);
        if (!AlpcSendWaitReceivePortMica(&swr)) return 34 + i;
        if (recvPkt.header.type != micant::abi::MICA_LPC_REPLY || recvPkt.header.dataLength != sizeof(RpcMathResp)) return 40 + i;
        const auto* resp = reinterpret_cast<const RpcMathResp*>(recvPkt.data);
        if (resp->result != expected[i] || resp->echoPid != myPid) return 45 + i;
    }

    CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
    return 0;
}

static int RunCrashPipeWriterChild() noexcept {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const char msg[] = "BEFORE-CRASH";
    uint32_t wr = 0;
    WriteFile(hOut, msg, 12u, &wr, nullptr);
    // Crash with Ring-3 NULL dereference WITHOUT closing stdout pipe!
    volatile uint64_t* nullPtr = nullptr;
    *nullPtr = 0xDEAD0037ULL;
    return 59;
}

// ============================================================================
// Parent Test Drivers (Tests 1-5)
// ============================================================================

static bool RunTest1AnonymousPipeAndStdioRedir() noexcept {
    // Part A: Capture UNMODIFIED \Windows\System32\cksum.exe stdout via STARTF_USESTDHANDLES!
    SecurityAttributes sa{sizeof(SecurityAttributes), nullptr, 1};
    void* hRd = nullptr;
    void* hWr = nullptr;
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) {
        PrintLine("[Test 1] FAIL: CreatePipe A\r\n");
        return false;
    }
    // Authentic MSDN pattern: ensure child does NOT inherit parent's read end
    SetHandleInformation(hRd, micant::abi::MICA_HANDLE_FLAG_INHERIT, 0u);

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = micant::abi::MICA_STARTF_USESTDHANDLES;
    si.hStdInput  = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = hWr;
    si.hStdError  = hWr;

    wchar_t cksumCmd[] = L"cksum.exe C:\\MicaNT\\system.ini";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\cksum.exe", cksumCmd, nullptr, nullptr, 1, 0, nullptr, nullptr, &si, &pi)) {
        PrintLine("[Test 1] FAIL: CreateProcessW cksum.exe\r\n");
        return false;
    }
    CloseHandle(hWr); // Parent drops write end so child exit triggers ERROR_BROKEN_PIPE EOF!

    char captured[512]{};
    uint32_t capLen = 0;
    bool gotBrokenPipe = false;
    while (capLen + 1 < sizeof(captured)) {
        uint32_t got = 0;
        if (!ReadFile(hRd, captured + capLen, static_cast<uint32_t>(sizeof(captured) - 1 - capLen), &got, nullptr)) {
            if (GetLastError() == 109u) gotBrokenPipe = true;
            break;
        }
        if (got == 0) break;
        capLen += got;
    }
    captured[capLen] = '\0';
    CloseHandle(hRd);
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t ecA = 999u;
    GetExitCodeProcess(pi.hProcess, &ecA);

    if (ecA != 0u || !gotBrokenPipe || !ContainsSubstr(captured, "60186D8E")) {
        PrintLine("[Test 1] FAIL: cksum.exe stdout capture mismatch!\r\n");
        return false;
    }

    // Part B: Bidirectional Stdin + Stdout Pipe Redirection (/stdio-upper)
    void *hInRd = nullptr, *hInWr = nullptr, *hOutRd = nullptr, *hOutWr = nullptr;
    if (!CreatePipe(&hInRd, &hInWr, &sa, 4096u) || !CreatePipe(&hOutRd, &hOutWr, &sa, 4096u)) {
        PrintLine("[Test 1] FAIL: CreatePipe B\r\n");
        return false;
    }
    SetHandleInformation(hInWr,  micant::abi::MICA_HANDLE_FLAG_INHERIT, 0u);
    SetHandleInformation(hOutRd, micant::abi::MICA_HANDLE_FLAG_INHERIT, 0u);

    StartupInfoW siB{};
    siB.cb         = sizeof(StartupInfoW);
    siB.dwFlags    = micant::abi::MICA_STARTF_USESTDHANDLES;
    siB.hStdInput  = hInRd;
    siB.hStdOutput = hOutWr;
    siB.hStdError  = hOutWr;

    wchar_t upCmd[] = L"win32_ipc_pipe_alpc_test.exe /stdio-upper";
    ProcessInformation piB{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ipc_pipe_alpc_test.exe", upCmd, nullptr, nullptr, 1, 0, nullptr, nullptr, &siB, &piB)) {
        PrintLine("[Test 1] FAIL: CreateProcessW /stdio-upper\r\n");
        return false;
    }
    CloseHandle(hInRd);
    CloseHandle(hOutWr);

    const char inputStr[] = "micant-m37-stdio-pipe";
    uint32_t wr = 0;
    if (!WriteFile(hInWr, inputStr, 21u, &wr, nullptr) || wr != 21u) {
        PrintLine("[Test 1] FAIL: WriteFile stdin pipe\r\n");
        return false;
    }
    CloseHandle(hInWr); // Send EOF to child stdin

    char outBuf[64]{};
    uint32_t outLen = 0;
    while (outLen + 1 < sizeof(outBuf)) {
        uint32_t got = 0;
        if (!ReadFile(hOutRd, outBuf + outLen, static_cast<uint32_t>(sizeof(outBuf) - 1 - outLen), &got, nullptr)) break;
        if (got == 0) break;
        outLen += got;
    }
    outBuf[outLen] = '\0';
    CloseHandle(hOutRd);
    WaitForSingleObject(piB.hProcess, INFINITE_MS);
    uint32_t ecB = 999u;
    GetExitCodeProcess(piB.hProcess, &ecB);

    if (ecB != 0u || !StrEqual(outBuf, "MICANT-M37-STDIO-PIPE")) {
        PrintLine("[Test 1] FAIL: Bidirectional stdio transform mismatch!\r\n");
        return false;
    }

    PrintLine("[Test 1] CreatePipe + STARTF_USESTDHANDLES (cksum.exe 0x60186D8E + Stdin/Stdout) PASS!\r\n");
    return true;
}

static bool RunTest2NamedPipeMessageMode() noexcept {
    void* hPipe = CreateNamedPipeW(
        L"\\\\.\\pipe\\MicaM37Msg",
        micant::abi::MICA_PIPE_ACCESS_DUPLEX,
        micant::abi::MICA_PIPE_TYPE_MESSAGE | micant::abi::MICA_PIPE_READMODE_MESSAGE | micant::abi::MICA_PIPE_WAIT,
        4u, 4096u, 4096u, 0u, nullptr
    );
    if (!hPipe || hPipe == reinterpret_cast<void*>(-1)) {
        PrintLine("[Test 2] FAIL: CreateNamedPipeW\r\n");
        return false;
    }

    wchar_t cliCmd[] = L"win32_ipc_pipe_alpc_test.exe /pipe-client";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ipc_pipe_alpc_test.exe", cliCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintLine("[Test 2] FAIL: CreateProcessW /pipe-client\r\n");
        return false;
    }

    // Blocking ConnectNamedPipe wakes when client opens \\.\pipe\MicaM37Msg
    if (!ConnectNamedPipe(hPipe, nullptr) && GetLastError() != 535u) {
        PrintLine("[Test 2] FAIL: ConnectNamedPipe\r\n");
        return false;
    }

    // Read first 5 bytes of Frame 1 -> MUST return FALSE + ERROR_MORE_DATA (234) with "ALPHA"!
    char part1[16]{};
    uint32_t got1 = 0;
    if (ReadFile(hPipe, part1, 5u, &got1, nullptr) != 0 || GetLastError() != 234u || got1 != 5u) {
        PrintLine("[Test 2] FAIL: Message-mode ERROR_MORE_DATA (234) not raised!\r\n");
        return false;
    }
    part1[5] = '\0';

    // Peek remaining bytes of Frame 1 before consuming!
    char peekBuf[32]{};
    uint32_t pRead = 0, pAvail = 0, pLeft = 0;
    if (!PeekNamedPipe(hPipe, peekBuf, 6u, &pRead, &pAvail, &pLeft) || pRead != 6u || pAvail != 23u || pLeft != 7u) {
        PrintLine("[Test 2] FAIL: PeekNamedPipe accounting mismatch!\r\n");
        return false;
    }

    // Read remainder of Frame 1 ("-FRAME-123456", 13 bytes)
    char part2[32]{};
    uint32_t got2 = 0;
    if (!ReadFile(hPipe, part2, sizeof(part2) - 1, &got2, nullptr) || got2 != 13u) {
        PrintLine("[Test 2] FAIL: Frame 1 tail read\r\n");
        return false;
    }
    part2[got2] = '\0';

    // Read Frame 2 ("BETA-FRAME", 10 bytes) — preserved as distinct message frame!
    char msg2[32]{};
    uint32_t got3 = 0;
    if (!ReadFile(hPipe, msg2, sizeof(msg2) - 1, &got3, nullptr) || got3 != 10u) {
        PrintLine("[Test 2] FAIL: Frame 2 read\r\n");
        return false;
    }
    msg2[got3] = '\0';

    if (!StrEqual(part1, "ALPHA") || !StrEqual(part2, "-FRAME-123456") || !StrEqual(msg2, "BETA-FRAME")) {
        PrintLine("[Test 2] FAIL: Message payloads corrupted!\r\n");
        return false;
    }

    // Send duplex reply back to client
    const char ack[] = "PIPE-ACK-M37";
    uint32_t wr = 0;
    if (!WriteFile(hPipe, ack, 12u, &wr, nullptr) || wr != 12u) {
        PrintLine("[Test 2] FAIL: WriteFile duplex reply\r\n");
        return false;
    }

    // Next read blocks until client closes its handle -> returns ERROR_BROKEN_PIPE (109)!
    char eofBuf[8]{};
    uint32_t eofGot = 0;
    if (ReadFile(hPipe, eofBuf, sizeof(eofBuf), &eofGot, nullptr) != 0 || GetLastError() != 109u) {
        PrintLine("[Test 2] FAIL: Expected ERROR_BROKEN_PIPE (109) after client close!\r\n");
        return false;
    }

    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t ec = 999u;
    GetExitCodeProcess(pi.hProcess, &ec);
    if (ec != 0u) {
        PrintLine("[Test 2] FAIL: /pipe-client exit code non-zero\r\n");
        return false;
    }

    PrintLine("[Test 2] Cross-CR3 Duplex Message Named Pipe (Peek + MORE_DATA 234 + BROKEN_PIPE) PASS!\r\n");
    return true;
}

static bool RunTest3CrossCr3AlpcPortRpc() noexcept {
    micant::abi::MicaAlpcCreatePortReq createReq{};
    CopyStr(createReq.portName, sizeof(createReq.portName), "\\RPC Control\\MicaM37Alpc");
    if (!AlpcCreatePortMica(&createReq) || createReq.outPortHandle == 0) {
        PrintLine("[Test 3] FAIL: AlpcCreatePortMica\r\n");
        return false;
    }

    wchar_t cliCmd[] = L"win32_ipc_pipe_alpc_test.exe /alpc-client";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ipc_pipe_alpc_test.exe", cliCmd, nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi)) {
        PrintLine("[Test 3] FAIL: CreateProcessW /alpc-client\r\n");
        return false;
    }

    // 1. Receive LPC_CONNECTION_REQUEST (blocking across CR3s!)
    micant::abi::MicaAlpcMessagePacket connPkt{};
    micant::abi::MicaAlpcSendWaitRecvReq swr{};
    swr.portHandle   = createReq.outPortHandle;
    swr.recvPacketVa = reinterpret_cast<uint64_t>(&connPkt);
    if (!AlpcSendWaitReceivePortMica(&swr) ||
        connPkt.header.type != micant::abi::MICA_LPC_CONNECTION_REQUEST ||
        connPkt.header.clientPid != pi.dwProcessId ||
        connPkt.header.dataLength != 13u) {
        PrintLine("[Test 3] FAIL: Receive LPC_CONNECTION_REQUEST\r\n");
        return false;
    }
    connPkt.data[13] = '\0';
    if (!StrEqual(reinterpret_cast<const char*>(connPkt.data), "HELLO-ALPC-37")) {
        PrintLine("[Test 3] FAIL: Connect payload mismatch\r\n");
        return false;
    }

    // 2. Accept client connection with portContext=0xCAFE3700 & accept reply "ACCEPT-37-OK"
    const char acceptReply[] = "ACCEPT-37-OK";
    micant::abi::MicaAlpcAcceptPortReq acc{};
    acc.connectionPortHandle = createReq.outPortHandle;
    acc.acceptConnection     = 1u;
    acc.messageId            = connPkt.header.messageId;
    acc.portContext          = 0xCAFE3700ULL;
    acc.replyDataVa          = reinterpret_cast<uint64_t>(acceptReply);
    acc.replyDataLen         = 12u;
    if (!AlpcAcceptConnectPortMica(&acc) || acc.outServerCommHandle == 0) {
        PrintLine("[Test 3] FAIL: AlpcAcceptConnectPortMica\r\n");
        return false;
    }

    // 3. Service 3 atomic Client->Server->Client RPCs verifying unforgeable ClientId & ContextValue!
    uint32_t lastMsgId = 0;
    for (int i = 0; i < 3; ++i) {
        micant::abi::MicaAlpcMessagePacket reqPkt{};
        micant::abi::MicaAlpcSendWaitRecvReq rSwr{};
        rSwr.portHandle   = createReq.outPortHandle;
        rSwr.recvPacketVa = reinterpret_cast<uint64_t>(&reqPkt);
        if (!AlpcSendWaitReceivePortMica(&rSwr) ||
            reqPkt.header.type != micant::abi::MICA_LPC_REQUEST ||
            reqPkt.header.clientPid != pi.dwProcessId ||
            reqPkt.header.contextValue != 0xCAFE3700ULL ||
            reqPkt.header.messageId <= lastMsgId) {
            PrintLine("[Test 3] FAIL: ALPC RPC request validation\r\n");
            return false;
        }
        lastMsgId = reqPkt.header.messageId;

        const auto* mreq = reinterpret_cast<const RpcMathReq*>(reqPkt.data);
        uint32_t ans = 0;
        if (mreq->op == 1u)      ans = mreq->a + mreq->b;
        else if (mreq->op == 2u) ans = mreq->a * mreq->b;
        else                     ans = mreq->a ^ mreq->b;

        micant::abi::MicaAlpcMessagePacket repPkt{};
        repPkt.header.type       = micant::abi::MICA_LPC_REPLY;
        repPkt.header.messageId  = reqPkt.header.messageId;
        repPkt.header.dataLength = sizeof(RpcMathResp);
        auto* mresp = reinterpret_cast<RpcMathResp*>(repPkt.data);
        mresp->result  = ans;
        mresp->echoPid = reqPkt.header.clientPid;

        micant::abi::MicaAlpcSendWaitRecvReq sSwr{};
        sSwr.portHandle   = acc.outServerCommHandle;
        sSwr.sendPacketVa = reinterpret_cast<uint64_t>(&repPkt);
        if (!AlpcSendWaitReceivePortMica(&sSwr)) {
            PrintLine("[Test 3] FAIL: ALPC RPC reply\r\n");
            return false;
        }
    }

    // 4. Receive LPC_PORT_CLOSED (5) when client closes its communication port!
    micant::abi::MicaAlpcMessagePacket closePkt{};
    micant::abi::MicaAlpcSendWaitRecvReq cSwr{};
    cSwr.portHandle   = createReq.outPortHandle;
    cSwr.recvPacketVa = reinterpret_cast<uint64_t>(&closePkt);
    if (!AlpcSendWaitReceivePortMica(&cSwr) || closePkt.header.type != micant::abi::MICA_LPC_PORT_CLOSED) {
        PrintLine("[Test 3] FAIL: Expected LPC_PORT_CLOSED (5)\r\n");
        return false;
    }

    CloseHandle(reinterpret_cast<void*>(acc.outServerCommHandle));
    CloseHandle(reinterpret_cast<void*>(createReq.outPortHandle));
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t ec = 999u;
    GetExitCodeProcess(pi.hProcess, &ec);
    if (ec != 0u) {
        PrintLine("[Test 3] FAIL: /alpc-client exit code non-zero\r\n");
        return false;
    }

    PrintLine("[Test 3] Cross-CR3 ALPC Port (\\RPC Control\\MicaM37Alpc | 3x RPC + Anti-Spoof PID + Close) PASS!\r\n");
    return true;
}

static bool RunTest4CrashIsolatedPipeEof() noexcept {
    SecurityAttributes sa{sizeof(SecurityAttributes), nullptr, 1};
    void *hRd = nullptr, *hWr = nullptr;
    if (!CreatePipe(&hRd, &hWr, &sa, 4096u)) return false;
    SetHandleInformation(hRd, micant::abi::MICA_HANDLE_FLAG_INHERIT, 0u);

    StartupInfoW si{};
    si.cb         = sizeof(StartupInfoW);
    si.dwFlags    = micant::abi::MICA_STARTF_USESTDHANDLES;
    si.hStdInput  = GetStdHandle(STD_INPUT_HANDLE);
    si.hStdOutput = hWr;
    si.hStdError  = hWr;

    wchar_t cmd[] = L"win32_ipc_pipe_alpc_test.exe /crash-pipe-writer";
    ProcessInformation pi{};
    if (!CreateProcessW(L"\\Windows\\System32\\win32_ipc_pipe_alpc_test.exe", cmd, nullptr, nullptr, 1, 0, nullptr, nullptr, &si, &pi)) {
        return false;
    }
    CloseHandle(hWr);

    char buf[32]{};
    uint32_t got = 0;
    if (!ReadFile(hRd, buf, sizeof(buf) - 1, &got, nullptr) || got != 12u) {
        PrintLine("[Test 4] FAIL: Pre-crash pipe payload lost!\r\n");
        return false;
    }
    buf[got] = '\0';
    uint32_t got2 = 0;
    bool brokenEof = (ReadFile(hRd, buf + 16, 8u, &got2, nullptr) == 0 && GetLastError() == 109u);
    CloseHandle(hRd);
    WaitForSingleObject(pi.hProcess, INFINITE_MS);
    uint32_t ec = 0;
    GetExitCodeProcess(pi.hProcess, &ec);

    if (!StrEqual(buf, "BEFORE-CRASH") || !brokenEof || ec != 0xC0000005u) {
        PrintLine("[Test 4] FAIL: Crash-isolated pipe EOF mismatch!\r\n");
        return false;
    }

    PrintLine("[Test 4] Crash-Isolated Pipe Writer (0xC0000005) -> Buffered Data + ERROR_BROKEN_PIPE PASS!\r\n");
    return true;
}

static bool RunTest5ZeroLeakIpcAudit() noexcept {
    micant::abi::MicaIpcTelemetry tel{};
    if (!QueryIpcTelemetryMica(&tel)) {
        PrintLine("[Test 5] FAIL: QueryIpcTelemetryMica\r\n");
        return false;
    }
    if (tel.activePipes != 0u || tel.activePipeHandles != 0u ||
        tel.totalPipesCreated != tel.totalPipesDestroyed ||
        tel.activeAlpcPorts != 0u || tel.activeAlpcHandles != 0u ||
        tel.totalAlpcPortsCreated != tel.totalAlpcPortsDestroyed ||
        tel.totalPipesCreated < 5ULL || tel.totalAlpcRoundTrips < 3ULL ||
        tel.totalBrokenPipes < 3ULL) {
        PrintLine("[Test 5] FAIL: IPC object/handle leak or count mismatch!\r\n");
        return false;
    }

    char line[192]{};
    AppendStr(line, sizeof(line), "[Test 5] Zero-Leak IPC Audit PASS! (Pipes=");
    AppendDec(line, sizeof(line), tel.totalPipesDestroyed);
    AppendStr(line, sizeof(line), "/");
    AppendDec(line, sizeof(line), tel.totalPipesCreated);
    AppendStr(line, sizeof(line), " B=");
    AppendDec(line, sizeof(line), tel.totalPipeBytesTransferred);
    AppendStr(line, sizeof(line), " Alpc=");
    AppendDec(line, sizeof(line), tel.totalAlpcPortsDestroyed);
    AppendStr(line, sizeof(line), "/");
    AppendDec(line, sizeof(line), tel.totalAlpcPortsCreated);
    AppendStr(line, sizeof(line), " RPC=");
    AppendDec(line, sizeof(line), tel.totalAlpcRoundTrips);
    AppendStr(line, sizeof(line), ")\r\n");
    PrintLine(line);
    return true;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    const char* cmd = GetCommandLineA();
    if (ContainsSubstr(cmd, "/stdio-upper"))       ExitProcess(static_cast<uint32_t>(RunStdioUpperChild()));
    if (ContainsSubstr(cmd, "/pipe-client"))       ExitProcess(static_cast<uint32_t>(RunNamedPipeClientChild()));
    if (ContainsSubstr(cmd, "/alpc-client"))       ExitProcess(static_cast<uint32_t>(RunAlpcClientChild()));
    if (ContainsSubstr(cmd, "/crash-pipe-writer")) ExitProcess(static_cast<uint32_t>(RunCrashPipeWriterChild()));

    PrintLine("=== MicaNT Milestone 37: NPFS Named/Anon Pipes + ALPC Ports + STARTF_USESTDHANDLES ===\r\n");
    bool ok1 = RunTest1AnonymousPipeAndStdioRedir();
    bool ok2 = ok1 && RunTest2NamedPipeMessageMode();
    bool ok3 = ok2 && RunTest3CrossCr3AlpcPortRpc();
    bool ok4 = ok3 && RunTest4CrashIsolatedPipeEof();
    bool ok5 = ok4 && RunTest5ZeroLeakIpcAudit();

    if (ok1 && ok2 && ok3 && ok4 && ok5) {
        PrintLine("[win32_ipc_pipe_alpc_test] ALL MILESTONE 37 NPFS PIPE & ALPC IPC TESTS PASSED!\r\n");
        ExitProcess(0);
    }
    PrintLine("[win32_ipc_pipe_alpc_test] FAILED!\r\n");
    ExitProcess(1);
}
