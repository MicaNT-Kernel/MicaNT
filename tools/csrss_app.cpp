/**
 * @file csrss_app.cpp
 * @brief Authentic 0-Syscall Dynamic Ring-3 Client/Server Runtime Subsystem (C:\Windows\System32\csrss.exe).
 *
 * Milestone 40 — Live Win32 Subsystem ALPC Server (\Windows\ApiPort):
 *   - ZERO direct syscall instructions (100% KERNEL32.dll -> NTDLL.dll IAT!)
 *   - Creates kernel ALPC port \Windows\ApiPort
 *   - Registers itself with smss.exe over \SmApiPort (verified by unforgeable kernel clientPid)
 *   - Serves WinSta0 Session 1 logon registrations (winlogon.exe) and subsystem status queries
 *   - Exits cleanly with 0 leaked ALPC handles on authorized SMSS shutdown RPC
 *
 * Clean-Room ISO C++23.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ipc.hpp"
#include "micant/shared/abi/seh.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE = static_cast<uint32_t>(-11);

__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObj) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;
__declspec(dllimport) int32_t  AlpcCreatePortMica(micant::abi::MicaAlpcCreatePortReq* req) noexcept;
__declspec(dllimport) int32_t  AlpcConnectPortMica(micant::abi::MicaAlpcConnectPortReq* req) noexcept;
__declspec(dllimport) int32_t  AlpcAcceptConnectPortMica(micant::abi::MicaAlpcAcceptPortReq* req) noexcept;
__declspec(dllimport) int32_t  AlpcSendWaitReceivePortMica(micant::abi::MicaAlpcSendWaitRecvReq* req) noexcept;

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

static void CopyStr(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src && src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    if (cap > 0) dst[i] = '\0';
}

static size_t StrLen(const char* s) noexcept {
    size_t n = 0;
    while (s && s[n]) ++n;
    return n;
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

} // namespace

extern "C" void WinMainEntry() {
    void* hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    const uint32_t myPid = GetCurrentProcessId();

    // 1. Create authentic Win32 Subsystem ALPC port \Windows\ApiPort BEFORE registering with SMSS!
    micant::abi::MicaAlpcCreatePortReq createReq{};
    CopyStr(createReq.portName, sizeof(createReq.portName), "\\Windows\\ApiPort");
    createReq.maxMessageLength = micant::abi::MICA_ALPC_MAX_PAYLOAD;
    if (!AlpcCreatePortMica(&createReq) || createReq.outPortHandle == 0) {
        PrintLine(hOut, "[csrss.exe] FAIL: NtAlpcCreatePort(\\Windows\\ApiPort) failed!");
        ExitProcess(20u);
    }
    const uint64_t hApiPort = createReq.outPortHandle;

    // 2. Register with smss.exe over \SmApiPort
    uint32_t smssPid = 0;
    {
        micant::abi::MicaSmssIpcMsg smMsg{};
        smMsg.op        = micant::abi::MICA_SMSS_OP_REGISTER_SUBSYS;
        smMsg.subsysId  = micant::abi::MICA_SUBSYS_CSRSS;
        smMsg.sessionId = 1u;

        micant::abi::MicaAlpcConnectPortReq creq{};
        CopyStr(creq.portName, sizeof(creq.portName), "\\SmApiPort");
        creq.connectDataVa  = reinterpret_cast<uint64_t>(&smMsg);
        creq.connectDataLen = sizeof(smMsg);
        if (!AlpcConnectPortMica(&creq) || smMsg.status != 0u) {
            PrintLine(hOut, "[csrss.exe] FAIL: SMSS ALPC registration failed!");
            CloseHandle(reinterpret_cast<void*>(hApiPort));
            ExitProcess(21u);
        }
        smssPid = smMsg.smssPid;
        if (creq.outClientPortHandle != 0) {
            CloseHandle(reinterpret_cast<void*>(creq.outClientPortHandle));
        }
    }

    {
        char line[160]{};
        CopyStr(line, sizeof(line), "[csrss.exe] Win32 Subsystem Online (PID=");
        AppendU32(line, sizeof(line), myPid);
        AppendStr(line, sizeof(line), " | Port=\\Windows\\ApiPort | SMSS=");
        AppendU32(line, sizeof(line), smssPid);
        AppendStr(line, sizeof(line), ")");
        PrintLine(hOut, line);
    }

    // 3. Serve \Windows\ApiPort ALPC requests until authorized SMSS shutdown
    static constexpr size_t MAX_COMM = 16;
    uint64_t commHandles[MAX_COMM]{};
    uint32_t registeredLogons = 0;
    bool shutdownRequested = false;
    uint64_t shutdownSlot = MAX_COMM;

    while (true) {
        micant::abi::MicaAlpcMessagePacket recvPkt{};
        micant::abi::MicaAlpcSendWaitRecvReq swr{};
        swr.portHandle   = hApiPort;
        swr.recvPacketVa = reinterpret_cast<uint64_t>(&recvPkt);
        if (!AlpcSendWaitReceivePortMica(&swr)) break;

        if (recvPkt.header.type == micant::abi::MICA_LPC_PORT_CLOSED) {
            uint64_t slot = recvPkt.header.contextValue;
            if (slot < MAX_COMM && commHandles[slot] != 0) {
                CloseHandle(reinterpret_cast<void*>(commHandles[slot]));
                commHandles[slot] = 0;
            }
            if (shutdownRequested && slot == shutdownSlot) break;
            continue;
        }

        if (recvPkt.header.type == micant::abi::MICA_LPC_CONNECTION_REQUEST) {
            micant::abi::MicaCsrssIpcMsg req{};
            if (recvPkt.header.dataLength >= sizeof(req)) {
                memcpy(&req, recvPkt.data, sizeof(req));
            }
            const uint32_t callerPid = recvPkt.header.clientPid;

            micant::abi::MicaCsrssIpcMsg rep{};
            rep.op        = req.op;
            rep.sessionId = 1u;
            rep.clientPid = callerPid;
            rep.csrssPid  = myPid;
            rep.status    = 0u;
            CopyStr(rep.stationName, sizeof(rep.stationName), "WinSta0");

            size_t freeSlot = MAX_COMM;
            for (size_t i = 0; i < MAX_COMM; ++i) {
                if (commHandles[i] == 0) { freeSlot = i; break; }
            }

            if (req.op == micant::abi::MICA_CSRSS_OP_REGISTER_LOGON) {
                registeredLogons++;
            } else if (req.op == micant::abi::MICA_CSRSS_OP_SHUTDOWN) {
                if (smssPid == 0 || callerPid == smssPid) {
                    shutdownRequested = true;
                    shutdownSlot = freeSlot;
                } else {
                    rep.status = 0xC0000022u;
                }
            }
            rep.registeredLogons = registeredLogons;

            micant::abi::MicaAlpcAcceptPortReq areq{};
            areq.connectionPortHandle = hApiPort;
            areq.messageId            = recvPkt.header.messageId;
            areq.acceptConnection     = (freeSlot < MAX_COMM) ? 1u : 0u;
            areq.portContext          = static_cast<uint64_t>(freeSlot);
            areq.replyDataVa          = reinterpret_cast<uint64_t>(&rep);
            areq.replyDataLen         = sizeof(rep);
            if (AlpcAcceptConnectPortMica(&areq) && freeSlot < MAX_COMM && areq.outServerCommHandle != 0) {
                commHandles[freeSlot] = areq.outServerCommHandle;
            } else if (shutdownRequested) {
                break;
            }
        }
    }

    for (size_t i = 0; i < MAX_COMM; ++i) {
        if (commHandles[i] != 0) {
            CloseHandle(reinterpret_cast<void*>(commHandles[i]));
            commHandles[i] = 0;
        }
    }
    CloseHandle(reinterpret_cast<void*>(hApiPort));
    ExitProcess(0u);
}
