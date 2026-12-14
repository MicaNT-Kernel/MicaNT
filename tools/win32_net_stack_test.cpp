/**
 * @file win32_net_stack_test.cpp
 * @brief Milestone 57 Live Hardware Verification Suite:
 *        100% Clean-Room Windows NT x64 Kernel Networking Stack
 *        (NDIS 6 + Real PE32+ tcpip.sys + AFD \Device\Afd + Winsock2 ws2_32.dll + 112-Export WDK)
 *
 * ZERO direct syscall instructions — strictly KERNEL32.dll + WS2_32.dll -> NTDLL.dll PE32+ IAT!
 *
 * Tests (8/8):
 *   [Test 1] Live e1000e PCIe MSI 0x43 + NDIS 6 Adapter/Route/ARP Tables + Loopback & SLIRP ICMP + gethostbyname
 *   [Test 2] Dynamic LoadDriverMica(tcpip.sys) + \Device\Tcp NDIS 6.80 Protocol/Bind/OID/NBL Loopback Audit
 *   [Test 3] Cross-CR3 TCP Loopback (127.0.0.1:5757) State Machine + WSAEADDRINUSE/WSAECONNREFUSED + Half-Close EOF
 *   [Test 4] UDP Loopback (127.0.0.1:5760) Framed Datagrams + FIONREAD + inet_pton/inet_ntop/inet_ntoa
 *   [Test 5] Non-Blocking FIONBIO (WSAEWOULDBLOCK) + setsockopt/getsockopt + WSAPoll/select + Live Socket Table
 *   [Test 6] Live Ring-0 tcpip.sys NDIS/WFP Firewall Port-Block Callout (Port 4444 -> WSAEACCES=10013) + Disarm
 *   [Test 7] Ring-0 112-Export WDK Ndis* Audit (\Device\MicaDiag IOCTL 0x0022007C) + Clean UnloadDriverMica(tcpip.sys)
 *   [Test 8] Process-Exit Socket Auto-Reclaim (/leakchild) + Zero-Leak Telemetry & 112-WDK Audit
 *
 * Clean-Room ISO C++23. Zero host STL.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ddk.hpp"
#include "micant/shared/abi/net_stack.hpp"

extern "C" {

static constexpr uint32_t STD_OUTPUT_HANDLE  = static_cast<uint32_t>(-11);
static constexpr uint64_t INVALID_SOCKET_VAL = ~0ULL;

struct ProcessInformation {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

#pragma pack(push, 1)
struct WSAData {
    uint16_t wVersion;
    uint16_t wHighVersion;
    uint16_t iMaxSockets;
    uint16_t iMaxUdpDg;
    char*    lpVendorInfo;
    char     szDescription[257];
    char     szSystemStatus[129];
};

struct SockAddrIn {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};
#pragma pack(pop)

struct WsaFdSet {
    uint32_t fd_count;
    uint32_t pad0;
    uint64_t fd_array[64];
};

struct WsaTimeVal {
    int32_t tv_sec;
    int32_t tv_usec;
};

struct HostEnt {
    char*   h_name;
    char**  h_aliases;
    int16_t h_addrtype;
    int16_t h_length;
    char**  h_addr_list;
};

// KERNEL32.dll IAT imports (0 direct syscalls!)
__declspec(dllimport) void*       GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t     WriteFile(void* hFile, const void* buf, uint32_t nBytes, uint32_t* written, void* ov) noexcept;
__declspec(dllimport) int32_t     CloseHandle(void* hObj) noexcept;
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
__declspec(dllimport) int32_t     DeviceIoControlMica(micant::abi::MicaDeviceIoControlReq* req) noexcept;
__declspec(dllimport) int32_t     LoadDriverMica(const char* ntfsPath, const char* shortName) noexcept;
__declspec(dllimport) int32_t     UnloadDriverMica(const char* driverName) noexcept;

// WS2_32.dll IAT imports (0 direct syscalls!)
__declspec(dllimport) int32_t     WSAStartup(uint16_t wVersionRequested, WSAData* lpWSAData) noexcept;
__declspec(dllimport) int32_t     WSACleanup() noexcept;
__declspec(dllimport) int32_t     WSAGetLastError() noexcept;
__declspec(dllimport) void        WSASetLastError(int32_t iError) noexcept;
__declspec(dllimport) uint16_t    htons(uint16_t v) noexcept;
__declspec(dllimport) uint16_t    ntohs(uint16_t v) noexcept;
__declspec(dllimport) uint32_t    inet_addr(const char* cp) noexcept;
__declspec(dllimport) char*       inet_ntoa(uint32_t inAddrNet) noexcept;
__declspec(dllimport) int32_t     inet_pton(int32_t family, const char* pszAddrString, void* pAddrBuf) noexcept;
__declspec(dllimport) const char* inet_ntop(int32_t family, const void* pAddr, char* pStringBuf, size_t stringBufSize) noexcept;
__declspec(dllimport) uint64_t    WSASocketW(int32_t af, int32_t type, int32_t protocol, void* info, uint32_t g, uint32_t flags) noexcept;
__declspec(dllimport) uint64_t    socket(int32_t af, int32_t type, int32_t protocol) noexcept;
__declspec(dllimport) int32_t     bind(uint64_t s, const void* addr, int32_t namelen) noexcept;
__declspec(dllimport) int32_t     listen(uint64_t s, int32_t backlog) noexcept;
__declspec(dllimport) uint64_t    accept(uint64_t s, void* addr, int32_t* addrlen) noexcept;
__declspec(dllimport) int32_t     connect(uint64_t s, const void* name, int32_t namelen) noexcept;
__declspec(dllimport) int32_t     send(uint64_t s, const char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t     recv(uint64_t s, char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t     sendto(uint64_t s, const char* buf, int32_t len, int32_t flags, const void* to, int32_t tolen) noexcept;
__declspec(dllimport) int32_t     recvfrom(uint64_t s, char* buf, int32_t len, int32_t flags, void* from, int32_t* fromlen) noexcept;
__declspec(dllimport) int32_t     shutdown(uint64_t s, int32_t how) noexcept;
__declspec(dllimport) int32_t     closesocket(uint64_t s) noexcept;
__declspec(dllimport) int32_t     ioctlsocket(uint64_t s, uint32_t cmd, uint32_t* argp) noexcept;
__declspec(dllimport) int32_t     setsockopt(uint64_t s, int32_t level, int32_t optname, const char* optval, int32_t optlen) noexcept;
__declspec(dllimport) int32_t     getsockopt(uint64_t s, int32_t level, int32_t optname, char* optval, int32_t* optlen) noexcept;
__declspec(dllimport) int32_t     getsockname(uint64_t s, void* name, int32_t* namelen) noexcept;
__declspec(dllimport) int32_t     getpeername(uint64_t s, void* name, int32_t* namelen) noexcept;
__declspec(dllimport) int32_t     WSAPoll(micant::abi::MicaWsaPollFd* fdArray, uint32_t fds, int32_t timeout) noexcept;
__declspec(dllimport) int32_t     select(int32_t nfds, WsaFdSet* rfds, WsaFdSet* wfds, WsaFdSet* efds, const WsaTimeVal* tv) noexcept;
__declspec(dllimport) HostEnt*    gethostbyname(const char* name) noexcept;
__declspec(dllimport) int32_t     QueryNetStackTelemetryMica(micant::abi::MicaNetStackTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t     QueryNetStackTablesMica(uint32_t selector, void* outBuf, uint32_t* inMaxOutCount) noexcept;
__declspec(dllimport) int32_t     PingLoopbackOrExternalMica(uint32_t destIpNet, micant::abi::MicaNetPingReply* outReply) noexcept;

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

void*    g_stdout = nullptr;
char     g_lineBuf[512]{};
uint32_t g_lineLen = 0u;

void flushLine() noexcept {
    if (g_lineLen == 0u) return;
    if (!g_stdout) g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    uint32_t w = 0u;
    WriteFile(g_stdout, g_lineBuf, g_lineLen, &w, nullptr);
    g_lineLen = 0u;
}

void printStr(const char* s) noexcept {
    if (!s) return;
    while (*s) {
        char c = *s++;
        if (g_lineLen >= sizeof(g_lineBuf)) flushLine();
        g_lineBuf[g_lineLen++] = c;
        if (c == '\n') flushLine();
    }
}

void printDec(uint64_t v) noexcept {
    char buf[32]{};
    int pos = 0;
    if (v == 0) { buf[pos++] = '0'; }
    else { while (v > 0) { buf[pos++] = static_cast<char>('0' + (v % 10)); v /= 10; } }
    char out[32]{};
    for (int i = 0; i < pos; ++i) out[i] = buf[pos - 1 - i];
    out[pos] = '\0';
    printStr(out);
}

void printHex(uint64_t v) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[20]{};
    buf[0] = '0'; buf[1] = 'x';
    int n = 2;
    bool started = false;
    for (int shift = 60; shift >= 0; shift -= 4) {
        uint8_t d = static_cast<uint8_t>((v >> shift) & 0xFu);
        if (d != 0 || started || shift == 0) {
            started = true;
            buf[n++] = kHex[d];
        }
    }
    buf[n] = '\0';
    printStr(buf);
}

void printMac(const uint8_t mac[6]) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    char buf[20]{};
    int p = 0;
    for (int i = 0; i < 6; ++i) {
        if (i > 0) buf[p++] = ':';
        buf[p++] = kHex[(mac[i] >> 4) & 0xFu];
        buf[p++] = kHex[mac[i] & 0xFu];
    }
    buf[p] = '\0';
    printStr(buf);
}

bool strContains(const char* hay, const char* needle) noexcept {
    if (!hay || !needle || !needle[0]) return false;
    for (size_t i = 0; hay[i]; ++i) {
        size_t j = 0;
        while (needle[j] && hay[i + j] == needle[j]) ++j;
        if (!needle[j]) return true;
    }
    return false;
}

bool strEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0;
    while (a[i] && b[i]) {
        if (a[i] != b[i]) return false;
        ++i;
    }
    return a[i] == b[i];
}

bool memEq(const void* a, const void* b, size_t n) noexcept {
    const auto* pa = static_cast<const uint8_t*>(a);
    const auto* pb = static_cast<const uint8_t*>(b);
    for (size_t i = 0; i < n; ++i) {
        if (pa[i] != pb[i]) return false;
    }
    return true;
}

void copyAscii(char* dst, size_t cap, const char* src) noexcept {
    size_t i = 0;
    while (src[i] && i + 1 < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

SockAddrIn makeAddr(uint32_t ipNet, uint16_t portHost) noexcept {
    SockAddrIn sa{};
    sa.sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
    sa.sin_port   = htons(portHost);
    sa.sin_addr   = ipNet;
    return sa;
}

bool invokeTcpIpIoctl(uint32_t action, uint32_t blockPort, micant::abi::MicaTcpIpAuditReply& outRep) noexcept {
    micant::abi::MicaTcpIpAuditReq inReq{};
    inReq.action        = action;
    inReq.blockPortHost = blockPort;

    micant::abi::MicaDeviceIoControlReq io{};
    copyAscii(io.deviceName, sizeof(io.deviceName), "\\Device\\Tcp");
    io.ioControlCode = micant::abi::MICA_IOCTL_TCPIP_AUDIT;
    io.inputPtr      = reinterpret_cast<uint64_t>(&inReq);
    io.inputLength   = sizeof(inReq);
    io.outputPtr     = reinterpret_cast<uint64_t>(&outRep);
    io.outputLength  = sizeof(outRep);
    return DeviceIoControlMica(&io) != 0 && io.outBytesReturned == sizeof(outRep);
}

// ============================================================================
// Child Mode 1: /tcpclient — Isolated-CR3 TCP Loopback Client
// ============================================================================
uint32_t runTcpClientChild() noexcept {
    WSAData wsa{};
    if (WSAStartup(0x0202u, &wsa) != 0) return 0xE101u;

    const uint32_t loIp = inet_addr("127.0.0.1");

    // 1. Verify WSAECONNREFUSED (10061) against unused loopback port 5799
    uint64_t refSock = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
    if (refSock == INVALID_SOCKET_VAL) return 0xE102u;
    SockAddrIn badDst = makeAddr(loIp, 5799u);
    int32_t badRc = connect(refSock, &badDst, static_cast<int32_t>(sizeof(badDst)));
    int32_t badErr = WSAGetLastError();
    closesocket(refSock);
    if (badRc != -1 || badErr != static_cast<int32_t>(micant::abi::MICA_WSAECONNREFUSED)) {
        return 0xE103u;
    }

    // 2. Connect to parent listener 127.0.0.1:5757
    uint64_t s = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
    if (s == INVALID_SOCKET_VAL) return 0xE104u;
    SockAddrIn dst = makeAddr(loIp, 5757u);
    int32_t connRc = -1;
    for (int attempt = 0; attempt < 20; ++attempt) {
        connRc = connect(s, &dst, static_cast<int32_t>(sizeof(dst)));
        if (connRc == 0) break;
        Sleep(20u);
    }
    if (connRc != 0) { closesocket(s); return 0xE105u; }

    // 3. Verify getsockname & getpeername across CR3
    SockAddrIn localSa{}, peerSa{};
    int32_t localLen = static_cast<int32_t>(sizeof(localSa));
    int32_t peerLen  = static_cast<int32_t>(sizeof(peerSa));
    if (getsockname(s, &localSa, &localLen) != 0 || localSa.sin_addr != loIp || ntohs(localSa.sin_port) < 49152u) {
        closesocket(s); return 0xE106u;
    }
    if (getpeername(s, &peerSa, &peerLen) != 0 || peerSa.sin_addr != loIp || ntohs(peerSa.sin_port) != 5757u) {
        closesocket(s); return 0xE107u;
    }

    // 4. Send payload & receive parent echo
    static constexpr char kMsg[]  = "MICANT-M57-TCP-CLIENT-HELLO!";
    static constexpr char kEcho[] = "MICANT-M57-TCP-SERVER-ECHO!";
    if (send(s, kMsg, 28, 0) != 28) { closesocket(s); return 0xE108u; }

    char rxBuf[64]{};
    int32_t got = recv(s, rxBuf, static_cast<int32_t>(sizeof(rxBuf)), 0);
    if (got != 27 || !memEq(rxBuf, kEcho, 27u)) { closesocket(s); return 0xE109u; }

    // 5. Half-close write side (SD_SEND) to deliver clean EOF to parent, then await parent EOF
    if (shutdown(s, static_cast<int32_t>(micant::abi::MICA_SD_SEND)) != 0) { closesocket(s); return 0xE10Au; }
    int32_t eof = recv(s, rxBuf, static_cast<int32_t>(sizeof(rxBuf)), 0);
    closesocket(s);
    WSACleanup();
    return (eof == 0) ? 0x5700u : 0xE10Bu;
}

// ============================================================================
// Child Mode 2: /leakchild — Intentionally Leaks 3 Sockets & Exits!
// ============================================================================
uint32_t runLeakChild() noexcept {
    WSAData wsa{};
    if (WSAStartup(0x0202u, &wsa) != 0) return 0xE201u;
    const uint32_t loIp = inet_addr("127.0.0.1");

    uint64_t s1 = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
    uint64_t s2 = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
    uint64_t s3 = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_DGRAM,  micant::abi::MICA_IPPROTO_UDP);
    if (s1 == INVALID_SOCKET_VAL || s2 == INVALID_SOCKET_VAL || s3 == INVALID_SOCKET_VAL) return 0xE202u;

    SockAddrIn a1 = makeAddr(loIp, 5771u);
    SockAddrIn a3 = makeAddr(loIp, 5772u);
    (void)bind(s1, &a1, static_cast<int32_t>(sizeof(a1)));
    (void)listen(s1, 4);
    (void)bind(s3, &a3, static_cast<int32_t>(sizeof(a3)));

    // Intentionally exit WITHOUT calling closesocket -> Ring-0 NtTerminateProcess must reclaim all 3!
    return 0x5711u;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    g_stdout = GetStdHandle(STD_OUTPUT_HANDLE);
    const char* cmdLine = GetCommandLineA();
    if (strContains(cmdLine, "/tcpclient")) {
        ExitProcess(runTcpClientChild());
    }
    if (strContains(cmdLine, "/leakchild")) {
        ExitProcess(runLeakChild());
    }

    printStr("======================================================================\r\n");
    printStr(" MicaNT Milestone 57: 100% Clean-Room NT x64 Kernel Networking Stack\r\n");
    printStr(" (NDIS 6 + tcpip.sys + AFD \\Device\\Afd + Winsock2 + 112-Export WDK)\r\n");
    printStr("======================================================================\r\n");

    uint32_t passed = 0u;
    static constexpr uint8_t kExpectedMac[6] = {0x52, 0x54, 0x00, 0x12, 0x34, 0x56};
    const uint32_t loIp  = inet_addr("127.0.0.1");
    const uint32_t gwIp  = inet_addr("10.0.2.2");

    WSAData wsa{};
    int32_t wsaRc = WSAStartup(0x0202u, &wsa);

    // ========================================================================
    // [Test 1] Live e1000e MSI 0x43 + NDIS 6 Adapter/Route/ARP Tables + ICMP + localhost
    // ========================================================================
    {
        micant::abi::MicaNetPingReply loPing{}, extPing{};
        int32_t loOk  = PingLoopbackOrExternalMica(loIp, &loPing);
        int32_t extOk = PingLoopbackOrExternalMica(gwIp, &extPing);

        HostEnt* he = gethostbyname("localhost");
        bool lhOk = (he != nullptr && he->h_addrtype == 2 && he->h_length == 4 &&
                     he->h_addr_list != nullptr && he->h_addr_list[0] != nullptr &&
                     *reinterpret_cast<const uint32_t*>(he->h_addr_list[0]) == loIp);

        micant::abi::MicaNdisAdapterInfo adapters[4]{};
        uint32_t aCnt = 4u;
        int32_t aOk = QueryNetStackTablesMica(micant::abi::MICA_NET_Q_ADAPTERS, adapters, &aCnt);

        micant::abi::MicaIpRouteEntry routes[8]{};
        uint32_t rCnt = 8u;
        int32_t rOk = QueryNetStackTablesMica(micant::abi::MICA_NET_Q_ROUTES, routes, &rCnt);

        micant::abi::MicaArpEntry arps[8]{};
        uint32_t arpCnt = 8u;
        int32_t arpOk = QueryNetStackTablesMica(micant::abi::MICA_NET_Q_ARP, arps, &arpCnt);

        bool t1 = (wsaRc == 0 && wsa.wVersion == 0x0202u && wsa.wHighVersion == 0x0202u &&
                   loOk != 0 && loPing.isLoopback == 1u && loPing.replyIpNet == loIp && loPing.ttl == 128u &&
                   extOk != 0 && extPing.isLoopback == 0u && extPing.replyIpNet == gwIp &&
                   lhOk && aOk != 0 && aCnt == 2u &&
                   adapters[0].ifIndex == 1u && adapters[0].mtu == 65536u && adapters[0].ipv4Net == loIp &&
                   adapters[1].ifIndex == 2u && adapters[1].mtu == 1500u && adapters[1].linkUp == 1u &&
                   adapters[1].msiVector == 0x43u && adapters[1].vendorId == 0x8086u &&
                   memEq(adapters[1].mac, kExpectedMac, 6u) &&
                   rOk != 0 && rCnt >= 3u && arpOk != 0 && arpCnt >= 2u);

        if (t1) {
            ++passed;
            printStr("[Test 1] PASS: NDIS6 Adapters="); printDec(aCnt);
            printStr(" (e1000e MSI="); printHex(adapters[1].msiVector);
            printStr(" MAC="); printMac(adapters[1].mac);
            printStr(") Routes="); printDec(rCnt);
            printStr(" ARP="); printDec(arpCnt);
            printStr(" Ping(127.0.0.1/10.0.2.2 rtt="); printDec(extPing.rttUs);
            printStr("us) localhost=127.0.0.1\r\n");
        } else {
            printStr("[Test 1] FAIL: wsa="); printDec(static_cast<uint64_t>(wsaRc));
            printStr(" loOk="); printDec(static_cast<uint64_t>(loOk));
            printStr(" extOk="); printDec(static_cast<uint64_t>(extOk));
            printStr(" lhOk="); printDec(lhOk ? 1u : 0u);
            printStr(" aCnt="); printDec(aCnt);
            printStr(" rCnt="); printDec(rCnt);
            printStr(" arpCnt="); printDec(arpCnt);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 2] Dynamic Ring-0 tcpip.sys Load + \Device\Tcp NDIS 6.80 Audit
    // ========================================================================
    bool tcpipLoaded = false;
    {
        int32_t ldSt = LoadDriverMica("\\Windows\\System32\\drivers\\tcpip.sys", "tcpip.sys");
        if (ldSt != 0) tcpipLoaded = true;

        micant::abi::MicaTcpIpAuditReply rep{};
        bool ioOk = tcpipLoaded && invokeTcpIpIoctl(0u, 0u, rep);

        micant::abi::MicaNdisAdapterInfo adapters[4]{};
        uint32_t aCnt = 4u;
        (void)QueryNetStackTablesMica(micant::abi::MICA_NET_Q_ADAPTERS, adapters, &aCnt);

        bool t2 = (tcpipLoaded && ioOk &&
                   rep.magic == micant::abi::MICA_NET_57_MAGIC &&
                   rep.protocolRegistered == 1u &&
                   rep.adaptersBound == 2u &&
                   rep.oidMacOk == 1u &&
                   rep.oidLinkUp == 1u &&
                   rep.oidMtuObserved == 1500u &&
                   rep.nblLoopbackSent >= 2u &&
                   rep.nblLoopbackReceived == rep.nblLoopbackSent &&
                   memEq(rep.observedMac, kExpectedMac, 6u) &&
                   rep.driverSelfBaseVa >= 0xFFFFFA8000000000ULL &&
                   aCnt == 2u && adapters[0].boundProtocols >= 1u && adapters[1].boundProtocols >= 1u);

        if (t2) {
            ++passed;
            printStr("[Test 2] PASS: Dynamic Ring-0 tcpip.sys (\\Device\\Tcp Base=");
            printHex(rep.driverSelfBaseVa);
            printStr(") NDIS6.80 Bound="); printDec(rep.adaptersBound);
            printStr(" MTU="); printDec(rep.oidMtuObserved);
            printStr(" NBL_TX/RX="); printDec(rep.nblLoopbackSent);
            printStr("/"); printDec(rep.nblLoopbackReceived);
            printStr("\r\n");
        } else {
            printStr("[Test 2] FAIL: ldSt="); printHex(static_cast<uint32_t>(ldSt));
            printStr(" ioOk="); printDec(ioOk ? 1u : 0u);
            printStr(" proto="); printDec(rep.protocolRegistered);
            printStr(" bound="); printDec(rep.adaptersBound);
            printStr(" mtu="); printDec(rep.oidMtuObserved);
            printStr(" nbl="); printDec(rep.nblLoopbackSent);
            printStr("/"); printDec(rep.nblLoopbackReceived);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 3] Cross-CR3 TCP Loopback (127.0.0.1:5757) + WSAEADDRINUSE + Half-Close EOF
    // ========================================================================
    {
        uint64_t srv = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        SockAddrIn bindSa = makeAddr(loIp, 5757u);
        bool srvReady = (srv != INVALID_SOCKET_VAL &&
                         bind(srv, &bindSa, static_cast<int32_t>(sizeof(bindSa))) == 0 &&
                         listen(srv, 8) == 0);

        // Verify duplicate bind fails with WSAEADDRINUSE (10048)!
        uint64_t dup = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        int32_t dupRc  = (dup != INVALID_SOCKET_VAL) ? bind(dup, &bindSa, static_cast<int32_t>(sizeof(bindSa))) : 0;
        int32_t dupErr = WSAGetLastError();
        if (dup != INVALID_SOCKET_VAL) closesocket(dup);
        bool addrInUseOk = (dupRc == -1 && dupErr == static_cast<int32_t>(micant::abi::MICA_WSAEADDRINUSE));

        ProcessInformation pi{};
        wchar_t childCmd[] = L"\\Windows\\System32\\win32_net_stack_test.exe /tcpclient";
        bool spawned = srvReady && (CreateProcessW(
            L"\\Windows\\System32\\win32_net_stack_test.exe", childCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0);

        bool xferOk = false;
        uint32_t childExit = 0xFFFFFFFFu;
        uint16_t cliPortObserved = 0u;
        if (spawned) {
            SockAddrIn cliAddr{};
            int32_t cliAddrLen = static_cast<int32_t>(sizeof(cliAddr));
            uint64_t conn = accept(srv, &cliAddr, &cliAddrLen);
            if (conn != INVALID_SOCKET_VAL) {
                cliPortObserved = ntohs(cliAddr.sin_port);
                SockAddrIn locSa{}, peerSa{};
                int32_t locLen = static_cast<int32_t>(sizeof(locSa));
                int32_t peerLen = static_cast<int32_t>(sizeof(peerSa));
                bool namesOk = (getsockname(conn, &locSa, &locLen) == 0 &&
                                ntohs(locSa.sin_port) == 5757u && locSa.sin_addr == loIp &&
                                getpeername(conn, &peerSa, &peerLen) == 0 &&
                                peerSa.sin_addr == loIp && peerSa.sin_port == cliAddr.sin_port);

                char rxBuf[64]{};
                int32_t got = recv(conn, rxBuf, static_cast<int32_t>(sizeof(rxBuf)), 0);
                static constexpr char kExpect[] = "MICANT-M57-TCP-CLIENT-HELLO!";
                static constexpr char kEcho[]   = "MICANT-M57-TCP-SERVER-ECHO!";
                int32_t sent = (got == 28 && memEq(rxBuf, kExpect, 28u)) ? send(conn, kEcho, 27, 0) : -1;
                // Wait for client's clean shutdown(SD_SEND) EOF!
                int32_t eof = (sent == 27) ? recv(conn, rxBuf, static_cast<int32_t>(sizeof(rxBuf)), 0) : -1;
                (void)shutdown(conn, static_cast<int32_t>(micant::abi::MICA_SD_BOTH));
                closesocket(conn);
                xferOk = (namesOk && got == 28 && sent == 27 && eof == 0);
            }
            (void)WaitForSingleObject(pi.hProcess, 15000u);
            (void)GetExitCodeProcess(pi.hProcess, &childExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (srv != INVALID_SOCKET_VAL) closesocket(srv);

        bool t3 = (srvReady && addrInUseOk && spawned && xferOk && childExit == 0x5700u && cliPortObserved >= 49152u);
        if (t3) {
            ++passed;
            printStr("[Test 3] PASS: Cross-CR3 TCP Loopback (127.0.0.1:5757 <-> :");
            printDec(cliPortObserved);
            printStr(") WSAEADDRINUSE+WSAECONNREFUSED+HalfCloseEOF ChildExit=");
            printHex(childExit);
            printStr("\r\n");
        } else {
            printStr("[Test 3] FAIL: srvReady="); printDec(srvReady ? 1u : 0u);
            printStr(" inUse="); printDec(addrInUseOk ? 1u : 0u);
            printStr(" xfer="); printDec(xferOk ? 1u : 0u);
            printStr(" childExit="); printHex(childExit);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 4] UDP Loopback (127.0.0.1:5760) + FIONREAD + inet_pton/ntop/ntoa
    // ========================================================================
    {
        uint32_t parsedIp = 0u;
        int32_t ptonOk  = inet_pton(micant::abi::MICA_AF_INET, "127.0.0.1", &parsedIp);
        uint32_t badIp  = 0u;
        int32_t ptonBad = inet_pton(micant::abi::MICA_AF_INET, "999.1.2.3", &badIp);
        char ntopBuf[24]{};
        const char* ntopRes = inet_ntop(micant::abi::MICA_AF_INET, &parsedIp, ntopBuf, sizeof(ntopBuf));
        const char* ntoaRes = inet_ntoa(parsedIp);
        bool addrConvOk = (ptonOk == 1 && parsedIp == loIp && ptonBad == 0 &&
                           ntopRes != nullptr && strEq(ntopRes, "127.0.0.1") &&
                           ntoaRes != nullptr && strEq(ntoaRes, "127.0.0.1"));

        uint64_t uRx = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_DGRAM, micant::abi::MICA_IPPROTO_UDP);
        uint64_t uTx = WSASocketW(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_DGRAM, micant::abi::MICA_IPPROTO_UDP, nullptr, 0u, 0u);
        SockAddrIn uDst = makeAddr(loIp, 5760u);
        bool uBound = (uRx != INVALID_SOCKET_VAL && uTx != INVALID_SOCKET_VAL &&
                       bind(uRx, &uDst, static_cast<int32_t>(sizeof(uDst))) == 0);

        static constexpr char kD1[] = "DGRAM-ALPHA-57";
        static constexpr char kD2[] = "DGRAM-BETA-57-LONG";
        int32_t s1 = uBound ? sendto(uTx, kD1, 14, 0, &uDst, static_cast<int32_t>(sizeof(uDst))) : -1;
        int32_t s2 = uBound ? sendto(uTx, kD2, 18, 0, &uDst, static_cast<int32_t>(sizeof(uDst))) : -1;

        uint32_t avail1 = 0u, avail2 = 0u, avail3 = 99u;
        (void)ioctlsocket(uRx, micant::abi::MICA_FIONREAD, &avail1);

        char b1[64]{}, b2[64]{};
        SockAddrIn from1{}, from2{};
        int32_t fl1 = static_cast<int32_t>(sizeof(from1));
        int32_t fl2 = static_cast<int32_t>(sizeof(from2));
        int32_t r1 = uBound ? recvfrom(uRx, b1, static_cast<int32_t>(sizeof(b1)), 0, &from1, &fl1) : -1;
        (void)ioctlsocket(uRx, micant::abi::MICA_FIONREAD, &avail2);
        int32_t r2 = uBound ? recvfrom(uRx, b2, static_cast<int32_t>(sizeof(b2)), 0, &from2, &fl2) : -1;
        (void)ioctlsocket(uRx, micant::abi::MICA_FIONREAD, &avail3);

        if (uRx != INVALID_SOCKET_VAL) closesocket(uRx);
        if (uTx != INVALID_SOCKET_VAL) closesocket(uTx);

        bool t4 = (addrConvOk && uBound && s1 == 14 && s2 == 18 &&
                   avail1 == 14u && r1 == 14 && memEq(b1, kD1, 14u) && from1.sin_addr == loIp && ntohs(from1.sin_port) >= 49152u &&
                   avail2 == 18u && r2 == 18 && memEq(b2, kD2, 18u) && from2.sin_addr == loIp &&
                   avail3 == 0u);
        if (t4) {
            ++passed;
            printStr("[Test 4] PASS: UDP Loopback (127.0.0.1:5760) Framed 14B+18B FIONREAD(14->18->0) + inet_pton/ntop/ntoa\r\n");
        } else {
            printStr("[Test 4] FAIL: conv="); printDec(addrConvOk ? 1u : 0u);
            printStr(" s="); printDec(static_cast<uint64_t>(s1)); printStr("/"); printDec(static_cast<uint64_t>(s2));
            printStr(" r="); printDec(static_cast<uint64_t>(r1)); printStr("/"); printDec(static_cast<uint64_t>(r2));
            printStr(" avail="); printDec(avail1); printStr("/"); printDec(avail2); printStr("/"); printDec(avail3);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 5] FIONBIO (WSAEWOULDBLOCK) + setsockopt/getsockopt + WSAPoll + select + Socket Table
    // ========================================================================
    {
        uint64_t ls = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        uint32_t vReuse = 1u, vNoDelay = 1u, vTimeo = 1500u, vBuf = 32768u;
        bool optSetOk = (ls != INVALID_SOCKET_VAL &&
            setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_REUSEADDR), reinterpret_cast<const char*>(&vReuse), 4) == 0 &&
            setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_IPPROTO_TCP), static_cast<int32_t>(micant::abi::MICA_TCP_NODELAY), reinterpret_cast<const char*>(&vNoDelay), 4) == 0 &&
            setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_RCVTIMEO), reinterpret_cast<const char*>(&vTimeo), 4) == 0 &&
            setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_SNDBUF), reinterpret_cast<const char*>(&vBuf), 4) == 0 &&
            setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_RCVBUF), reinterpret_cast<const char*>(&vBuf), 4) == 0);

        uint32_t gReuse = 0u, gNoDelay = 0u, gTimeo = 0u, gSnd = 0u, gRcv = 0u, gType = 0u;
        int32_t optLen = 4;
        bool optGetOk = optSetOk &&
            (getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_REUSEADDR), reinterpret_cast<char*>(&gReuse), &optLen) == 0) &&
            (getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_IPPROTO_TCP), static_cast<int32_t>(micant::abi::MICA_TCP_NODELAY), reinterpret_cast<char*>(&gNoDelay), &optLen) == 0) &&
            (getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_RCVTIMEO), reinterpret_cast<char*>(&gTimeo), &optLen) == 0) &&
            (getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_SNDBUF), reinterpret_cast<char*>(&gSnd), &optLen) == 0) &&
            (getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_RCVBUF), reinterpret_cast<char*>(&gRcv), &optLen) == 0) &&
            (getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET), static_cast<int32_t>(micant::abi::MICA_SO_TYPE), reinterpret_cast<char*>(&gType), &optLen) == 0) &&
            (gReuse == 1u && gNoDelay == 1u && gTimeo == 1500u && gSnd == 32768u && gRcv == 32768u && gType == micant::abi::MICA_SOCK_STREAM);

        SockAddrIn sa5 = makeAddr(loIp, 5765u);
        uint32_t nbOn = 1u;
        bool lsOk = optGetOk &&
            bind(ls, &sa5, static_cast<int32_t>(sizeof(sa5))) == 0 &&
            listen(ls, 4) == 0 &&
            ioctlsocket(ls, micant::abi::MICA_FIONBIO, &nbOn) == 0;

        // Non-blocking accept -> WSAEWOULDBLOCK (10035)
        uint64_t nbAc = accept(ls, nullptr, nullptr);
        int32_t nbAcErr = WSAGetLastError();
        bool nbAcceptOk = (nbAc == INVALID_SOCKET_VAL && nbAcErr == static_cast<int32_t>(micant::abi::MICA_WSAEWOULDBLOCK));

        // WSAPoll idle timeout (30ms) -> 0 ready
        micant::abi::MicaWsaPollFd pIdle{};
        pIdle.fd = ls;
        pIdle.events = micant::abi::MICA_POLLIN;
        int32_t idleRc = WSAPoll(&pIdle, 1u, 30);

        // Connect loopback client -> listener becomes POLLRDNORM!
        uint64_t cl = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        bool clConn = (cl != INVALID_SOCKET_VAL && connect(cl, &sa5, static_cast<int32_t>(sizeof(sa5))) == 0);

        pIdle.revents = 0;
        int32_t listenReady = WSAPoll(&pIdle, 1u, 0);
        bool pollListenOk = (idleRc == 0 && listenReady == 1 && (pIdle.revents & micant::abi::MICA_POLLRDNORM) != 0);

        uint64_t ac = clConn ? accept(ls, nullptr, nullptr) : INVALID_SOCKET_VAL;
        uint32_t acNb = 1u;
        if (ac != INVALID_SOCKET_VAL) (void)ioctlsocket(ac, micant::abi::MICA_FIONBIO, &acNb);

        char tmpBuf[32]{};
        int32_t nbRecvRc  = (ac != INVALID_SOCKET_VAL) ? recv(ac, tmpBuf, sizeof(tmpBuf), 0) : 0;
        int32_t nbRecvErr = WSAGetLastError();
        bool nbRecvOk = (nbRecvRc == -1 && nbRecvErr == static_cast<int32_t>(micant::abi::MICA_WSAEWOULDBLOCK));

        // Live MICA_NET_Q_SOCKETS table snapshot (netstat -ano!)
        micant::abi::MicaAfdSocketEntry sockTbl[16]{};
        uint32_t sockCnt = 16u;
        bool tblOk = (QueryNetStackTablesMica(micant::abi::MICA_NET_Q_SOCKETS, sockTbl, &sockCnt) != 0 && sockCnt >= 3u);
        bool foundListen5765 = false;
        for (uint32_t i = 0; i < sockCnt; ++i) {
            if (sockTbl[i].localPortHost == 5765u && sockTbl[i].state == 3u && (sockTbl[i].flags & 0x0Fu) == 0x0Fu) {
                foundListen5765 = true;
            }
        }

        // Send data on cl -> verify select() sees ac readable AND cl writable!
        static constexpr char kPollMsg[] = "POLL-DATA-57";
        bool sentPoll = (clConn && ac != INVALID_SOCKET_VAL && send(cl, kPollMsg, 12, 0) == 12);
        WsaFdSet rfds{}, wfds{};
        rfds.fd_count = 1u; rfds.fd_array[0] = ac;
        wfds.fd_count = 1u; wfds.fd_array[0] = cl;
        WsaTimeVal tv{0, 100000};
        int32_t selRc = sentPoll ? select(0, &rfds, &wfds, nullptr, &tv) : -1;
        bool selOk = (selRc == 2 && rfds.fd_count == 1u && rfds.fd_array[0] == ac &&
                      wfds.fd_count == 1u && wfds.fd_array[0] == cl);

        int32_t gotPoll = sentPoll ? recv(ac, tmpBuf, sizeof(tmpBuf), 0) : -1;
        bool drainOk = (gotPoll == 12 && memEq(tmpBuf, kPollMsg, 12u));

        // Half-close cl -> multi-socket WSAPoll reports POLLHUP|POLLRDNORM on ac + POLLNVAL on bogus handle!
        (void)shutdown(cl, static_cast<int32_t>(micant::abi::MICA_SD_SEND));
        micant::abi::MicaWsaPollFd pfds[3]{};
        pfds[0].fd = ac;                 pfds[0].events = micant::abi::MICA_POLLIN;
        pfds[1].fd = cl;                 pfds[1].events = micant::abi::MICA_POLLIN;
        pfds[2].fd = 0x62009999ULL;      pfds[2].events = micant::abi::MICA_POLLIN;
        int32_t multiRc = WSAPoll(pfds, 3u, 0);
        bool multiPollOk = (multiRc == 2 &&
                            (pfds[0].revents & micant::abi::MICA_POLLHUP) != 0 &&
                            (pfds[0].revents & micant::abi::MICA_POLLRDNORM) != 0 &&
                            pfds[1].revents == 0 &&
                            pfds[2].revents == micant::abi::MICA_POLLNVAL);

        if (ac != INVALID_SOCKET_VAL) closesocket(ac);
        if (cl != INVALID_SOCKET_VAL) closesocket(cl);
        if (ls != INVALID_SOCKET_VAL) closesocket(ls);

        bool t5 = (lsOk && nbAcceptOk && pollListenOk && nbRecvOk && tblOk && foundListen5765 && selOk && drainOk && multiPollOk);
        if (t5) {
            ++passed;
            printStr("[Test 5] PASS: FIONBIO(10035) + setsockopt/getsockopt(6 opts) + select(2) + WSAPoll(POLLIN/POLLHUP/POLLNVAL) + LiveSockets=");
            printDec(sockCnt);
            printStr("\r\n");
        } else {
            printStr("[Test 5] FAIL: lsOk="); printDec(lsOk ? 1u : 0u);
            printStr(" nbAc="); printDec(nbAcceptOk ? 1u : 0u);
            printStr(" pLis="); printDec(pollListenOk ? 1u : 0u);
            printStr(" nbRx="); printDec(nbRecvOk ? 1u : 0u);
            printStr(" tbl="); printDec(foundListen5765 ? 1u : 0u);
            printStr(" sel="); printDec(selOk ? 1u : 0u);
            printStr(" multi="); printDec(multiPollOk ? 1u : 0u);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 6] Live Ring-0 tcpip.sys NDIS/WFP Firewall Port-Block (Port 4444)
    // ========================================================================
    {
        uint64_t fwSrv = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        SockAddrIn fwSa = makeAddr(loIp, 4444u);
        bool fwSrvOk = (fwSrv != INVALID_SOCKET_VAL &&
                        bind(fwSrv, &fwSa, static_cast<int32_t>(sizeof(fwSa))) == 0 &&
                        listen(fwSrv, 4) == 0);

        micant::abi::MicaTcpIpAuditReply armRep{}, disarmRep{};
        bool armedOk = tcpipLoaded && invokeTcpIpIoctl(1u, 4444u, armRep) &&
                       armRep.firewallArmed == 1u && armRep.firewallBlockedPort == 4444u;

        // TCP connect to blocked port 4444 -> WSAEACCES (10013)
        uint64_t blkTcp = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        int32_t blkTcpRc  = (blkTcp != INVALID_SOCKET_VAL) ? connect(blkTcp, &fwSa, static_cast<int32_t>(sizeof(fwSa))) : 0;
        int32_t blkTcpErr = WSAGetLastError();
        if (blkTcp != INVALID_SOCKET_VAL) closesocket(blkTcp);

        // UDP sendto to blocked port 4444 -> WSAEACCES (10013)
        uint64_t blkUdp = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_DGRAM, micant::abi::MICA_IPPROTO_UDP);
        const char kBlkPay[] = "BLOCKED";
        int32_t blkUdpRc  = (blkUdp != INVALID_SOCKET_VAL) ? sendto(blkUdp, kBlkPay, 7, 0, &fwSa, static_cast<int32_t>(sizeof(fwSa))) : 0;
        int32_t blkUdpErr = WSAGetLastError();
        if (blkUdp != INVALID_SOCKET_VAL) closesocket(blkUdp);

        // Disarm firewall -> connect to port 4444 must now succeed!
        bool disarmedOk = tcpipLoaded && invokeTcpIpIoctl(2u, 0u, disarmRep) &&
                          disarmRep.firewallArmed == 0u && disarmRep.firewallBlockedPort == 0u &&
                          disarmRep.firewallBlockedCount >= 2u;

        uint64_t okCli = socket(micant::abi::MICA_AF_INET, micant::abi::MICA_SOCK_STREAM, micant::abi::MICA_IPPROTO_TCP);
        bool afterDisarmOk = (okCli != INVALID_SOCKET_VAL && connect(okCli, &fwSa, static_cast<int32_t>(sizeof(fwSa))) == 0);
        uint64_t okAcc = afterDisarmOk ? accept(fwSrv, nullptr, nullptr) : INVALID_SOCKET_VAL;
        if (okAcc != INVALID_SOCKET_VAL) closesocket(okAcc);
        if (okCli != INVALID_SOCKET_VAL) closesocket(okCli);
        if (fwSrv != INVALID_SOCKET_VAL) closesocket(fwSrv);

        bool t6 = (fwSrvOk && armedOk &&
                   blkTcpRc == -1 && blkTcpErr == static_cast<int32_t>(micant::abi::MICA_WSAEACCES) &&
                   blkUdpRc == -1 && blkUdpErr == static_cast<int32_t>(micant::abi::MICA_WSAEACCES) &&
                   disarmedOk && afterDisarmOk && okAcc != INVALID_SOCKET_VAL);
        if (t6) {
            ++passed;
            printStr("[Test 6] PASS: Ring-0 tcpip.sys NDIS/WFP Firewall Blocked Port 4444 (TCP+UDP WSAEACCES=10013, drops=");
            printDec(disarmRep.firewallBlockedCount);
            printStr(") + Disarm Restored Connect\r\n");
        } else {
            printStr("[Test 6] FAIL: armed="); printDec(armedOk ? 1u : 0u);
            printStr(" tcpErr="); printDec(static_cast<uint64_t>(blkTcpErr));
            printStr(" udpErr="); printDec(static_cast<uint64_t>(blkUdpErr));
            printStr(" disarm="); printDec(disarmedOk ? 1u : 0u);
            printStr(" drops="); printDec(disarmRep.firewallBlockedCount);
            printStr(" restore="); printDec(afterDisarmOk ? 1u : 0u);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 7] Ring-0 112-Export WDK Ndis* Audit (\Device\MicaDiag) + Unload tcpip.sys
    // ========================================================================
    {
        micant::abi::MicaNdisNetAuditReply diagRep{};
        micant::abi::MicaDeviceIoControlReq io{};
        copyAscii(io.deviceName, sizeof(io.deviceName), "\\Device\\MicaDiag");
        io.ioControlCode = micant::abi::MICA_IOCTL_DIAG_NDIS_NET_AUDIT;
        io.outputPtr     = reinterpret_cast<uint64_t>(&diagRep);
        io.outputLength  = sizeof(diagRep);
        bool diagOk = (DeviceIoControlMica(&io) != 0 && io.outBytesReturned == sizeof(diagRep));

        int32_t unldSt = tcpipLoaded ? UnloadDriverMica("tcpip.sys") : 0;
        micant::abi::MicaNetStackTelemetry postUnld{};
        (void)QueryNetStackTelemetryMica(&postUnld);

        bool t7 = (diagOk &&
                   diagRep.magic == micant::abi::MICA_NET_57_MAGIC &&
                   diagRep.wdkExportsVerified == 6u &&
                   diagRep.protoRegDeregOk == 1u &&
                   diagRep.adapterOpenCloseOk == 1u &&
                   diagRep.oidQueryOk == 1u &&
                   diagRep.nblSendRecvOk == 1u &&
                   diagRep.observedMtu == 1500u &&
                   diagRep.observedLinkUp == 1u &&
                   memEq(diagRep.observedMac, kExpectedMac, 6u) &&
                   unldSt != 0 &&
                   postUnld.activeProtocols == 0u &&
                   postUnld.activeBindings == 0u);
        if (t7) {
            ++passed;
            printStr("[Test 7] PASS: Ring-0 112-Export WDK Ndis* Audit (6/6 Ndis* Exports + NBL Loopback + MAC=");
            printMac(diagRep.observedMac);
            printStr(") + tcpip.sys Clean Unload (Proto=0 Bind=0)\r\n");
        } else {
            printStr("[Test 7] FAIL: diagOk="); printDec(diagOk ? 1u : 0u);
            printStr(" reg="); printDec(diagRep.protoRegDeregOk);
            printStr(" open="); printDec(diagRep.adapterOpenCloseOk);
            printStr(" oid="); printDec(diagRep.oidQueryOk);
            printStr(" nbl="); printDec(diagRep.nblSendRecvOk);
            printStr(" unldSt="); printHex(static_cast<uint32_t>(unldSt));
            printStr(" proto="); printDec(postUnld.activeProtocols);
            printStr(" bind="); printDec(postUnld.activeBindings);
            printStr("\r\n");
        }
    }

    // ========================================================================
    // [Test 8] Process-Exit Socket Auto-Reclaim (/leakchild) + Zero-Leak 112-WDK Telemetry
    // ========================================================================
    {
        micant::abi::MicaNetStackTelemetry beforeTel{}, afterTel{};
        (void)QueryNetStackTelemetryMica(&beforeTel);

        ProcessInformation pi{};
        wchar_t leakCmd[] = L"\\Windows\\System32\\win32_net_stack_test.exe /leakchild";
        bool spawned = (CreateProcessW(
            L"\\Windows\\System32\\win32_net_stack_test.exe", leakCmd,
            nullptr, nullptr, 0, 0, nullptr, nullptr, nullptr, &pi) != 0);

        uint32_t leakExit = 0u;
        if (spawned) {
            (void)WaitForSingleObject(pi.hProcess, 15000u);
            (void)GetExitCodeProcess(pi.hProcess, &leakExit);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }

        int32_t telOk = QueryNetStackTelemetryMica(&afterTel);
        int32_t cleanRc = WSACleanup();

        bool t8 = (spawned && leakExit == 0x5711u && telOk != 0 && cleanRc == 0 &&
                   afterTel.magic == micant::abi::MICA_NET_57_MAGIC &&
                   afterTel.wdkExportsTotal >= 112u &&
                   afterTel.activeAdapters == 2u &&
                   afterTel.activeProtocols == 0u &&
                   afterTel.activeBindings == 0u &&
                   afterTel.activeSockets == 0u &&
                   afterTel.firewallArmed == 0u &&
                   afterTel.totalAutoReclaimedSockets >= beforeTel.totalAutoReclaimedSockets + 3ULL &&
                   afterTel.totalSocketsCreated > 0ULL &&
                   afterTel.totalSocketsCreated == afterTel.totalSocketsClosed &&
                   afterTel.totalLoopbackTcpBytes >= 67ULL &&
                   afterTel.totalLoopbackUdpPkts >= 2ULL &&
                   afterTel.totalPollCalls >= 3ULL &&
                   afterTel.totalNdisSends >= 3ULL &&
                   afterTel.totalNdisOids >= 8ULL &&
                   afterTel.totalFirewallBlocked >= 2ULL &&
                   afterTel.totalWdkNdisCalls >= 15ULL);
        if (t8) {
            ++passed;
            printStr("[Test 8] PASS: Auto-Reclaim(3 leaked sockets on PID exit) + Zero-Leak Audit (WDK=");
            printDec(afterTel.wdkExportsTotal);
            printStr(" ActiveSock="); printDec(afterTel.activeSockets);
            printStr(" Created/Closed="); printDec(afterTel.totalSocketsCreated);
            printStr("/"); printDec(afterTel.totalSocketsClosed);
            printStr(" Reclaimed="); printDec(afterTel.totalAutoReclaimedSockets);
            printStr(" TcpBytes="); printDec(afterTel.totalLoopbackTcpBytes);
            printStr(" NdisCalls="); printDec(afterTel.totalWdkNdisCalls);
            printStr(")\r\n");
        } else {
            printStr("[Test 8] FAIL: exit="); printHex(leakExit);
            printStr(" wdk="); printDec(afterTel.wdkExportsTotal);
            printStr(" actSock="); printDec(afterTel.activeSockets);
            printStr(" cr/cl="); printDec(afterTel.totalSocketsCreated);
            printStr("/"); printDec(afterTel.totalSocketsClosed);
            printStr(" recl="); printDec(afterTel.totalAutoReclaimedSockets);
            printStr(" tcpB="); printDec(afterTel.totalLoopbackTcpBytes);
            printStr(" ndis="); printDec(afterTel.totalWdkNdisCalls);
            printStr("\r\n");
        }
    }

    if (passed == 8u) {
        printStr("Milestone 57 NDIS 6 + tcpip.sys + AFD + Winsock2 Suite: 8/8 ALL PASS!\r\n");
    } else {
        printStr("Milestone 57 NDIS 6 + tcpip.sys + AFD + Winsock2 Suite: ");
        printDec(passed);
        printStr("/8 PASSED\r\n");
    }
    flushLine();
    ExitProcess((passed == 8u) ? 0u : 1u);
}
