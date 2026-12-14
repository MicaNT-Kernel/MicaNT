/**
 * @file ws2_32.cpp
 * @brief Sovereign WinSock 2.2 Network DLL (C:\Windows\System32\ws2_32.dll) for MicaNT.
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Dynamically imports native NtAfd* / NtNet* / NtIcmpSendEcho gateways strictly from
 * ntdll.dll via real PE32+ IAT chaining:
 *   App -> ws2_32.dll (IAT) -> ntdll.dll (IAT) -> Ring-0 AFD / NDIS 6 / tcpip.sys / e1000e!
 *
 * Exports authentic WinSock 2.2 APIs:
 *   WSAStartup, WSACleanup, WSAGetLastError, WSASetLastError, WSASocketA/W,
 *   socket, bind, listen, accept, connect, send, recv, sendto, recvfrom,
 *   shutdown, closesocket, ioctlsocket, setsockopt, getsockopt, getsockname,
 *   getpeername, WSAPoll, select, gethostbyname, inet_addr, inet_ntoa,
 *   inet_pton, inet_ntop, htons, ntohs, htonl, ntohl,
 *   plus IcmpSendEchoMica, QueryNetAdapterInfoMica, DnsResolveMica, DhcpRenewMica,
 *   QueryNetStackTablesMica, QueryNetStackTelemetryMica, PingLoopbackOrExternalMica.
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_stack.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtYieldExecution() noexcept;
__declspec(dllimport) uint64_t NtDelayExecution(uint32_t alertable, uint64_t delayMs) noexcept;
__declspec(dllimport) uint64_t NtIcmpSendEcho(uint32_t destIp, const void* buffer, uint32_t size, uint32_t timeoutMs) noexcept;
__declspec(dllimport) uint64_t NtNetQueryAdapterInfo(void* outInfoBuf, uint32_t bufLen) noexcept;
__declspec(dllimport) uint64_t NtNetDnsResolve(const char* hostname, uint32_t dnsServerIpNet, uint16_t dnsPortHost, void* outResult) noexcept;
__declspec(dllimport) uint64_t NtNetDhcpRenew(void* outAdapterInfo, uint32_t bufLen) noexcept;
__declspec(dllimport) uint64_t NtAfdSocketOpMica(micant::abi::MicaAfdOpReq* req) noexcept;
__declspec(dllimport) uint64_t NtAfdPollMica(micant::abi::MicaAfdPollReq* req) noexcept;
__declspec(dllimport) uint64_t NtNetQueryStackTablesMica(uint32_t selector, void* outBuf, uint32_t* inMaxOutCount) noexcept;
__declspec(dllimport) uint64_t NtNetLoopbackIcmpMica(uint32_t destIpNet, micant::abi::MicaNetPingReply* outReply) noexcept;

static constexpr uint64_t INVALID_SOCKET_VAL = ~0ULL;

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
    uint16_t sin_port;   // Network byte order
    uint32_t sin_addr;   // Network byte order
    uint8_t  sin_zero[8];
};

struct NetDnsResult {
    uint32_t resolvedIpNet;
    uint32_t ttlSeconds;
    uint32_t rttUs;
    uint32_t answerCount;
    uint32_t serverIpNet;
    uint16_t serverPort;
    uint16_t reserved;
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

static char     s_hostNameBuf[128];
static uint32_t s_hostAddrStorage;
static char*    s_hostAliases[1];
static char*    s_hostAddrList[2];
static HostEnt  s_hostEnt;
static char     s_inetNtoaBuf[20];

static inline void WsaSetLastErrorInternal(int32_t err) noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) *reinterpret_cast<int32_t*>(teb + 0x68) = err;
#else
    (void)err;
#endif
}

static inline int32_t WsaGetLastErrorInternal() noexcept {
#if defined(__x86_64__)
    uint64_t teb = 0;
    __asm__ __volatile__("movq %%gs:0x30, %0" : "=r"(teb));
    if (teb) return *reinterpret_cast<int32_t*>(teb + 0x68);
#endif
    return 0;
}

static bool querySocketBlockingInfo(uint64_t s, bool& outNonBlocking, uint32_t& outTimeoutMs) noexcept {
    outNonBlocking = false;
    outTimeoutMs   = 5000u;
    micant::abi::MicaAfdOpReq q1{};
    q1.op           = micant::abi::MICA_AFD_OP_GETSOCKOPT;
    q1.socketHandle = s;
    q1.arg1         = micant::abi::MICA_SOL_SOCKET;
    q1.arg2         = micant::abi::MICA_FIONBIO;
    if (NtAfdSocketOpMica(&q1) == 0ULL) {
        outNonBlocking = (q1.outOptVal != 0u);
    }
    micant::abi::MicaAfdOpReq q2{};
    q2.op           = micant::abi::MICA_AFD_OP_GETSOCKOPT;
    q2.socketHandle = s;
    q2.arg1         = micant::abi::MICA_SOL_SOCKET;
    q2.arg2         = micant::abi::MICA_SO_RCVTIMEO;
    if (NtAfdSocketOpMica(&q2) == 0ULL && q2.outOptVal > 0u) {
        outTimeoutMs = q2.outOptVal;
    }
    return true;
}

static void formatIpv4Ascii(uint32_t ipNet, char* dst, size_t cap) noexcept {
    if (!dst || cap == 0) return;
    uint32_t oct[4] = {
        ipNet & 0xFFu,
        (ipNet >> 8) & 0xFFu,
        (ipNet >> 16) & 0xFFu,
        (ipNet >> 24) & 0xFFu
    };
    size_t pos = 0;
    for (int k = 0; k < 4; ++k) {
        if (k > 0 && pos + 1 < cap) dst[pos++] = '.';
        char tmp[4]{};
        int n = 0;
        uint32_t v = oct[k];
        if (v == 0) tmp[n++] = '0';
        else while (v > 0 && n < 3) { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; }
        for (int j = n - 1; j >= 0 && pos + 1 < cap; --j) dst[pos++] = tmp[j];
    }
    dst[pos] = '\0';
}

bool DllMain(void*, unsigned long, void*) noexcept {
    return true;
}

__declspec(dllexport) int32_t WSAGetLastError() noexcept {
    return WsaGetLastErrorInternal();
}

__declspec(dllexport) void WSASetLastError(int32_t iError) noexcept {
    WsaSetLastErrorInternal(iError);
}

__declspec(dllexport) uint16_t htons(uint16_t v) noexcept {
    return static_cast<uint16_t>((v << 8) | (v >> 8));
}

__declspec(dllexport) uint16_t ntohs(uint16_t v) noexcept {
    return htons(v);
}

__declspec(dllexport) uint32_t htonl(uint32_t v) noexcept {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

__declspec(dllexport) uint32_t ntohl(uint32_t v) noexcept {
    return htonl(v);
}

__declspec(dllexport) uint32_t inet_addr(const char* cp) noexcept {
    if (!cp) return 0xFFFFFFFFu;
    uint32_t octets[4]{0, 0, 0, 0};
    int idx = 0;
    bool hasDigit = false;
    for (size_t i = 0; cp[i]; ++i) {
        char c = cp[i];
        if (c >= '0' && c <= '9') {
            octets[idx] = octets[idx] * 10u + static_cast<uint32_t>(c - '0');
            if (octets[idx] > 255u) return 0xFFFFFFFFu;
            hasDigit = true;
        } else if (c == '.') {
            if (!hasDigit || idx >= 3) return 0xFFFFFFFFu;
            idx++;
            hasDigit = false;
        } else {
            return 0xFFFFFFFFu;
        }
    }
    if (idx != 3 || !hasDigit) return 0xFFFFFFFFu;
    return (octets[0] & 0xFFu) |
           ((octets[1] & 0xFFu) << 8) |
           ((octets[2] & 0xFFu) << 16) |
           ((octets[3] & 0xFFu) << 24);
}

__declspec(dllexport) char* inet_ntoa(uint32_t inAddrNet) noexcept {
    formatIpv4Ascii(inAddrNet, s_inetNtoaBuf, sizeof(s_inetNtoaBuf));
    return s_inetNtoaBuf;
}

__declspec(dllexport) int32_t inet_pton(int32_t family, const char* pszAddrString, void* pAddrBuf) noexcept {
    if (family != static_cast<int32_t>(micant::abi::MICA_AF_INET) || !pszAddrString || !pAddrBuf) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    uint32_t ip = inet_addr(pszAddrString);
    if (ip == 0xFFFFFFFFu) {
        // Distinguish "255.255.255.255" from invalid string
        const char bcast[] = "255.255.255.255";
        bool isBcast = true;
        for (size_t i = 0; i < sizeof(bcast); ++i) {
            if (pszAddrString[i] != bcast[i]) { isBcast = false; break; }
        }
        if (!isBcast) return 0;
    }
    *static_cast<uint32_t*>(pAddrBuf) = ip;
    return 1;
}

__declspec(dllexport) const char* inet_ntop(int32_t family, const void* pAddr, char* pStringBuf, size_t stringBufSize) noexcept {
    if (family != static_cast<int32_t>(micant::abi::MICA_AF_INET) || !pAddr || !pStringBuf || stringBufSize < 16u) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return nullptr;
    }
    formatIpv4Ascii(*static_cast<const uint32_t*>(pAddr), pStringBuf, stringBufSize);
    return pStringBuf;
}

__declspec(dllexport) int32_t WSAStartup(uint16_t wVersionRequested, WSAData* lpWSAData) noexcept {
    if (lpWSAData) {
        lpWSAData->wVersion     = wVersionRequested ? wVersionRequested : 0x0202u;
        lpWSAData->wHighVersion = 0x0202u;
        lpWSAData->iMaxSockets  = 32;
        lpWSAData->iMaxUdpDg    = 1472;
        lpWSAData->lpVendorInfo = nullptr;
        const char desc[] = "MicaNT WinSock 2.2 (NDIS 6 + tcpip.sys + AFD + e1000e MSI)";
        const char stat[] = "Running";
        for (size_t i = 0; i < sizeof(desc); ++i) lpWSAData->szDescription[i] = desc[i];
        for (size_t i = 0; i < sizeof(stat); ++i) lpWSAData->szSystemStatus[i] = stat[i];
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t WSACleanup() noexcept {
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) uint64_t WSASocketA(
    int32_t af, int32_t type, int32_t protocol, void* /*lpProtocolInfo*/, uint32_t /*g*/, uint32_t /*dwFlags*/
) noexcept {
    if (af != static_cast<int32_t>(micant::abi::MICA_AF_INET) ||
        (type != static_cast<int32_t>(micant::abi::MICA_SOCK_STREAM) &&
         type != static_cast<int32_t>(micant::abi::MICA_SOCK_DGRAM))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return INVALID_SOCKET_VAL;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op   = micant::abi::MICA_AFD_OP_SOCKET;
    req.arg1 = static_cast<uint32_t>(type);
    req.arg2 = static_cast<uint32_t>(protocol);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL || req.outSocketHandle == 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEMFILE));
        return INVALID_SOCKET_VAL;
    }
    WsaSetLastErrorInternal(0);
    return req.outSocketHandle;
}

__declspec(dllexport) uint64_t WSASocketW(
    int32_t af, int32_t type, int32_t protocol, void* lpProtocolInfo, uint32_t g, uint32_t dwFlags
) noexcept {
    return WSASocketA(af, type, protocol, lpProtocolInfo, g, dwFlags);
}

__declspec(dllexport) uint64_t socket(int32_t af, int32_t type, int32_t protocol) noexcept {
    return WSASocketA(af, type, protocol, nullptr, 0u, 0u);
}

__declspec(dllexport) int32_t bind(uint64_t s, const void* addr, int32_t namelen) noexcept {
    if (s == INVALID_SOCKET_VAL || !addr || namelen < static_cast<int32_t>(sizeof(SockAddrIn))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    const auto* sa = static_cast<const SockAddrIn*>(addr);
    if (sa->sin_family != static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_BIND;
    req.socketHandle = s;
    req.ipv4Net      = sa->sin_addr;
    req.portHost     = ntohs(sa->sin_port);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t listen(uint64_t s, int32_t backlog) noexcept {
    if (s == INVALID_SOCKET_VAL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAENOTSOCK));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_LISTEN;
    req.socketHandle = s;
    req.arg1         = static_cast<uint32_t>(backlog > 0 ? backlog : 8);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) uint64_t accept(uint64_t s, void* addr, int32_t* addrlen) noexcept {
    if (s == INVALID_SOCKET_VAL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAENOTSOCK));
        return INVALID_SOCKET_VAL;
    }
    bool nonBlock = false;
    uint32_t timeoutMs = 5000u;
    querySocketBlockingInfo(s, nonBlock, timeoutMs);

    uint32_t waitedMs = 0u;
    while (true) {
        micant::abi::MicaAfdOpReq req{};
        req.op           = micant::abi::MICA_AFD_OP_ACCEPT;
        req.socketHandle = s;
        uint64_t st = NtAfdSocketOpMica(&req);
        if (st == 0ULL && req.outSocketHandle != 0ULL) {
            if (addr && addrlen && *addrlen >= static_cast<int32_t>(sizeof(SockAddrIn))) {
                auto* sa = static_cast<SockAddrIn*>(addr);
                sa->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
                sa->sin_port   = htons(req.outPortHost);
                sa->sin_addr   = req.outIpv4Net;
                for (int i = 0; i < 8; ++i) sa->sin_zero[i] = 0;
                *addrlen = static_cast<int32_t>(sizeof(SockAddrIn));
            }
            WsaSetLastErrorInternal(0);
            return req.outSocketHandle;
        }
        if (req.outWsaError != micant::abi::MICA_WSAEWOULDBLOCK) {
            WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
            return INVALID_SOCKET_VAL;
        }
        if (nonBlock) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEWOULDBLOCK));
            return INVALID_SOCKET_VAL;
        }
        if (waitedMs >= timeoutMs) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAETIMEDOUT));
            return INVALID_SOCKET_VAL;
        }
        NtDelayExecution(0u, 10u);
        waitedMs += 10u;
    }
}

__declspec(dllexport) int32_t connect(uint64_t s, const void* name, int32_t namelen) noexcept {
    if (s == INVALID_SOCKET_VAL || !name || namelen < static_cast<int32_t>(sizeof(SockAddrIn))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    const auto* sa = static_cast<const SockAddrIn*>(name);
    if (sa->sin_family != static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_CONNECT;
    req.socketHandle = s;
    req.ipv4Net      = sa->sin_addr;
    req.portHost     = ntohs(sa->sin_port);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAECONNREFUSED));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t send(uint64_t s, const char* buf, int32_t len, int32_t flags) noexcept {
    if (s == INVALID_SOCKET_VAL || !buf || len < 0) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_SEND;
    req.socketHandle = s;
    req.arg2         = static_cast<uint32_t>(flags);
    req.bufVa        = reinterpret_cast<uint64_t>(buf);
    req.bufLen       = static_cast<uint32_t>(len);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAECONNRESET));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return req.outBytes;
}

__declspec(dllexport) int32_t recv(uint64_t s, char* buf, int32_t len, int32_t flags) noexcept {
    if (s == INVALID_SOCKET_VAL || !buf || len <= 0) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    bool nonBlock = false;
    uint32_t timeoutMs = 5000u;
    querySocketBlockingInfo(s, nonBlock, timeoutMs);

    uint32_t waitedMs = 0u;
    while (true) {
        micant::abi::MicaAfdOpReq req{};
        req.op           = micant::abi::MICA_AFD_OP_RECV;
        req.socketHandle = s;
        req.arg2         = static_cast<uint32_t>(flags);
        req.bufVa        = reinterpret_cast<uint64_t>(buf);
        req.bufLen       = static_cast<uint32_t>(len);
        uint64_t st = NtAfdSocketOpMica(&req);
        if (st == 0ULL) {
            WsaSetLastErrorInternal(0);
            return req.outBytes;
        }
        if (req.outWsaError != micant::abi::MICA_WSAEWOULDBLOCK) {
            WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAECONNRESET));
            return -1;
        }
        if (nonBlock) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEWOULDBLOCK));
            return -1;
        }
        if (waitedMs >= timeoutMs) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAETIMEDOUT));
            return -1;
        }
        NtDelayExecution(0u, 10u);
        waitedMs += 10u;
    }
}

__declspec(dllexport) int32_t sendto(
    uint64_t s, const char* buf, int32_t len, int32_t flags, const void* to, int32_t tolen
) noexcept {
    if (s == INVALID_SOCKET_VAL || !buf || len < 0 || !to || tolen < static_cast<int32_t>(sizeof(SockAddrIn))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    const auto* sa = static_cast<const SockAddrIn*>(to);
    if (sa->sin_family != static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_SENDTO;
    req.socketHandle = s;
    req.arg2         = static_cast<uint32_t>(flags);
    req.ipv4Net      = sa->sin_addr;
    req.portHost     = ntohs(sa->sin_port);
    req.bufVa        = reinterpret_cast<uint64_t>(buf);
    req.bufLen       = static_cast<uint32_t>(len);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAENETUNREACH));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return req.outBytes;
}

__declspec(dllexport) int32_t recvfrom(
    uint64_t s, char* buf, int32_t len, int32_t flags, void* from, int32_t* fromlen
) noexcept {
    if (s == INVALID_SOCKET_VAL || !buf || len <= 0) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    bool nonBlock = false;
    uint32_t timeoutMs = 5000u;
    querySocketBlockingInfo(s, nonBlock, timeoutMs);

    uint32_t waitedMs = 0u;
    while (true) {
        micant::abi::MicaAfdOpReq req{};
        req.op           = micant::abi::MICA_AFD_OP_RECVFROM;
        req.socketHandle = s;
        req.arg2         = static_cast<uint32_t>(flags);
        req.bufVa        = reinterpret_cast<uint64_t>(buf);
        req.bufLen       = static_cast<uint32_t>(len);
        uint64_t st = NtAfdSocketOpMica(&req);
        if (st == 0ULL) {
            if (from && fromlen && *fromlen >= static_cast<int32_t>(sizeof(SockAddrIn))) {
                auto* sa = static_cast<SockAddrIn*>(from);
                sa->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
                sa->sin_port   = htons(req.outPortHost);
                sa->sin_addr   = req.outIpv4Net;
                for (int i = 0; i < 8; ++i) sa->sin_zero[i] = 0;
                *fromlen = static_cast<int32_t>(sizeof(SockAddrIn));
            }
            WsaSetLastErrorInternal(0);
            return req.outBytes;
        }
        if (req.outWsaError != micant::abi::MICA_WSAEWOULDBLOCK) {
            WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
            return -1;
        }
        if (nonBlock) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEWOULDBLOCK));
            return -1;
        }
        if (waitedMs >= timeoutMs) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAETIMEDOUT));
            return -1;
        }
        NtDelayExecution(0u, 10u);
        waitedMs += 10u;
    }
}

__declspec(dllexport) int32_t shutdown(uint64_t s, int32_t how) noexcept {
    if (s == INVALID_SOCKET_VAL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAENOTSOCK));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_SHUTDOWN;
    req.socketHandle = s;
    req.arg1         = static_cast<uint32_t>(how);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t closesocket(uint64_t s) noexcept {
    if (s == INVALID_SOCKET_VAL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAENOTSOCK));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_CLOSE;
    req.socketHandle = s;
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAENOTSOCK));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t ioctlsocket(uint64_t s, uint32_t cmd, uint32_t* argp) noexcept {
    if (s == INVALID_SOCKET_VAL || !argp) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_IOCTL;
    req.socketHandle = s;
    req.arg1         = cmd;
    req.optVal       = *argp;
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    *argp = req.outOptVal;
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t setsockopt(
    uint64_t s, int32_t level, int32_t optname, const char* optval, int32_t optlen
) noexcept {
    if (s == INVALID_SOCKET_VAL || !optval || optlen < 4) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    uint32_t v = 0u;
    for (int i = 0; i < 4; ++i) v |= (static_cast<uint32_t>(static_cast<uint8_t>(optval[i])) << (i * 8));
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_SETSOCKOPT;
    req.socketHandle = s;
    req.arg1         = static_cast<uint32_t>(level) & 0xFFFFu;
    req.arg2         = static_cast<uint32_t>(optname);
    req.optVal       = v;
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t getsockopt(
    uint64_t s, int32_t level, int32_t optname, char* optval, int32_t* optlen
) noexcept {
    if (s == INVALID_SOCKET_VAL || !optval || !optlen || *optlen < 4) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_GETSOCKOPT;
    req.socketHandle = s;
    req.arg1         = static_cast<uint32_t>(level) & 0xFFFFu;
    req.arg2         = static_cast<uint32_t>(optname);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    for (int i = 0; i < 4; ++i) optval[i] = static_cast<char>((req.outOptVal >> (i * 8)) & 0xFFu);
    *optlen = 4;
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t getsockname(uint64_t s, void* name, int32_t* namelen) noexcept {
    if (s == INVALID_SOCKET_VAL || !name || !namelen || *namelen < static_cast<int32_t>(sizeof(SockAddrIn))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_GETSOCKNAME;
    req.socketHandle = s;
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAENOTSOCK));
        return -1;
    }
    auto* sa = static_cast<SockAddrIn*>(name);
    sa->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
    sa->sin_port   = htons(req.outPortHost);
    sa->sin_addr   = req.outIpv4Net;
    for (int i = 0; i < 8; ++i) sa->sin_zero[i] = 0;
    *namelen = static_cast<int32_t>(sizeof(SockAddrIn));
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t getpeername(uint64_t s, void* name, int32_t* namelen) noexcept {
    if (s == INVALID_SOCKET_VAL || !name || !namelen || *namelen < static_cast<int32_t>(sizeof(SockAddrIn))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_GETPEERNAME;
    req.socketHandle = s;
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAENOTCONN));
        return -1;
    }
    auto* sa = static_cast<SockAddrIn*>(name);
    sa->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
    sa->sin_port   = htons(req.outPortHost);
    sa->sin_addr   = req.outIpv4Net;
    for (int i = 0; i < 8; ++i) sa->sin_zero[i] = 0;
    *namelen = static_cast<int32_t>(sizeof(SockAddrIn));
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t WSAPoll(micant::abi::MicaWsaPollFd* fdArray, uint32_t fds, int32_t timeout) noexcept {
    if (!fdArray || fds == 0u || fds > 16u) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    uint32_t waitedMs = 0u;
    const uint32_t maxWaitMs = (timeout < 0) ? 5000u : static_cast<uint32_t>(timeout);
    while (true) {
        micant::abi::MicaAfdPollReq req{};
        req.fdsVa     = reinterpret_cast<uint64_t>(fdArray);
        req.fdCount   = fds;
        req.timeoutMs = 0;
        uint64_t st = NtAfdPollMica(&req);
        if (st != 0ULL) {
            WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
            return -1;
        }
        if (req.outReadyCount > 0 || maxWaitMs == 0u || waitedMs >= maxWaitMs) {
            WsaSetLastErrorInternal(0);
            return req.outReadyCount;
        }
        uint32_t step = (maxWaitMs - waitedMs > 10u) ? 10u : (maxWaitMs - waitedMs);
        NtDelayExecution(0u, step);
        waitedMs += step;
    }
}

__declspec(dllexport) int32_t select(
    int32_t /*nfds*/, WsaFdSet* readfds, WsaFdSet* writefds, WsaFdSet* exceptfds, const WsaTimeVal* timeout
) noexcept {
    micant::abi::MicaWsaPollFd pfds[16]{};
    uint32_t count = 0u;

    auto addFd = [&](uint64_t fd, int16_t ev) noexcept {
        for (uint32_t i = 0; i < count; ++i) {
            if (pfds[i].fd == fd) { pfds[i].events |= ev; return; }
        }
        if (count < 16u) {
            pfds[count].fd      = fd;
            pfds[count].events  = ev;
            pfds[count].revents = 0;
            ++count;
        }
    };

    if (readfds)   for (uint32_t i = 0; i < readfds->fd_count   && i < 64u; ++i) addFd(readfds->fd_array[i],   micant::abi::MICA_POLLIN);
    if (writefds)  for (uint32_t i = 0; i < writefds->fd_count  && i < 64u; ++i) addFd(writefds->fd_array[i],  micant::abi::MICA_POLLOUT);
    if (exceptfds) for (uint32_t i = 0; i < exceptfds->fd_count && i < 64u; ++i) addFd(exceptfds->fd_array[i], micant::abi::MICA_POLLERR);

    if (count == 0u) return 0;

    int32_t timeoutMs = -1;
    if (timeout) {
        timeoutMs = timeout->tv_sec * 1000 + timeout->tv_usec / 1000;
        if (timeoutMs < 0) timeoutMs = 0;
    }
    int32_t rc = WSAPoll(pfds, count, timeoutMs);
    if (rc < 0) return -1;

    if (readfds)   readfds->fd_count = 0u;
    if (writefds)  writefds->fd_count = 0u;
    if (exceptfds) exceptfds->fd_count = 0u;

    int32_t totalReady = 0;
    for (uint32_t i = 0; i < count; ++i) {
        if (readfds && (pfds[i].revents & (micant::abi::MICA_POLLIN | micant::abi::MICA_POLLHUP)) != 0) {
            readfds->fd_array[readfds->fd_count++] = pfds[i].fd;
            ++totalReady;
        }
        if (writefds && (pfds[i].revents & micant::abi::MICA_POLLOUT) != 0) {
            writefds->fd_array[writefds->fd_count++] = pfds[i].fd;
            ++totalReady;
        }
        if (exceptfds && (pfds[i].revents & (micant::abi::MICA_POLLERR | micant::abi::MICA_POLLNVAL)) != 0) {
            exceptfds->fd_array[exceptfds->fd_count++] = pfds[i].fd;
            ++totalReady;
        }
    }
    return totalReady;
}

__declspec(dllexport) HostEnt* gethostbyname(const char* name) noexcept {
    if (!name || !name[0]) return nullptr;
    uint32_t ip = inet_addr(name);
    if (ip == 0xFFFFFFFFu) {
        // Handle canonical "localhost" cleanly!
        const char lh[] = "localhost";
        bool isLh = true;
        for (size_t i = 0; i < sizeof(lh); ++i) {
            char c = name[i];
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
            if (c != lh[i]) { isLh = false; break; }
        }
        if (isLh) {
            ip = 0x0100007Fu;
        } else {
            NetDnsResult res{};
            if (NtNetDnsResolve(name, 0, 53, &res) != 0 || res.resolvedIpNet == 0) {
                return nullptr;
            }
            ip = res.resolvedIpNet;
        }
    }
    size_t i = 0;
    while (name[i] && i + 1 < sizeof(s_hostNameBuf)) { s_hostNameBuf[i] = name[i]; ++i; }
    s_hostNameBuf[i] = '\0';
    s_hostAddrStorage = ip;
    s_hostAliases[0]  = nullptr;
    s_hostAddrList[0] = reinterpret_cast<char*>(&s_hostAddrStorage);
    s_hostAddrList[1] = nullptr;
    s_hostEnt.h_name      = s_hostNameBuf;
    s_hostEnt.h_aliases   = s_hostAliases;
    s_hostEnt.h_addrtype  = 2;
    s_hostEnt.h_length    = 4;
    s_hostEnt.h_addr_list = s_hostAddrList;
    return &s_hostEnt;
}

// Sovereign IPHLP / ICMP / DNS / DHCP / NDIS Stack Table wrappers over ntdll (0 direct syscalls!)
__declspec(dllexport) int32_t IcmpSendEchoMica(uint32_t destIp, void* replyInfoBuf, uint32_t replyInfoSize) noexcept {
    uint64_t st = NtIcmpSendEcho(destIp, replyInfoBuf, replyInfoSize, 1000);
    return (st == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t QueryNetAdapterInfoMica(void* outInfoBuf, uint32_t bufLen) noexcept {
    uint64_t st = NtNetQueryAdapterInfo(outInfoBuf, bufLen);
    return (st == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t DnsResolveMica(const char* hostname, uint32_t dnsIpNet, uint16_t dnsPortHost, void* outRes) noexcept {
    if (!hostname || !outRes) return 0;
    return (NtNetDnsResolve(hostname, dnsIpNet, dnsPortHost, outRes) == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t DhcpRenewMica(void* outInfoBuf, uint32_t bufLen) noexcept {
    return (NtNetDhcpRenew(outInfoBuf, bufLen) == 0) ? 1 : 0;
}

__declspec(dllexport) int32_t QueryNetStackTelemetryMica(micant::abi::MicaNetStackTelemetry* outTel) noexcept {
    if (!outTel) return 0;
    return (NtNetQueryStackTablesMica(micant::abi::MICA_NET_Q_TELEMETRY, outTel, nullptr) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t QueryNetStackTablesMica(uint32_t selector, void* outBuf, uint32_t* inMaxOutCount) noexcept {
    if (!outBuf || !inMaxOutCount) return 0;
    return (NtNetQueryStackTablesMica(selector, outBuf, inMaxOutCount) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t PingLoopbackOrExternalMica(uint32_t destIpNet, micant::abi::MicaNetPingReply* outReply) noexcept {
    if (!outReply) return 0;
    return (NtNetLoopbackIcmpMica(destIpNet, outReply) == 0ULL) ? 1 : 0;
}

} // extern "C"
