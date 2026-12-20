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
#include "micant/shared/abi/net_ext.hpp"
#include "micant/shared/abi/sync.hpp"
#include "micant/shared/abi/io.hpp"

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
__declspec(dllimport) uint64_t NtQueryNet68Telemetry(micant::abi::MicaNet68Telemetry* outTel, uint32_t outLen) noexcept;
__declspec(dllimport) uint64_t NtCreateEvent(void** eventHandle, uint32_t desiredAccess, void* oa, uint32_t eventType, uint32_t initialState) noexcept;
__declspec(dllimport) uint64_t NtSetEvent(void* eventHandle, int32_t* prev) noexcept;
__declspec(dllimport) uint64_t NtResetEvent(void* eventHandle, int32_t* prev) noexcept;
__declspec(dllimport) uint64_t NtClose(void* handle) noexcept;
__declspec(dllimport) uint64_t NtWaitForSingleObject(void* handle, bool alertable, uint64_t* timeoutMs) noexcept;
__declspec(dllimport) uint64_t NtWaitForMultipleObjects(uint32_t count, void* const* handles, uint32_t waitType, bool alertable, uint64_t* timeoutMs) noexcept;
__declspec(dllimport) void*    RtlGetProcessHeapMica() noexcept;
__declspec(dllimport) void*    RtlAllocateHeap(void* heapHandle, uint32_t flags, size_t size) noexcept;
__declspec(dllimport) bool     RtlFreeHeap(void* heapHandle, uint32_t flags, void* baseAddress) noexcept;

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

static bool parseIpv6Ascii(const char* s, uint8_t out[16]) noexcept {
    if (!s || !s[0]) return false;
    uint16_t words[8]{};
    int count = 0;
    int compressIdx = -1;
    size_t i = 0;
    if (s[0] == ':') {
        if (s[1] != ':') return false;
        compressIdx = 0;
        i = 2;
        if (s[i] == '\0') {
            for (int k = 0; k < 16; ++k) out[k] = 0u;
            return true;
        }
    }
    while (s[i] != '\0') {
        if (count >= 8) return false;
        uint32_t val = 0u;
        int digits = 0;
        while (s[i] != '\0' && s[i] != ':') {
            char c = s[i++];
            uint32_t d = 0u;
            if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(10 + c - 'a');
            else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(10 + c - 'A');
            else return false;
            val = (val << 4) | d;
            if (++digits > 4) return false;
        }
        if (digits == 0) return false;
        words[count++] = static_cast<uint16_t>(val);
        if (s[i] == '\0') break;
        if (s[i] == ':') {
            ++i;
            if (s[i] == ':') {
                if (compressIdx >= 0) return false;
                compressIdx = count;
                ++i;
                if (s[i] == '\0') break;
            } else if (s[i] == '\0') {
                return false;
            }
        }
    }
    if (compressIdx < 0 && count != 8) return false;
    if (compressIdx >= 0 && count >= 8) return false;
    uint16_t full[8]{};
    if (compressIdx >= 0) {
        int tail = count - compressIdx;
        int zeroCount = 8 - count;
        for (int k = 0; k < compressIdx; ++k) full[k] = words[k];
        for (int k = 0; k < tail; ++k) full[compressIdx + zeroCount + k] = words[compressIdx + k];
    } else {
        for (int k = 0; k < 8; ++k) full[k] = words[k];
    }
    for (int k = 0; k < 8; ++k) {
        out[k * 2]     = static_cast<uint8_t>((full[k] >> 8) & 0xFFu);
        out[k * 2 + 1] = static_cast<uint8_t>(full[k] & 0xFFu);
    }
    return true;
}

static void formatIpv6Ascii(const uint8_t in[16], char* dst, size_t cap) noexcept {
    if (!dst || cap < 4u) return;
    bool allZero = true;
    for (int i = 0; i < 16; ++i) if (in[i] != 0u) { allZero = false; break; }
    if (allZero) { dst[0] = ':'; dst[1] = ':'; dst[2] = '\0'; return; }
    bool isLoop = true;
    for (int i = 0; i < 15; ++i) if (in[i] != 0u) { isLoop = false; break; }
    if (isLoop && in[15] == 1u) { dst[0] = ':'; dst[1] = ':'; dst[2] = '1'; dst[3] = '\0'; return; }
    static constexpr char kHex[] = "0123456789abcdef";
    size_t pos = 0u;
    for (int w = 0; w < 8; ++w) {
        if (w > 0 && pos + 1u < cap) dst[pos++] = ':';
        uint16_t v = static_cast<uint16_t>((static_cast<uint16_t>(in[w * 2]) << 8) | in[w * 2 + 1]);
        char tmp[4]{};
        int n = 0;
        do { tmp[n++] = kHex[v & 0xFu]; v >>= 4; } while (v != 0u && n < 4);
        for (int j = n - 1; j >= 0 && pos + 1u < cap; --j) dst[pos++] = tmp[j];
    }
    dst[pos] = '\0';
}

__declspec(dllexport) int32_t inet_pton(int32_t family, const char* pszAddrString, void* pAddrBuf) noexcept {
    if (!pszAddrString || !pAddrBuf) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    if (family == static_cast<int32_t>(micant::abi::MICA_AF_INET6)) {
        return parseIpv6Ascii(pszAddrString, static_cast<uint8_t*>(pAddrBuf)) ? 1 : 0;
    }
    if (family != static_cast<int32_t>(micant::abi::MICA_AF_INET)) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    uint32_t ip = inet_addr(pszAddrString);
    if (ip == 0xFFFFFFFFu) {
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
    if (!pAddr || !pStringBuf) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return nullptr;
    }
    if (family == static_cast<int32_t>(micant::abi::MICA_AF_INET6)) {
        if (stringBufSize < 4u) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
            return nullptr;
        }
        formatIpv6Ascii(static_cast<const uint8_t*>(pAddr), pStringBuf, stringBufSize);
        return pStringBuf;
    }
    if (family != static_cast<int32_t>(micant::abi::MICA_AF_INET) || stringBufSize < 16u) {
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
    if ((af != static_cast<int32_t>(micant::abi::MICA_AF_INET) &&
         af != static_cast<int32_t>(micant::abi::MICA_AF_INET6)) ||
        (type != static_cast<int32_t>(micant::abi::MICA_SOCK_STREAM) &&
         type != static_cast<int32_t>(micant::abi::MICA_SOCK_DGRAM))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return INVALID_SOCKET_VAL;
    }
    micant::abi::MicaAfdOpReq req{};
    req.op       = micant::abi::MICA_AFD_OP_SOCKET;
    req.arg1     = static_cast<uint32_t>(type);
    req.arg2     = static_cast<uint32_t>(protocol);
    req.reserved = static_cast<uint32_t>(af);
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

static void fillOutSockAddr(void* addr, int32_t* addrlen, uint32_t af, uint32_t ipv4Net, uint16_t portHost) noexcept {
    if (!addr || !addrlen) return;
    if (af == micant::abi::MICA_AF_INET6) {
        if (*addrlen >= static_cast<int32_t>(sizeof(micant::abi::MicaSockAddrIn6))) {
            auto* sa6 = static_cast<micant::abi::MicaSockAddrIn6*>(addr);
            sa6->sin6_family   = static_cast<uint16_t>(micant::abi::MICA_AF_INET6);
            sa6->sin6_port     = htons(portHost);
            sa6->sin6_flowinfo = 0u;
            for (int i = 0; i < 15; ++i) sa6->sin6_addr[i] = 0u;
            sa6->sin6_addr[15] = 1u; // ::1
            sa6->sin6_scope_id = 0u;
            *addrlen = static_cast<int32_t>(sizeof(micant::abi::MicaSockAddrIn6));
        }
    } else if (*addrlen >= static_cast<int32_t>(sizeof(SockAddrIn))) {
        auto* sa = static_cast<SockAddrIn*>(addr);
        sa->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
        sa->sin_port   = htons(portHost);
        sa->sin_addr   = ipv4Net;
        for (int i = 0; i < 8; ++i) sa->sin_zero[i] = 0;
        *addrlen = static_cast<int32_t>(sizeof(SockAddrIn));
    }
}

__declspec(dllexport) int32_t bind(uint64_t s, const void* addr, int32_t namelen) noexcept {
    if (s == INVALID_SOCKET_VAL || !addr || namelen < static_cast<int32_t>(sizeof(SockAddrIn))) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    uint16_t fam = *static_cast<const uint16_t*>(addr);
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_BIND;
    req.socketHandle = s;
    if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET6)) {
        if (namelen < static_cast<int32_t>(sizeof(micant::abi::MicaSockAddrIn6))) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
            return -1;
        }
        const auto* sa6 = static_cast<const micant::abi::MicaSockAddrIn6*>(addr);
        req.ipv4Net  = 0x0100007Fu;
        req.portHost = ntohs(sa6->sin6_port);
        req.reserved = micant::abi::MICA_AF_INET6;
    } else if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        const auto* sa = static_cast<const SockAddrIn*>(addr);
        req.ipv4Net  = sa->sin_addr;
        req.portHost = ntohs(sa->sin_port);
        req.reserved = micant::abi::MICA_AF_INET;
    } else {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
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
            fillOutSockAddr(addr, addrlen, req.reserved, req.outIpv4Net, req.outPortHost);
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
    uint16_t fam = *static_cast<const uint16_t*>(name);
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_CONNECT;
    req.socketHandle = s;
    if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET6)) {
        if (namelen < static_cast<int32_t>(sizeof(micant::abi::MicaSockAddrIn6))) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
            return -1;
        }
        const auto* sa6 = static_cast<const micant::abi::MicaSockAddrIn6*>(name);
        req.ipv4Net  = 0x0100007Fu;
        req.portHost = ntohs(sa6->sin6_port);
        req.reserved = micant::abi::MICA_AF_INET6;
    } else if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        const auto* sa = static_cast<const SockAddrIn*>(name);
        req.ipv4Net  = sa->sin_addr;
        req.portHost = ntohs(sa->sin_port);
        req.reserved = micant::abi::MICA_AF_INET;
    } else {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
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
    uint16_t fam = *static_cast<const uint16_t*>(to);
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_SENDTO;
    req.socketHandle = s;
    req.arg2         = static_cast<uint32_t>(flags);
    if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET6)) {
        if (tolen < static_cast<int32_t>(sizeof(micant::abi::MicaSockAddrIn6))) {
            WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
            return -1;
        }
        const auto* sa6 = static_cast<const micant::abi::MicaSockAddrIn6*>(to);
        req.ipv4Net  = 0x0100007Fu;
        req.portHost = ntohs(sa6->sin6_port);
        req.reserved = micant::abi::MICA_AF_INET6;
    } else if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        const auto* sa = static_cast<const SockAddrIn*>(to);
        req.ipv4Net  = sa->sin_addr;
        req.portHost = ntohs(sa->sin_port);
        req.reserved = micant::abi::MICA_AF_INET;
    } else {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    req.bufVa  = reinterpret_cast<uint64_t>(buf);
    req.bufLen = static_cast<uint32_t>(len);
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
            fillOutSockAddr(from, fromlen, req.reserved, req.outIpv4Net, req.outPortHost);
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
    fillOutSockAddr(name, namelen, req.reserved, req.outIpv4Net, req.outPortHost);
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
    fillOutSockAddr(name, namelen, req.reserved, req.outIpv4Net, req.outPortHost);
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

// ============================================================================
// Milestone 68: Modern Winsock 2.2 APIs (getaddrinfo/getnameinfo/gethostname,
//               WSASend/WSARecv/WSASendTo/WSARecvFrom, WSAEventSelect Family,
//               WSAIoctl + AcceptEx/ConnectEx/GetAcceptExSockaddrs, 0 Syscalls!)
// ============================================================================

struct WsaAddrInfoA {
    int32_t       ai_flags;
    int32_t       ai_family;
    int32_t       ai_socktype;
    int32_t       ai_protocol;
    size_t        ai_addrlen;
    char*         ai_canonname;
    void*         ai_addr;
    WsaAddrInfoA* ai_next;
};
static_assert(sizeof(WsaAddrInfoA) == 48);

struct WsaAddrInfoW {
    int32_t       ai_flags;
    int32_t       ai_family;
    int32_t       ai_socktype;
    int32_t       ai_protocol;
    size_t        ai_addrlen;
    wchar_t*      ai_canonname;
    void*         ai_addr;
    WsaAddrInfoW* ai_next;
};
static_assert(sizeof(WsaAddrInfoW) == 48);

struct WsaBuf {
    uint32_t len;
    uint32_t pad0;
    char*    buf;
};
static_assert(sizeof(WsaBuf) == 16);

struct WsaNetworkEvents {
    int32_t lNetworkEvents;
    int32_t iErrorCode[10];
};
static_assert(sizeof(WsaNetworkEvents) == 44);

struct WsaGuid {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};

static bool wsaCiEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    size_t i = 0u;
    while (a[i] && b[i]) {
        char ca = (a[i] >= 'A' && a[i] <= 'Z') ? static_cast<char>(a[i] + 32) : a[i];
        char cb = (b[i] >= 'A' && b[i] <= 'Z') ? static_cast<char>(b[i] + 32) : b[i];
        if (ca != cb) return false;
        ++i;
    }
    return a[i] == '\0' && b[i] == '\0';
}

static uint16_t parseServicePort(const char* svc) noexcept {
    if (!svc || !svc[0]) return 0u;
    if (wsaCiEq(svc, "http"))  return 80u;
    if (wsaCiEq(svc, "https")) return 443u;
    if (wsaCiEq(svc, "dns") || wsaCiEq(svc, "domain")) return 53u;
    uint32_t v = 0u;
    for (size_t i = 0u; svc[i]; ++i) {
        if (svc[i] < '0' || svc[i] > '9') return 0u;
        v = v * 10u + static_cast<uint32_t>(svc[i] - '0');
        if (v > 65535u) return 0u;
    }
    return static_cast<uint16_t>(v);
}

static WsaAddrInfoA* allocAddrInfoNode(int32_t family, int32_t socktype, int32_t proto, uint32_t ipv4Net, const uint8_t ipv6[16], uint16_t portHost) noexcept {
    void* heap = RtlGetProcessHeapMica();
    auto* node = static_cast<WsaAddrInfoA*>(RtlAllocateHeap(heap, 0x08u, sizeof(WsaAddrInfoA)));
    if (!node) return nullptr;
    node->ai_family   = family;
    node->ai_socktype = socktype ? socktype : static_cast<int32_t>(micant::abi::MICA_SOCK_STREAM);
    node->ai_protocol = proto ? proto : ((node->ai_socktype == static_cast<int32_t>(micant::abi::MICA_SOCK_DGRAM))
                                         ? static_cast<int32_t>(micant::abi::MICA_IPPROTO_UDP)
                                         : static_cast<int32_t>(micant::abi::MICA_IPPROTO_TCP));
    if (family == static_cast<int32_t>(micant::abi::MICA_AF_INET6)) {
        auto* sa6 = static_cast<micant::abi::MicaSockAddrIn6*>(RtlAllocateHeap(heap, 0x08u, sizeof(micant::abi::MicaSockAddrIn6)));
        if (!sa6) { RtlFreeHeap(heap, 0u, node); return nullptr; }
        sa6->sin6_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET6);
        sa6->sin6_port   = htons(portHost);
        for (int i = 0; i < 16; ++i) sa6->sin6_addr[i] = ipv6 ? ipv6[i] : ((i == 15) ? 1u : 0u);
        node->ai_addr    = sa6;
        node->ai_addrlen = sizeof(micant::abi::MicaSockAddrIn6);
    } else {
        auto* sa4 = static_cast<SockAddrIn*>(RtlAllocateHeap(heap, 0x08u, sizeof(SockAddrIn)));
        if (!sa4) { RtlFreeHeap(heap, 0u, node); return nullptr; }
        sa4->sin_family = static_cast<uint16_t>(micant::abi::MICA_AF_INET);
        sa4->sin_port   = htons(portHost);
        sa4->sin_addr   = ipv4Net;
        node->ai_addr    = sa4;
        node->ai_addrlen = sizeof(SockAddrIn);
    }
    return node;
}

__declspec(dllexport) void freeaddrinfo(WsaAddrInfoA* ai) noexcept {
    void* heap = RtlGetProcessHeapMica();
    while (ai) {
        WsaAddrInfoA* next = ai->ai_next;
        if (ai->ai_addr)      RtlFreeHeap(heap, 0u, ai->ai_addr);
        if (ai->ai_canonname) RtlFreeHeap(heap, 0u, ai->ai_canonname);
        RtlFreeHeap(heap, 0u, ai);
        ai = next;
    }
}

__declspec(dllexport) int32_t getaddrinfo(
    const char* pNodeName,
    const char* pServiceName,
    const WsaAddrInfoA* pHints,
    WsaAddrInfoA** ppResult
) noexcept {
    if (!ppResult) return 10022;
    *ppResult = nullptr;
    int32_t wantFam   = pHints ? pHints->ai_family   : 0;
    int32_t wantType  = pHints ? pHints->ai_socktype : static_cast<int32_t>(micant::abi::MICA_SOCK_STREAM);
    int32_t wantProto = pHints ? pHints->ai_protocol : 0;
    int32_t flags     = pHints ? pHints->ai_flags    : 0;
    uint16_t port     = parseServicePort(pServiceName);

    // Case 1: NULL or empty node (AI_PASSIVE -> INADDR_ANY / ::, else loopback)
    if (!pNodeName || !pNodeName[0]) {
        bool passive = (flags & 1) != 0;
        uint8_t v6[16]{};
        if (!passive) v6[15] = 1u;
        uint32_t v4 = passive ? 0u : 0x0100007Fu;
        if (wantFam == static_cast<int32_t>(micant::abi::MICA_AF_INET6)) {
            *ppResult = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET6), wantType, wantProto, 0u, v6, port);
        } else {
            *ppResult = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET), wantType, wantProto, v4, nullptr, port);
        }
        return *ppResult ? 0 : 10055;
    }

    // Case 2: Literal IPv6 address (e.g. "::1" or "::")
    uint8_t ip6[16]{};
    if (parseIpv6Ascii(pNodeName, ip6)) {
        if (wantFam != 0 && wantFam != static_cast<int32_t>(micant::abi::MICA_AF_INET6)) return 11001;
        *ppResult = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET6), wantType, wantProto, 0u, ip6, port);
        return *ppResult ? 0 : 10055;
    }

    // Case 3: Literal IPv4 address
    uint32_t ip4 = inet_addr(pNodeName);
    if (ip4 != 0xFFFFFFFFu || wsaCiEq(pNodeName, "255.255.255.255")) {
        if (wantFam != 0 && wantFam != static_cast<int32_t>(micant::abi::MICA_AF_INET)) return 11001;
        *ppResult = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET), wantType, wantProto, ip4, nullptr, port);
        return *ppResult ? 0 : 10055;
    }

    // Case 4: "localhost" / "micant"
    if (wsaCiEq(pNodeName, "localhost") || wsaCiEq(pNodeName, "micant")) {
        uint8_t lo6[16]{}; lo6[15] = 1u;
        if (wantFam == static_cast<int32_t>(micant::abi::MICA_AF_INET6)) {
            *ppResult = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET6), wantType, wantProto, 0u, lo6, port);
            return *ppResult ? 0 : 10055;
        }
        WsaAddrInfoA* n4 = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET), wantType, wantProto, 0x0100007Fu, nullptr, port);
        if (!n4) return 10055;
        if (wantFam == 0) {
            n4->ai_next = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET6), wantType, wantProto, 0u, lo6, port);
        }
        *ppResult = n4;
        return 0;
    }

    // Case 5: Live Ring-0 DNS resolution
    NetDnsResult dns{};
    if (NtNetDnsResolve(pNodeName, 0u, 53u, &dns) == 0ULL && dns.resolvedIpNet != 0u) {
        *ppResult = allocAddrInfoNode(static_cast<int32_t>(micant::abi::MICA_AF_INET), wantType, wantProto, dns.resolvedIpNet, nullptr, port);
        return *ppResult ? 0 : 10055;
    }
    return 11001; // WSAHOST_NOT_FOUND
}

__declspec(dllexport) void FreeAddrInfoW(WsaAddrInfoW* ai) noexcept {
    void* heap = RtlGetProcessHeapMica();
    while (ai) {
        WsaAddrInfoW* next = ai->ai_next;
        if (ai->ai_addr)      RtlFreeHeap(heap, 0u, ai->ai_addr);
        if (ai->ai_canonname) RtlFreeHeap(heap, 0u, ai->ai_canonname);
        RtlFreeHeap(heap, 0u, ai);
        ai = next;
    }
}

__declspec(dllexport) int32_t GetAddrInfoW(
    const wchar_t* pNodeName,
    const wchar_t* pServiceName,
    const WsaAddrInfoW* pHints,
    WsaAddrInfoW** ppResult
) noexcept {
    if (!ppResult) return 10022;
    *ppResult = nullptr;
    char nodeA[128]{}, svcA[32]{};
    if (pNodeName) {
        size_t i = 0u;
        while (pNodeName[i] && i + 1u < sizeof(nodeA)) { nodeA[i] = static_cast<char>(pNodeName[i] & 0x7Fu); ++i; }
        nodeA[i] = '\0';
    }
    if (pServiceName) {
        size_t i = 0u;
        while (pServiceName[i] && i + 1u < sizeof(svcA)) { svcA[i] = static_cast<char>(pServiceName[i] & 0x7Fu); ++i; }
        svcA[i] = '\0';
    }
    WsaAddrInfoA hintsA{};
    if (pHints) {
        hintsA.ai_flags    = pHints->ai_flags;
        hintsA.ai_family   = pHints->ai_family;
        hintsA.ai_socktype = pHints->ai_socktype;
        hintsA.ai_protocol = pHints->ai_protocol;
    }
    WsaAddrInfoA* resA = nullptr;
    int32_t rc = getaddrinfo(pNodeName ? nodeA : nullptr, pServiceName ? svcA : nullptr, pHints ? &hintsA : nullptr, &resA);
    if (rc != 0) return rc;
    // WsaAddrInfoA and WsaAddrInfoW are layout-identical when ai_canonname == nullptr!
    *ppResult = reinterpret_cast<WsaAddrInfoW*>(resA);
    return 0;
}

__declspec(dllexport) int32_t getnameinfo(
    const void* pSockaddr,
    int32_t SockaddrLength,
    char* pNodeBuffer,
    uint32_t NodeBufferSize,
    char* pServiceBuffer,
    uint32_t ServiceBufferSize,
    int32_t /*Flags*/
) noexcept {
    if (!pSockaddr || SockaddrLength < static_cast<int32_t>(sizeof(SockAddrIn))) return 10022;
    uint16_t fam = *static_cast<const uint16_t*>(pSockaddr);
    uint16_t portHost = 0u;
    if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET6)) {
        if (SockaddrLength < static_cast<int32_t>(sizeof(micant::abi::MicaSockAddrIn6))) return 10022;
        const auto* sa6 = static_cast<const micant::abi::MicaSockAddrIn6*>(pSockaddr);
        portHost = ntohs(sa6->sin6_port);
        if (pNodeBuffer && NodeBufferSize > 0u) formatIpv6Ascii(sa6->sin6_addr, pNodeBuffer, NodeBufferSize);
    } else if (fam == static_cast<uint16_t>(micant::abi::MICA_AF_INET)) {
        const auto* sa4 = static_cast<const SockAddrIn*>(pSockaddr);
        portHost = ntohs(sa4->sin_port);
        if (pNodeBuffer && NodeBufferSize > 0u) formatIpv4Ascii(sa4->sin_addr, pNodeBuffer, NodeBufferSize);
    } else {
        return 10047; // WSAEAFNOSUPPORT
    }
    if (pServiceBuffer && ServiceBufferSize > 0u) {
        char tmp[8]{};
        size_t n = 0u;
        uint32_t v = portHost;
        do { tmp[n++] = static_cast<char>('0' + (v % 10u)); v /= 10u; } while (v > 0u && n < sizeof(tmp));
        size_t pos = 0u;
        while (n > 0u && pos + 1u < ServiceBufferSize) pServiceBuffer[pos++] = tmp[--n];
        pServiceBuffer[pos] = '\0';
    }
    return 0;
}

__declspec(dllexport) int32_t gethostname(char* name, int32_t namelen) noexcept {
    static constexpr char kHost[] = "MicaNT";
    if (!name || namelen <= 6) {
        WsaSetLastErrorInternal(10014);
        return -1;
    }
    for (size_t i = 0u; i <= 6u; ++i) name[i] = kHost[i];
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t WSASend(
    uint64_t s,
    const WsaBuf* lpBuffers,
    uint32_t dwBufferCount,
    uint32_t* lpNumberOfBytesSent,
    uint32_t dwFlags,
    micant::abi::MicaOverlapped* lpOverlapped,
    void* /*lpCompletionRoutine*/
) noexcept {
    if (lpNumberOfBytesSent) *lpNumberOfBytesSent = 0u;
    if (s == INVALID_SOCKET_VAL || !lpBuffers || dwBufferCount == 0u) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    uint32_t totalSent = 0u;
    for (uint32_t i = 0u; i < dwBufferCount; ++i) {
        if (lpBuffers[i].len == 0u) continue;
        int32_t n = send(s, lpBuffers[i].buf, static_cast<int32_t>(lpBuffers[i].len), static_cast<int32_t>(dwFlags));
        if (n < 0) return -1;
        totalSent += static_cast<uint32_t>(n);
        if (static_cast<uint32_t>(n) < lpBuffers[i].len) break;
    }
    if (lpNumberOfBytesSent) *lpNumberOfBytesSent = totalSent;
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = totalSent;
        if (lpOverlapped->hEvent != 0ULL) {
            (void)NtSetEvent(reinterpret_cast<void*>(lpOverlapped->hEvent), nullptr);
        }
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t WSARecv(
    uint64_t s,
    WsaBuf* lpBuffers,
    uint32_t dwBufferCount,
    uint32_t* lpNumberOfBytesRecvd,
    uint32_t* lpFlags,
    micant::abi::MicaOverlapped* lpOverlapped,
    void* /*lpCompletionRoutine*/
) noexcept {
    if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = 0u;
    if (s == INVALID_SOCKET_VAL || !lpBuffers || dwBufferCount == 0u) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    int32_t fl = lpFlags ? static_cast<int32_t>(*lpFlags) : 0;
    uint32_t totalRecvd = 0u;
    for (uint32_t i = 0u; i < dwBufferCount; ++i) {
        if (lpBuffers[i].len == 0u) continue;
        int32_t n = recv(s, lpBuffers[i].buf, static_cast<int32_t>(lpBuffers[i].len), fl);
        if (n < 0) {
            if (totalRecvd > 0u) break;
            return -1;
        }
        totalRecvd += static_cast<uint32_t>(n);
        if (n == 0 || static_cast<uint32_t>(n) < lpBuffers[i].len) break;
        // For subsequent scatter buffers, check FIONREAD so we don't block when data is already delivered!
        uint32_t avail = 0u;
        if (ioctlsocket(s, micant::abi::MICA_FIONREAD, &avail) != 0 || avail == 0u) break;
    }
    if (lpNumberOfBytesRecvd) *lpNumberOfBytesRecvd = totalRecvd;
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = totalRecvd;
        if (lpOverlapped->hEvent != 0ULL) {
            (void)NtSetEvent(reinterpret_cast<void*>(lpOverlapped->hEvent), nullptr);
        }
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t WSASendTo(
    uint64_t s, const WsaBuf* lpBuffers, uint32_t dwBufferCount, uint32_t* lpSent, uint32_t dwFlags,
    const void* lpTo, int32_t iToLen, micant::abi::MicaOverlapped* lpOverlapped, void* /*comp*/
) noexcept {
    if (lpSent) *lpSent = 0u;
    if (!lpBuffers || dwBufferCount == 0u) { WsaSetLastErrorInternal(10022); return -1; }
    int32_t n = sendto(s, lpBuffers[0].buf, static_cast<int32_t>(lpBuffers[0].len), static_cast<int32_t>(dwFlags), lpTo, iToLen);
    if (n < 0) return -1;
    if (lpSent) *lpSent = static_cast<uint32_t>(n);
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = static_cast<uint64_t>(n);
        if (lpOverlapped->hEvent != 0ULL) (void)NtSetEvent(reinterpret_cast<void*>(lpOverlapped->hEvent), nullptr);
    }
    return 0;
}

__declspec(dllexport) int32_t WSARecvFrom(
    uint64_t s, WsaBuf* lpBuffers, uint32_t dwBufferCount, uint32_t* lpRecvd, uint32_t* lpFlags,
    void* lpFrom, int32_t* lpFromlen, micant::abi::MicaOverlapped* lpOverlapped, void* /*comp*/
) noexcept {
    if (lpRecvd) *lpRecvd = 0u;
    if (!lpBuffers || dwBufferCount == 0u) { WsaSetLastErrorInternal(10022); return -1; }
    int32_t n = recvfrom(s, lpBuffers[0].buf, static_cast<int32_t>(lpBuffers[0].len), lpFlags ? static_cast<int32_t>(*lpFlags) : 0, lpFrom, lpFromlen);
    if (n < 0) return -1;
    if (lpRecvd) *lpRecvd = static_cast<uint32_t>(n);
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = static_cast<uint64_t>(n);
        if (lpOverlapped->hEvent != 0ULL) (void)NtSetEvent(reinterpret_cast<void*>(lpOverlapped->hEvent), nullptr);
    }
    return 0;
}

__declspec(dllexport) void* WSACreateEvent() noexcept {
    void* h = nullptr;
    uint64_t st = NtCreateEvent(&h, 0x001F0003u, nullptr, 0u /*NotificationEvent / manual-reset*/, 0u);
    if (st != 0ULL || !h) {
        WsaSetLastErrorInternal(8);
        return nullptr;
    }
    WsaSetLastErrorInternal(0);
    return h;
}

__declspec(dllexport) int32_t WSACloseEvent(void* hEvent) noexcept {
    if (!hEvent) { WsaSetLastErrorInternal(6); return 0; }
    uint64_t st = NtClose(hEvent);
    if (st != 0ULL) { WsaSetLastErrorInternal(6); return 0; }
    WsaSetLastErrorInternal(0);
    return 1;
}

__declspec(dllexport) int32_t WSASetEvent(void* hEvent) noexcept {
    if (!hEvent) { WsaSetLastErrorInternal(6); return 0; }
    return (NtSetEvent(hEvent, nullptr) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) int32_t WSAResetEvent(void* hEvent) noexcept {
    if (!hEvent) { WsaSetLastErrorInternal(6); return 0; }
    return (NtResetEvent(hEvent, nullptr) == 0ULL) ? 1 : 0;
}

__declspec(dllexport) uint32_t WSAWaitForMultipleEvents(
    uint32_t cEvents, void* const* lphEvents, int32_t fWaitAll, uint32_t dwTimeout, int32_t fAlertable
) noexcept {
    if (cEvents == 0u || !lphEvents) { WsaSetLastErrorInternal(10022); return 0xFFFFFFFFu; }
    uint64_t tmo = dwTimeout;
    uint64_t st = (cEvents == 1u)
        ? NtWaitForSingleObject(lphEvents[0], fAlertable != 0, &tmo)
        : NtWaitForMultipleObjects(cEvents, lphEvents, fWaitAll ? micant::abi::MICA_WAIT_ALL : micant::abi::MICA_WAIT_ANY, fAlertable != 0, &tmo);
    if (static_cast<int32_t>(static_cast<uint32_t>(st)) < 0) {
        WsaSetLastErrorInternal(10022);
        return 0xFFFFFFFFu;
    }
    return static_cast<uint32_t>(st);
}

__declspec(dllexport) int32_t WSAEventSelect(uint64_t s, void* hEventObject, int32_t lNetworkEvents) noexcept {
    if (s == INVALID_SOCKET_VAL) { WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAENOTSOCK)); return -1; }
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_EVENT_SELECT;
    req.socketHandle = s;
    req.bufVa        = reinterpret_cast<uint64_t>(hEventObject);
    req.arg1         = static_cast<uint32_t>(lNetworkEvents);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    WsaSetLastErrorInternal(0);
    return 0;
}

__declspec(dllexport) int32_t WSAEnumNetworkEvents(uint64_t s, void* hEventObject, WsaNetworkEvents* lpNetworkEvents) noexcept {
    if (s == INVALID_SOCKET_VAL || !lpNetworkEvents) {
        WsaSetLastErrorInternal(static_cast<int32_t>(micant::abi::MICA_WSAEINVAL));
        return -1;
    }
    for (int i = 0; i < 10; ++i) lpNetworkEvents->iErrorCode[i] = 0;
    micant::abi::MicaAfdOpReq req{};
    req.op           = micant::abi::MICA_AFD_OP_ENUM_EVENTS;
    req.socketHandle = s;
    req.bufVa        = reinterpret_cast<uint64_t>(hEventObject);
    uint64_t st = NtAfdSocketOpMica(&req);
    if (st != 0ULL) {
        WsaSetLastErrorInternal(static_cast<int32_t>(req.outWsaError ? req.outWsaError : micant::abi::MICA_WSAENOTSOCK));
        return -1;
    }
    lpNetworkEvents->lNetworkEvents = static_cast<int32_t>(req.outOptVal);
    WsaSetLastErrorInternal(0);
    return 0;
}

// Authentic Winsock2 Extension Functions returned via WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER)
static int32_t MicaAcceptExImpl(
    uint64_t sListenSocket,
    uint64_t /*sAcceptSocket*/,
    void* lpOutputBuffer,
    uint32_t dwReceiveDataLength,
    uint32_t dwLocalAddressLength,
    uint32_t dwRemoteAddressLength,
    uint32_t* lpdwBytesReceived,
    micant::abi::MicaOverlapped* lpOverlapped
) noexcept {
    if (lpdwBytesReceived) *lpdwBytesReceived = 0u;
    uint8_t remoteAddr[32]{};
    int32_t remoteLen = sizeof(remoteAddr);
    uint64_t child = accept(sListenSocket, remoteAddr, &remoteLen);
    if (child == INVALID_SOCKET_VAL) return 0;
    uint8_t localAddr[32]{};
    int32_t localLen = sizeof(localAddr);
    (void)getsockname(child, localAddr, &localLen);
    auto* dst = static_cast<uint8_t*>(lpOutputBuffer);
    uint32_t rxGot = 0u;
    if (dst && dwReceiveDataLength > 0u) {
        int32_t n = recv(child, reinterpret_cast<char*>(dst), static_cast<int32_t>(dwReceiveDataLength), 0);
        if (n > 0) rxGot = static_cast<uint32_t>(n);
    }
    if (dst) {
        uint8_t* locDst = dst + dwReceiveDataLength;
        for (int32_t i = 0; i < localLen && static_cast<uint32_t>(i) < dwLocalAddressLength; ++i) locDst[i] = localAddr[i];
        uint8_t* remDst = locDst + dwLocalAddressLength;
        for (int32_t i = 0; i < remoteLen && static_cast<uint32_t>(i) < dwRemoteAddressLength; ++i) remDst[i] = remoteAddr[i];
    }
    // Store accepted child socket handle in overlapped.pointer so caller or clean-up can inspect/close it
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = rxGot;
        lpOverlapped->offset       = static_cast<uint32_t>(child & 0xFFFFFFFFULL);
        lpOverlapped->offsetHigh   = static_cast<uint32_t>(child >> 32);
        if (lpOverlapped->hEvent != 0ULL) (void)NtSetEvent(reinterpret_cast<void*>(lpOverlapped->hEvent), nullptr);
    } else {
        closesocket(child);
    }
    if (lpdwBytesReceived) *lpdwBytesReceived = rxGot;
    return 1;
}

static void MicaGetAcceptExSockaddrsImpl(
    void* lpOutputBuffer,
    uint32_t dwReceiveDataLength,
    uint32_t dwLocalAddressLength,
    uint32_t dwRemoteAddressLength,
    void** LocalSockaddr,
    int32_t* LocalSockaddrLength,
    void** RemoteSockaddr,
    int32_t* RemoteSockaddrLength
) noexcept {
    auto* base = static_cast<uint8_t*>(lpOutputBuffer);
    if (!base) return;
    void* loc = base + dwReceiveDataLength;
    void* rem = base + dwReceiveDataLength + dwLocalAddressLength;
    uint16_t locFam = *static_cast<const uint16_t*>(loc);
    uint16_t remFam = *static_cast<const uint16_t*>(rem);
    if (LocalSockaddr) *LocalSockaddr = loc;
    if (LocalSockaddrLength) *LocalSockaddrLength = (locFam == micant::abi::MICA_AF_INET6) ? 28 : 16;
    if (RemoteSockaddr) *RemoteSockaddr = rem;
    if (RemoteSockaddrLength) *RemoteSockaddrLength = (remFam == micant::abi::MICA_AF_INET6) ? 28 : 16;
    (void)dwRemoteAddressLength;
}

static int32_t MicaConnectExImpl(
    uint64_t s, const void* name, int32_t namelen, const void* lpSendBuffer,
    uint32_t dwSendDataLength, uint32_t* lpdwBytesSent, micant::abi::MicaOverlapped* lpOverlapped
) noexcept {
    if (lpdwBytesSent) *lpdwBytesSent = 0u;
    if (connect(s, name, namelen) != 0) return 0;
    uint32_t sent = 0u;
    if (lpSendBuffer && dwSendDataLength > 0u) {
        int32_t n = send(s, static_cast<const char*>(lpSendBuffer), static_cast<int32_t>(dwSendDataLength), 0);
        if (n > 0) sent = static_cast<uint32_t>(n);
    }
    if (lpdwBytesSent) *lpdwBytesSent = sent;
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = sent;
        if (lpOverlapped->hEvent != 0ULL) (void)NtSetEvent(reinterpret_cast<void*>(lpOverlapped->hEvent), nullptr);
    }
    return 1;
}

static bool guidEq(const WsaGuid& a, uint32_t d1, uint16_t d2, uint16_t d3, const uint8_t d4[8]) noexcept {
    if (a.d1 != d1 || a.d2 != d2 || a.d3 != d3) return false;
    for (int i = 0; i < 8; ++i) if (a.d4[i] != d4[i]) return false;
    return true;
}

__declspec(dllexport) int32_t WSAIoctl(
    uint64_t s,
    uint32_t dwIoControlCode,
    const void* lpvInBuffer,
    uint32_t cbInBuffer,
    void* lpvOutBuffer,
    uint32_t cbOutBuffer,
    uint32_t* lpcbBytesReturned,
    void* /*lpOverlapped*/,
    void* /*lpCompletionRoutine*/
) noexcept {
    if (lpcbBytesReturned) *lpcbBytesReturned = 0u;
    if (dwIoControlCode == 0xC8000006u /*SIO_GET_EXTENSION_FUNCTION_POINTER*/) {
        if (!lpvInBuffer || cbInBuffer < sizeof(WsaGuid) || !lpvOutBuffer || cbOutBuffer < sizeof(void*)) {
            WsaSetLastErrorInternal(10014);
            return -1;
        }
        const auto& g = *static_cast<const WsaGuid*>(lpvInBuffer);
        static constexpr uint8_t kAcceptD4[8]  = {0x95,0xCA,0x00,0x80,0x5F,0x48,0xA1,0x92};
        static constexpr uint8_t kConnectD4[8] = {0x8E,0xE9,0x76,0xE5,0x8C,0x74,0x06,0x3E};
        void* fn = nullptr;
        if (guidEq(g, 0xB5367DF1u, 0xCBACu, 0x11CFu, kAcceptD4)) {
            fn = reinterpret_cast<void*>(&MicaAcceptExImpl);
        } else if (guidEq(g, 0xB5367DF2u, 0xCBACu, 0x11CFu, kAcceptD4)) {
            fn = reinterpret_cast<void*>(&MicaGetAcceptExSockaddrsImpl);
        } else if (guidEq(g, 0x25A207B9u, 0xDDF3u, 0x4660u, kConnectD4)) {
            fn = reinterpret_cast<void*>(&MicaConnectExImpl);
        }
        if (!fn) { WsaSetLastErrorInternal(10045); return -1; }
        *static_cast<void**>(lpvOutBuffer) = fn;
        if (lpcbBytesReturned) *lpcbBytesReturned = static_cast<uint32_t>(sizeof(void*));
        WsaSetLastErrorInternal(0);
        return 0;
    }
    if (dwIoControlCode == micant::abi::MICA_FIONBIO || dwIoControlCode == micant::abi::MICA_FIONREAD) {
        uint32_t v = (lpvInBuffer && cbInBuffer >= 4u) ? *static_cast<const uint32_t*>(lpvInBuffer) : 0u;
        if (ioctlsocket(s, dwIoControlCode, &v) != 0) return -1;
        if (lpvOutBuffer && cbOutBuffer >= 4u) {
            *static_cast<uint32_t*>(lpvOutBuffer) = v;
            if (lpcbBytesReturned) *lpcbBytesReturned = 4u;
        }
        return 0;
    }
    WsaSetLastErrorInternal(10045);
    return -1;
}

__declspec(dllexport) int32_t QueryNet68TelemetryMica(micant::abi::MicaNet68Telemetry* outTel) noexcept {
    if (!outTel) return 0;
    return (NtQueryNet68Telemetry(outTel, sizeof(micant::abi::MicaNet68Telemetry)) == 0ULL) ? 1 : 0;
}

} // extern "C"
