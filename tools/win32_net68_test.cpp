/**
 * @file win32_net68_test.cpp
 * @brief Milestone 68 8-Test Live Hardware Suite:
 *        Clean-Room Windows NT x64 Multi-Core Network Ecosystem
 *        (SMP AP-Core AFD/Sockets, Full IPv6 AF_INET6 ::1 TCP+UDP Loopback,
 *        Modern Winsock 2.2 getaddrinfo/getnameinfo/WSASend/WSARecv/AcceptEx,
 *        Kernel WSAEventSelect Ob Dispatcher Signaling, Sovereign iphlpapi.dll
 *        & winhttp.dll, Unmodified Retail Multi-Threaded C++23 Winsock2 Binary,
 *        & Landmark 180-Export WDK Audit on micadiag.sys).
 *
 * Freestanding ISO C++23. ZERO direct syscalls!
 * Dynamic PE32+ IAT imports strictly from kernel32.dll, ws2_32.dll,
 * iphlpapi.dll, and winhttp.dll!
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_stack.hpp"
#include "micant/shared/abi/net_ext.hpp"
#include "micant/shared/abi/threadpool.hpp"
#include "micant/shared/abi/io.hpp"
#include "micant/shared/abi/ddk.hpp"

extern "C" {

void* memset(void* dst, int c, size_t n) noexcept {
    auto* p = static_cast<unsigned char*>(dst);
    for (size_t i = 0; i < n; ++i) p[i] = static_cast<unsigned char>(c);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<unsigned char*>(dst);
    const auto* s = static_cast<const unsigned char*>(src);
    for (size_t i = 0; i < n; ++i) d[i] = s[i];
    return dst;
}

static constexpr uint64_t INVALID_SOCK = ~0ULL;

struct WsaDataWin { uint8_t raw[408]; };

struct SockAddrIn4 {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

struct WsaBufWin {
    uint32_t len;
    uint32_t pad0;
    char*    buf;
};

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

struct WsaNetworkEventsWin {
    int32_t lNetworkEvents;
    int32_t iErrorCode[10];
};

struct WsaGuidWin {
    uint32_t d1;
    uint16_t d2;
    uint16_t d3;
    uint8_t  d4[8];
};

struct StartupInfoW {
    uint32_t cb;
    uint32_t pad0;
    wchar_t* lpReserved;
    wchar_t* lpDesktop;
    wchar_t* lpTitle;
    uint32_t dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute;
    uint32_t dwFlags;
    uint16_t wShowWindow, cbReserved2;
    uint32_t pad1;
    uint8_t* lpReserved2;
    void*    hStdInput;
    void*    hStdOutput;
    void*    hStdError;
};

struct ProcessInfo {
    void*    hProcess;
    void*    hThread;
    uint32_t dwProcessId;
    uint32_t dwThreadId;
};

struct SecAttr {
    uint32_t nLength;
    void*    lpSecurityDescriptor;
    int32_t  bInheritHandle;
};

// iphlpapi.dll exact Win64 structs
struct SocketAddressWin { void* lpSockaddr; int32_t iSockaddrLength; int32_t pad0; };
struct IpAdapterUnicastAddressLH {
    uint32_t Length, Flags;
    IpAdapterUnicastAddressLH* Next;
    SocketAddressWin Address;
    uint32_t PrefixOrigin, SuffixOrigin, DadState, ValidLifetime, PreferredLifetime, LeaseLifetime;
    uint8_t OnLinkPrefixLength, pad[7];
};
struct IpAdapterAddressesLH {
    uint32_t Length, IfIndex;
    IpAdapterAddressesLH* Next;
    char* AdapterName;
    IpAdapterUnicastAddressLH* FirstUnicastAddress;
    void* FirstAnycastAddress;
    void* FirstMulticastAddress;
    void* FirstDnsServerAddress;
    wchar_t* DnsSuffix;
    wchar_t* Description;
    wchar_t* FriendlyName;
    uint8_t  PhysicalAddress[8];
    uint32_t PhysicalAddressLength;
    uint32_t Flags, Mtu, IfType, OperStatus, Ipv6IfIndex;
    uint32_t ZoneIndices[16];
    void*    FirstPrefix;
    uint64_t TransmitLinkSpeed, ReceiveLinkSpeed;
    uint8_t  ReservedTail[248];
};
struct IpAddrStringWin { IpAddrStringWin* Next; char IpAddress[16]; char IpMask[16]; uint32_t Context, pad0; };
struct IpAdapterInfoWin {
    IpAdapterInfoWin* Next; uint32_t ComboIndex; char AdapterName[260]; char Description[132];
    uint32_t AddressLength; uint8_t Address[8]; uint32_t Index, Type, DhcpEnabled, pad0;
    IpAddrStringWin* CurrentIpAddress; IpAddrStringWin IpAddressList, GatewayList, DhcpServer;
    int32_t HaveWins; uint32_t pad1; IpAddrStringWin PrimaryWinsServer, SecondaryWinsServer;
    int64_t LeaseObtained, LeaseExpires;
};
struct MibIpForwardRowWin { uint32_t f[14]; };
struct MibIpForwardTableWin { uint32_t dwNumEntries; MibIpForwardRowWin table[16]; };
struct MibIpNetRowWin { uint32_t dwIndex, dwPhysAddrLen; uint8_t bPhysAddr[8]; uint32_t dwAddr, dwType; };
struct MibIpNetTableWin { uint32_t dwNumEntries; MibIpNetRowWin table[16]; };
struct MibTcpRowWin { uint32_t dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort; };
struct MibTcpTableWin { uint32_t dwNumEntries; MibTcpRowWin table[16]; };
struct MibTcpRow2Win { uint32_t dwState, dwLocalAddr, dwLocalPort, dwRemoteAddr, dwRemotePort, dwOwningPid, dwOffloadState; };
struct MibTcpTable2Win { uint32_t dwNumEntries; MibTcpRow2Win table[16]; };
struct FixedInfoWin {
    char HostName[132]; char DomainName[132]; IpAddrStringWin* CurrentDnsServer;
    IpAddrStringWin DnsServerList; uint32_t NodeType; char ScopeId[260];
    uint32_t EnableRouting, EnableProxy, EnableDns, pad0;
};
struct IpOptionInfoWin { uint8_t Ttl, Tos, Flags, OptionsSize, pad0[4]; uint8_t* OptionsData; };
struct IcmpEchoReplyWin {
    uint32_t Address, Status, RoundTripTime; uint16_t DataSize, Reserved; void* Data; IpOptionInfoWin Options;
};

// winhttp.dll exact Win64 struct
struct UrlComponentsW {
    uint32_t dwStructSize, pad0;
    wchar_t* lpszScheme; uint32_t dwSchemeLength, nScheme;
    wchar_t* lpszHostName; uint32_t dwHostNameLength; uint16_t nPort, pad1;
    wchar_t* lpszUserName; uint32_t dwUserNameLength, pad2;
    wchar_t* lpszPassword; uint32_t dwPasswordLength, pad3;
    wchar_t* lpszUrlPath; uint32_t dwUrlPathLength, pad4;
    wchar_t* lpszExtraInfo; uint32_t dwExtraInfoLength, pad5;
};

using ThreadProcFn = uint32_t (*)(void*);
using AcceptExFn = int32_t (*)(uint64_t, uint64_t, void*, uint32_t, uint32_t, uint32_t, uint32_t*, micant::abi::MicaOverlapped*);
using GetAcceptExSockaddrsFn = void (*)(void*, uint32_t, uint32_t, uint32_t, void**, int32_t*, void**, int32_t*);

// kernel32.dll IAT
__declspec(dllimport) void*    GetStdHandle(uint32_t nStdHandle) noexcept;
__declspec(dllimport) int32_t  WriteFile(void* hFile, const void* lpBuf, uint32_t nBytes, uint32_t* lpWritten, void* lpOv) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) int32_t  CloseHandle(void* hObject) noexcept;
__declspec(dllimport) void*    CreateThread(void* sa, size_t stackSz, ThreadProcFn start, void* param, uint32_t flags, uint32_t* tid) noexcept;
__declspec(dllimport) uint32_t WaitForSingleObject(void* hHandle, uint32_t ms) noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessorNumber() noexcept;
__declspec(dllimport) uint32_t GetCurrentProcessId() noexcept;
__declspec(dllimport) void     Sleep(uint32_t ms) noexcept;
__declspec(dllimport) int32_t  CreatePipe(void** hRead, void** hWrite, void* sa, uint32_t nSize) noexcept;
__declspec(dllimport) int32_t  CreateProcessW(const wchar_t* app, wchar_t* cmd, void* psa, void* tsa, int32_t inherit, uint32_t flags, void* env, const wchar_t* cwd, void* si, ProcessInfo* pi) noexcept;
__declspec(dllimport) int32_t  GetExitCodeProcess(void* hProc, uint32_t* exitCode) noexcept;
__declspec(dllimport) int32_t  DeviceIoControlMica(void* reqStruct) noexcept;
__declspec(dllimport) int32_t  QueryMtThreadTelemetryMica(micant::abi::MicaMtThreadTelemetry* outTel) noexcept;
__declspec(dllimport) void     ExitProcess(uint32_t uExitCode) noexcept;

// ws2_32.dll IAT
__declspec(dllimport) int32_t  WSAStartup(uint16_t ver, void* wd) noexcept;
__declspec(dllimport) int32_t  WSACleanup() noexcept;
__declspec(dllimport) uint16_t htons(uint16_t v) noexcept;
__declspec(dllimport) uint16_t ntohs(uint16_t v) noexcept;
__declspec(dllimport) uint32_t inet_addr(const char* cp) noexcept;
__declspec(dllimport) int32_t  inet_pton(int32_t af, const char* src, void* dst) noexcept;
__declspec(dllimport) const char* inet_ntop(int32_t af, const void* src, char* dst, size_t size) noexcept;
__declspec(dllimport) uint64_t socket(int32_t af, int32_t type, int32_t proto) noexcept;
__declspec(dllimport) int32_t  bind(uint64_t s, const void* name, int32_t namelen) noexcept;
__declspec(dllimport) int32_t  listen(uint64_t s, int32_t backlog) noexcept;
__declspec(dllimport) uint64_t accept(uint64_t s, void* addr, int32_t* addrlen) noexcept;
__declspec(dllimport) int32_t  connect(uint64_t s, const void* name, int32_t namelen) noexcept;
__declspec(dllimport) int32_t  send(uint64_t s, const char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  recv(uint64_t s, char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  sendto(uint64_t s, const char* buf, int32_t len, int32_t flags, const void* to, int32_t tolen) noexcept;
__declspec(dllimport) int32_t  recvfrom(uint64_t s, char* buf, int32_t len, int32_t flags, void* from, int32_t* fromlen) noexcept;
__declspec(dllimport) int32_t  setsockopt(uint64_t s, int32_t level, int32_t optname, const char* optval, int32_t optlen) noexcept;
__declspec(dllimport) int32_t  getsockopt(uint64_t s, int32_t level, int32_t optname, char* optval, int32_t* optlen) noexcept;
__declspec(dllimport) int32_t  getsockname(uint64_t s, void* name, int32_t* namelen) noexcept;
__declspec(dllimport) int32_t  getpeername(uint64_t s, void* name, int32_t* namelen) noexcept;
__declspec(dllimport) int32_t  closesocket(uint64_t s) noexcept;
__declspec(dllimport) int32_t  getaddrinfo(const char* node, const char* svc, const WsaAddrInfoA* hints, WsaAddrInfoA** res) noexcept;
__declspec(dllimport) void     freeaddrinfo(WsaAddrInfoA* ai) noexcept;
__declspec(dllimport) int32_t  getnameinfo(const void* sa, int32_t salen, char* host, uint32_t hostlen, char* svc, uint32_t svclen, int32_t flags) noexcept;
__declspec(dllimport) int32_t  gethostname(char* name, int32_t namelen) noexcept;
__declspec(dllimport) int32_t  WSASend(uint64_t s, const WsaBufWin* bufs, uint32_t cnt, uint32_t* sent, uint32_t flags, micant::abi::MicaOverlapped* ov, void* comp) noexcept;
__declspec(dllimport) int32_t  WSARecv(uint64_t s, WsaBufWin* bufs, uint32_t cnt, uint32_t* recvd, uint32_t* flags, micant::abi::MicaOverlapped* ov, void* comp) noexcept;
__declspec(dllimport) void*    WSACreateEvent() noexcept;
__declspec(dllimport) int32_t  WSACloseEvent(void* hEv) noexcept;
__declspec(dllimport) uint32_t WSAWaitForMultipleEvents(uint32_t cEv, void* const* evs, int32_t waitAll, uint32_t tmo, int32_t alert) noexcept;
__declspec(dllimport) int32_t  WSAEventSelect(uint64_t s, void* hEv, int32_t evMask) noexcept;
__declspec(dllimport) int32_t  WSAEnumNetworkEvents(uint64_t s, void* hEv, WsaNetworkEventsWin* outEv) noexcept;
__declspec(dllimport) int32_t  WSAIoctl(uint64_t s, uint32_t code, const void* inB, uint32_t inL, void* outB, uint32_t outL, uint32_t* retL, void* ov, void* comp) noexcept;
__declspec(dllimport) int32_t  QueryNetStackTelemetryMica(micant::abi::MicaNetStackTelemetry* outTel) noexcept;
__declspec(dllimport) int32_t  QueryNet68TelemetryMica(micant::abi::MicaNet68Telemetry* outTel) noexcept;

// iphlpapi.dll IAT
__declspec(dllimport) uint32_t GetAdaptersAddresses(uint32_t fam, uint32_t flags, void* res, IpAdapterAddressesLH* aa, uint32_t* sz) noexcept;
__declspec(dllimport) uint32_t GetAdaptersInfo(IpAdapterInfoWin* ai, uint32_t* sz) noexcept;
__declspec(dllimport) uint32_t GetIpForwardTable(MibIpForwardTableWin* t, uint32_t* sz, int32_t ord) noexcept;
__declspec(dllimport) uint32_t GetIpNetTable(MibIpNetTableWin* t, uint32_t* sz, int32_t ord) noexcept;
__declspec(dllimport) uint32_t GetTcpTable(MibTcpTableWin* t, uint32_t* sz, int32_t ord) noexcept;
__declspec(dllimport) uint32_t GetTcpTable2(MibTcpTable2Win* t, uint32_t* sz, int32_t ord) noexcept;
__declspec(dllimport) uint32_t GetBestInterface(uint32_t dest, uint32_t* ifIdx) noexcept;
__declspec(dllimport) uint32_t GetNetworkParams(FixedInfoWin* fi, uint32_t* sz) noexcept;
__declspec(dllimport) void*    IcmpCreateFile() noexcept;
__declspec(dllimport) uint32_t IcmpSendEcho(void* h, uint32_t dest, void* req, uint16_t reqSz, void* opt, void* rep, uint32_t repSz, uint32_t tmo) noexcept;
__declspec(dllimport) int32_t  IcmpCloseHandle(void* h) noexcept;

// winhttp.dll IAT
__declspec(dllimport) int32_t  WinHttpCrackUrl(const wchar_t* url, uint32_t len, uint32_t flags, UrlComponentsW* comps) noexcept;
__declspec(dllimport) void*    WinHttpOpen(const wchar_t* agent, uint32_t acc, const wchar_t* proxy, const wchar_t* bypass, uint32_t flags) noexcept;
__declspec(dllimport) void*    WinHttpConnect(void* hSess, const wchar_t* host, uint16_t port, uint32_t res) noexcept;
__declspec(dllimport) void*    WinHttpOpenRequest(void* hConn, const wchar_t* verb, const wchar_t* path, const wchar_t* ver, const wchar_t* ref, const wchar_t** acc, uint32_t flags) noexcept;
__declspec(dllimport) int32_t  WinHttpAddRequestHeaders(void* hReq, const wchar_t* hdrs, uint32_t len, uint32_t mods) noexcept;
__declspec(dllimport) int32_t  WinHttpSetTimeouts(void* h, int32_t r, int32_t c, int32_t s, int32_t rv) noexcept;
__declspec(dllimport) int32_t  WinHttpSendRequest(void* hReq, const wchar_t* hdrs, uint32_t hlen, void* opt, uint32_t olen, uint32_t tlen, uintptr_t ctx) noexcept;
__declspec(dllimport) int32_t  WinHttpReceiveResponse(void* hReq, void* res) noexcept;
__declspec(dllimport) int32_t  WinHttpQueryHeaders(void* hReq, uint32_t lvl, const wchar_t* name, void* buf, uint32_t* len, uint32_t* idx) noexcept;
__declspec(dllimport) int32_t  WinHttpQueryDataAvailable(void* hReq, uint32_t* avail) noexcept;
__declspec(dllimport) int32_t  WinHttpReadData(void* hReq, void* buf, uint32_t toRead, uint32_t* didRead) noexcept;
__declspec(dllimport) int32_t  WinHttpCloseHandle(void* h) noexcept;

} // extern "C"

namespace {

char g_lineBuf[1024]{};
size_t g_lineLen = 0u;

void Flush(void* hOut) noexcept {
    if (g_lineLen > 0u) {
        uint32_t nw = 0u;
        (void)WriteFile(hOut, g_lineBuf, static_cast<uint32_t>(g_lineLen), &nw, nullptr);
        g_lineLen = 0u;
    }
}

void AppStr(const char* s) noexcept {
    if (!s) return;
    while (*s && g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = *s++;
}

void AppDec(uint64_t v) noexcept {
    char tmp[32]{};
    size_t n = 0u;
    do { tmp[n++] = static_cast<char>('0' + (v % 10ULL)); v /= 10ULL; } while (v > 0ULL && n < sizeof(tmp));
    while (n > 0u && g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = tmp[--n];
}

void AppHex(uint64_t v, size_t digits) noexcept {
    static constexpr char kHex[] = "0123456789ABCDEF";
    AppStr("0x");
    for (size_t i = digits; i > 0u; --i) {
        if (g_lineLen + 1u < sizeof(g_lineBuf)) g_lineBuf[g_lineLen++] = kHex[(v >> ((i - 1u) * 4u)) & 0xFULL];
    }
}

void PrintLn(void* hOut, const char* s) noexcept {
    AppStr(s);
    AppStr("\r\n");
    Flush(hOut);
}

bool StrEq(const char* a, const char* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == *b;
}

bool WStrEq(const wchar_t* a, const wchar_t* b) noexcept {
    if (!a || !b) return false;
    while (*a && *b) { if (*a++ != *b++) return false; }
    return *a == *b;
}

bool ContainsStr(const char* hay, size_t hayLen, const char* needle) noexcept {
    size_t nLen = 0u;
    while (needle[nLen]) ++nLen;
    if (nLen == 0u || hayLen < nLen) return false;
    for (size_t i = 0u; i + nLen <= hayLen; ++i) {
        bool ok = true;
        for (size_t j = 0u; j < nLen; ++j) {
            if (hay[i + j] != needle[j]) { ok = false; break; }
        }
        if (ok) return true;
    }
    return false;
}

bool IsIpv6Loopback(const uint8_t a[16]) noexcept {
    for (int i = 0; i < 15; ++i) if (a[i] != 0u) return false;
    return a[15] == 1u;
}

// ============================================================================
// T1 Worker: Multi-Core IPv6 (AF_INET6 ::1) TCP Server on Physical AP Core
// ============================================================================
struct Ipv6ServerCtx {
    volatile uint32_t ready;
    volatile uint32_t ok;
    volatile uint32_t cpuId;
    volatile uint32_t v6OnlyVal;
    volatile uint32_t peerFam;
};

uint32_t Ipv6ServerProc(void* p) noexcept {
    auto* ctx = static_cast<Ipv6ServerCtx*>(p);
    ctx->cpuId = GetCurrentProcessorNumber();

    uint64_t ls = socket(static_cast<int32_t>(micant::abi::MICA_AF_INET6),
                         static_cast<int32_t>(micant::abi::MICA_SOCK_STREAM),
                         static_cast<int32_t>(micant::abi::MICA_IPPROTO_TCP));
    if (ls == INVALID_SOCK) return 1u;

    uint32_t one = 1u;
    (void)setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET),
                     static_cast<int32_t>(micant::abi::MICA_SO_REUSEADDR),
                     reinterpret_cast<const char*>(&one), sizeof(one));
    (void)setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_IPPROTO_IPV6),
                     static_cast<int32_t>(micant::abi::MICA_IPV6_V6ONLY),
                     reinterpret_cast<const char*>(&one), sizeof(one));
    uint32_t qv = 0u;
    int32_t qlen = sizeof(qv);
    (void)getsockopt(ls, static_cast<int32_t>(micant::abi::MICA_IPPROTO_IPV6),
                     static_cast<int32_t>(micant::abi::MICA_IPV6_V6ONLY),
                     reinterpret_cast<char*>(&qv), &qlen);
    ctx->v6OnlyVal = qv;

    micant::abi::MicaSockAddrIn6 sa{};
    sa.sin6_family   = static_cast<uint16_t>(micant::abi::MICA_AF_INET6);
    sa.sin6_port     = htons(19680u);
    sa.sin6_addr[15] = 1u; // ::1

    if (bind(ls, &sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls);
        return 2u;
    }
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);

    micant::abi::MicaSockAddrIn6 peer{};
    int32_t peerLen = sizeof(peer);
    uint64_t cs = accept(ls, &peer, &peerLen);
    if (cs != INVALID_SOCK) {
        ctx->peerFam = peer.sin6_family;
        micant::abi::MicaSockAddrIn6 localSa{};
        int32_t localLen = sizeof(localSa);
        bool snOk = (getsockname(cs, &localSa, &localLen) == 0 && localLen == 28 &&
                     localSa.sin6_family == 23u && IsIpv6Loopback(localSa.sin6_addr));
        char rx[64]{};
        int32_t n = recv(cs, rx, sizeof(rx) - 1, 0);
        if (n == 16 && snOk && StrEq(rx, "M68-IPV6-TCP-OK!")) {
            (void)send(cs, rx, n, 0);
            ctx->ok = 1u;
        }
        closesocket(cs);
    }
    closesocket(ls);
    return 0u;
}

// ============================================================================
// T2 Worker: AcceptEx + Scatter-Gather WSASend Server on Physical AP Core
// ============================================================================
struct AcceptExCtx {
    AcceptExFn             acceptEx;
    GetAcceptExSockaddrsFn getAddrs;
    volatile uint32_t      ready;
    volatile uint32_t      ok;
    volatile uint32_t      cpuId;
};

uint32_t AcceptExServerProc(void* p) noexcept {
    auto* ctx = static_cast<AcceptExCtx*>(p);
    ctx->cpuId = GetCurrentProcessorNumber();

    uint64_t ls = socket(2, 1, 6);
    if (ls == INVALID_SOCK) return 1u;
    uint32_t one = 1u;
    (void)setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET),
                     static_cast<int32_t>(micant::abi::MICA_SO_REUSEADDR),
                     reinterpret_cast<const char*>(&one), sizeof(one));
    SockAddrIn4 sa{};
    sa.sin_family = 2u;
    sa.sin_port   = htons(19682u);
    sa.sin_addr   = inet_addr("127.0.0.1");
    if (bind(ls, &sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls);
        return 2u;
    }
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);

    uint8_t outBuf[128]{};
    uint32_t rxGot = 0u;
    micant::abi::MicaOverlapped ov{};
    if (ctx->acceptEx(ls, 0ULL, outBuf, 16u, 32u, 32u, &rxGot, &ov) != 0) {
        uint64_t child = static_cast<uint64_t>(ov.offset) | (static_cast<uint64_t>(ov.offsetHigh) << 32);
        void* locPtr = nullptr;
        void* remPtr = nullptr;
        int32_t locLen = 0, remLen = 0;
        ctx->getAddrs(outBuf, 16u, 32u, 32u, &locPtr, &locLen, &remPtr, &remLen);
        bool addrOk = (locPtr && remPtr && locLen == 16 && remLen == 16 &&
                       static_cast<SockAddrIn4*>(locPtr)->sin_family == 2u &&
                       static_cast<SockAddrIn4*>(remPtr)->sin_family == 2u);
        char rxText[17]{};
        memcpy(rxText, outBuf, 16u);
        if (rxGot == 16u && addrOk && StrEq(rxText, "SCATTER-GATHER68") && child != 0ULL) {
            static char p1[] = "REPLY-";
            static char p2[] = "WSARECV!";
            WsaBufWin bufs[2]{ { 6u, 0u, p1 }, { 8u, 0u, p2 } };
            uint32_t sent = 0u;
            if (WSASend(child, bufs, 2u, &sent, 0u, nullptr, nullptr) == 0 && sent == 14u) {
                ctx->ok = 1u;
            }
        }
        if (child != 0ULL) closesocket(child);
    }
    closesocket(ls);
    return 0u;
}

// ============================================================================
// T3 Worker: AP-Core Client triggering Kernel WSAEventSelect (FD_ACCEPT/READ/CLOSE)
// ============================================================================
struct EventClientCtx {
    volatile uint32_t ok;
    volatile uint32_t cpuId;
};

uint32_t EventClientProc(void* p) noexcept {
    auto* ctx = static_cast<EventClientCtx*>(p);
    ctx->cpuId = GetCurrentProcessorNumber();
    Sleep(15u);

    uint64_t s = socket(2, 1, 6);
    if (s == INVALID_SOCK) return 1u;
    SockAddrIn4 sa{};
    sa.sin_family = 2u;
    sa.sin_port   = htons(19683u);
    sa.sin_addr   = inet_addr("127.0.0.1");
    if (connect(s, &sa, sizeof(sa)) == 0) {
        Sleep(10u);
        const char msg[] = "EVENT-SELECT-68!";
        if (send(s, msg, 16, 0) == 16) {
            ctx->ok = 1u;
        }
        Sleep(25u);
    }
    closesocket(s);
    return 0u;
}

// ============================================================================
// T5 Worker: AP-Core HTTP/1.1 Server for WinHTTP GET + POST Verification
// ============================================================================
struct WinHttpServerCtx {
    volatile uint32_t ready;
    volatile uint32_t handled;
    volatile uint32_t cpuId;
};

uint32_t WinHttpServerProc(void* p) noexcept {
    auto* ctx = static_cast<WinHttpServerCtx*>(p);
    ctx->cpuId = GetCurrentProcessorNumber();

    uint64_t ls = socket(2, 1, 6);
    if (ls == INVALID_SOCK) return 1u;
    uint32_t one = 1u;
    (void)setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET),
                     static_cast<int32_t>(micant::abi::MICA_SO_REUSEADDR),
                     reinterpret_cast<const char*>(&one), sizeof(one));
    SockAddrIn4 sa{};
    sa.sin_family = 2u;
    sa.sin_port   = htons(19685u);
    sa.sin_addr   = inet_addr("127.0.0.1");
    if (bind(ls, &sa, sizeof(sa)) != 0 || listen(ls, 4) != 0) {
        closesocket(ls);
        return 2u;
    }
    __atomic_store_n(&ctx->ready, 1u, __ATOMIC_RELEASE);

    for (uint32_t i = 0u; i < 2u; ++i) {
        uint64_t cs = accept(ls, nullptr, nullptr);
        if (cs == INVALID_SOCK) break;
        char req[1024]{};
        int32_t n = recv(cs, req, sizeof(req) - 1, 0);
        if (n > 0) {
            if (ContainsStr(req, static_cast<size_t>(n), "GET /api/m68?ver=68") &&
                ContainsStr(req, static_cast<size_t>(n), "X-Mica-Token: M68")) {
                static constexpr char kRespGet[] =
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Mica-Server: AP-Core\r\nContent-Length: 19\r\nConnection: close\r\n\r\nWINHTTP-GET-M68-OK!";
                (void)send(cs, kRespGet, sizeof(kRespGet) - 1, 0);
                __atomic_add_fetch(&ctx->handled, 1u, __ATOMIC_ACQ_REL);
            } else if (ContainsStr(req, static_cast<size_t>(n), "POST /api/echo") &&
                       ContainsStr(req, static_cast<size_t>(n), "WINHTTP-POST-PAYLOAD")) {
                static constexpr char kRespPost[] =
                    "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 20\r\nConnection: close\r\n\r\nWINHTTP-POST-PAYLOAD";
                (void)send(cs, kRespPost, sizeof(kRespPost) - 1, 0);
                __atomic_add_fetch(&ctx->handled, 1u, __ATOMIC_ACQ_REL);
            }
        }
        closesocket(cs);
    }
    closesocket(ls);
    return 0u;
}

} // namespace

extern "C" void WinMainEntry() noexcept {
    void* hOut = GetStdHandle(0xFFFFFFF5u);
    uint32_t pass = 0u;
    const uint32_t total = 8u;

    PrintLn(hOut, "=== [MILESTONE 68] Multi-Core Network Ecosystem (IPv6 + Winsock2.2 + iphlpapi + winhttp + 180 WDK) ===");

    WsaDataWin wsa{};
    (void)WSAStartup(0x0202u, &wsa);

    // ------------------------------------------------------------------------
    // TEST 1: Multi-Core IPv6 (AF_INET6 ::1) TCP + UDP Loopback on Physical AP
    // ------------------------------------------------------------------------
    {
        Ipv6ServerCtx srv{};
        uint32_t tid = 0u;
        void* hSrv = CreateThread(nullptr, 0u, Ipv6ServerProc, &srv, 0u, &tid);
        uint32_t spin = 0u;
        while (!__atomic_load_n(&srv.ready, __ATOMIC_ACQUIRE) && spin++ < 2000u) Sleep(1u);

        uint8_t bin6[16]{};
        char txt6[64]{};
        bool ptonOk = (inet_pton(23, "::1", bin6) == 1 && IsIpv6Loopback(bin6));
        const char* pnt = inet_ntop(23, bin6, txt6, sizeof(txt6));
        bool ntopOk = (pnt != nullptr && StrEq(txt6, "::1"));

        bool tcpOk = false;
        uint64_t cs = socket(23, 1, 6);
        if (cs != INVALID_SOCK) {
            micant::abi::MicaSockAddrIn6 dst{};
            dst.sin6_family = 23u;
            dst.sin6_port   = htons(19680u);
            memcpy(dst.sin6_addr, bin6, 16u);
            if (connect(cs, &dst, sizeof(dst)) == 0) {
                micant::abi::MicaSockAddrIn6 peer{};
                int32_t pLen = sizeof(peer);
                bool pnOk = (getpeername(cs, &peer, &pLen) == 0 && pLen == 28 &&
                             peer.sin6_family == 23u && ntohs(peer.sin6_port) == 19680u &&
                             IsIpv6Loopback(peer.sin6_addr));
                const char msg[] = "M68-IPV6-TCP-OK!";
                char rx[64]{};
                if (send(cs, msg, 16, 0) == 16 && recv(cs, rx, sizeof(rx) - 1, 0) == 16 &&
                    pnOk && StrEq(rx, msg)) {
                    tcpOk = true;
                }
            }
            closesocket(cs);
        }
        if (hSrv) { WaitForSingleObject(hSrv, 3000u); CloseHandle(hSrv); }

        // IPv6 UDP Loopback (::1:19681)
        bool udpOk = false;
        uint64_t uSrv = socket(23, 2, 17);
        uint64_t uCli = socket(23, 2, 17);
        if (uSrv != INVALID_SOCK && uCli != INVALID_SOCK) {
            micant::abi::MicaSockAddrIn6 uAddr{};
            uAddr.sin6_family   = 23u;
            uAddr.sin6_port     = htons(19681u);
            uAddr.sin6_addr[15] = 1u;
            if (bind(uSrv, &uAddr, sizeof(uAddr)) == 0) {
                const char dgram[] = "M68-IPV6-UDP!";
                if (sendto(uCli, dgram, 13, 0, &uAddr, sizeof(uAddr)) == 13) {
                    char urx[32]{};
                    micant::abi::MicaSockAddrIn6 from{};
                    int32_t fLen = sizeof(from);
                    if (recvfrom(uSrv, urx, sizeof(urx) - 1, 0, &from, &fLen) == 13 &&
                        fLen == 28 && from.sin6_family == 23u && IsIpv6Loopback(from.sin6_addr) &&
                        StrEq(urx, dgram)) {
                        udpOk = true;
                    }
                }
            }
        }
        if (uCli != INVALID_SOCK) closesocket(uCli);
        if (uSrv != INVALID_SOCK) closesocket(uSrv);

        bool ok = ptonOk && ntopOk && tcpOk && srv.ok == 1u && srv.v6OnlyVal == 1u && srv.peerFam == 23u && udpOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 1: IPv6 AF_INET6 ::1 TCP+UDP Loopback (AP Core="); AppDec(srv.cpuId);
        AppStr(" v6Only="); AppDec(srv.v6OnlyVal);
        AppStr(" tcp="); AppDec(tcpOk ? 1u : 0u);
        AppStr(" udp="); AppDec(udpOk ? 1u : 0u);
        AppStr(" ntop="); AppStr(txt6);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 2: Modern Winsock 2.2 (getaddrinfo/getnameinfo/WSASend/WSARecv/AcceptEx)
    // ------------------------------------------------------------------------
    {
        char host[32]{};
        bool hostOk = (gethostname(host, sizeof(host)) == 0 && StrEq(host, "MicaNT"));

        WsaAddrInfoA hints{};
        hints.ai_family   = 0; // AF_UNSPEC -> IPv4 + IPv6 chain!
        hints.ai_socktype = 1;
        WsaAddrInfoA* ai = nullptr;
        bool hasV4 = false, hasV6 = false, niV4Ok = false, niV6Ok = false;
        if (getaddrinfo("localhost", "19682", &hints, &ai) == 0 && ai) {
            for (WsaAddrInfoA* p = ai; p; p = p->ai_next) {
                char nh[64]{}, ns[16]{};
                if (p->ai_family == 2 && p->ai_addrlen == 16) {
                    hasV4 = true;
                    if (getnameinfo(p->ai_addr, 16, nh, sizeof(nh), ns, sizeof(ns), 0) == 0 &&
                        StrEq(nh, "127.0.0.1") && StrEq(ns, "19682")) niV4Ok = true;
                } else if (p->ai_family == 23 && p->ai_addrlen == 28) {
                    hasV6 = true;
                    if (getnameinfo(p->ai_addr, 28, nh, sizeof(nh), ns, sizeof(ns), 0) == 0 &&
                        StrEq(nh, "::1") && StrEq(ns, "19682")) niV6Ok = true;
                }
            }
            freeaddrinfo(ai);
        }

        // WSAIoctl(SIO_GET_EXTENSION_FUNCTION_POINTER) for AcceptEx & GetAcceptExSockaddrs
        AcceptExFn pAcceptEx = nullptr;
        GetAcceptExSockaddrsFn pGetAddrs = nullptr;
        uint64_t tmpS = socket(2, 1, 6);
        if (tmpS != INVALID_SOCK) {
            WsaGuidWin gAccept{ 0xB5367DF1u, 0xCBACu, 0x11CFu, {0x95,0xCA,0x00,0x80,0x5F,0x48,0xA1,0x92} };
            WsaGuidWin gAddrs { 0xB5367DF2u, 0xCBACu, 0x11CFu, {0x95,0xCA,0x00,0x80,0x5F,0x48,0xA1,0x92} };
            uint32_t ret = 0u;
            (void)WSAIoctl(tmpS, 0xC8000006u, &gAccept, sizeof(gAccept), &pAcceptEx, sizeof(pAcceptEx), &ret, nullptr, nullptr);
            (void)WSAIoctl(tmpS, 0xC8000006u, &gAddrs,  sizeof(gAddrs),  &pGetAddrs, sizeof(pGetAddrs), &ret, nullptr, nullptr);
            closesocket(tmpS);
        }

        bool ioOk = false;
        AcceptExCtx actx{};
        actx.acceptEx = pAcceptEx;
        actx.getAddrs = pGetAddrs;
        if (pAcceptEx && pGetAddrs) {
            uint32_t tid = 0u;
            void* hSrv = CreateThread(nullptr, 0u, AcceptExServerProc, &actx, 0u, &tid);
            uint32_t spin = 0u;
            while (!__atomic_load_n(&actx.ready, __ATOMIC_ACQUIRE) && spin++ < 2000u) Sleep(1u);

            uint64_t cs = socket(2, 1, 6);
            if (cs != INVALID_SOCK) {
                SockAddrIn4 sa{};
                sa.sin_family = 2u;
                sa.sin_port   = htons(19682u);
                sa.sin_addr   = inet_addr("127.0.0.1");
                if (connect(cs, &sa, sizeof(sa)) == 0) {
                    static char s1[] = "SCATTER-";
                    static char s2[] = "GATHER68";
                    WsaBufWin sbufs[2]{ { 8u, 0u, s1 }, { 8u, 0u, s2 } };
                    uint32_t sent = 0u;
                    if (WSASend(cs, sbufs, 2u, &sent, 0u, nullptr, nullptr) == 0 && sent == 16u) {
                        char r1[7]{}, r2[9]{};
                        WsaBufWin rbufs[2]{ { 6u, 0u, r1 }, { 8u, 0u, r2 } };
                        uint32_t recvd = 0u, fl = 0u;
                        if (WSARecv(cs, rbufs, 2u, &recvd, &fl, nullptr, nullptr) == 0 &&
                            recvd == 14u && StrEq(r1, "REPLY-") && StrEq(r2, "WSARECV!")) {
                            ioOk = true;
                        }
                    }
                }
                closesocket(cs);
            }
            if (hSrv) { WaitForSingleObject(hSrv, 3000u); CloseHandle(hSrv); }
        }

        bool ok = hostOk && hasV4 && hasV6 && niV4Ok && niV6Ok && pAcceptEx && pGetAddrs && ioOk && actx.ok == 1u;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 2: Modern Winsock 2.2 (host="); AppStr(host);
        AppStr(" gaiV4/V6="); AppDec(hasV4 ? 1u : 0u); AppStr("/"); AppDec(hasV6 ? 1u : 0u);
        AppStr(" AcceptEx+WSASend/WSARecv="); AppDec((ioOk && actx.ok) ? 1u : 0u);
        AppStr(" AP="); AppDec(actx.cpuId);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 3: Kernel WSAEventSelect + WSAWaitForMultipleEvents + WSAEnumNetworkEvents
    // ------------------------------------------------------------------------
    {
        uint64_t ls = socket(2, 1, 6);
        void* hEvAcc = WSACreateEvent();
        void* hEvDat = WSACreateEvent();
        bool accOk = false, rdOk = false, clOk = false;
        EventClientCtx cctx{};

        if (ls != INVALID_SOCK && hEvAcc && hEvDat) {
            uint32_t one = 1u;
            (void)setsockopt(ls, static_cast<int32_t>(micant::abi::MICA_SOL_SOCKET),
                             static_cast<int32_t>(micant::abi::MICA_SO_REUSEADDR),
                             reinterpret_cast<const char*>(&one), sizeof(one));
            SockAddrIn4 sa{};
            sa.sin_family = 2u;
            sa.sin_port   = htons(19683u);
            sa.sin_addr   = inet_addr("127.0.0.1");
            if (bind(ls, &sa, sizeof(sa)) == 0 && listen(ls, 2) == 0 &&
                WSAEventSelect(ls, hEvAcc, static_cast<int32_t>(micant::abi::MICA_FD_ACCEPT | micant::abi::MICA_FD_CLOSE)) == 0) {

                uint32_t tid = 0u;
                void* hCli = CreateThread(nullptr, 0u, EventClientProc, &cctx, 0u, &tid);

                void* waitArr[1] = { hEvAcc };
                if (WSAWaitForMultipleEvents(1u, waitArr, 0, 2000u, 0) == 0u) {
                    WsaNetworkEventsWin nev{};
                    if (WSAEnumNetworkEvents(ls, hEvAcc, &nev) == 0 &&
                        (nev.lNetworkEvents & static_cast<int32_t>(micant::abi::MICA_FD_ACCEPT)) != 0) {
                        accOk = true;
                        uint64_t cs = accept(ls, nullptr, nullptr);
                        if (cs != INVALID_SOCK) {
                            (void)WSAEventSelect(cs, hEvDat, static_cast<int32_t>(micant::abi::MICA_FD_READ | micant::abi::MICA_FD_CLOSE));
                            void* dArr[1] = { hEvDat };
                            for (int round = 0; round < 6 && (!rdOk || !clOk); ++round) {
                                if (WSAWaitForMultipleEvents(1u, dArr, 0, 1000u, 0) == 0u) {
                                    WsaNetworkEventsWin dev{};
                                    if (WSAEnumNetworkEvents(cs, hEvDat, &dev) == 0) {
                                        if ((dev.lNetworkEvents & static_cast<int32_t>(micant::abi::MICA_FD_READ)) != 0) {
                                            char rx[32]{};
                                            if (recv(cs, rx, sizeof(rx) - 1, 0) == 16 && StrEq(rx, "EVENT-SELECT-68!")) {
                                                rdOk = true;
                                            }
                                        }
                                        if ((dev.lNetworkEvents & static_cast<int32_t>(micant::abi::MICA_FD_CLOSE)) != 0) {
                                            clOk = true;
                                        }
                                    }
                                }
                            }
                            closesocket(cs);
                        }
                    }
                }
                if (hCli) { WaitForSingleObject(hCli, 3000u); CloseHandle(hCli); }
            }
        }
        if (ls != INVALID_SOCK) closesocket(ls);
        if (hEvDat) (void)WSACloseEvent(hEvDat);
        if (hEvAcc) (void)WSACloseEvent(hEvAcc);

        bool ok = accOk && rdOk && clOk && cctx.ok == 1u;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 3: Kernel WSAEventSelect Ob Signaling (FD_ACCEPT="); AppDec(accOk ? 1u : 0u);
        AppStr(" FD_READ="); AppDec(rdOk ? 1u : 0u);
        AppStr(" FD_CLOSE="); AppDec(clOk ? 1u : 0u);
        AppStr(" AP="); AppDec(cctx.cpuId);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 4: Sovereign iphlpapi.dll Audit (Adapters, Routes, ARP, TCP, ICMP)
    // ------------------------------------------------------------------------
    {
        uint32_t aaSz = 0u;
        bool overflowOk = (GetAdaptersAddresses(0u, 0u, nullptr, nullptr, &aaSz) == 111u && aaSz > 0u);
        uint8_t aaBuf[4096]{};
        aaSz = sizeof(aaBuf);
        auto* aa = reinterpret_cast<IpAdapterAddressesLH*>(aaBuf);
        uint32_t aaCount = 0u;
        bool ethOk = false, loopV6Ok = false;
        if (GetAdaptersAddresses(0u, 0u, nullptr, aa, &aaSz) == 0u) {
            for (auto* p = aa; p; p = p->Next) {
                ++aaCount;
                if (p->IfType == 6u && p->OperStatus == 1u && p->PhysicalAddressLength == 6u && p->Mtu == 1500u) {
                    ethOk = true;
                }
                if (p->IfType == 24u && p->OperStatus == 1u) {
                    for (auto* u = p->FirstUnicastAddress; u; u = u->Next) {
                        if (u->Address.iSockaddrLength == 28 && u->Address.lpSockaddr) {
                            auto* s6 = static_cast<const micant::abi::MicaSockAddrIn6*>(u->Address.lpSockaddr);
                            if (s6->sin6_family == 23u && IsIpv6Loopback(s6->sin6_addr)) loopV6Ok = true;
                        }
                    }
                }
            }
        }

        IpAdapterInfoWin aiBuf[4]{};
        uint32_t aiSz = sizeof(aiBuf);
        bool aiOk = (GetAdaptersInfo(aiBuf, &aiSz) == 0u && aiBuf[0].Type == 6u);

        MibIpForwardTableWin fwd{};
        uint32_t fwdSz = sizeof(fwd);
        bool fwdOk = (GetIpForwardTable(&fwd, &fwdSz, 1) == 0u && fwd.dwNumEntries >= 2u);

        MibIpNetTableWin arp{};
        uint32_t arpSz = sizeof(arp);
        bool arpOk = (GetIpNetTable(&arp, &arpSz, 1) == 0u);

        // Open a live TCP listener so GetTcpTable & GetTcpTable2 see our exact port & PID!
        uint64_t probeS = socket(2, 1, 6);
        SockAddrIn4 psa{};
        psa.sin_family = 2u;
        psa.sin_port   = htons(19684u);
        psa.sin_addr   = inet_addr("127.0.0.1");
        (void)bind(probeS, &psa, sizeof(psa));
        (void)listen(probeS, 1);

        MibTcpTableWin tcp1{};
        uint32_t tcp1Sz = sizeof(tcp1);
        MibTcpTable2Win tcp2{};
        uint32_t tcp2Sz = sizeof(tcp2);
        bool tcpOk = false;
        if (GetTcpTable(&tcp1, &tcp1Sz, 1) == 0u && GetTcpTable2(&tcp2, &tcp2Sz, 1) == 0u) {
            uint32_t myPid = GetCurrentProcessId();
            for (uint32_t i = 0u; i < tcp2.dwNumEntries; ++i) {
                if (tcp2.table[i].dwLocalPort == htons(19684u) && tcp2.table[i].dwOwningPid == myPid) {
                    tcpOk = (tcp1.dwNumEntries >= 1u);
                    break;
                }
            }
        }
        closesocket(probeS);

        uint32_t ifLoop = 0u, ifExt = 0u;
        bool bestOk = (GetBestInterface(inet_addr("127.0.0.1"), &ifLoop) == 0u &&
                       GetBestInterface(inet_addr("8.8.8.8"), &ifExt) == 0u &&
                       ifLoop != ifExt);

        FixedInfoWin fi{};
        uint32_t fiSz = sizeof(fi);
        bool npOk = (GetNetworkParams(&fi, &fiSz) == 0u && StrEq(fi.HostName, "MicaNT"));

        // ICMP Echo via iphlpapi.dll IcmpCreateFile/IcmpSendEcho/IcmpCloseHandle
        bool icmpOk = false;
        void* hIcmp = IcmpCreateFile();
        if (hIcmp) {
            char pingReq[] = "MICANT-ICMP68";
            uint8_t repBuf[128]{};
            uint32_t nRep = IcmpSendEcho(hIcmp, inet_addr("127.0.0.1"), pingReq, 13u, nullptr, repBuf, sizeof(repBuf), 1000u);
            auto* rep = reinterpret_cast<IcmpEchoReplyWin*>(repBuf);
            if (nRep == 1u && rep->Status == 0u && rep->DataSize == 13u && rep->Data &&
                ContainsStr(static_cast<const char*>(rep->Data), 13u, "MICANT-ICMP68")) {
                icmpOk = true;
            }
            (void)IcmpCloseHandle(hIcmp);
        }

        bool ok = overflowOk && aaCount >= 2u && ethOk && loopV6Ok && aiOk && fwdOk && arpOk && tcpOk && bestOk && npOk && icmpOk;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 4: Sovereign iphlpapi.dll (adapters="); AppDec(aaCount);
        AppStr(" routes="); AppDec(fwd.dwNumEntries);
        AppStr(" arp="); AppDec(arp.dwNumEntries);
        AppStr(" tcp2="); AppDec(tcpOk ? 1u : 0u);
        AppStr(" host="); AppStr(fi.HostName);
        AppStr(" icmp="); AppDec(icmpOk ? 1u : 0u);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 5: Sovereign winhttp.dll Real HTTP/1.1 Client (GET + POST across AP)
    // ------------------------------------------------------------------------
    {
        wchar_t schemeBuf[16]{}, hostBuf[64]{}, pathBuf[64]{}, extraBuf[64]{};
        UrlComponentsW uc{};
        uc.dwStructSize      = sizeof(uc);
        uc.lpszScheme        = schemeBuf; uc.dwSchemeLength   = 16u;
        uc.lpszHostName      = hostBuf;   uc.dwHostNameLength = 64u;
        uc.lpszUrlPath       = pathBuf;   uc.dwUrlPathLength  = 64u;
        uc.lpszExtraInfo     = extraBuf;  uc.dwExtraInfoLength = 64u;
        bool crackOk = (WinHttpCrackUrl(L"http://127.0.0.1:19685/api/m68?ver=68", 0u, 0u, &uc) != 0 &&
                        uc.nScheme == 1u && uc.nPort == 19685u &&
                        WStrEq(hostBuf, L"127.0.0.1") && WStrEq(pathBuf, L"/api/m68") && WStrEq(extraBuf, L"?ver=68"));

        WinHttpServerCtx hsrv{};
        uint32_t tid = 0u;
        void* hSrvThread = CreateThread(nullptr, 0u, WinHttpServerProc, &hsrv, 0u, &tid);
        uint32_t spin = 0u;
        while (!__atomic_load_n(&hsrv.ready, __ATOMIC_ACQUIRE) && spin++ < 2000u) Sleep(1u);

        bool getOk = false, postOk = false;
        uint32_t getStatus = 0u, postStatus = 0u;
        void* hSess = WinHttpOpen(L"MicaNT-M68-Suite/1.0", 0u, nullptr, nullptr, 0u);
        if (hSess) {
            (void)WinHttpSetTimeouts(hSess, 3000, 3000, 3000, 3000);
            void* hConn = WinHttpConnect(hSess, L"127.0.0.1", 19685u, 0u);
            if (hConn) {
                // 5a: HTTP/1.1 GET with custom request/response headers
                void* hReq = WinHttpOpenRequest(hConn, L"GET", L"/api/m68?ver=68", nullptr, nullptr, nullptr, 0u);
                if (hReq) {
                    (void)WinHttpAddRequestHeaders(hReq, L"X-Mica-Token: M68", 0xFFFFFFFFu, 0u);
                    if (WinHttpSendRequest(hReq, nullptr, 0u, nullptr, 0u, 0u, 0u) &&
                        WinHttpReceiveResponse(hReq, nullptr)) {
                        uint32_t stLen = sizeof(getStatus);
                        (void)WinHttpQueryHeaders(hReq, 19u | 0x20000000u, nullptr, &getStatus, &stLen, nullptr);
                        wchar_t ctBuf[64]{}, srvHdr[64]{};
                        uint32_t ctLen = sizeof(ctBuf), shLen = sizeof(srvHdr);
                        bool hdrOk = (WinHttpQueryHeaders(hReq, 1u, nullptr, ctBuf, &ctLen, nullptr) != 0 &&
                                      WStrEq(ctBuf, L"text/plain") &&
                                      WinHttpQueryHeaders(hReq, 65535u, L"X-Mica-Server", srvHdr, &shLen, nullptr) != 0 &&
                                      WStrEq(srvHdr, L"AP-Core"));
                        uint32_t avail = 0u, got = 0u;
                        char body[64]{};
                        if (hdrOk && WinHttpQueryDataAvailable(hReq, &avail) && avail == 19u &&
                            WinHttpReadData(hReq, body, sizeof(body) - 1u, &got) && got == 19u &&
                            StrEq(body, "WINHTTP-GET-M68-OK!")) {
                            getOk = (getStatus == 200u);
                        }
                    }
                    (void)WinHttpCloseHandle(hReq);
                }

                // 5b: HTTP/1.1 POST with optional body
                void* hPost = WinHttpOpenRequest(hConn, L"POST", L"/api/echo", nullptr, nullptr, nullptr, 0u);
                if (hPost) {
                    static char postPayload[] = "WINHTTP-POST-PAYLOAD";
                    if (WinHttpSendRequest(hPost, nullptr, 0u, postPayload, 20u, 20u, 0u) &&
                        WinHttpReceiveResponse(hPost, nullptr)) {
                        uint32_t stLen = sizeof(postStatus);
                        (void)WinHttpQueryHeaders(hPost, 19u | 0x20000000u, nullptr, &postStatus, &stLen, nullptr);
                        uint32_t got = 0u;
                        char body[64]{};
                        if (WinHttpReadData(hPost, body, sizeof(body) - 1u, &got) && got == 20u &&
                            StrEq(body, "WINHTTP-POST-PAYLOAD")) {
                            postOk = (postStatus == 200u);
                        }
                    }
                    (void)WinHttpCloseHandle(hPost);
                }
                (void)WinHttpCloseHandle(hConn);
            }
            (void)WinHttpCloseHandle(hSess);
        }
        if (hSrvThread) { WaitForSingleObject(hSrvThread, 3000u); CloseHandle(hSrvThread); }

        bool ok = crackOk && getOk && postOk && hsrv.handled == 2u;
        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 5: Sovereign winhttp.dll HTTP/1.1 (crack="); AppDec(crackOk ? 1u : 0u);
        AppStr(" GET="); AppDec(getStatus);
        AppStr(" POST="); AppDec(postStatus);
        AppStr(" AP="); AppDec(hsrv.cpuId);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 6: Unmodified Retail Multi-Threaded C++23 Winsock2 Binary (Exit=0x68)
    // ------------------------------------------------------------------------
    {
        void* hRd = nullptr;
        void* hWr = nullptr;
        SecAttr sa{ sizeof(SecAttr), nullptr, 1 };
        bool childOk = false;
        uint32_t exitCode = 0u;
        char childOut[512]{};
        uint32_t outLen = 0u;

        if (CreatePipe(&hRd, &hWr, &sa, 4096u)) {
            StartupInfoW si{};
            si.cb         = sizeof(si);
            si.dwFlags    = 0x00000100u; // STARTF_USESTDHANDLES
            si.hStdOutput = hWr;
            si.hStdError  = hWr;
            ProcessInfo pi{};
            wchar_t cmdLine[] = L"C:\\Windows\\System32\\unmod_net_cxx23.exe";
            if (CreateProcessW(L"C:\\Windows\\System32\\unmod_net_cxx23.exe", cmdLine,
                               nullptr, nullptr, 1, 0u, nullptr, nullptr, &si, &pi)) {
                CloseHandle(hWr);
                hWr = nullptr;
                WaitForSingleObject(pi.hProcess, 15000u);
                (void)GetExitCodeProcess(pi.hProcess, &exitCode);
                uint32_t nRead = 0u;
                while (outLen + 1u < sizeof(childOut)) {
                    if (!ReadFile(hRd, childOut + outLen, static_cast<uint32_t>(sizeof(childOut) - 1u - outLen), &nRead, nullptr) || nRead == 0u) break;
                    outLen += nRead;
                }
                childOut[outLen] = '\0';
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                childOk = (exitCode == 0x68u &&
                           ContainsStr(childOut, outLen, "[UNMOD_NET_CXX23] PASS http200=2 ipv6=OK host=MicaNT"));
            }
            if (hWr) CloseHandle(hWr);
            if (hRd) CloseHandle(hRd);
        }

        AppStr(childOk ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 6: Unmodified Retail MT C++23 Winsock2 App (exit="); AppHex(exitCode, 2u);
        AppStr(" outBytes="); AppDec(outLen);
        AppStr(")\r\n"); Flush(hOut);
        if (childOk) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 7: Landmark 180-Export WDK Live Audit (micadiag.sys 176 IAT, IOCTL 0x002200D8)
    // ------------------------------------------------------------------------
    {
        micant::abi::MicaNet68WdkAuditReply rep{};
        micant::abi::MicaDeviceIoControlReq ioReq{};
        static constexpr char kDev[] = "\\Device\\MicaDiag";
        for (size_t i = 0u; kDev[i]; ++i) ioReq.deviceName[i] = kDev[i];
        ioReq.ioControlCode = micant::abi::MICA_IOCTL_DIAG_NET68_WDK_AUDIT;
        ioReq.outputPtr     = reinterpret_cast<uint64_t>(&rep);
        ioReq.outputLength  = sizeof(rep);

        bool ok = (DeviceIoControlMica(&ioReq) != 0 &&
                   ioReq.outBytesReturned == sizeof(rep) &&
                   rep.magic == micant::abi::MICA_NET68_MAGIC &&
                   rep.exportsTested == 6u &&
                   rep.wskRegisterOk == 1u &&
                   rep.wskCaptureOk == 1u &&
                   rep.wskProviderVersion == 0x0100u &&
                   rep.wskDeregisterOk == 1u &&
                   rep.nblAllocAndDataOk == 1u &&
                   rep.nblBytesVerified == 31u &&
                   rep.nblFreeOk == 1u &&
                   rep.wdkTotalExports == 180u);

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 7: Landmark 180-Export WDK Audit (WSK="); AppDec(rep.wskRegisterOk);
        AppStr("/"); AppDec(rep.wskCaptureOk); AppStr("/"); AppDec(rep.wskDeregisterOk);
        AppStr(" NBL="); AppDec(rep.nblBytesVerified);
        AppStr("B free="); AppDec(rep.nblFreeOk);
        AppStr(" total="); AppDec(rep.wdkTotalExports);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    // ------------------------------------------------------------------------
    // TEST 8: Zero-Leak Multi-Core Network Telemetry (SSN 0xFC + 0xE3 + 0xF7)
    // ------------------------------------------------------------------------
    {
        (void)WSACleanup();
        micant::abi::MicaNet68Telemetry tel68{};
        micant::abi::MicaNetStackTelemetry tel57{};
        micant::abi::MicaMtThreadTelemetry telMt{};
        bool q68 = (QueryNet68TelemetryMica(&tel68) != 0);
        bool q57 = (QueryNetStackTelemetryMica(&tel57) != 0);
        bool qMt = (QueryMtThreadTelemetryMica(&telMt) != 0);

        bool ok = q68 && q57 && qMt &&
                  tel68.magic == micant::abi::MICA_NET68_MAGIC &&
                  tel68.ipv6SocketsCreated >= 4u &&
                  tel68.ipv6SocketsActive == 0u &&
                  tel68.ipv6LoopbackBytes >= 32u &&
                  tel68.apNetSyscalls >= 10u &&
                  tel68.wsaEventSelectBinds >= 2u &&
                  tel68.wsaEventsSignaled >= 2u &&
                  tel68.wskRegistrations >= 1u &&
                  tel68.wskClientsActive == 0u &&
                  tel68.nblAllocations >= 1u &&
                  tel68.nblActive == 0u &&
                  tel68.wdkExportCount == 180u &&
                  tel57.activeSockets == 0u &&
                  telMt.activeThreadsNow == 0u;

        AppStr(ok ? "  [PASS] " : "  [FAIL] ");
        AppStr("Test 8: Zero-Leak M68 Telemetry (v6Socks="); AppDec(tel68.ipv6SocketsCreated);
        AppStr("/"); AppDec(tel68.ipv6SocketsActive);
        AppStr(" v6Bytes="); AppDec(tel68.ipv6LoopbackBytes);
        AppStr(" apNet="); AppDec(tel68.apNetSyscalls);
        AppStr(" evSig="); AppDec(tel68.wsaEventsSignaled);
        AppStr(" wsk="); AppDec(tel68.wskRegistrations); AppStr("/"); AppDec(tel68.wskClientsActive);
        AppStr(" nbl="); AppDec(tel68.nblAllocations); AppStr("/"); AppDec(tel68.nblActive);
        AppStr(" sockAct="); AppDec(tel57.activeSockets);
        AppStr(" thrAct="); AppDec(telMt.activeThreadsNow);
        AppStr(" wdk="); AppDec(tel68.wdkExportCount);
        AppStr(")\r\n"); Flush(hOut);
        if (ok) ++pass;
    }

    AppStr("=== [MILESTONE 68] RESULT: ");
    AppDec(pass); AppStr("/"); AppDec(total);
    AppStr(pass == total ? " PASSED ===\r\n" : " FAILED ===\r\n");
    Flush(hOut);

    ExitProcess(pass == total ? 0u : 1u);
}
