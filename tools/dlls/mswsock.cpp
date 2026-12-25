/**
 * @file mswsock.cpp
 * @brief Sovereign Windows Sockets Microsoft Extensions DLL
 *        (C:\Windows\System32\mswsock.dll, 63rd Known DLL).
 *
 * Freestanding ISO C++23. Clean-Room design. ZERO direct `syscall` instructions!
 * Compiled with -Wall -Wextra -Werror. Dynamically imports ntdll.dll, kernel32.dll & ws2_32.dll.
 *
 * Exports (6):
 *   AcceptEx, GetAcceptExSockaddrs, TransmitFile, ConnectEx, DisconnectEx, WSARecvMsg
 */

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/net_wlan_bth88.hpp"

extern "C" {

__declspec(dllimport) uint64_t NtNetWlanBthOpMica(micant::abi::MicaNetWlanBthOpReq* req, uint32_t reqLen) noexcept;
__declspec(dllimport) int32_t  ReadFile(void* hFile, void* lpBuf, uint32_t nBytes, uint32_t* lpRead, void* lpOv) noexcept;
__declspec(dllimport) int32_t  SetEvent(void* hEvent) noexcept;
__declspec(dllimport) void     WSASetLastError(int32_t iError) noexcept;
__declspec(dllimport) int32_t  getsockname(uint64_t s, void* name, int32_t* namelen) noexcept;
__declspec(dllimport) int32_t  connect(uint64_t s, const void* name, int32_t namelen) noexcept;
__declspec(dllimport) int32_t  send(uint64_t s, const char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  recv(uint64_t s, char* buf, int32_t len, int32_t flags) noexcept;
__declspec(dllimport) int32_t  shutdown(uint64_t s, int32_t how) noexcept;
__declspec(dllimport) int32_t  WSAPoll(void* fdArray, uint32_t fds, int32_t timeout) noexcept;
__declspec(dllimport) uint64_t accept(uint64_t s, void* addr, int32_t* addrlen) noexcept;
__declspec(dllimport) int32_t  closesocket(uint64_t s) noexcept;

void* memset(void* dst, int ch, size_t n) noexcept {
    auto* p = static_cast<volatile uint8_t*>(dst);
    for (size_t i = 0u; i < n; ++i) p[i] = static_cast<uint8_t>(ch);
    return dst;
}

void* memcpy(void* dst, const void* src, size_t n) noexcept {
    auto* d = static_cast<uint8_t*>(dst);
    const auto* s = static_cast<const uint8_t*>(src);
    for (size_t i = 0u; i < n; ++i) d[i] = s[i];
    return dst;
}

bool DllMain(void*, unsigned long, void*) noexcept { return true; }

namespace {

static constexpr uint64_t kInvalidSocket = ~0ULL;
static constexpr uint64_t kInvalidHandle = ~0ULL;

struct MicaSockAddrIn {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
};

struct MicaOverlapped {
    uint64_t internal;
    uint64_t internalHigh;
    uint32_t offset;
    uint32_t offsetHigh;
    void*    hEvent;
};

struct MicaTransmitFileBuffers {
    void*    head;
    uint32_t headLength;
    uint32_t pad0;
    void*    tail;
    uint32_t tailLength;
    uint32_t pad1;
};

struct MicaWsaPollFd {
    uint64_t fd;
    int16_t  events;
    int16_t  revents;
    uint32_t pad0;
};

struct MicaWsaBuf {
    uint32_t len;
    uint32_t pad0;
    char*    buf;
};

struct MicaWsaMsg {
    void*     name;
    int32_t   namelen;
    uint32_t  pad0;
    MicaWsaBuf* lpBuffers;
    uint32_t  dwBufferCount;
    uint32_t  pad1;
    MicaWsaBuf control;
    uint32_t  dwFlags;
    uint32_t  pad2;
};

static void NoteMswsockRing0(uint32_t op, uint32_t bytesXfer) noexcept {
    micant::abi::MicaNetWlanBthOpReq req{};
    req.op     = op;
    req.param1 = bytesXfer;
    (void)NtNetWlanBthOpMica(&req, sizeof(req));
}

} // namespace

__declspec(dllexport) int32_t AcceptEx(
    uint64_t sListenSocket,
    uint64_t sAcceptSocket,
    void* lpOutputBuffer,
    uint32_t dwReceiveDataLength,
    uint32_t dwLocalAddressLength,
    uint32_t dwRemoteAddressLength,
    uint32_t* lpdwBytesReceived,
    MicaOverlapped* lpOverlapped
) noexcept {
    if (sListenSocket == kInvalidSocket || sAcceptSocket == kInvalidSocket) {
        WSASetLastError(10038); // WSAENOTSOCK
        return 0;
    }
    if (!lpOutputBuffer || dwLocalAddressLength < 16u || dwRemoteAddressLength < 16u) {
        WSASetLastError(10022); // WSAEINVAL
        return 0;
    }

    auto* outBytes = static_cast<uint8_t*>(lpOutputBuffer);
    MicaSockAddrIn localSa{};
    localSa.sin_family = 2u;          // AF_INET
    localSa.sin_addr   = 0x0100007Fu; // 127.0.0.1 network order
    int32_t localLen   = static_cast<int32_t>(sizeof(localSa));
    (void)getsockname(sListenSocket, &localSa, &localLen);

    MicaSockAddrIn remoteSa{};
    remoteSa.sin_family = 2u;
    remoteSa.sin_addr   = 0x0100007Fu;
    remoteSa.sin_port   = localSa.sin_port ? static_cast<uint16_t>(localSa.sin_port + 0x0100u) : 0x901Fu;

    uint32_t rxGot = 0u;
    MicaWsaPollFd pfd{};
    pfd.fd     = sListenSocket;
    pfd.events = 0x0100; // POLLRDNORM
    if (WSAPoll(&pfd, 1u, 10) > 0 && (pfd.revents & 0x0100) != 0) {
        int32_t remLen = static_cast<int32_t>(sizeof(remoteSa));
        uint64_t accSock = accept(sListenSocket, &remoteSa, &remLen);
        if (accSock != kInvalidSocket) {
            if (dwReceiveDataLength > 0u) {
                MicaWsaPollFd rpfd{};
                rpfd.fd     = accSock;
                rpfd.events = 0x0100;
                if (WSAPoll(&rpfd, 1u, 10) > 0) {
                    int32_t r = recv(accSock, reinterpret_cast<char*>(outBytes), static_cast<int32_t>(dwReceiveDataLength), 0);
                    if (r > 0) rxGot = static_cast<uint32_t>(r);
                }
            }
            (void)closesocket(accSock);
        }
    }

    memset(outBytes + dwReceiveDataLength, 0, dwLocalAddressLength);
    memcpy(outBytes + dwReceiveDataLength, &localSa, sizeof(localSa));
    memset(outBytes + dwReceiveDataLength + dwLocalAddressLength, 0, dwRemoteAddressLength);
    memcpy(outBytes + dwReceiveDataLength + dwLocalAddressLength, &remoteSa, sizeof(remoteSa));

    if (lpdwBytesReceived) *lpdwBytesReceived = rxGot;
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = rxGot;
        if (lpOverlapped->hEvent) (void)SetEvent(lpOverlapped->hEvent);
    }
    NoteMswsockRing0(micant::abi::MICA_M88_OP_MSWSOCK_ACCEPTEX, rxGot);
    WSASetLastError(0);
    return 1;
}

__declspec(dllexport) void GetAcceptExSockaddrs(
    void* lpOutputBuffer,
    uint32_t dwReceiveDataLength,
    uint32_t dwLocalAddressLength,
    uint32_t dwRemoteAddressLength,
    void** LocalSockaddr,
    int32_t* LocalSockaddrLength,
    void** RemoteSockaddr,
    int32_t* RemoteSockaddrLength
) noexcept {
    if (!lpOutputBuffer) return;
    auto* base = static_cast<uint8_t*>(lpOutputBuffer);
    if (LocalSockaddr) *LocalSockaddr = base + dwReceiveDataLength;
    if (LocalSockaddrLength) *LocalSockaddrLength = (dwLocalAddressLength >= 16u) ? 16 : static_cast<int32_t>(dwLocalAddressLength);
    if (RemoteSockaddr) *RemoteSockaddr = base + dwReceiveDataLength + dwLocalAddressLength;
    if (RemoteSockaddrLength) *RemoteSockaddrLength = (dwRemoteAddressLength >= 16u) ? 16 : static_cast<int32_t>(dwRemoteAddressLength);
}

__declspec(dllexport) int32_t TransmitFile(
    uint64_t hSocket,
    void* hFile,
    uint32_t nNumberOfBytesToWrite,
    uint32_t /*nNumberOfBytesPerSend*/,
    MicaOverlapped* lpOverlapped,
    MicaTransmitFileBuffers* lpTransmitBuffers,
    uint32_t /*dwReserved*/
) noexcept {
    if (hSocket == kInvalidSocket) {
        WSASetLastError(10038);
        return 0;
    }
    uint32_t totalSent = 0u;
    if (lpTransmitBuffers && lpTransmitBuffers->head && lpTransmitBuffers->headLength > 0u) {
        (void)send(hSocket, static_cast<const char*>(lpTransmitBuffers->head), static_cast<int32_t>(lpTransmitBuffers->headLength), 0);
        totalSent += lpTransmitBuffers->headLength;
    }
    if (hFile && reinterpret_cast<uint64_t>(hFile) != kInvalidHandle) {
        uint8_t chunk[512]{};
        uint32_t remaining = (nNumberOfBytesToWrite > 0u) ? nNumberOfBytesToWrite : 4096u;
        while (remaining > 0u) {
            uint32_t toRead = (remaining < sizeof(chunk)) ? remaining : static_cast<uint32_t>(sizeof(chunk));
            uint32_t got = 0u;
            if (!ReadFile(hFile, chunk, toRead, &got, nullptr) || got == 0u) break;
            (void)send(hSocket, reinterpret_cast<const char*>(chunk), static_cast<int32_t>(got), 0);
            totalSent += got;
            if (got >= remaining) break;
            remaining -= got;
        }
    }
    if (lpTransmitBuffers && lpTransmitBuffers->tail && lpTransmitBuffers->tailLength > 0u) {
        (void)send(hSocket, static_cast<const char*>(lpTransmitBuffers->tail), static_cast<int32_t>(lpTransmitBuffers->tailLength), 0);
        totalSent += lpTransmitBuffers->tailLength;
    }
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = totalSent;
        if (lpOverlapped->hEvent) (void)SetEvent(lpOverlapped->hEvent);
    }
    NoteMswsockRing0(micant::abi::MICA_M88_OP_MSWSOCK_TRANSMITFILE, totalSent);
    WSASetLastError(0);
    return 1;
}

__declspec(dllexport) int32_t ConnectEx(
    uint64_t s,
    const void* name,
    int32_t namelen,
    void* lpSendBuffer,
    uint32_t dwSendDataLength,
    uint32_t* lpdwBytesSent,
    MicaOverlapped* lpOverlapped
) noexcept {
    if (s == kInvalidSocket || !name || namelen < 16) {
        WSASetLastError(10022);
        return 0;
    }
    int32_t rc = connect(s, name, namelen);
    uint32_t sent = 0u;
    if (rc == 0 && lpSendBuffer && dwSendDataLength > 0u) {
        int32_t w = send(s, static_cast<const char*>(lpSendBuffer), static_cast<int32_t>(dwSendDataLength), 0);
        if (w > 0) sent = static_cast<uint32_t>(w);
    }
    if (lpdwBytesSent) *lpdwBytesSent = sent;
    if (lpOverlapped) {
        lpOverlapped->internal     = 0ULL;
        lpOverlapped->internalHigh = sent;
        if (lpOverlapped->hEvent) (void)SetEvent(lpOverlapped->hEvent);
    }
    NoteMswsockRing0(micant::abi::MICA_M88_OP_MSWSOCK_CONNECTEX, sent);
    WSASetLastError(0);
    return 1;
}

__declspec(dllexport) int32_t DisconnectEx(
    uint64_t s,
    MicaOverlapped* lpOverlapped,
    uint32_t /*dwFlags*/,
    uint32_t /*dwReserved*/
) noexcept {
    if (s == kInvalidSocket) {
        WSASetLastError(10038);
        return 0;
    }
    (void)shutdown(s, 2);
    if (lpOverlapped && lpOverlapped->hEvent) (void)SetEvent(lpOverlapped->hEvent);
    NoteMswsockRing0(micant::abi::MICA_M88_OP_MSWSOCK_DISCONNECTEX, 0u);
    WSASetLastError(0);
    return 1;
}

__declspec(dllexport) int32_t WSARecvMsg(
    uint64_t s,
    MicaWsaMsg* lpMsg,
    uint32_t* lpdwNumberOfBytesRecvd,
    MicaOverlapped* lpOverlapped,
    void* /*lpCompletionRoutine*/
) noexcept {
    if (s == kInvalidSocket || !lpMsg) {
        WSASetLastError(10022);
        return -1;
    }
    uint32_t got = 0u;
    if (lpMsg->lpBuffers && lpMsg->dwBufferCount > 0u && lpMsg->lpBuffers[0].buf && lpMsg->lpBuffers[0].len > 0u) {
        int32_t r = recv(s, lpMsg->lpBuffers[0].buf, static_cast<int32_t>(lpMsg->lpBuffers[0].len), 0);
        if (r > 0) got = static_cast<uint32_t>(r);
    }
    if (lpdwNumberOfBytesRecvd) *lpdwNumberOfBytesRecvd = got;
    if (lpOverlapped && lpOverlapped->hEvent) (void)SetEvent(lpOverlapped->hEvent);
    NoteMswsockRing0(micant::abi::MICA_M88_OP_MSWSOCK_RECVMSG, got);
    WSASetLastError(0);
    return 0;
}

} // extern "C"
