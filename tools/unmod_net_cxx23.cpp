// Unmodified Retail Standard-Toolchain Multi-Threaded C++23 Winsock2 Network App (Milestone 68)
// Compiled with stock `clang++ -std=c++23 -O2 -static-libstdc++ -static-libgcc -Wl,-s -lws2_32`
// ZERO MicaNT headers, ZERO freestanding flags, ZERO custom syscalls!

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>

#include <atomic>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>
#include <vector>

namespace {

bool sendAllWsa(SOCKET s, const std::string& data) {
    size_t sent = 0;
    while (sent < data.size()) {
        WSABUF buf{};
        buf.buf = const_cast<char*>(data.data() + sent);
        buf.len = static_cast<ULONG>(data.size() - sent);
        DWORD n = 0;
        if (WSASend(s, &buf, 1, &n, 0, nullptr, nullptr) != 0 || n == 0) {
            return false;
        }
        sent += n;
    }
    return true;
}

std::string recvHttpWsa(SOCKET s) {
    std::string out;
    char tmp[512];
    for (int iter = 0; iter < 64; ++iter) {
        WSABUF buf{};
        buf.buf = tmp;
        buf.len = sizeof(tmp);
        DWORD n = 0;
        DWORD flags = 0;
        int rc = WSARecv(s, &buf, 1, &n, &flags, nullptr, nullptr);
        if (rc != 0 || n == 0) break;
        out.append(tmp, n);
        auto hdrEnd = out.find("\r\n\r\n");
        if (hdrEnd != std::string::npos) {
            auto clPos = out.find("Content-Length:");
            if (clPos != std::string::npos && clPos < hdrEnd) {
                size_t cl = static_cast<size_t>(std::atoi(out.c_str() + clPos + 15));
                if (out.size() >= hdrEnd + 4 + cl) break;
            } else {
                break;
            }
        }
    }
    return out;
}

} // namespace

int main() {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cout << "[UNMOD_NET_CXX23] FAIL WSAStartup\n";
        return 1;
    }

    char hostName[64]{};
    if (gethostname(hostName, sizeof(hostName)) != 0 || std::string(hostName) != "MicaNT") {
        std::cout << "[UNMOD_NET_CXX23] FAIL gethostname=" << hostName << "\n";
        WSACleanup();
        return 2;
    }

    // ------------------------------------------------------------------
    // 1. Multi-Threaded IPv4 HTTP/1.1 Server + 2 Concurrent Clients
    // ------------------------------------------------------------------
    std::atomic<bool> v4Ready{false};
    std::atomic<bool> v4ServerOk{false};

    std::thread v4Server([&]() {
        addrinfo hints{};
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        hints.ai_flags    = AI_PASSIVE;
        addrinfo* res = nullptr;
        if (getaddrinfo("127.0.0.1", "18088", &hints, &res) != 0 || !res) return;

        SOCKET ls = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        int one = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        bool ok = (ls != INVALID_SOCKET &&
                   bind(ls, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0 &&
                   listen(ls, 4) == 0);
        freeaddrinfo(res);
        if (!ok) {
            if (ls != INVALID_SOCKET) closesocket(ls);
            return;
        }
        v4Ready.store(true, std::memory_order_release);

        int handled = 0;
        for (int i = 0; i < 2; ++i) {
            SOCKET cs = accept(ls, nullptr, nullptr);
            if (cs == INVALID_SOCKET) break;
            std::string req = recvHttpWsa(cs);
            std::string body = "MICANT-M68";
            if (req.starts_with("POST /echo")) {
                auto pos = req.find("\r\n\r\n");
                if (pos != std::string::npos) body = req.substr(pos + 4);
            }
            std::string resp =
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: " +
                std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n" + body;
            if (sendAllWsa(cs, resp)) ++handled;
            closesocket(cs);
        }
        closesocket(ls);
        v4ServerOk.store(handled == 2, std::memory_order_release);
    });

    while (!v4Ready.load(std::memory_order_acquire)) std::this_thread::yield();

    std::atomic<int> http200Count{0};
    auto runHttpClient = [&](const std::string& reqStr, const std::string& expectedBody) {
        addrinfo hints{};
        hints.ai_family   = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* res = nullptr;
        if (getaddrinfo("localhost", "18088", &hints, &res) != 0 || !res) return;
        SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        bool ok = (s != INVALID_SOCKET && connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0);
        freeaddrinfo(res);
        if (!ok) {
            if (s != INVALID_SOCKET) closesocket(s);
            return;
        }
        if (sendAllWsa(s, reqStr)) {
            std::string resp = recvHttpWsa(s);
            if (resp.find("HTTP/1.1 200 OK") != std::string::npos &&
                resp.find(expectedBody) != std::string::npos) {
                http200Count.fetch_add(1, std::memory_order_acq_rel);
            }
        }
        closesocket(s);
    };

    std::thread c1(runHttpClient,
        "GET /m68 HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        "MICANT-M68");
    std::thread c2(runHttpClient,
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 10\r\nConnection: close\r\n\r\nECHO-OK-68",
        "ECHO-OK-68");

    c1.join();
    c2.join();
    v4Server.join();

    // ------------------------------------------------------------------
    // 2. Multi-Threaded IPv6 (AF_INET6 ::1) Loopback + getnameinfo
    // ------------------------------------------------------------------
    std::atomic<bool> v6Ready{false};
    std::atomic<bool> v6Ok{false};

    std::thread v6Server([&]() {
        addrinfo hints{};
        hints.ai_family   = AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* res = nullptr;
        if (getaddrinfo("::1", "18089", &hints, &res) != 0 || !res) return;

        SOCKET ls = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
        int one = 1;
        setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&one), sizeof(one));
        bool ok = (ls != INVALID_SOCKET &&
                   bind(ls, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0 &&
                   listen(ls, 2) == 0);
        freeaddrinfo(res);
        if (!ok) {
            if (ls != INVALID_SOCKET) closesocket(ls);
            return;
        }
        v6Ready.store(true, std::memory_order_release);

        sockaddr_in6 peer{};
        int peerLen = sizeof(peer);
        SOCKET cs = accept(ls, reinterpret_cast<sockaddr*>(&peer), &peerLen);
        if (cs != INVALID_SOCKET) {
            char rx[64]{};
            int n = recv(cs, rx, sizeof(rx) - 1, 0);
            if (n > 0) {
                (void)send(cs, rx, n, 0);
            }
            closesocket(cs);
        }
        closesocket(ls);
    });

    while (!v6Ready.load(std::memory_order_acquire)) std::this_thread::yield();

    {
        addrinfo hints{};
        hints.ai_family   = AF_INET6;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_protocol = IPPROTO_TCP;
        addrinfo* res = nullptr;
        if (getaddrinfo("::1", "18089", &hints, &res) == 0 && res) {
            char niHost[64]{}, niSvc[16]{};
            int niRc = getnameinfo(res->ai_addr, static_cast<socklen_t>(res->ai_addrlen),
                                   niHost, sizeof(niHost), niSvc, sizeof(niSvc), NI_NUMERICHOST | NI_NUMERICSERV);
            SOCKET s = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
            if (s != INVALID_SOCKET && connect(s, res->ai_addr, static_cast<int>(res->ai_addrlen)) == 0) {
                const char msg[] = "IPv6-MicaNT-M68!";
                (void)send(s, msg, static_cast<int>(std::strlen(msg)), 0);
                char rx[64]{};
                int n = recv(s, rx, sizeof(rx) - 1, 0);
                char ipTxt[64]{};
                auto* sa6 = reinterpret_cast<const sockaddr_in6*>(res->ai_addr);
                const char* pntop = inet_ntop(AF_INET6, const_cast<in6_addr*>(&sa6->sin6_addr), ipTxt, sizeof(ipTxt));
                if (n == static_cast<int>(std::strlen(msg)) && std::strcmp(rx, msg) == 0 &&
                    niRc == 0 && std::string(niHost) == "::1" && std::string(niSvc) == "18089" &&
                    pntop && std::string(ipTxt) == "::1") {
                    v6Ok.store(true, std::memory_order_release);
                }
            }
            if (s != INVALID_SOCKET) closesocket(s);
            freeaddrinfo(res);
        }
    }
    v6Server.join();

    WSACleanup();

    if (v4ServerOk.load() && http200Count.load() == 2 && v6Ok.load()) {
        std::cout << "[UNMOD_NET_CXX23] PASS http200=" << http200Count.load()
                  << " ipv6=OK host=" << hostName << "\n";
        return 0x68;
    }

    std::cout << "[UNMOD_NET_CXX23] FAIL v4Srv=" << v4ServerOk.load()
              << " http200=" << http200Count.load()
              << " v6=" << v6Ok.load() << "\n";
    return 3;
}
