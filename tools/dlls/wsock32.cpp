// ============================================================================
// MicaNT: Sovereign System32\wsock32.dll (145th Known DLL — Milestone 108)
// Zero direct syscalls! Classic WinSock 1.1 compatibility DLL backed by
// Ring-0 0xFF0B0000ULL socket handles via ntdll!NtWsCpsWskMfrwOpMica.
// ============================================================================

#include <cstdint>
#include <cstddef>
#include "micant/shared/abi/ws_cps_wsk_mfrw108.hpp"

extern "C" {
__declspec(dllimport) uint64_t NtWsCpsWskMfrwOpMica(micant::abi::MicaWsCpsWskMfrwOpReq* req, uint32_t len) noexcept;
}

namespace {

struct WsaDataX64 {
    uint16_t wVersion;
    uint16_t wHighVersion;
    uint16_t iMaxSockets;
    uint16_t iMaxUdpDg;
    char*    lpVendorInfo;
    char     szDescription[257];
    char     szSystemStatus[129];
};
static_assert(sizeof(WsaDataX64) == 408u, "WSADATA must be 408 bytes on Win64");
static_assert(offsetof(WsaDataX64, szDescription) == 16u, "szDescription offset must be 16 on Win64");
static_assert(offsetof(WsaDataX64, szSystemStatus) == 273u, "szSystemStatus offset must be 273 on Win64");

int32_t g_wsaLastError = 0;
char    g_ntoaBuf[32]{};

inline void zeroMem(void* p, size_t n) noexcept {
    volatile uint8_t* b = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) b[i] = 0u;
}

inline void copyAscii(char* dst, size_t cap, const char* src) noexcept {
    if (!dst || cap == 0u) return;
    size_t i = 0;
    while (src && src[i] != '\0' && i + 1u < cap) { dst[i] = src[i]; ++i; }
    dst[i] = '\0';
}

inline void noteWsk() noexcept {
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_WSK_NOTE;
    (void)NtWsCpsWskMfrwOpMica(&req, sizeof(req));
}

} // namespace

extern "C" {

int32_t DllMain(void* /*hinst*/, uint32_t /*reason*/, void* /*reserved*/) noexcept { return 1; }

__declspec(dllexport) int32_t WSAStartup(uint16_t wVersionRequested, WsaDataX64* lpWSAData) noexcept {
    noteWsk();
    if (!lpWSAData) return 10014; // WSAEFAULT
    zeroMem(lpWSAData, sizeof(WsaDataX64));
    lpWSAData->wVersion     = wVersionRequested ? wVersionRequested : 0x0101u;
    lpWSAData->wHighVersion = 0x0202u;
    lpWSAData->iMaxSockets  = 32767u;
    lpWSAData->iMaxUdpDg    = 65467u;
    copyAscii(lpWSAData->szDescription, sizeof(lpWSAData->szDescription), "MicaNT Sovereign WinSock 1.1");
    copyAscii(lpWSAData->szSystemStatus, sizeof(lpWSAData->szSystemStatus), "Running");
    g_wsaLastError = 0;
    return 0;
}

__declspec(dllexport) int32_t WSACleanup() noexcept {
    noteWsk();
    g_wsaLastError = 0;
    return 0;
}

__declspec(dllexport) int32_t WSAGetLastError() noexcept {
    return g_wsaLastError;
}

__declspec(dllexport) void WSASetLastError(int32_t iError) noexcept {
    g_wsaLastError = iError;
}

__declspec(dllexport) uint16_t htons(uint16_t hostshort) noexcept {
    return static_cast<uint16_t>((hostshort >> 8) | (hostshort << 8));
}

__declspec(dllexport) uint16_t ntohs(uint16_t netshort) noexcept {
    return static_cast<uint16_t>((netshort >> 8) | (netshort << 8));
}

__declspec(dllexport) uint32_t htonl(uint32_t hostlong) noexcept {
    return ((hostlong & 0x000000FFu) << 24) |
           ((hostlong & 0x0000FF00u) << 8)  |
           ((hostlong & 0x00FF0000u) >> 8)  |
           ((hostlong & 0xFF000000u) >> 24);
}

__declspec(dllexport) uint32_t ntohl(uint32_t netlong) noexcept {
    return htonl(netlong);
}

__declspec(dllexport) uint32_t inet_addr(const char* cp) noexcept {
    noteWsk();
    if (!cp) return 0xFFFFFFFFu;
    uint32_t octets[4]{};
    int idx = 0;
    const char* p = cp;
    while (idx < 4) {
        if (*p < '0' || *p > '9') return 0xFFFFFFFFu;
        uint32_t v = 0u;
        while (*p >= '0' && *p <= '9') {
            v = v * 10u + static_cast<uint32_t>(*p - '0');
            if (v > 255u) return 0xFFFFFFFFu;
            ++p;
        }
        octets[idx++] = v;
        if (idx < 4) {
            if (*p != '.') return 0xFFFFFFFFu;
            ++p;
        }
    }
    if (*p != '\0') return 0xFFFFFFFFu;
    return octets[0] | (octets[1] << 8) | (octets[2] << 16) | (octets[3] << 24);
}

__declspec(dllexport) char* inet_ntoa(uint32_t inAddr) noexcept {
    noteWsk();
    uint32_t b[4] = {
        (inAddr >> 0) & 0xFFu,
        (inAddr >> 8) & 0xFFu,
        (inAddr >> 16) & 0xFFu,
        (inAddr >> 24) & 0xFFu
    };
    size_t pos = 0;
    for (int i = 0; i < 4; ++i) {
        uint32_t v = b[i];
        if (v >= 100u) { g_ntoaBuf[pos++] = static_cast<char>('0' + (v / 100u)); v %= 100u; g_ntoaBuf[pos++] = static_cast<char>('0' + (v / 10u)); g_ntoaBuf[pos++] = static_cast<char>('0' + (v % 10u)); }
        else if (v >= 10u) { g_ntoaBuf[pos++] = static_cast<char>('0' + (v / 10u)); g_ntoaBuf[pos++] = static_cast<char>('0' + (v % 10u)); }
        else { g_ntoaBuf[pos++] = static_cast<char>('0' + v); }
        if (i < 3) g_ntoaBuf[pos++] = '.';
    }
    g_ntoaBuf[pos] = '\0';
    return g_ntoaBuf;
}

__declspec(dllexport) int32_t gethostname(char* name, int32_t namelen) noexcept {
    noteWsk();
    if (!name || namelen < 7) { g_wsaLastError = 10014; return -1; }
    copyAscii(name, static_cast<size_t>(namelen), "MICANT");
    return 0;
}

__declspec(dllexport) uint64_t socket(int32_t af, int32_t type, int32_t protocol) noexcept {
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic = micant::abi::MICA_M108_MAGIC;
    req.op    = micant::abi::MICA_M108_OP_WSK_OPEN;
    req.arg0  = static_cast<uint32_t>(af);
    req.flags = static_cast<uint32_t>((type << 8) | (protocol & 0xFF));
    req.text[0] = 's'; req.text[1] = 'k'; req.text[2] = '\0';
    if (NtWsCpsWskMfrwOpMica(&req, sizeof(req)) != 0ULL || req.handle == 0ULL) {
        g_wsaLastError = 10055;
        return ~0ULL; // INVALID_SOCKET
    }
    g_wsaLastError = 0;
    return req.handle;
}

__declspec(dllexport) int32_t closesocket(uint64_t s) noexcept {
    if (s == ~0ULL || s == 0ULL) { g_wsaLastError = 10038; return -1; }
    micant::abi::MicaWsCpsWskMfrwOpReq req{};
    zeroMem(&req, sizeof(req));
    req.magic  = micant::abi::MICA_M108_MAGIC;
    req.op     = micant::abi::MICA_M108_OP_WSK_CLOSE;
    req.handle = s;
    if (NtWsCpsWskMfrwOpMica(&req, sizeof(req)) != 0ULL) { g_wsaLastError = 10038; return -1; }
    g_wsaLastError = 0;
    return 0;
}

__declspec(dllexport) int32_t ioctlsocket(uint64_t s, int32_t /*cmd*/, uint32_t* argp) noexcept {
    noteWsk();
    if (s == ~0ULL || s == 0ULL || !argp) { g_wsaLastError = 10038; return -1; }
    return 0;
}

} // extern "C"
